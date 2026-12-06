"""Turn one UTC day of the honeypot's JSON log into a digest: totals, rankings and the
day's "species" (visitors grouped by what they did).

The digest is plain statistics plus a few cleaned samples. It is what the page is drawn
from and the only thing the language model ever sees; the raw log never leaves this step.
"""

import collections
import datetime as dt
import hashlib
import ipaddress
import json
import os
import re
import secrets
import sqlite3

from . import common
from .common import MIN_IPS, clean
from .geo import Geo

MAX_SESSIONS = 400_000  # memory guard for a flooded day; the overflow is counted, not kept
MAX_LINE = 1 << 16
MAX_SPECIES_PER_DAY = 300
ONEOFFS = "cmd-oneoffs"

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS days(
  day TEXT PRIMARY KEY, sessions INT NOT NULL, ips INT NOT NULL, attempts INT NOT NULL,
  breakins INT NOT NULL, commands INT NOT NULL, partial INT NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS species(
  id TEXT PRIMARY KEY, kind TEXT NOT NULL, sample TEXT NOT NULL DEFAULT '{}',
  publishable INT NOT NULL DEFAULT 0, name TEXT, blurb TEXT, named_on TEXT);
CREATE TABLE IF NOT EXISTS sightings(
  day TEXT NOT NULL, species_id TEXT NOT NULL, sessions INT NOT NULL, ips INT NOT NULL,
  PRIMARY KEY(day, species_id));
CREATE TABLE IF NOT EXISTS seen_ips(
  h BLOB PRIMARY KEY, first_day TEXT NOT NULL, last_day TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS strings(
  kind TEXT NOT NULL, value TEXT NOT NULL, day TEXT NOT NULL, n INT NOT NULL, ips INT NOT NULL,
  PRIMARY KEY(kind, value, day));
"""


def db():
    common.DATA_DIR.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(common.DATA_DIR / "zoo.db", timeout=60)
    con.executescript(SCHEMA)
    return con


# ---------------------------------------------------------------- reading the log

_TS = re.compile(r"\d{4}-\d\d-\d\dT[0-2]\d:")


def countable(ip):
    """Only real internet addresses count. Connections made from this server itself arrive
    from Docker's private bridge address and are left out."""
    try:
        return ipaddress.IPv4Address(ip).is_global
    except (ValueError, TypeError):
        return False


class Sess:
    __slots__ = (
        "ip", "proto", "start", "version", "hassh", "attempts", "n_attempts", "success",
        "commands", "n_commands", "urls", "tcpip", "n_tcpip", "dur_ms",
    )

    def __init__(self, ip, proto, start):
        self.ip, self.proto, self.start = ip, proto, start
        self.version = self.hassh = ""
        self.attempts, self.commands, self.urls, self.tcpip = [], [], [], []
        self.n_attempts = self.n_commands = self.n_tcpip = self.dur_ms = 0
        self.success = False


def _first_timestamp(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for _ in range(5):
                line = f.readline(MAX_LINE)
                if not line:
                    break
                try:
                    ts = json.loads(line).get("timestamp")
                except (ValueError, AttributeError):
                    continue
                if isinstance(ts, str) and _TS.match(ts):
                    return ts
    except OSError:
        pass
    return ""


def _files_for(log_dir, day):
    """Log files that can hold events of `day`: Cowrie rotates at UTC midnight, lazily, so
    the day's events sit in its own rotated file or still in the live one, and sessions
    that run past midnight spill into the next file."""
    start = dt.datetime(day.year, day.month, day.day, tzinfo=dt.timezone.utc).timestamp()
    last = (day + dt.timedelta(days=1)).isoformat()
    found = []
    for path in log_dir.glob("cowrie.json*"):
        try:
            if path.stat().st_mtime < start:
                continue
        except OSError:
            continue
        first = _first_timestamp(path)
        if first and first[:10] <= last:
            found.append((first, path))
    return [path for _, path in sorted(found)]


def read_day(log_dir, day):
    """Sessions that began on `day`, with everything they did (including after midnight)."""
    d0 = day.isoformat()
    d1 = (day + dt.timedelta(days=1)).isoformat()
    sessions = {}
    skipped = collections.Counter()
    for path in _files_for(log_dir, day):
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if len(line) > MAX_LINE:
                    skipped["oversized"] += 1
                    continue
                try:
                    e = json.loads(line)
                except ValueError:
                    skipped["unparsable"] += 1
                    continue
                if not isinstance(e, dict):
                    continue
                ts, sid, eid = e.get("timestamp"), e.get("session"), e.get("eventid")
                if not (isinstance(ts, str) and isinstance(sid, str) and isinstance(eid, str)):
                    continue
                if not _TS.match(ts):
                    continue
                date = ts[:10]
                if eid == "cowrie.session.connect":
                    if date != d0:
                        continue
                    ip = e.get("src_ip")
                    if not countable(ip):
                        skipped["local"] += 1
                        continue
                    if len(sessions) >= MAX_SESSIONS:
                        skipped["over_cap"] += 1
                        continue
                    proto = e.get("protocol")
                    sessions[sid] = Sess(ip, proto if proto in ("ssh", "telnet") else "other", ts)
                    continue
                s = sessions.get(sid)
                if s is None or date not in (d0, d1):
                    continue
                if eid in ("cowrie.login.failed", "cowrie.login.success"):
                    ok = eid.endswith("success")
                    s.n_attempts += 1
                    s.success = s.success or ok
                    if len(s.attempts) < 40:
                        s.attempts.append((clean(e.get("username"), 40), clean(e.get("password"), 48), ok))
                elif eid == "cowrie.command.input":
                    s.n_commands += 1
                    if len(s.commands) < 80:
                        s.commands.append(str(e.get("input", ""))[:2000])
                elif eid == "cowrie.client.version":
                    s.version = clean(e.get("version"), 60)
                elif eid == "cowrie.client.kex":
                    h = e.get("hassh")
                    if isinstance(h, str) and re.fullmatch(r"[0-9a-f]{32}", h):
                        s.hassh = h
                elif eid in ("cowrie.session.file_download", "cowrie.session.file_download.failed"):
                    if len(s.urls) < 20 and isinstance(e.get("url"), str):
                        s.urls.append(e["url"][:300])
                elif eid == "cowrie.direct-tcpip.request":
                    s.n_tcpip += 1
                    port = e.get("dst_port")
                    if isinstance(port, int) and 0 < port < 65536 and len(s.tcpip) < 40:
                        s.tcpip.append(port)
                elif eid == "cowrie.session.closed":
                    ms = e.get("duration_ms")
                    if not isinstance(ms, (int, float)):
                        try:
                            ms = float(e.get("duration", 0)) * 1000
                        except (TypeError, ValueError):
                            ms = 0
                    s.dur_ms = int(max(0, min(ms, 86_400_000)))
    return sessions, skipped


# ---------------------------------------------------------------- species

_SEP = re.compile(r"\s*(?:;|&&|\|\||\n|\r)\s*")
_URL = re.compile(r"(?i)\b(?:https?|t?ftp)://[^\s'\"<>|;&)]+")
_SSHKEY = re.compile(
    r"(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-[a-z0-9-]+)\s+[A-Za-z0-9+/=]{20,}(?:[ \t]+[^\s'\";|&>]+)?"
)
_IP = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?(?![\d.])")
_MAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_ESCAPES = re.compile(r"(?:\\x[0-9a-fA-F]{2}|\\[0-7]{3}){3,}")
_BLOB = re.compile(r"[A-Za-z0-9+/]{32,}={0,2}")
_HEX = re.compile(r"\b[0-9a-fA-F]{16,}\b")
_TMP = re.compile(r"(/tmp|/var/tmp|/dev/shm|/var/run|/run/lock)/[^\s'\";|&<>)]+")
_BUSYBOX = re.compile(r"\b(busybox)\s+[A-Z0-9]{3,16}\b")
_CRED = re.compile(r"(echo\s+(?:-e\s+)?[\"']?)[^\"'|;]{1,120}?([\"']?\s*\|\s*(?:chpasswd|passwd)\b)")
_NUM = re.compile(r"\b\d{5,}\b")
_MIXED = re.compile(
    r"(?<![\w/.<-])(?=[\w@!#%^*+=-]*[A-Za-z])(?=[\w@!#%^*+=-]*\d)[\w@!#%^*+=-]{12,}(?![\w/.>])"
)

KNOWN_VERBS = frozenset(
    """cd ls cat echo uname id whoami w who ps top free df du mount nproc lscpu hostname ifconfig ip
    netstat ss wget curl tftp ftpget ftp nc ncat busybox sh bash ash dash chmod chown chattr rm mv cp
    mkdir touch ln dd tar gzip gunzip unzip kill pkill killall crontab history export unset set alias
    passwd chpasswd useradd adduser userdel usermod su ssh scp sftp grep egrep awk sed head tail wc
    sort uniq cut tr tee xargs find which whereis type command env printenv date uptime sleep python
    python2 python3 perl php ruby gcc make apt apt-get yum dnf apk opkg dpkg rpm systemctl service
    iptables ufw base64 md5sum sha256sum openssl dmesg lspci lsblk lsmod modprobe sysctl ulimit enable
    system shell linuxshell exit logout clear reboot shutdown halt ping traceroute nslookup dig host
    route arp nvidia-smi dmidecode lsb_release pm2 docker kubectl git screen tmux vi vim nano true
    false test read source eval wait trap cksum stat file strings seq hostnamectl getconf locale last
    lastlog groups getent timeout watch tty stty expr printf""".split()
)
_WRAPPERS = ("sudo", "nohup", "setsid", "exec", "time", "then", "do", "else")


def normalize(step):
    """Blank out everything that varies between runs of the same script (addresses,
    links, keys, random file names, passwords), so the same behaviour hashes the same."""
    s = step[:400]
    s = _URL.sub("<url>", s)
    s = _SSHKEY.sub("<key>", s)
    s = _IP.sub("<ip>", s)
    s = _MAIL.sub("<email>", s)
    s = _ESCAPES.sub("<bytes>", s)
    s = _CRED.sub(r"\1<cred>\2", s)
    s = _BLOB.sub("<blob>", s)
    s = _HEX.sub("<hex>", s)
    s = _TMP.sub(r"\1/<file>", s)
    s = _BUSYBOX.sub(r"\1 <applet>", s)
    s = _NUM.sub("<n>", s)
    s = _MIXED.sub("<tok>", s)
    return re.sub(r"\s+", " ", s).strip()


def verbs_of(steps):
    """The command names of a script, in order, unknown names folded into 'other'."""
    out = []
    for step in steps:
        for seg in step.split("|"):
            toks = seg.strip().split()
            while toks and (re.fullmatch(r"[A-Za-z_]\w*=.*", toks[0]) or toks[0] in _WRAPPERS):
                toks = toks[1:]
            if not toks:
                continue
            verb = toks[0].rsplit("/", 1)[-1].lower()
            verb = verb if verb in KNOWN_VERBS else "other"
            if not out or out[-1] != verb:
                out.append(verb)
    return out


def classify(s):
    """(species id, kind, normalized steps). Kinds: cmd = ran commands after getting in,
    proxy = asked to tunnel traffic through us, auth = only guessed passwords,
    scan = connected and left."""
    if s.commands:
        steps = []
        for c in s.commands:
            steps.extend(p.strip() for p in _SEP.split(c) if p.strip())
        norm = [n for n in (normalize(p) for p in steps[:60]) if n]
        fp = hashlib.sha1("\n".join(norm).encode("utf-8", "replace")).hexdigest()[:10]
        return "cmd-" + fp, "cmd", norm
    if s.n_tcpip:
        ports = sorted(set(s.tcpip))[:3]
        return "proxy-" + ("-".join(map(str, ports)) or "any"), "proxy", []
    mark = s.hassh[:12] or "plain"
    if s.n_attempts:
        return f"auth-{s.proto}-{mark}", "auth", []
    return f"scan-{s.proto}-{mark}", "scan", []


# ---------------------------------------------------------------- the digest


def _ranked(counter, ipsets, top):
    rows = [(v, n, len(ipsets[v])) for v, n in counter.items() if len(ipsets[v]) >= MIN_IPS]
    rows.sort(key=lambda r: (-r[1], r[0]))
    return rows[:top]


def _odd_candidates(passes, pass_ips, day):
    """Rare passwords the narrator may pick a few curiosities from. Kept to single
    printable-ASCII tokens that do not look like a link, a domain or an e-mail address,
    which leaves little room to smuggle text onto the page through a password field."""
    out = []
    for p in passes:
        if len(pass_ips[p]) >= MIN_IPS or not 6 <= len(p) <= 32:
            continue
        if not re.fullmatch(r"[\x21-\x7e]+", p) or p.isdigit():
            continue
        low = p.lower()
        if "://" in p or "www." in low or "@" in p or "<" in p or "&#" in p or common._DOMAIN.search(p):
            continue
        out.append(p)
    out.sort(key=lambda p: hashlib.sha1((day.isoformat() + p).encode()).digest())
    return out[:40]


def _salt(con):
    row = con.execute("SELECT v FROM meta WHERE k='salt'").fetchone()
    if row:
        return bytes.fromhex(row[0])
    salt = secrets.token_bytes(16)
    con.execute("INSERT INTO meta(k, v) VALUES('salt', ?)", (salt.hex(),))
    return salt


def build(day, log_dir=None, now=None, log=print):
    """Read the log for `day`, update the catalogue and write digests/<day>.json."""
    now = now or dt.datetime.now(dt.timezone.utc)
    d = day.isoformat()
    sessions, skipped = read_day(log_dir or common.LOG_DIR, day)
    con = db()
    if not sessions and not con.execute("SELECT 1 FROM days WHERE day < ? LIMIT 1", (d,)).fetchone():
        con.close()
        log(f"digest {d}: no connections and no earlier day on record; nothing written")
        return None
    geo = Geo(common.DATA_DIR / "geo")

    hourly = [0] * 24
    proto = collections.Counter()
    ip_sess = collections.Counter()
    counts = {k: collections.Counter() for k in ("user", "pass", "pair", "client")}
    ipsets = {k: collections.defaultdict(set) for k in counts}
    attempts = breakins = cmd_sessions = commands = tunnels = longest = 0
    urls = set()
    species = {}

    for s in sessions.values():
        hourly[min(23, int(s.start[11:13]))] += 1
        proto[s.proto] += 1
        ip_sess[s.ip] += 1
        attempts += s.n_attempts
        breakins += s.success
        commands += s.n_commands
        cmd_sessions += bool(s.commands)
        tunnels += s.n_tcpip
        longest = max(longest, s.dur_ms)
        for user, password, _ok in s.attempts:
            for kind, value in (("user", user), ("pass", password), ("pair", user + "\x00" + password)):
                counts[kind][value] += 1
                ipsets[kind][value].add(s.ip)
        if s.version:
            counts["client"][s.version] += 1
            ipsets["client"][s.version].add(s.ip)
        for c in s.commands:
            urls.update(m.group(0) for m in _URL.finditer(c))
        urls.update(s.urls)

        sid, kind, norm = classify(s)
        sp = species.get(sid)
        if sp is None:
            sp = species[sid] = {
                "kind": kind, "sessions": 0, "ips": set(), "steps": norm,
                "verbs": verbs_of(norm), "proto": collections.Counter(),
                "client": collections.defaultdict(set),
            }
        sp["sessions"] += 1
        sp["ips"].add(s.ip)
        sp["proto"][s.proto] += 1
        if s.version:
            sp["client"][s.version].add(s.ip)

    # One-off scripts (a single session from a single address) are counted together
    # rather than catalogued, so random noise cannot grow the catalogue without bound.
    keep, oneoff_sessions, oneoff_ips = {}, 0, set()
    by_size = sorted(species.items(), key=lambda kv: (-kv[1]["sessions"], kv[0]))
    for sid, sp in by_size:
        single = sp["kind"] == "cmd" and sp["sessions"] < 2 and len(sp["ips"]) < 2
        if single or len(keep) >= MAX_SPECIES_PER_DAY:
            oneoff_sessions += sp["sessions"]
            oneoff_ips |= sp["ips"]
        else:
            keep[sid] = sp
    if oneoff_sessions:
        keep[ONEOFFS] = {
            "kind": "cmd", "sessions": oneoff_sessions, "ips": oneoff_ips, "steps": [],
            "verbs": [], "proto": collections.Counter(), "client": {},
        }

    # Where the connecting machines sit.
    cc_sess, cc_ips = collections.Counter(), collections.Counter()
    net_sess, net_ips = collections.Counter(), collections.Counter()
    for ip, n in ip_sess.items():
        cc, _asn, org = geo.lookup(ip)
        cc = cc if re.fullmatch(r"[A-Z]{2}", cc or "") else "??"
        label = clean(org, 48) or "Unknown network"
        cc_sess[cc] += n
        cc_ips[cc] += 1
        net_sess[label] += n
        net_ips[label] += 1

    # New versus returning addresses, tracked as salted hashes so the database never
    # holds a raw address.
    salt = _salt(con)
    con.execute("CREATE TEMP TABLE IF NOT EXISTS today(h BLOB PRIMARY KEY)")
    con.execute("DELETE FROM today")
    con.executemany(
        "INSERT OR IGNORE INTO today VALUES(?)",
        ((hashlib.blake2b(ip.encode(), key=salt, digest_size=12).digest(),) for ip in ip_sess),
    )
    con.execute(
        "INSERT INTO seen_ips(h, first_day, last_day) SELECT h, ?, ? FROM today WHERE true "
        "ON CONFLICT(h) DO UPDATE SET first_day = min(first_day, excluded.first_day), "
        "last_day = max(last_day, excluded.last_day)",
        (d, d),
    )
    new_ips = con.execute(
        "SELECT count(*) FROM today JOIN seen_ips USING(h) WHERE first_day = ?", (d,)
    ).fetchone()[0]
    cutoff = (day - dt.timedelta(days=180)).isoformat()
    con.execute("DELETE FROM seen_ips WHERE last_day < ?", (cutoff,))

    # Catalogue the species and today's sightings. Re-running a day replaces its rows.
    con.execute("DELETE FROM sightings WHERE day = ?", (d,))
    for sid, sp in keep.items():
        shared = [(len(ips), banner) for banner, ips in sp["client"].items() if len(ips) >= MIN_IPS]
        client = max(shared)[1] if shared else ""
        sample = json.dumps({
            "steps": [clean(x, 120) for x in sp["steps"][:14]],
            "more": max(0, len(sp["steps"]) - 14),
            "verbs": sp["verbs"][:24],
            "proto": sp["proto"].most_common(1)[0][0] if sp["proto"] else "",
            "client": client,
        })
        publishable = int(len(sp["ips"]) >= MIN_IPS)
        con.execute(
            "INSERT INTO species(id, kind, sample, publishable) VALUES(?,?,?,?) "
            "ON CONFLICT(id) DO UPDATE SET "
            "sample = CASE WHEN excluded.publishable > publishable THEN excluded.sample ELSE sample END, "
            "publishable = max(publishable, excluded.publishable)",
            (sid, sp["kind"], sample, publishable),
        )
        con.execute(
            "INSERT INTO sightings(day, species_id, sessions, ips) VALUES(?,?,?,?)",
            (d, sid, sp["sessions"], len(sp["ips"])),
        )
    first_seen = dict(con.execute("SELECT species_id, min(day) FROM sightings GROUP BY species_id"))

    partial = day == now.date()
    con.execute(
        "INSERT INTO days(day, sessions, ips, attempts, breakins, commands, partial) VALUES(?,?,?,?,?,?,?) "
        "ON CONFLICT(day) DO UPDATE SET sessions=excluded.sessions, ips=excluded.ips, "
        "attempts=excluded.attempts, breakins=excluded.breakins, commands=excluded.commands, "
        "partial=excluded.partial",
        (d, len(sessions), len(ip_sess), attempts, breakins, commands, int(partial)),
    )

    tops = {k: _ranked(counts[k], ipsets[k], 50) for k in counts}
    con.execute("DELETE FROM strings WHERE day = ?", (d,))
    con.executemany(
        "INSERT INTO strings(kind, value, day, n, ips) VALUES(?,?,?,?,?)",
        ((k, v, d, n, ips) for k, rows in tops.items() for v, n, ips in rows),
    )
    con.commit()
    con.close()

    starts = sorted(s.start for s in sessions.values())
    digest = {
        "day": d,
        "generated": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "partial": partial,
        "first_visit": starts[0][11:16] if starts else "",
        "geo": geo.loaded,
        "totals": {
            "sessions": len(sessions), "ips": len(ip_sess), "ssh": proto["ssh"],
            "telnet": proto["telnet"], "attempts": attempts,
            "unique_passwords": len(counts["pass"]), "unique_usernames": len(counts["user"]),
            "breakins": breakins, "command_sessions": cmd_sessions, "commands": commands,
            "new_ips": new_ips, "returning_ips": len(ip_sess) - new_ips,
            "download_links": len(urls), "tunnel_requests": tunnels,
            "longest_s": longest // 1000,
        },
        "hourly": hourly,
        "usernames": tops["user"][:15],
        "passwords": tops["pass"][:15],
        "pairs": [tuple(v.split("\x00", 1)) + (n, ips) for v, n, ips in tops["pair"][:15]],
        "clients": tops["client"][:8],
        "countries": [(cc, n, cc_ips[cc]) for cc, n in cc_sess.most_common(12)],
        "country_count": len(cc_sess),
        # A network with one or two addresses can be a single household or person; leave those out.
        "networks": [
            (net, n, net_ips[net]) for net, n in net_sess.most_common()
            if net_ips[net] >= MIN_IPS and net != "Unknown network"
        ][:10],
        "species": sorted(
            (
                {"id": sid, "kind": sp["kind"], "sessions": sp["sessions"], "ips": len(sp["ips"]),
                 "new": first_seen.get(sid) == d}
                for sid, sp in keep.items()
            ),
            key=lambda r: (-r["sessions"], r["id"]),
        ),
        "odd_candidates": _odd_candidates(counts["pass"], ipsets["pass"], day),
        "skipped": dict(skipped),
    }
    out_dir = common.DATA_DIR / "digests"
    out_dir.mkdir(parents=True, exist_ok=True)
    tmp = out_dir / f".{d}.json.tmp"
    tmp.write_text(json.dumps(digest, ensure_ascii=False, indent=1), encoding="utf-8")
    os.replace(tmp, out_dir / f"{d}.json")
    log(f"digest {d}: {len(sessions)} sessions from {len(ip_sess)} addresses, "
        f"{attempts} login attempts, {len(keep)} species"
        + (f", skipped {dict(skipped)}" if skipped else ""))
    return digest


def load(day):
    path = common.DATA_DIR / "digests" / f"{day}.json"
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
