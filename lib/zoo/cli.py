"""The `zoo` command: digest, narrate, render, and the nightly run that does all three."""

import argparse
import datetime as dt
import json
import os
import pwd

from . import common, geo, narrate, render
from . import digest as digest_mod

SECRETS_FILE = "/etc/zoo/narrator.env"
ACCOUNT = "zoo"


def log(message):
    print(message, flush=True)


def _step_down():
    """When started by root, read the narrator's token file (only root can), then carry on
    as the unprivileged zoo account. Nothing in the pipeline needs root, and files it wrote
    as root would later be unwritable for the nightly service."""
    if os.geteuid() != 0:
        return None
    secrets = None
    try:
        with open(SECRETS_FILE, encoding="utf-8") as f:
            secrets = f.read()
    except OSError:
        pass
    account = pwd.getpwnam(ACCOUNT)
    os.setgroups([])
    os.setgid(account.pw_gid)
    os.setuid(account.pw_uid)
    os.environ["HOME"] = account.pw_dir
    os.chdir(account.pw_dir)
    return secrets


def _day(text):
    try:
        return dt.date.fromisoformat(text)
    except ValueError:
        raise argparse.ArgumentTypeError("expected a date like 2026-12-05") from None


def _today():
    return dt.datetime.now(dt.timezone.utc).date()


def cmd_digest(args, secrets):
    day = args.day or (_today() if args.today else _today() - dt.timedelta(days=1))
    digest_mod.build(day, log=log)
    return 0


def cmd_narrate(args, secrets):
    day = args.day or _today() - dt.timedelta(days=1)
    result = narrate.write(day, force=args.force, secrets=secrets, log=log)
    if result == "kept":
        log(f"narrator {day}: notes already written; use --force to replace them")
    return 0 if result in ("written", "kept", "no-credential") else 1


def cmd_render(args, secrets):
    render.build(log=log)
    return 0


def cmd_nightly(args, secrets):
    """Yesterday's digest (and any of the last week's that are missing or unfinished),
    field notes for the days that lack them, then the site."""
    geo.refresh(common.DATA_DIR / "geo", log=log)
    today = _today()
    con = digest_mod.db()
    try:
        first = con.execute("SELECT min(day) FROM days").fetchone()[0]
    finally:
        con.close()
    fresh = []
    for back in range(7, 0, -1):
        day = today - dt.timedelta(days=back)
        if back > 1 and (first is None or day.isoformat() < first):
            continue  # before the honeypot existed
        have = digest_mod.load(day)
        if back == 1 or have is None or have.get("partial"):
            if digest_mod.build(day, log=log) is not None:
                fresh.append(day)
    failed = False
    for day in sorted(fresh, reverse=True)[:2]:  # at most two model calls a night
        failed = narrate.write(day, secrets=secrets, log=log) == "failed" or failed
    render.build(log=log)
    return 1 if failed else 0


def cmd_status(args, secrets):
    conf = common.settings()
    today = _today().isoformat()
    live = common.LOG_DIR / "cowrie.json"
    count = addresses = 0
    try:
        seen = set()
        with open(live, encoding="utf-8", errors="replace") as f:
            for line in f:
                if '"cowrie.session.connect"' not in line:
                    continue
                try:
                    e = json.loads(line)
                except ValueError:
                    continue
                if str(e.get("timestamp", "")).startswith(today) and digest_mod.countable(e.get("src_ip")):
                    count += 1
                    seen.add(e.get("src_ip"))
        addresses = len(seen)
        log(f"honeypot log:  {live} ({live.stat().st_size // 1024} KB)")
        log(f"today so far:  {count} connections from {addresses} addresses (UTC day {today})")
    except OSError as err:
        log(f"honeypot log:  cannot read {live}: {err}")
    try:
        usage = os.statvfs(common.LOG_DIR)
        used = 100 - round(100 * usage.f_bavail / max(1, usage.f_blocks))
        log(f"log disk:      {used}% of {usage.f_blocks * usage.f_frsize / 2**30:.1f} GB used")
    except OSError:
        pass
    con = digest_mod.db()
    try:
        n_days, last = con.execute("SELECT count(*), max(day) FROM days").fetchone()
        n_species, named = con.execute("SELECT count(*), count(name) FROM species").fetchone()
    finally:
        con.close()
    log(f"days recorded: {n_days}" + (f" (latest {last})" if last else ""))
    log(f"species:       {n_species} catalogued, {named} named")
    if last:
        notes = narrate.load(last)
        log(f"field notes:   {'written for ' + last + ' by ' + (notes.get('author') or 'no model') if notes else 'none for ' + last}")
    month = common.DATA_DIR / "geo" / "month.txt"
    log(f"country table: {month.read_text().strip() if month.exists() else 'not downloaded yet'}")
    creds = narrate.credentials(secrets)
    if secrets is None and not os.environ.get("CREDENTIALS_DIRECTORY"):
        log("narrator:      token not visible from this account (run as root to check)")
    else:
        log(f"narrator:      {'token set (' + next(iter(creds)) + ')' if creds else 'no token set; pages are built without field notes'}")
    log(f"               model {conf['model']}, CLI {conf['claude_bin']} "
        f"({'present' if os.access(conf['claude_bin'], os.X_OK) else 'MISSING'})")
    index = common.SITE_DIR / "index.html"
    if index.exists():
        built = dt.datetime.fromtimestamp(index.stat().st_mtime, dt.timezone.utc)
        log(f"site:          {common.SITE_DIR}, built {built:%Y-%m-%d %H:%M} UTC")
    else:
        log(f"site:          {common.SITE_DIR}, not built yet")
    return 0


def cmd_check_narrator(args, secrets):
    return 0 if narrate.probe(secrets=secrets, log=log) else 1


def cmd_import_notes(args, secrets):
    """Store hand-written notes for a day, through the same checks as the model's."""
    d = digest_mod.load(args.day)
    if d is None:
        log(f"no digest for {args.day}")
        return 1
    with open(args.file, encoding="utf-8") as f:
        obj = narrate.extract(f.read())
    con = digest_mod.db()
    try:
        _, to_name, in_use = narrate.payload(d, con)
        checked = narrate.check(obj, to_name, d["odd_candidates"], in_use)
        narrate.store(d, checked, con, args.author)
    finally:
        con.close()
    log(f"notes for {args.day} stored: {len(checked['paragraphs'])} paragraphs, "
        f"{len(checked['species_names'])} species named, {len(checked['odd_passwords'])} oddities")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="zoo", description="Nightly field notes from the honeypot. See /opt/zoo/README.md."
    )
    sub = parser.add_subparsers(dest="command", required=True, metavar="command")

    def add(name, func, help_):
        p = sub.add_parser(name, help=help_, description=help_)
        p.set_defaults(func=func)
        return p

    add("nightly", cmd_nightly, "Digest yesterday, write the field notes, rebuild the site (what the timer runs).")
    p = add("digest", cmd_digest, "Count one day of the log (yesterday unless told otherwise).")
    p.add_argument("--day", type=_day, help="the UTC day to count, as YYYY-MM-DD")
    p.add_argument("--today", action="store_true", help="count today so far")
    p = add("narrate", cmd_narrate, "Ask Claude for field notes on a day that has a digest.")
    p.add_argument("--day", type=_day, help="the UTC day, as YYYY-MM-DD (default: yesterday)")
    p.add_argument("--force", action="store_true", help="replace notes that already exist")
    add("render", cmd_render, "Rebuild the site from what is already counted and written.")
    add("status", cmd_status, "Show what has been collected and whether the narrator is set up.")
    add("check-narrator", cmd_check_narrator, "Send one tiny question to Claude to confirm the token works.")
    p = add("import-notes", cmd_import_notes, "Store hand-written field notes for a day (same checks as the model's).")
    p.add_argument("--day", type=_day, required=True)
    p.add_argument("--file", required=True, help="JSON file with headline, paragraphs, species_names, odd_passwords")
    p.add_argument("--author", default="hand", help="byline shown under the notes")

    args = parser.parse_args(argv)
    secrets = _step_down()
    os.umask(0o022)
    return args.func(args, secrets)
