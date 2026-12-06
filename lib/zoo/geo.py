"""Country and network lookup for source addresses, from the free DB-IP Lite tables.

The tables are CC BY 4.0 (the page footer carries the required attribution), need no
account, and are republished monthly. Only IPv4 rows are loaded: the honeypot's ports
are published on IPv4 only.
"""

import bisect
import csv
import datetime as dt
import gzip
import ipaddress
import os
import urllib.request

URL = "https://download.db-ip.com/free/dbip-{kind}-lite-{month}.csv.gz"
KINDS = ("country", "asn")


def refresh(geo_dir, log=print):
    """Fetch this month's tables if we do not have them yet. Failure keeps the old ones."""
    geo_dir.mkdir(parents=True, exist_ok=True)
    month = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m")
    stamp = geo_dir / "month.txt"
    have = stamp.read_text().strip() if stamp.exists() else ""
    if have == month and all((geo_dir / f"{k}.csv.gz").exists() for k in KINDS):
        return False
    fetched = []
    for kind in KINDS:
        tmp = geo_dir / f"{kind}.csv.gz.part"
        req = urllib.request.Request(
            URL.format(kind=kind, month=month), headers={"User-Agent": "zoo-geo-refresh/1"}
        )
        try:
            with urllib.request.urlopen(req, timeout=60) as resp, open(tmp, "wb") as out:
                total = 0
                while chunk := resp.read(1 << 16):
                    total += len(chunk)
                    if total > 200 << 20:
                        raise ValueError("unexpectedly large download")
                    out.write(chunk)
            with gzip.open(tmp, "rt", encoding="utf-8", newline="") as f:
                first = next(csv.reader(f))
            ipaddress.ip_address(first[0])
            if total < 500_000:
                raise ValueError("unexpectedly small download")
        except Exception as err:  # network, HTTP, gzip or format trouble: keep what we have
            log(f"geo: could not refresh {kind} table for {month}: {err}")
            tmp.unlink(missing_ok=True)
            for done in fetched:
                done.unlink(missing_ok=True)
            return False
        fetched.append(tmp)
    for kind, tmp in zip(KINDS, fetched):
        os.replace(tmp, geo_dir / f"{kind}.csv.gz")
    stamp.write_text(month + "\n")
    log(f"geo: tables refreshed for {month}")
    return True


def _number(text):
    """Dotted IPv4 text to an integer. Raises ValueError on anything else."""
    a, b, c, d = text.split(".")
    return (int(a) << 24) | (int(b) << 16) | (int(c) << 8) | int(d)


def _load(path, ncols):
    starts, ends, vals = [], [], []
    with gzip.open(path, "rt", encoding="utf-8", newline="") as f:
        for row in csv.reader(f):
            if len(row) < ncols or ":" in row[0]:
                continue
            try:
                a, b = _number(row[0]), _number(row[1])
            except ValueError:
                continue
            starts.append(a)
            ends.append(b)
            vals.append(row[2] if ncols == 3 else (row[2], row[3]))
    if any(starts[i] > starts[i + 1] for i in range(len(starts) - 1)):
        order = sorted(range(len(starts)), key=starts.__getitem__)
        starts = [starts[i] for i in order]
        ends = [ends[i] for i in order]
        vals = [vals[i] for i in order]
    return starts, ends, vals


_cache = {}  # the tables take a second or two to read, and one nightly run digests several days


class Geo:
    """lookup(ip) -> (country code, AS number, AS organisation); blanks when unknown."""

    def __init__(self, geo_dir):
        self.country = self.asn = None
        try:
            key = (str(geo_dir), (geo_dir / "country.csv.gz").stat().st_mtime_ns, (geo_dir / "asn.csv.gz").stat().st_mtime_ns)
            if key not in _cache:
                _cache.clear()
                _cache[key] = (_load(geo_dir / "country.csv.gz", 3), _load(geo_dir / "asn.csv.gz", 4))
            self.country, self.asn = _cache[key]
        except (OSError, EOFError, csv.Error):
            pass

    @property
    def loaded(self):
        return bool(self.country and self.asn)

    @staticmethod
    def _find(table, n):
        if not table:
            return None
        starts, ends, vals = table
        i = bisect.bisect_right(starts, n) - 1
        if i >= 0 and n <= ends[i]:
            return vals[i]
        return None

    def lookup(self, ip):
        try:
            n = int(ipaddress.IPv4Address(ip))
        except ValueError:
            return "", "", ""
        cc = self._find(self.country, n) or ""
        asn = self._find(self.asn, n) or ("", "")
        return cc, asn[0], asn[1]
