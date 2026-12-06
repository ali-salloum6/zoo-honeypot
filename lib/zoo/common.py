"""Shared paths, settings and the text-cleaning helpers every other module uses.

Everything a visitor to the honeypot typed (usernames, passwords, commands, client
banners) is hostile input, and so is whatever the language model writes after reading
it. Such text is cleaned with clean() when it is read, defanged with defang() before it
is shown, and HTML-escaped at the point of output (show() does all three). Nothing else
in this package should put that text on a page.
"""

import html
import json
import os
import re
import unicodedata
from pathlib import Path

LOG_DIR = Path(os.environ.get("ZOO_LOG_DIR", "/var/lib/zoo/pot/var/log/cowrie"))
DATA_DIR = Path(os.environ.get("ZOO_DATA_DIR", "/var/lib/zoo/data"))
SITE_DIR = Path(os.environ.get("ZOO_SITE_DIR", "/srv/zoo/site"))
CONF_FILE = Path(os.environ.get("ZOO_CONF", "/etc/zoo/zoo.conf"))
STATIC_DIR = Path(__file__).resolve().parent / "static"

# A string typed by a visitor is published verbatim only if at least this many distinct
# addresses used it on one day. One person with one address cannot put text on the page.
MIN_IPS = 3

DEFAULTS = {
    "model": "claude-opus-5-5",
    "claude_bin": "/opt/zoo/bin/claude",
    "site_name": "The Zoo",
    # Upper bound on what one narrator run may spend, in US dollars (a normal run costs cents).
    "max_usd": "1.00",
    # "no" asks search engines to leave the page out. Caddy sends the same request in a header.
    "indexable": "no",
    # "no" drops the Oddities section, the one place a rarely-used password can appear.
    "odd_passwords": "yes",
}

# What each kind of species does, in the words used on the page and given to the narrator.
KINDS = {
    "cmd": "Runs commands",
    "proxy": "Asks for a tunnel",
    "auth": "Guesses passwords",
    "scan": "Knocks and leaves",
}


def settings():
    """Read KEY=VALUE lines from the config file over the defaults."""
    out = dict(DEFAULTS)
    try:
        text = CONF_FILE.read_text(encoding="utf-8")
    except OSError:
        return out
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip().lower()
        if key in DEFAULTS:
            out[key] = value.strip().strip("\"'")
    return out


def clean(value, limit=80):
    """Make untrusted text safe to store and show: one line, no control or formatting
    characters (that includes right-to-left overrides and zero-width characters), no
    combining marks, bounded length."""
    s = value if isinstance(value, str) else ("" if value is None else str(value))
    s = s[: limit * 4]  # bound the work before the per-character pass
    out = []
    for ch in s:
        cat = unicodedata.category(ch)
        if ch in " \t\n\r" or cat == "Zs":
            out.append(" ")
        elif cat[0] in "CM" or cat in ("Zl", "Zp"):
            out.append("�")
        else:
            out.append(ch)
    s = re.sub("�+", "�", "".join(out))
    s = re.sub(" +", " ", s).strip()
    if len(s) > limit:
        s = s[: limit - 1] + "…"
    return s


# Endings that are far more often a file extension than a domain are left out on purpose.
_TLDS = (
    "com|net|org|info|biz|ru|cn|io|xyz|top|cc|tk|pw|su|de|uk|br|in|kr|jp|fr|nl|eu|us|co|me|tv|"
    "site|online|club|shop|live|pro|vip|win|icu|cyou|link|click|dev|app|cloud|host|space|store|"
    "tech|ws|to|ir|ua|it|es|ca|au|id|vn|tr|th|mx|ar|za|ch|se|no|fi|cz|ro|hu|gr|pt|be|at|dk|sk|"
    "bg|lt|lv|ee|hk|tw|sg|my|ph|pk|bd|eg|sa|ae|il|ng|ke|onion"
)
_DOMAIN = re.compile(r"(?i)(?<![a-z0-9-])((?:[a-z0-9-]{1,63}\.)*[a-z0-9-]{1,63})\.(" + _TLDS + r")(?![a-z0-9]|-[a-z0-9])")
_IPV4 = re.compile(r"(?<![\d.])(\d{1,3}\.\d{1,3}\.\d{1,3})\.(\d{1,3})(?![\d.])")
_EMAIL = re.compile(r"(?<=[\w.+-])@(?=[\w-]+\.[\w.-]*[A-Za-z])")


def defang(s):
    """Rewrite links, addresses, domain names and e-mail addresses so they cannot be
    clicked or pasted by accident: hxxp://host[.]tld, 203.0.113[.]7, name[at]host[.]tld.
    Standard practice for publishing malware indicators."""
    s = re.sub(r"(?i)http(s?)://", r"hxxp\1://", s)
    s = re.sub(r"(?i)ftp://", "fxp://", s)
    s = _EMAIL.sub("[at]", s)
    s = _IPV4.sub(r"\1[.]\2", s)
    s = _DOMAIN.sub(lambda m: m.group(1) + "[.]" + m.group(2), s)
    return s


_MARKUP = re.compile(r"<\s*[/!?A-Za-z]|&#|://|(?i:\bwww\.)|(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")


def looks_planted(s):
    """True if text that should be plain prose holds a tag, a character reference, a link
    or an IP address. The narrator is asked for none of these, so their presence means
    its answer was steered by something in the log and is better thrown away."""
    return bool(_MARKUP.search(s))


def esc(value):
    """HTML-escape for element content and quoted attribute values."""
    return html.escape("" if value is None else str(value), quote=True)


def show(value, limit=80):
    """The only way untrusted text reaches a page."""
    return esc(defang(clean(value, limit)))


def countries():
    """{two-letter code: English country name}, from the table shipped with the package."""
    try:
        return json.loads((STATIC_DIR / "countries.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def country_name(names, code):
    return names.get(code) or ("Unknown" if code == "??" else code)


def fmt_int(n):
    return f"{int(n):,}"


def plural(n, one, many=None):
    """plural(1, "address", "addresses") -> "1 address"; plural(1284, "visit") -> "1,284 visits"."""
    return f"{fmt_int(n)} {one if int(n) == 1 else (many or one + 's')}"


def long_date(day):
    """datetime.date -> "Saturday 5 December 2026"."""
    return f"{day:%A} {day.day} {day:%B %Y}"


def short_date(day):
    """datetime.date -> "5 Dec"."""
    return f"{day.day} {day:%b}"


def compact(n):
    """1284 -> 1,284 and 12940 -> 12.9K, for headline numbers."""
    n = int(n)
    if abs(n) < 10_000:
        return f"{n:,}"
    for size, unit in ((1_000_000_000, "B"), (1_000_000, "M"), (1_000, "K")):
        if abs(n) >= size:
            v = n / size
            text = f"{v:.1f}" if abs(v) < 100 else f"{v:.0f}"
            return text.removesuffix(".0") + unit
    return str(n)
