"""Draw the static site: one page per day, the species catalogue and the stylesheet.

Pages are plain HTML with no scripts and no inline styles (the web server's security
policy forbids both), so charts are built from boxes sized by CSS classes. Every string
that came from a visitor, from the geolocation table or from the language model goes
through common.show() on its way in; our own words and numbers go through esc().
"""

import datetime as dt
import hashlib
import json
import os

from . import common, narrate
from . import digest as digest_mod
from .common import KINDS, MIN_IPS, compact, esc, fmt_int, long_date, plural, short_date, show

FAVICON = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="7" '
    'fill="#191919"/><circle cx="16" cy="13" r="5" fill="#f9f9f9"/>'
    '<path d="M13.2 24.5l1.7-8.5h2.2l1.7 8.5z" fill="#f9f9f9"/></svg>\n'
)
ONEOFFS_NAME = "Assorted one-offs"
ONEOFFS_BLURB = "Scripts seen once, from a single address. Counted together until one of them turns up again."


def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name("." + path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def stylesheet():
    css = (common.STATIC_DIR / "zoo.css").read_text(encoding="utf-8")
    sizes = "".join(f".w-{n}{{width:{n}%}}.h-{n}{{height:{n}%}}\n" for n in range(101))
    return css + "\n/* Bar sizes, added by the renderer. */\n" + sizes


# ---------------------------------------------------------------- chart pieces


def nice_axis(peak):
    """The smallest round axis top at or above `peak` that splits into 2 to 5 equal
    steps of 1, 2, 2.5 or 5 times a power of ten. Returns (top, tick values)."""
    peak = max(1, int(peak))
    best = None
    for exp in range(12):
        for mult in (1, 2, 2.5, 5):
            step = mult * 10 ** exp
            if step != int(step):
                continue
            for n in (2, 3, 4, 5):
                top = int(step) * n
                if top >= peak and (best is None or (top, n) < best[:2]):
                    best = (top, n, int(step))
        if 10 ** exp > peak:
            break
    top, n, step = best
    return top, [step * k for k in range(n + 1)]


def columns(values, tips, xlabels, mark=(), links=None):
    """A column chart. `values` has one number per slot (None where nothing was recorded),
    `tips` the readout shown for the slot under the pointer, `xlabels` {slot: text} for the
    slots that get an axis label, `mark` the slots whose value is printed on the chart.
    The chart itself is hidden from screen readers; the table printed after it is the
    accessible version of the same numbers."""
    top, ticks = nice_axis(max((v or 0) for v in values))
    steps = len(ticks) - 1
    out = ['<div class="cols" aria-hidden="true"><div class="plot">']
    for k, value in enumerate(ticks):
        at = round(100 * k / steps)
        if k:
            out.append(f'<i class="gridline at-{at}"></i>')
        out.append(f'<span class="tick at-{at}">{esc(compact(value))}</span>')
    for i, v in enumerate(values):
        v = v or 0
        height = 0 if v <= 0 else max(1, round(100 * v / top))
        printed = f'<span class="val">{esc(compact(v))}</span>' if i in mark and v > 0 else ""
        inner = f'<span class="tip">{esc(tips[i])}</span><span class="bar h-{height}">{printed}</span>'
        if links and links[i]:
            out.append(f'<a class="col" href="{esc(links[i])}" tabindex="-1">{inner}</a>')
        else:
            out.append(f'<div class="col">{inner}</div>')
    out.append('</div><div class="xaxis">')
    for i in range(len(values)):
        out.append(f"<span><b>{esc(xlabels[i])}</b></span>" if i in xlabels else "<span></span>")
    out.append("</div></div>")
    return "".join(out)


def twin(head, rows):
    """The same numbers as a table, folded away under the chart."""
    cells = "".join(
        f'<th scope="col"{" class=\"num\"" if i else ""}>{esc(h)}</th>' for i, h in enumerate(head)
    )
    body = "".join(
        "<tr>" + "".join(
            f'<td{" class=\"num\"" if i else ""}>{esc(c)}</td>' for i, c in enumerate(row)
        ) + "</tr>"
        for row in rows
    )
    return (
        '<details class="twin"><summary>Show as a table</summary>'
        f"<table><thead><tr>{cells}</tr></thead><tbody>{body}</tbody></table></details>"
    )


def ranked(title, sub, head, rows, mono=False):
    """A ranked list drawn as a table whose second column is a bar.
    rows: (label as safe HTML, label as safe attribute text, value, addresses).
    `mono` is for short typed strings; otherwise the labels are names and get more room."""
    peak = max(v for _, _, v, _ in rows)
    cls = ' class="mono"' if mono else ""
    body = "".join(
        f'<tr><th scope="row"{cls} title="{hint}">{label}</th>'
        f'<td><span class="fill w-{max(1, round(100 * v / peak))}"></span></td>'
        f'<td class="num">{fmt_int(v)}</td><td class="num dim">{fmt_int(ips)}</td></tr>'
        for label, hint, v, ips in rows
    )
    return (
        f'<section class="panel"><h3>{esc(title)}</h3>'
        + (f'<p class="sub">{esc(sub)}</p>' if sub else "")
        + f'<table class="ranked{"" if mono else " names"}"><colgroup><col class="c-label"><col><col class="c-num"><col class="c-num"></colgroup>'
        f'<thead><tr><th scope="col">{esc(head[0])}</th><td></td><th scope="col" class="num">{esc(head[1])}</th>'
        f'<th scope="col" class="num">{esc(head[2])}</th></tr></thead><tbody>{body}</tbody></table></section>'
    )


def tile(label, value, sub):
    return (
        f'<div class="tile"><p class="k">{esc(label)}</p><p class="v">{esc(value)}</p>'
        f'<p class="s">{esc(sub)}</p></div>'
    )


# ---------------------------------------------------------------- species


def species_name(sid, sp):
    """The narrator's name, or a plain label built from the species id until it has one."""
    if sid == digest_mod.ONEOFFS:
        return ONEOFFS_NAME
    if (sp or {}).get("name"):
        return sp["name"]
    kind, _, rest = sid.partition("-")
    if kind == "cmd":
        return f"Unnamed script #{rest[:4]}"
    if kind == "proxy":
        return "Unnamed tunneller, port " + rest.replace("-", "/")
    proto, _, mark = rest.partition("-")
    label = {"ssh": "SSH ", "telnet": "telnet "}.get(proto, "") + ("guesser" if kind == "auth" else "knocker")
    return f"Unnamed {label}" + ("" if mark in ("", "plain") else f" #{mark[:4]}")


def species_blurb(sid, sp):
    """The narrator's one-liner, or a plain description until the species has been named."""
    if sid == digest_mod.ONEOFFS:
        return ONEOFFS_BLURB
    if sp.get("blurb"):
        return sp["blurb"]
    sample = sp["sample"]
    proto = {"ssh": "SSH", "telnet": "telnet"}.get(sample.get("proto"), "the network")
    if sp["kind"] == "cmd":
        verbs = [v for v in sample.get("verbs", []) if isinstance(v, str)][:8]
        return "Gets in, then runs a script" + (": " + ", ".join(verbs) + "." if verbs else ".")
    if sp["kind"] == "proxy":
        return "Logs in and asks the server to carry its traffic somewhere else."
    if sp["kind"] == "auth":
        return f"Tries passwords over {proto} and leaves."
    return f"Connects over {proto} and leaves without trying a password."


def species_card(sid, sp, root, meta, tag="", anchor=False):
    sample = sp["sample"]
    kind = KINDS.get(sp["kind"], "Visitor") + (f" · {tag}" if tag else "")
    name = show(species_name(sid, sp), 60)
    title = name if anchor else f'<a href="{root}species.html#{esc(sid)}">{name}</a>'
    out = [
        f'<li class="card"{f" id=\"{esc(sid)}\"" if anchor else ""}><p class="kind">{esc(kind)}</p>',
        f"<h3>{title}</h3>",
        f'<p class="blurb">{show(species_blurb(sid, sp), 200)}</p>',
        f'<p class="meta">{esc(meta)}</p>',
    ]
    steps = [s for s in sample.get("steps", []) if isinstance(s, str)]
    if sp["publishable"] and steps:
        more = sample.get("more") if isinstance(sample.get("more"), int) else 0
        out.append('<details><summary>What it types</summary><ol class="steps">')
        out.extend(f"<li>{show(step, 120)}</li>" for step in steps)
        out.append("</ol>")
        out.append(
            '<p class="fine">' + (f"Then {plural(more, 'more step')}. " if more else "")
            + "Links, addresses, keys and file names are blanked out.</p></details>"
        )
    elif sp["kind"] == "cmd" and sid != digest_mod.ONEOFFS:
        out.append(
            f'<p class="fine">Its script is shown once {MIN_IPS} separate addresses have run it on the same day.</p>'
        )
    if sp["publishable"] and isinstance(sample.get("client"), str) and sample["client"]:
        out.append(f'<p class="fine">Introduces itself as <span class="mono">{show(sample["client"], 60)}</span></p>')
    out.append("</li>")
    return "".join(out)


# ---------------------------------------------------------------- pages


def page(title, description, body, root, ctx):
    conf = ctx["conf"]
    hidden = conf["indexable"].lower() not in ("yes", "true", "on", "1")
    odd = (
        "; the one exception is the short list under Oddities, chosen from passwords that only one "
        "or two addresses tried" if ctx["odd"] else ""
    )
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
{'<meta name="robots" content="noindex, nofollow">' if hidden else ''}
<meta name="color-scheme" content="light dark">
<meta name="description" content="{esc(description)}">
<title>{title}</title>
<link rel="icon" href="{root}favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="{root}zoo.css?v={ctx['css']}">
</head>
<body>
<header class="mast">
<a class="brand" href="{root}index.html">{ctx['site']}</a>
<nav aria-label="Site"><a href="{root}index.html">Latest</a><a href="{root}species.html">Species</a><a href="#about">About</a></nav>
</header>
<main>
{body}
</main>
<footer id="about">
<h2>About this page</h2>
<p>This server runs a honeypot: fake SSH and telnet login prompts on ports that no real service uses. Nothing legitimate ever connects to them, so every visitor is an automated scanner or a botnet hunting for machines with weak passwords. The honeypot plays along. After a few guesses it pretends the password was right, shows the visitor a sealed imitation of a server with no way out to the internet, and records what the visitor types.</p>
<p>Every night the day&rsquo;s log is boiled down to the numbers on this page, and Claude, an AI model, writes the field notes from those numbers. It is given counts and samples, never the raw log.</p>
<p>What is left out: visitor addresses are never published, only countries and larger networks. A username, password or command appears only if at least {MIN_IPS} separate addresses used it on the same day{odd}. Links and addresses inside commands are blanked out. A country is where the connecting machine sits; most are hijacked or rented, so it says little about who is behind them. Raw logs are deleted after 30 days.</p>
<p class="fine">Country and network lookup: <a href="https://db-ip.com" rel="noopener noreferrer">IP Geolocation by DB-IP</a>. Honeypot: <a href="https://github.com/cowrie/cowrie" rel="noopener noreferrer">Cowrie</a>. All times are UTC. Page built {esc(ctx['built'])}.</p>
</footer>
</body>
</html>
"""


def day_body(d, notes, ctx, root):
    day = dt.date.fromisoformat(d["day"])
    t = d["totals"]
    rows = ctx["days"]
    at = next(i for i, r in enumerate(rows) if r["day"] == d["day"])
    first_day = at == 0
    partial = bool(d.get("partial"))
    until = d["generated"][11:16]
    out = [f'<p class="eyebrow">Day {at + 1} · {esc(long_date(day))}</p>']

    # Field notes
    out.append(f"<h1>{show(notes['headline'], 90) if notes else esc(f'{day:%A}’s visitors')}</h1>")
    if partial:
        out.append(
            f'<p class="flag">Still being counted. This page covers 00:00 to {esc(until)} UTC and is '
            "replaced by the full day, with its field notes, after midnight.</p>"
        )
    if notes:
        out.append('<div class="notes">')
        out.extend(f"<p>{show(p, 1200)}</p>" for p in notes.get("paragraphs", []) if isinstance(p, str))
        out.append("</div>")
        if notes.get("author"):
            then = notes.get("sessions_at_writing")
            late = (
                f" They were written when the count stood at {plural(then, 'connection')}, so the numbers below are later ones."
                if isinstance(then, int) and then != t["sessions"] else ""
            )
            out.append(
                f'<p class="byline">Field notes by {show(notes["author"], 60)}, written from this day’s numbers.{late}</p>'
            )
    elif not partial:
        out.append('<p class="flag">No field notes for this day: the narrator did not run. The numbers below are complete.</p>')

    # The day in numbers
    out.append("<h2>The day in numbers</h2>")
    earlier = next((r for r in reversed(rows[:at]) if not r["partial"]), None)
    if earlier and earlier["sessions"] and not partial:
        change = round(100 * (t["sessions"] - earlier["sessions"]) / earlier["sessions"])
        versus = "the day before" if earlier["day"] == (day - dt.timedelta(days=1)).isoformat() else short_date(dt.date.fromisoformat(earlier["day"]))
        words = f"About as many connections as {versus}." if change == 0 else (
            f"{abs(change)}% {'more' if change > 0 else 'fewer'} connections than {versus}."
        )
        out.append(f'<p class="lede">{esc(words)}</p>')
    out.append('<div class="tiles">')
    out.append(tile("Connections", compact(t["sessions"]), f"{fmt_int(t['ssh'])} SSH, {fmt_int(t['telnet'])} telnet"))
    out.append(tile(
        "Addresses", compact(t["ips"]),
        "first day of counting" if first_day else f"{fmt_int(t['new_ips'])} new, {fmt_int(t['returning_ips'])} seen before",
    ))
    out.append(tile("Password guesses", compact(t["attempts"]), plural(t["unique_passwords"], "different password")))
    out.append(tile("Let inside", compact(t["breakins"]), f"typed {plural(t['commands'], 'command')}"))
    out.append("</div>")

    by_day = {r["day"]: r for r in rows}
    window = [day - dt.timedelta(days=29 - k) for k in range(30)]
    known = [by_day.get(w.isoformat()) for w in window]
    if sum(r is not None for r in known) >= 2:
        values = [r["sessions"] if r else None for r in known]
        tips = [
            f"{w:%a} {short_date(w)} · " + (
                plural(r["sessions"], "connection") + (" so far" if r["partial"] else "") if r else "not recorded"
            )
            for w, r in zip(window, known)
        ]
        peak = max(range(30), key=lambda k: values[k] or 0)
        out.append(
            '<section class="panel"><h3>Connections per day</h3><p class="sub">The last 30 days</p>'
            + columns(
                values, tips, {k: short_date(window[k]) for k in (1, 8, 15, 22, 29)}, mark={peak, 29},
                links=[f"{root}days/{r['day']}.html" if r else None for r in known],
            )
            + twin(
                ("Day", "Connections", "Addresses"),
                [(short_date(w), fmt_int(r["sessions"]), fmt_int(r["ips"])) for w, r in zip(window, known) if r],
            )
            + "</section>"
        )
    hours = [int(v) for v in d["hourly"]][:24]
    if any(hours):
        out.append(
            '<section class="panel"><h3>Connections by hour</h3>'
            f'<p class="sub">Hour of the day, UTC{esc(" · counted up to " + until) if partial else ""}</p>'
            + columns(
                hours, [f"{h:02d}:00 to {h:02d}:59 · {plural(v, 'connection')}" for h, v in enumerate(hours)],
                {0: "00", 6: "06", 12: "12", 18: "18"}, mark={hours.index(max(hours))},
            )
            + twin(("Hour (UTC)", "Connections"), [(f"{h:02d}:00", fmt_int(v)) for h, v in enumerate(hours)])
            + "</section>"
        )

    # What they tried
    def strings(rows_):
        return [
            (show(v, 40) or '<span class="dim">(blank)</span>', show(v, 80), n, ips)
            for v, n, ips in rows_[:10]
        ]

    out.append("<h2>What they tried</h2>")
    if d["passwords"] or d["usernames"]:
        out.append(
            f'<p class="lede">Usernames and passwords that at least {MIN_IPS} separate addresses tried today, '
            "by number of tries.</p>"
        )
        out.append('<div class="pair">')
        if d["passwords"]:
            out.append(ranked("Passwords", "", ("Password", "Tries", "Addresses"), strings(d["passwords"]), mono=True))
        if d["usernames"]:
            out.append(ranked("Usernames", "", ("Username", "Tries", "Addresses"), strings(d["usernames"]), mono=True))
        out.append("</div>")
    else:
        out.append(
            f'<p class="lede">No username or password was tried by {MIN_IPS} or more separate addresses today, '
            "and anything rarer is not shown.</p>"
        )

    # Where they connected from
    if d["countries"]:
        names = ctx["countries"]
        out.append("<h2>Where they connected from</h2>")
        out.append(
            '<p class="lede">Where the connecting machines sit'
            + (f", {plural(d['country_count'], 'country', 'countries')} in all" if d.get("geo") else "")
            + ". Most are hijacked or rented, so this says little about who is behind them.</p>"
        )
        out.append('<div class="pair">')
        if d.get("geo"):
            out.append(ranked(
                "Countries", "", ("Country", "Connections", "Addresses"),
                [(esc(common.country_name(names, cc)), esc(common.country_name(names, cc)), n, ips)
                 for cc, n, ips in d["countries"][:10]],
            ))
        if d["networks"]:
            out.append(ranked(
                "Networks", f"With at least {MIN_IPS} addresses", ("Network", "Connections", "Addresses"),
                # Network names come from the lookup table, not from visitors: cleaned and
                # escaped, but not defanged ("Amazon.com, Inc." is a name, not a link).
                [(esc(common.clean(v, 48)), esc(common.clean(v, 80)), n, ips) for v, n, ips in d["networks"][:10]],
            ))
        out.append("</div>")

    # Species
    seen = [s for s in d["species"] if s["id"] in ctx["species"]]
    if seen:
        out.append("<h2>Species seen</h2>")
        out.append(
            '<p class="lede">Visitors are grouped by what they do once connected, not by where they come from. '
            f'Each group is named the first night it shows up. <a href="{root}species.html">The whole catalogue</a>.</p>'
        )
        out.append('<ul class="cards">')
        for s in seen[:8]:
            sp = ctx["species"][s["id"]]
            first = dt.date.fromisoformat(sp["first"])
            meta = (
                f"{plural(s['sessions'], 'visit')} from {plural(s['ips'], 'address', 'addresses')} today"
                + ("" if first == day else f" · first seen {short_date(first)}")
            )
            out.append(species_card(s["id"], sp, root, meta, tag="new today" if s.get("new") and not first_day else ""))
        out.append("</ul>")
        if len(seen) > 8:
            out.append(f'<p class="fine">And {plural(len(seen) - 8, "rarer species", "rarer species")} today.</p>')

    # Oddities
    odd = [o for o in (notes or {}).get("odd_passwords", []) if isinstance(o, dict)] if ctx["odd"] else []
    if odd:
        out.append("<h2>Oddities</h2>")
        out.append('<p class="lede">Passwords that only one or two addresses tried, picked out by the narrator.</p>')
        out.append('<dl class="odd">')
        for o in odd[:5]:
            out.append(f"<dt>{show(o.get('password'), 40)}</dt><dd>{show(o.get('remark'), 140)}</dd>")
        out.append("</dl>")

    # Earlier days
    if len(rows) > 1:
        out.append("<h2>Other days</h2>")
        out.append('<ul class="archive">')
        for r in reversed(rows[-60:]):
            when = dt.date.fromisoformat(r["day"])
            label = esc(f"{when:%a} {short_date(when)}")
            link = label if r["day"] == d["day"] else f'<a href="{root}days/{r["day"]}.html">{label}</a>'
            out.append(f'<li>{link}<span class="num dim">{esc(compact(r["sessions"]))}</span></li>')
        out.append("</ul>")
        older = rows[at - 1] if at > 0 else None
        newer = rows[at + 1] if at + 1 < len(rows) else None
        out.append('<nav class="pager" aria-label="Days">')
        out.append(f'<a href="{root}days/{older["day"]}.html">&larr; {esc(short_date(dt.date.fromisoformat(older["day"])))}</a>' if older else "<span></span>")
        out.append(f'<a href="{root}days/{newer["day"]}.html">{esc(short_date(dt.date.fromisoformat(newer["day"])))} &rarr;</a>' if newer else "<span></span>")
        out.append("</nav>")
    return "\n".join(out)


def species_body(ctx):
    out = [
        '<p class="eyebrow">Field guide</p>',
        "<h1>Species catalogue</h1>",
        '<p class="lede">Every kind of visitor recorded so far, most frequent first. A species is a group of '
        "connections that behave the same way: the same script typed after getting in, or the same way of "
        "knocking. The names are the narrator’s own and say nothing about which malware is really behind them.</p>",
    ]
    ranked_species = sorted(ctx["species"].items(), key=lambda kv: (-kv[1]["total"], kv[0]))
    if not ranked_species:
        out.append('<p class="flag">Nothing has been catalogued yet.</p>')
        return "\n".join(out)
    out.append('<ul class="cards">')
    for sid, sp in ranked_species[:200]:
        first, last = dt.date.fromisoformat(sp["first"]), dt.date.fromisoformat(sp["last"])
        span = f"on {short_date(first)}" if first == last else f"from {short_date(first)} to {short_date(last)}"
        meta = f"{plural(sp['total'], 'visit')} over {plural(sp['days'], 'day')}, {span}"
        out.append(species_card(sid, sp, "", meta, anchor=True))
    out.append("</ul>")
    if len(ranked_species) > 200:
        out.append(f'<p class="fine">And {fmt_int(len(ranked_species) - 200)} rarer ones not listed.</p>')
    return "\n".join(out)


def build(log=print):
    """Write the whole site into the site folder. Safe to run at any time."""
    conf = common.settings()
    css = stylesheet()
    con = digest_mod.db()
    try:
        digests = {}
        days = []
        for row in con.execute(
            "SELECT day, sessions, ips, attempts, breakins, commands, partial FROM days ORDER BY day"
        ):
            d = digest_mod.load(row[0])
            if d is not None:
                digests[row[0]] = d
                days.append(dict(zip(("day", "sessions", "ips", "attempts", "breakins", "commands", "partial"), row)))
        species = {}
        for sid, kind, sample, publishable, name, blurb, first, last, n_days, total in con.execute(
            "SELECT s.id, s.kind, s.sample, s.publishable, s.name, s.blurb, min(g.day), max(g.day), "
            "count(*), sum(g.sessions) FROM species s JOIN sightings g ON g.species_id = s.id GROUP BY s.id"
        ):
            try:
                sample = json.loads(sample)
            except ValueError:
                sample = {}
            species[sid] = {
                "kind": kind, "sample": sample if isinstance(sample, dict) else {},
                "publishable": bool(publishable), "name": name, "blurb": blurb,
                "first": first, "last": last, "days": n_days, "total": total,
            }
    finally:
        con.close()

    ctx = {
        "conf": conf,
        "site": show(conf["site_name"], 40),
        "css": hashlib.sha1(css.encode()).hexdigest()[:8],
        "built": dt.datetime.now(dt.timezone.utc).strftime("%-d %B %Y at %H:%M UTC"),
        "days": days,
        "species": species,
        "countries": common.countries(),
        "odd": conf["odd_passwords"].lower() not in ("no", "off", "false", "0"),
    }
    site = common.SITE_DIR
    _write(site / "zoo.css", css)
    _write(site / "favicon.svg", FAVICON)

    def day_page(d, root):
        notes = narrate.load(d["day"])
        when = dt.date.fromisoformat(d["day"])
        headline = show(notes["headline"], 90) if notes else esc(long_date(when))
        about = (
            f"Honeypot field notes for {long_date(when)}: {plural(d['totals']['sessions'], 'connection')} "
            f"from {plural(d['totals']['ips'], 'address', 'addresses')}."
        )
        return page(f"{headline} · {ctx['site']}", about, day_body(d, notes, ctx, root), root, ctx)

    for row in days:
        _write(site / "days" / f"{row['day']}.html", day_page(digests[row["day"]], "../"))
    if days:
        _write(site / "index.html", day_page(digests[days[-1]["day"]], ""))
    else:
        waiting = (
            '<p class="eyebrow">Field notes</p><h1>Nothing counted yet</h1>'
            '<p class="flag">The honeypot is listening. The first entry appears after its first night.</p>'
        )
        _write(site / "index.html", page(ctx["site"], "Field notes from a honeypot.", waiting, "", ctx))
    _write(
        site / "species.html",
        page(f"Species catalogue · {ctx['site']}", "Every kind of visitor the honeypot has recorded.",
             species_body(ctx), "", ctx),
    )
    keep = {f"{row['day']}.html" for row in days}
    if (site / "days").is_dir():
        for old in (site / "days").glob("*.html"):
            if old.name not in keep:
                old.unlink()
    log(f"site: {len(days)} day pages and {len(species)} species written to {site}")
    return len(days)
