# The Zoo

A honeypot with a naturalist. Fake SSH and telnet logins listen on two spare ports of a
server. Nothing legitimate uses them, so everything that connects is a scanner or a botnet.
Every night the day's log is counted, Claude writes field notes about the visitors as if
they were wildlife, and a static page is rebuilt.

It ran from 5 to 8 December 2026, and the field notes are still at https://zoo.alisalloum.tech.

> Most of that afternoon crowd was one creature. A single address paid 557 visits on its
> own. Each time it was waved in, it asked which shell it had reached, glanced at a
> directory listing and left, then did it all again.
>
> — field notes for day one

## How it works

```
bots ──> ports 23 and 2222 ──> Cowrie, in a sealed container ──> JSON log
                                                                    │  every night, 00:20 UTC
                                                                    v
            zoo digest   counts, countries, behaviour fingerprints ("species")
                                                                    │  numbers only, no addresses
                                                                    v
            zoo narrate  one Claude call with no tools ──> notes, checked before they are kept
                                                                    │
                                                                    v
            zoo render   static HTML + one stylesheet ──> /srv/zoo/site ──> web server
```

- **Honeypot:** [Cowrie](https://github.com/cowrie/cowrie) pretends to be a Linux box. It lets
  a visitor "in" after 2 to 5 password guesses, so bots show both their password lists and
  what they do once inside.
- **Digest** (`lib/zoo/digest.py`): Python, standard library only. Each visit is sorted
  into a species by what it did: scripts by the shape of their commands, password guessers
  by their SSH client, tunnellers by the ports they asked for, and knockers that leave
  straight away. Addresses become countries and networks ([DB-IP Lite](https://db-ip.com))
  and are otherwise kept only as salted hashes, to tell new visitors from returning ones.
- **Narrator** (`lib/zoo/narrate.py`): the Claude Code CLI in print mode, with every tool
  switched off. It receives the day's filtered statistics as text and returns JSON: a
  headline, a few paragraphs, names for new species and remarks on odd passwords. The
  reply is treated as untrusted: wrong shape, markup, links or addresses, and it is thrown
  away.
- **Page** (`lib/zoo/render.py`): plain HTML with charts drawn in CSS. No JavaScript, and a
  Content-Security-Policy that forbids scripts and inline styles.

## Keeping it contained

The log is written by attackers, so everything that touches it gets as little as possible.

- The container runs as its own locked account, with a read-only filesystem, no
  capabilities, and memory, CPU and process limits (`compose.yml`).
- It cannot open connections: not to the internet, so nothing caught inside can attack
  anyone or download anything, and not to the host (`systemd/zoo-egress-block.service`).
- Everything it writes lands on a 3 GB disk image, so a flood cannot fill the real disk.
  Raw logs are deleted after 30 days (`tmpfiles.d/zoo.conf`).
- The nightly job runs as a second unprivileged account in a systemd sandbox. It can
  write to three folders, cannot see the web server's, Docker's or SSH's configuration,
  and cannot reach anything on the machine itself (`systemd/zoo@.service`).
- Your real SSH stays on its usual port, untouched.

## What is published

- No IP addresses. The page shows countries, and networks that had at least three
  addresses that day.
- A username, password, client banner or command appears only if at least three separate
  addresses used it on the same day (`MIN_IPS` in `lib/zoo/common.py`). Links, addresses,
  keys and file names inside commands are blanked; anything that still looks like a link
  is defanged (`hxxp://`, `[.]`).
- The exception is the Oddities list: up to five passwords that only one or two addresses
  tried, picked by the narrator from single words without spaces, links or e-mail
  addresses. `odd_passwords = no` in `zoo.conf` turns it off.
- Search engines are asked not to list the page (`indexable = no`, plus `X-Robots-Tag`).

What this does not prevent: someone with three or more addresses can get a short piece of
plain text onto the page, as a "popular" password or command.

## Run your own

This is the setup from the original server (Ubuntu 24.04, systemd 255, Docker 29 with
Compose, Python 3.12, Caddy 2.11). Read each step before running it, as root.

You need ports 23 and 2222 free, and a Claude subscription or a Claude Console API key for
the narrator. Without one, everything else still runs and the page has no notes.

**1. Code, accounts and folders**

```bash
git clone https://github.com/ali-salloum6/zoo-honeypot.git /opt/zoo
useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin zoo-pot
useradd --system --create-home --home-dir /var/lib/zoo/home --shell /usr/sbin/nologin zoo
install -d -m 750 -o zoo -g zoo /var/lib/zoo/data
install -d -m 755 -o zoo -g zoo /var/lib/zoo/data/geo /srv/zoo/site
install -d -m 750 -o root -g zoo /etc/zoo
install -m 640 -o root -g zoo /opt/zoo/etc/zoo.conf.example /etc/zoo/zoo.conf
install -m 600 -o root -g root /opt/zoo/etc/narrator.env.example /etc/zoo/narrator.env
```

**2. A size-capped disk for the honeypot, and the systemd units**

```bash
truncate -s 3G /var/lib/zoo/pot.img && mkfs.ext4 -q -m 0 -L zoo-pot /var/lib/zoo/pot.img
chmod 600 /var/lib/zoo/pot.img && install -d -m 755 /var/lib/zoo/pot
cp /opt/zoo/systemd/* /etc/systemd/system/ && cp /opt/zoo/tmpfiles.d/zoo.conf /etc/tmpfiles.d/
systemctl daemon-reload && systemctl enable --now var-lib-zoo-pot.mount
for d in var var/log var/log/cowrie var/lib var/lib/cowrie var/lib/cowrie/downloads var/lib/cowrie/tty var/run; do
    install -d -m 755 -o zoo-pot -g zoo-pot "/var/lib/zoo/pot/$d"
done
```

**3. Start the honeypot, with the outbound block first**

```bash
printf 'ZOO_POT_UID=%s\nZOO_POT_GID=%s\n' "$(id -u zoo-pot)" "$(id -g zoo-pot)" > /opt/zoo/.env
systemctl enable --now zoo-egress-block.service
docker compose -f /opt/zoo/compose.yml up -d
```

Docker opens ports 23 and 2222 itself and does not consult ufw. If you use ufw, add
`ufw allow 23/tcp` and `ufw allow 2222/tcp` so its status tells the truth.

**4. The narrator.** Install [Claude Code](https://claude.com/claude-code) (the native build,
a single file), copy it to where the job expects it, then sign in. The nightly sandbox
cannot see `/root` or `/home`, so the copy (or `claude_bin` in `/etc/zoo/zoo.conf`) must
point outside them.

```bash
install -m 755 "$(readlink -f "$(command -v claude)")" /opt/zoo/bin/claude
/opt/zoo/bin/zoo-set-token
```

`zoo-set-token` shows a link: open it in a browser, sign in, and paste the code you get back
into the terminal. Copy the token that appears into the next prompt. It is tested with one
tiny question before it is kept. `zoo-set-token --paste` stores a Console API key instead.

**5. The nightly job and the first page**

```bash
systemctl enable --now zoo-nightly.timer
systemctl start zoo@nightly
```

The first field notes are written the following night, about the first day. Until then,
`/opt/zoo/bin/zoo digest --today && /opt/zoo/bin/zoo render` puts today's numbers so far
on the page.

**6. Serve the page.** With Caddy: change the hostname in `caddy/zoo-site.conf`, append
it to `/etc/caddy/Caddyfile`, then `caddy validate --config /etc/caddy/Caddyfile` and
`systemctl reload caddy`. Any web server that can serve a folder will do; keep the
security headers.

## Everyday commands

```bash
/opt/zoo/bin/zoo status                  # what has been collected, is the narrator set up
journalctl -u 'zoo@*' -n 50              # what the nightly job said
systemctl start zoo@nightly              # run it now
/opt/zoo/bin/zoo digest --today && /opt/zoo/bin/zoo render   # refresh the page with today so far
/opt/zoo/bin/zoo narrate --day 2026-12-05 --force             # rewrite one day's notes
docker logs --tail 50 zoo-cowrie         # the honeypot itself
```

Run as root, `zoo` switches to the `zoo` account by itself.

## Settings

`/etc/zoo/zoo.conf`: the model that writes the notes (`claude-opus-5-5` by default), a
spending cap per run (`max_usd`, default 1.00; a night costs a few cents), the page's name,
and the two publishing switches above. The narrator's brief is at the top of
`lib/zoo/narrate.py`; wording and layout of the page are in `lib/zoo/render.py` and
`lib/zoo/static/zoo.css`.

## Switching it off

```bash
/opt/zoo/teardown.sh           # closes the ports and stops the nightly job; deletes nothing
/opt/zoo/teardown.sh --purge   # also deletes logs, data, the page, the accounts and /opt/zoo
```

Neither touches the web server: remove the zoo's site block yourself.

## Credits

Honeypot: [Cowrie](https://github.com/cowrie/cowrie) (BSD licence). Country and network
lookup: [IP Geolocation by DB-IP](https://db-ip.com) (free Lite tables, CC BY 4.0; the page
footer carries the credit). Country names come from the Unicode CLDR.

Built with [Claude Code](https://claude.com/claude-code). The field notes are written each
night by Claude.

## Licence

MIT, see `LICENSE`.
