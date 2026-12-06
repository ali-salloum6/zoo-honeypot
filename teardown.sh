#!/bin/sh
# Switch the zoo off, or remove it completely. Run as root.
#
#   /opt/zoo/teardown.sh           stop everything: closes ports 23 and 2222, stops the nightly
#                                  job. All files stay, so it can be switched back on (the
#                                  commands are printed at the end).
#   /opt/zoo/teardown.sh --purge   also delete the logs, the collected data, the built page,
#                                  the two service accounts and /opt/zoo itself.
#
# Neither touches Caddy. If the page is live, also remove the zoo's block from
# /etc/caddy/Caddyfile and run: systemctl reload caddy
set -u

[ "$(id -u)" = 0 ] || { echo "Run this as root." >&2; exit 1; }
purge=no
[ "${1:-}" = "--purge" ] && purge=yes

echo "Stopping the honeypot (this closes ports 23 and 2222)..."
docker compose -f /opt/zoo/compose.yml down 2>&1 | tail -n 3

echo "Stopping the nightly job and the outbound block for the honeypot network..."
systemctl disable --now zoo-nightly.timer 2>/dev/null
systemctl stop 'zoo@*.service' 2>/dev/null
systemctl disable --now zoo-egress-block.service 2>/dev/null

echo "Removing the two firewall entries..."
ufw delete allow 23/tcp 2>&1 | tail -n 1
ufw delete allow 2222/tcp 2>&1 | tail -n 1

if [ "$purge" = no ]; then
    cat <<'EOF'

The zoo is off. Nothing was deleted. To switch it back on:
  systemctl enable --now zoo-egress-block.service zoo-nightly.timer
  docker compose -f /opt/zoo/compose.yml up -d
  ufw allow 23/tcp comment 'zoo honeypot telnet (Docker-published, see /opt/zoo/README.md)'
  ufw allow 2222/tcp comment 'zoo honeypot ssh (Docker-published, see /opt/zoo/README.md)'
To delete everything instead: /opt/zoo/teardown.sh --purge
EOF
    exit 0
fi

echo "Deleting units, logs, data, the built page and the service accounts..."
systemctl disable --now var-lib-zoo-pot.mount 2>/dev/null
rm -f /etc/systemd/system/zoo@.service /etc/systemd/system/zoo-nightly.timer \
      /etc/systemd/system/zoo-egress-block.service /etc/systemd/system/var-lib-zoo-pot.mount \
      /etc/tmpfiles.d/zoo.conf
systemctl daemon-reload
images=$(docker images -q cowrie/cowrie 2>/dev/null | sort -u)
[ -n "$images" ] && docker image rm $images 2>&1 | tail -n 1
if mountpoint -q /var/lib/zoo/pot; then
    echo "Could not unmount /var/lib/zoo/pot; leaving /var/lib/zoo in place. Unmount it and delete the folder by hand." >&2
else
    rm -rf /var/lib/zoo
fi
rm -rf /srv/zoo /etc/zoo
userdel zoo 2>/dev/null
userdel zoo-pot 2>/dev/null
rm -rf /opt/zoo

cat <<'EOF'

The zoo is gone. Left for you, if the page was live: remove the zoo's block from
/etc/caddy/Caddyfile and run: systemctl reload caddy
EOF
