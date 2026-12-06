#!/bin/sh
set -eu
timeout 25s cloud-init status --wait >/dev/null
for unit in ssh.service ssh.socket; do
  if [ "$(systemctl is-enabled "$unit" 2>/dev/null || true)" != masked ] ||
     [ "$(systemctl is-active "$unit" 2>/dev/null || true)" != inactive ]; then
    printf 'STOP: %s must be masked and inactive\n' "$unit" >&2
    exit 1
  fi
done
keys=/home/labrunner/.ssh/authorized_keys
if [ -L "$keys" ] || { [ -e "$keys" ] && [ ! -f "$keys" ]; } || [ -s "$keys" ]; then
  printf '%s\n' 'STOP: authorized_keys must be absent or a regular empty file' >&2
  exit 1
fi
systemd-run --quiet --collect --unit=edi-p2-public-control \
  --property=Type=notify --property=TimeoutStartSec=10s --property=RuntimeMaxSec=180s \
  /usr/bin/python3 -I -B /opt/edi-p2-public-control/probe.py serve
printf '%s\n' 'READY: ephemeral TCP 5432 listener'
