#!/usr/bin/env bash
set -euo pipefail

echo "== host =="
hostnamectl 2>/dev/null || hostname
date -Is

echo "== repos =="
for repo in \
  /home/arthe/arthexis \
  /home/arthe/gway-ap-kiosk \
  /home/arthe/gway-lcd-sound \
  /home/arthe/gway-field-usb \
  /home/arthe/gway-bastion-security \
  /home/arthe/gway-jabra-recorder \
  /home/arthe/gway-rpi-ops \
  /home/arthe/gway-agent-ops \
  /home/arthe/kindle-postbox \
  /home/arthe/gway-mail-todo \
  /home/arthe/local-standalone-tools
do
  if [ -d "$repo/.git" ]; then
    printf '%s branch=%s sha=%s dirty=%s\n' \
      "$repo" \
      "$(git -C "$repo" rev-parse --abbrev-ref HEAD)" \
      "$(git -C "$repo" rev-parse --short=12 HEAD)" \
      "$(test -n "$(git -C "$repo" status --short)" && echo yes || echo no)"
  fi
done

echo "== system units =="
systemctl list-unit-files --type=service --type=timer --no-pager \
  | awk '/gway|arthexis|rfid|lcd|jabra|bastion|kindle|kiosk|prodigy|examine|usb|mail|todo|noise|boot-health/ {print}'

echo "== user units =="
systemctl --user list-unit-files --type=service --type=timer --no-pager \
  | awk '/gway|arthexis|rfid|lcd|jabra|bastion|kindle|kiosk|prodigy|examine|usb|mail|todo|noise|boot-health/ {print}'

echo "== installed commands =="
find /home/arthe/.local/bin /usr/local/bin /usr/local/libexec -maxdepth 1 -type f -executable 2>/dev/null \
  | awk '/gway|arthexis|rfid|lcd|jabra|bastion|kindle|kiosk|prodigy|examine|usb|mail|todo|noise|boot|gwx|burn|rpi|guide|arx/ {print}' \
  | sort

echo "== failures =="
systemctl --failed --no-pager || true
systemctl --user --failed --no-pager || true

