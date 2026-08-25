#!/usr/bin/env bash
set -euo pipefail

missing=0

check_repo() {
  local name=$1
  local path=$2
  if [ ! -d "$path/.git" ]; then
    printf 'missing repo: %s at %s\n' "$name" "$path" >&2
    missing=1
    return
  fi
  if [ -n "$(git -C "$path" status --short)" ]; then
    printf 'dirty repo: %s at %s\n' "$name" "$path" >&2
  fi
}

check_repo arthexis /home/arthe/arthexis
check_repo gway-ap-kiosk /home/arthe/gway-ap-kiosk
check_repo gway-lcd-sound /home/arthe/gway-lcd-sound
check_repo gway-field-usb /home/arthe/gway-field-usb
check_repo gway-bastion-security /home/arthe/gway-bastion-security
check_repo gway-jabra-recorder /home/arthe/gway-jabra-recorder
check_repo gway-rpi-ops /home/arthe/gway-rpi-ops
check_repo gway-agent-ops /home/arthe/gway-agent-ops
check_repo kindle-postbox /home/arthe/kindle-postbox

echo "source ownership check complete"
exit "$missing"

