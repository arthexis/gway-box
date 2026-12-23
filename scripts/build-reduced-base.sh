#!/bin/bash
# For a disposable native ARM64 builder only. No source-node data or media.
set -euo pipefail
test "$(dpkg --print-architecture)" = arm64
test "$EUID" = 0
mkdir -m755 -- "$1"
cd "$1"
curl -fsSL https://archive.raspberrypi.com/debian/raspberrypi.gpg.key -o archive.asc
echo '76603890d82a492175caf17aba68dc73acb1189c9fd58ec0c19145dfa3866d56  archive.asc' | sha256sum -c -
mkdir keys
gpg --batch --dearmor -o keys/pi.gpg archive.asc
cp /usr/share/keyrings/debian-archive-keyring.gpg keys/debian.gpg
packages=systemd-sysv,udev,dbus,network-manager,openssh-server,sudo,python3,python3-venv,ca-certificates,git,rsync,locales,iproute2,kmod,initramfs-tools,firmware-brcm80211,linux-image-rpi-v8,raspi-firmware,postgresql-15,python3-apt,raspberrypi-sys-mods,wireless-regdb,wpasupplicant,nftables,curl,zstd,tar,gzip,tzdata
mmdebstrap --mode=root --variant=minbase --include="$packages" --keyring="$PWD/keys" \
  --aptopt='APT::Install-Recommends "false"' --aptopt='Acquire::Retries "2"' \
  --essential-hook='mkdir -p "$1/etc/postgresql-common"; echo "create_main_cluster = false" > "$1/etc/postgresql-common/createcluster.conf"' \
  --customize-hook='rm -f "$1"/etc/ssh/ssh_host_* "$1/var/lib/systemd/random-seed" "$1/var/lib/dbus/machine-id"; : > "$1/etc/machine-id"' \
  bookworm root 'deb https://deb.debian.org/debian bookworm main non-free-firmware' \
  'deb https://deb.debian.org/debian-security bookworm-security main non-free-firmware' \
  'deb https://archive.raspberrypi.com/debian bookworm main'
mkdir output
chroot root dpkg-query -W >output/packages.tsv
test ! -s root/etc/machine-id
! compgen -G 'root/etc/ssh/ssh_host_*' >/dev/null || exit 1
test -e root/usr/lib/systemd/systemd
test -n "$(find root/boot -name 'vmlinuz-*rpi-v8' -print -quit)"
test -n "$(find root -name 'start4.elf' -print -quit)"
size=$(du -sb root | cut -f1)
entries=$(find root -printf . | wc -c)
echo "bytes=$size entries=$entries" | tee output/size.txt
test "$((size + 4096 * entries))" -lt 4294967296
tar --numeric-owner --acls --xattrs -C root -cf - . | zstd -T2 -3 >output/root.tar.zst
cd output
zstd -t root.tar.zst
sha256sum root.tar.zst packages.tsv size.txt >SHA256SUMS
