#!/bin/sh
# Boots the official OpenWrt x86-64 image in QEMU on the GitHub runner for
# the end-to-end test. Before boot, an SSH key goes into the image's
# /etc/dropbear/authorized_keys and root gets a random password, as on any
# router that has been set up (with none, dropbear lets root in without
# checking the key); nothing else in the image changes. QEMU's
# user-mode network is set to OpenWrt's default LAN (192.168.1.0/24), so the
# image keeps its stock 192.168.1.1 address, and forwards
# 127.0.0.1:2222 to dropbear (22) and 127.0.0.1:8443 to uhttpd (443).
#
# OPENWRT_VERSION picks the release and OPENWRT_SHA256 pins the image; the
# image is also checked against the release's published sha256sums.
set -eu
ver=${OPENWRT_VERSION:?set OPENWRT_VERSION}
if [ "$ver" = latest ]; then
  ver=$(curl -fsSL https://downloads.openwrt.org/.versions.json | sed -n 's/.*"stable_version" *: *"\([^"]*\)".*/\1/p')
  echo "latest stable OpenWrt: $ver"
fi
mkdir -p -m 700 "$HOME/.ssh"
work=${OPENWRT_WORK:-$RUNNER_TEMP/openwrt}
mkdir -p "$work"
cd "$work"

base=https://downloads.openwrt.org/releases/$ver/targets/x86/64
img=openwrt-$ver-x86-64-generic-ext4-combined.img.gz
start=$(date +%s)
curl -fsSLO "$base/$img"
curl -fsSL "$base/sha256sums" -o sha256sums
got=$(sha256sum "$img" | cut -d' ' -f1)
published=$(grep " \*$img\$" sha256sums | cut -d' ' -f1)
echo "image: $base/$img"
echo "sha256: $got (published: $published)"
[ "$got" = "$published" ] || { echo "sha256 doesn't match the published sha256sums"; exit 1; }
if [ -n "${OPENWRT_SHA256:-}" ] && [ "$got" != "$OPENWRT_SHA256" ]; then
  echo "sha256 doesn't match the pinned OPENWRT_SHA256 $OPENWRT_SHA256"
  exit 1
fi
# OpenWrt images carry a signature after the gzip data: gzip exits 2.
gzip -dc "$img" >openwrt.img || [ $? -eq 2 ]

sudo apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq qemu-system-x86 >/dev/null
qemu-system-x86_64 --version | head -1

# The SSH key, dropped into the root file system (partition 2).
ssh-keygen -q -t ed25519 -N '' -f "$HOME/.ssh/certpush_openwrt"
loop=$(sudo losetup -P -f --show openwrt.img)
mkdir -p mnt
sudo mount "${loop}p2" mnt
sudo install -d -m 700 mnt/etc/dropbear
sudo install -m 600 "$HOME/.ssh/certpush_openwrt.pub" mnt/etc/dropbear/authorized_keys
hash=$(openssl passwd -1 "$(openssl rand -hex 16)")
sudo sed -i "s#^root:[^:]*:#root:$hash:#" mnt/etc/shadow
sudo grep -q '^root:\$1\$' mnt/etc/shadow
sudo umount mnt
sudo losetup -d "$loop"

accel=tcg
if [ -e /dev/kvm ]; then
  echo 'KERNEL=="kvm", GROUP="kvm", MODE="0666", OPTIONS+="static_node=kvm"' | sudo tee /etc/udev/rules.d/99-kvm4all.rules >/dev/null
  sudo udevadm control --reload-rules
  sudo udevadm trigger --name-match=kvm
  sleep 1
  [ -w /dev/kvm ] || sudo chmod 666 /dev/kvm
  [ -w /dev/kvm ] && accel=kvm
fi
echo "accelerator: $accel"
cpu=max
[ "$accel" = kvm ] && cpu=host
qemu-system-x86_64 -machine q35,accel=$accel -cpu $cpu -smp 2 -m 512 \
  -drive file=openwrt.img,format=raw,if=virtio \
  -netdev user,id=lan,net=192.168.1.0/24,host=192.168.1.2,dhcpstart=192.168.1.100,hostfwd=tcp:127.0.0.1:2222-192.168.1.1:22,hostfwd=tcp:127.0.0.1:8443-192.168.1.1:443 \
  -device virtio-net-pci,netdev=lan \
  -display none -serial file:"$work/serial.log" -pidfile "$work/qemu.pid" -daemonize

kh=$HOME/.ssh/certpush_openwrt_known_hosts
sshw() {
  ssh -p 2222 -i "$HOME/.ssh/certpush_openwrt" -o UserKnownHostsFile="$kh" \
    -o StrictHostKeyChecking=yes -o BatchMode=yes -o ConnectTimeout=5 root@127.0.0.1 "$@"
}
ok=
for i in $(seq 1 120); do
  # Every host key dropbear offers, as a user would collect them.
  if ssh-keyscan -T 3 -p 2222 127.0.0.1 >"$kh.tmp" 2>/dev/null && [ -s "$kh.tmp" ]; then
    mv "$kh.tmp" "$kh"
    if sshw true 2>/dev/null; then ok=1; break; fi
  fi
  sleep 2
done
if [ -z "$ok" ]; then
  echo "OpenWrt didn't accept SSH; serial console:"
  cat "$work/serial.log"
  exit 1
fi
echo "booted and SSH ready after $(($(date +%s) - start))s"
# The login must have been by key, not by a blank password.
sshw 'logread | grep -E "auth succeeded|Auth succeeded" | tail -3'
if sshw 'logread' | grep -q 'blank password'; then echo "dropbear let root in without a key"; exit 1; fi
echo "--- known_hosts"
cut -d' ' -f1,2 "$kh"
echo "--- versions"
sshw 'cat /etc/openwrt_release; uname -r'
sshw '(opkg list-installed 2>/dev/null || apk list -I 2>/dev/null) | grep -E "uhttpd|px5g|ustream|luci-ssl|dropbear"' || true
echo "--- uhttpd config"
sshw 'uci show uhttpd.main; ls -l /etc/uhttpd.*' || true

# The factory certificate: uhttpd makes its self-signed one on first start.
for i in $(seq 1 60); do
  if echo | openssl s_client -connect 127.0.0.1:8443 2>/dev/null | openssl x509 -noout -subject -issuer -enddate; then
    break
  fi
  sleep 2
done
{
  echo "CERTPUSH_E2E_DEVICE=openwrt"
  echo "CERTPUSH_E2E_DOMAIN=openwrt.certpush.test"
  echo "CERTPUSH_E2E_VERIFY_TIMEOUT=2m"
  echo "CERTPUSH_SSH_HOST=127.0.0.1:2222"
  echo "CERTPUSH_SSH_KEY_FILE=$HOME/.ssh/certpush_openwrt"
  echo "CERTPUSH_SSH_KNOWN_HOSTS=$kh"
  echo "CERTPUSH_SSH_HTTPS_ADDR=127.0.0.1:8443"
} >>"$GITHUB_ENV"
