#!/bin/bash
# Boots a Debian 13 VM (official cloud image, QEMU with KVM) on the GitHub
# runner, installs openmediavault 8 in it with openmediavault's own
# install.sh (pinned commit), and points the end-to-end test at its real
# JSON-RPC API on http://127.0.0.1:8080 as the default admin user. certpush
# turns on HTTPS with its certificate; the test checks it on 127.0.0.1:8443.
#
# "diag" as the first argument prints the guest's logs instead.
set -euo pipefail
release=${DEBIAN_RELEASE:-trixie}
work=${OMV_WORK:-$RUNNER_TEMP/omv}
key=$work/id_ed25519
ssh_opts=(-i "$key" -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 -o BatchMode=yes -o ServerAliveInterval=5 -o ServerAliveCountMax=6)
guest() { ssh "${ssh_opts[@]}" debian@127.0.0.1 "$@"; }
stamp() { echo "== $(date -u +%H:%M:%S) $*"; }

if [ "${1:-}" = diag ]; then
  guest 'dpkg-query -W openmediavault; sudo journalctl --no-pager -n 120 -u nginx -u php8.4-fpm -u openmediavault-engined; sudo ls -l /etc/ssl/certs/openmediavault-* /etc/nginx/sites-enabled/; sudo tail -n 80 /var/log/nginx/openmediavault-webgui_error.log' || true
  tail -n 60 "$work/serial.log" || true
  exit 0
fi

case "$release" in
trixie)
  num=13 version=${DEBIAN_IMAGE_VERSION:-20261217-2695}
  pinned=9f1a8c1fbca490070086a4c815400a9e6da6815aabe14cc855f295177feb51b4d24eb88beeafcd8979231f7b0571b03cea264aa4a1c4eb8e18fcbcf8fb953c96
  ;;
bookworm)
  num=12 version=${DEBIAN_IMAGE_VERSION:-20261217-2695}
  pinned=f06282cbd7cff52406d93e1bf205ec41c0d841bbac9664fc32044b148bb96033fff736655b5dff045f887927c41973ba7a697198af8ed6a6bca4ff38872f9ef9
  ;;
*) echo "unknown DEBIAN_RELEASE $release"; exit 1 ;;
esac
mkdir -p "$work"
cd "$work"

stamp "installing QEMU"
sudo apt-get update -qq
sudo apt-get install -y -qq qemu-system-x86 qemu-utils cloud-image-utils >/dev/null
# Let the runner user use KVM.
echo 'KERNEL=="kvm", GROUP="kvm", MODE="0666", OPTIONS+="static_node=kvm"' | sudo tee /etc/udev/rules.d/99-kvm4all.rules >/dev/null
sudo udevadm control --reload-rules
sudo udevadm trigger --name-match=kvm
ls -l /dev/kvm

stamp "downloading the Debian $num cloud image"
base=https://cloud.debian.org/images/cloud/$release/$version
img=debian-$num-generic-amd64${version/#/-}.qcow2
[ "$version" = latest ] && img=debian-$num-generic-amd64.qcow2
if ! curl -fsSL "$base/SHA512SUMS" -o SHA512SUMS; then
  # cloud.debian.org drops old daily builds: fall back to the newest build,
  # still checked against its published SHA512SUMS, and say so.
  echo "::warning::pinned Debian image build $version is gone; using latest"
  version=latest pinned=
  base=https://cloud.debian.org/images/cloud/$release/latest
  img=debian-$num-generic-amd64.qcow2
  curl -fsSL "$base/SHA512SUMS" -o SHA512SUMS
fi
curl -fsSL "$base/$img" -o "$img"
grep " $img\$" SHA512SUMS | sha512sum -c -
echo "image: $base/$img"
sum=$(sha512sum "$img" | cut -d' ' -f1)
echo "image sha512: $sum"
if [ -z "${DEBIAN_IMAGE_VERSION:-}" ] && [ -n "$pinned" ] && [ "$sum" != "$pinned" ]; then
  echo "the image doesn't match the pinned checksum"; exit 1
fi
qemu-img create -q -f qcow2 -F qcow2 -b "$img" disk.qcow2 20G

ssh-keygen -q -t ed25519 -N '' -f "$key"
cat >user-data <<EOF
#cloud-config
hostname: omv
manage_etc_hosts: false
ssh_authorized_keys:
  - $(cat "$key.pub")
EOF
printf 'instance-id: certpush-omv\nlocal-hostname: omv\n' >meta-data
cloud-localds seed.img user-data meta-data

boot() {
  qemu-system-x86_64 -enable-kvm -cpu host -smp "$(nproc)" -m 4096 \
    -drive file=disk.qcow2,if=virtio -drive file=seed.img,if=virtio,format=raw \
    -netdev user,id=n0,hostfwd=tcp:127.0.0.1:2222-:22,hostfwd=tcp:127.0.0.1:8080-:80,hostfwd=tcp:127.0.0.1:8443-:443 \
    -device virtio-net-pci,netdev=n0 \
    -display none -serial "file:$work/serial.log" -daemonize -pidfile "$work/qemu.pid"
}

stamp "booting the VM"
boot
for i in $(seq 120); do
  if guest true 2>/dev/null; then break; fi
  sleep 5
done
guest 'cloud-init status --wait >/dev/null || true; uname -r'

stamp "installing openmediavault"
omv_commit=${OMV_INSTALL_COMMIT:-1dcbdc0a3b911dfcd0affe25de9b44db2f0c87b1}
curl -fsSL "https://raw.githubusercontent.com/openmediavault/openmediavault/$omv_commit/install.sh" -o install.sh
sha256sum install.sh
guest 'sudo tee /root/install.sh >/dev/null' <install.sh
# openmediavault lets only members of its _ssh group log in over SSH, so the
# image's debian user joins it in the same session.
guest 'sudo apt-get update -qq && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq wget >/dev/null && sudo sh /root/install.sh && { ! getent group _ssh >/dev/null || sudo usermod -aG _ssh debian; }; sudo grep -iE "^(AllowGroups|AllowUsers|PasswordAuthentication)" /etc/ssh/sshd_config /etc/ssh/sshd_config.d/* 2>/dev/null || true'
guest 'dpkg-query -W openmediavault; systemctl is-active nginx'

stamp "waiting for the web interface on 8080"
for i in $(seq 90); do
  curl -sf -o /dev/null http://127.0.0.1:8080/ && break
  sleep 2
done
curl -s -o /dev/null -w 'web interface: HTTP %{http_code}\n' http://127.0.0.1:8080/
{
  echo "CERTPUSH_E2E_DEVICE=omv"
  echo "CERTPUSH_E2E_DOMAIN=omv.certpush.test"
  echo "CERTPUSH_E2E_VERIFY_TIMEOUT=2m"
  echo "CERTPUSH_OMV_URL=http://127.0.0.1:8080"
  echo "CERTPUSH_OMV_USERNAME=admin"
  echo "CERTPUSH_OMV_PASSWORD=openmediavault"
  echo "CERTPUSH_OMV_HTTPS_ADDR=127.0.0.1:8443"
  echo "OMV_WORK=$work"
  echo "CERTPUSH_E2E_ADDR=127.0.0.1:8443"
} >>"$GITHUB_ENV"
stamp "ready"
