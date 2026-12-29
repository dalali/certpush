#!/bin/bash
# Boots a Debian 13 VM (official cloud image, QEMU with KVM) on the GitHub
# runner, installs Proxmox Mail Gateway in it from the free
# pmg-no-subscription repository, and points the end-to-end test at its
# real API on https://127.0.0.1:8006 with a PMG user that has the admin role
# (the custom certificate API asks for it).
#
# "diag" reports only VM SSH readiness.
set -euo pipefail
. "$(dirname "$0")/tested-version.sh"
release=${DEBIAN_RELEASE:-trixie}
work=${PMG_WORK:-$RUNNER_TEMP/pmg}
key=$work/id_ed25519
ssh_opts=(-i "$key" -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 -o BatchMode=yes -o ServerAliveInterval=5 -o ServerAliveCountMax=6)
guest() { ssh "${ssh_opts[@]}" debian@127.0.0.1 "$@"; }
stamp() { echo "== $(date -u +%H:%M:%S) $*"; }

if [ "${1:-}" = diag ]; then
  if guest true >/dev/null 2>&1; then stamp "VM SSH readiness passed"; else stamp "VM SSH readiness failed"; fi
  exit 0
fi

# Keep setup output on the runner, without forwarding guest diagnostics.
setup_guest() {
  local label=$1
  shift
  if (umask 077; guest "$@" >>"$work/setup.log" 2>&1); then
    stamp "$label passed"
  else
    stamp "$label failed" >&2
    return 1
  fi
}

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
sudo apt-get update -qq >/dev/null 2>&1 || { stamp "QEMU package metadata refresh failed"; exit 1; }
sudo apt-get install -y -qq qemu-system-x86 qemu-utils cloud-image-utils >/dev/null 2>&1 || { stamp "QEMU prerequisites failed to install"; exit 1; }
# Let the runner user use KVM.
echo 'KERNEL=="kvm", GROUP="kvm", MODE="0666", OPTIONS+="static_node=kvm"' | sudo tee /etc/udev/rules.d/99-kvm4all.rules >/dev/null
sudo udevadm control --reload-rules
sudo udevadm trigger --name-match=kvm
test -c /dev/kvm || { stamp "QEMU device is missing"; exit 1; }

stamp "downloading the Debian cloud image"
base=https://cloud.debian.org/images/cloud/$release/$version
img=debian-$num-generic-amd64${version/#/-}.qcow2
[ "$version" = latest ] && img=debian-$num-generic-amd64.qcow2
if ! curl -fsSL "$base/SHA512SUMS" -o SHA512SUMS; then
  # cloud.debian.org drops old daily builds: fall back to the newest build,
  # still checked against its published SHA512SUMS, and say so.
  echo "::warning::pinned Debian image build is unavailable; using latest"
  version=latest pinned=
  base=https://cloud.debian.org/images/cloud/$release/latest
  img=debian-$num-generic-amd64.qcow2
  curl -fsSL "$base/SHA512SUMS" -o SHA512SUMS
fi
curl -fsSL "$base/$img" -o "$img"
grep " $img\$" SHA512SUMS | sha512sum -c - >/dev/null 2>&1 || { stamp "Debian image checksum failed"; exit 1; }
sum=$(sha512sum "$img" | cut -d' ' -f1)
if [ -z "${DEBIAN_IMAGE_VERSION:-}" ] && [ -n "$pinned" ] && [ "$sum" != "$pinned" ]; then
  echo "the image doesn't match the pinned checksum"; exit 1
fi
qemu-img create -q -f qcow2 -F qcow2 -b "$img" disk.qcow2 20G

ssh-keygen -q -t ed25519 -N '' -f "$key"
cat >user-data <<EOF
#cloud-config
hostname: pmg
manage_etc_hosts: false
ssh_authorized_keys:
  - $(cat "$key.pub")
EOF
printf 'instance-id: certpush-pmg\nlocal-hostname: pmg\n' >meta-data
cloud-localds seed.img user-data meta-data

boot() {
  qemu-system-x86_64 -enable-kvm -cpu host -smp "$(nproc)" -m 4096 \
    -drive file=disk.qcow2,if=virtio -drive file=seed.img,if=virtio,format=raw \
    -netdev user,id=n0,hostfwd=tcp:127.0.0.1:2222-:22,hostfwd=tcp:127.0.0.1:8006-:8006 \
    -device virtio-net-pci,netdev=n0 \
    -display none -serial "file:$work/serial.log" -daemonize -pidfile "$work/qemu.pid"
}

stamp "booting the VM"
boot
for i in $(seq 120); do
  if guest true 2>/dev/null; then break; fi
  sleep 5
done
setup_guest 'Wait for cloud-init' 'cloud-init status --wait >/dev/null || true; uname -r'

stamp "installing Proxmox Mail Gateway"
pw=$(openssl rand -hex 16)
echo "::add-mask::$pw"
guest 'sudo tee /root/pmg-guest.sh >/dev/null' <"$GITHUB_WORKSPACE/.github/e2e/pmg-guest.sh"
setup_guest 'Install and set up Proxmox Mail Gateway' "sudo PMG_PASSWORD=$pw bash /root/pmg-guest.sh"
user=$(guest 'sudo cat /root/pmg-user')

stamp "waiting for pmgproxy on 8006"
for i in $(seq 60); do
  curl -ksf -o /dev/null https://127.0.0.1:8006/ && break
  sleep 2
done
echo | openssl s_client -connect 127.0.0.1:8006 2>/dev/null | openssl x509 -noout 2>/dev/null || { stamp "TLS certificate readiness failed"; exit 1; }
stamp "TLS certificate readiness passed"
{
  echo "CERTPUSH_E2E_DEVICE=pmg"
  echo "CERTPUSH_E2E_DOMAIN=pmg.certpush.test"
  echo "CERTPUSH_E2E_VERIFY_TIMEOUT=2m"
  echo "CERTPUSH_PMG_URL=https://127.0.0.1:8006"
  echo "CERTPUSH_PMG_USERNAME=$user"
  echo "CERTPUSH_PMG_PASSWORD=$pw"
  echo "CERTPUSH_PMG_TYPES=api,smtp"
  echo "CERTPUSH_PMG_INSECURE=true"
  echo "PMG_WORK=$work"
  echo "CERTPUSH_E2E_ADDR=127.0.0.1:8006"
} >>"$GITHUB_ENV"
installed=$(guest "dpkg-query -W -f='\${db:Status-Status} \${Version}' pmg-api" 2>/dev/null) || installed=
report_tested_version "$(tested_package_version "$installed")"
stamp "ready"
