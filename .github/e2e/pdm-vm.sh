#!/bin/bash
# Boots a Debian 13 VM (official cloud image, QEMU with KVM) on the GitHub
# runner, installs Proxmox Datacenter Manager in it from the free
# pdm-no-subscription repository, and points the end-to-end test at its
# real API on https://127.0.0.1:8443 with a token that holds rights only on
# /system/certificates.
#
# "diag" reports only VM SSH readiness.
set -euo pipefail
. "$(dirname "$0")/tested-version.sh"
release=${DEBIAN_RELEASE:-trixie}
work=${PDM_WORK:-$RUNNER_TEMP/pdm}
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
hostname: pdm
manage_etc_hosts: false
ssh_authorized_keys:
  - $(cat "$key.pub")
EOF
printf 'instance-id: certpush-pdm\nlocal-hostname: pdm\n' >meta-data
cloud-localds seed.img user-data meta-data

boot() {
  qemu-system-x86_64 -enable-kvm -cpu host -smp "$(nproc)" -m 4096 \
    -drive file=disk.qcow2,if=virtio -drive file=seed.img,if=virtio,format=raw \
    -netdev user,id=n0,hostfwd=tcp:127.0.0.1:2222-:22,hostfwd=tcp:127.0.0.1:8443-:8443 \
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

stamp "installing Proxmox Datacenter Manager"
rootpw=$(openssl rand -hex 16)
echo "::add-mask::$rootpw"
guest 'sudo tee /root/pdm-guest.sh >/dev/null' <"$GITHUB_WORKSPACE/.github/e2e/pdm-guest.sh"
printf '%s' "$rootpw" | guest 'sudo tee /root/root-pw >/dev/null'
setup_guest 'Install Proxmox Datacenter Manager' 'sudo bash /root/pdm-guest.sh'

stamp "waiting for the PDM API on 8443"
for i in $(seq 60); do
  curl -ksf -o /dev/null https://127.0.0.1:8443/ && break
  sleep 2
done
echo | openssl s_client -connect 127.0.0.1:8443 2>/dev/null | openssl x509 -noout 2>/dev/null || { stamp "TLS certificate readiness failed"; exit 1; }
stamp "TLS certificate readiness passed"

# Setup only, as root@pam over the API: a user and a privilege-separated
# token for certpush with the Administrator role on /system/certificates
# only, and a starting certificate from a local CA that names 127.0.0.1, so
# certpush can check the appliance's certificate with CERTPUSH_PDM_CA_FILE.
api=https://127.0.0.1:8443/api2/json
# The ticket comes back in a cookie (the reply's ticket field can be a
# placeholder), so keep curl's cookie jar.
jar=$work/cookies
login=$(curl -ksSf -c "$jar" --data-urlencode username=root@pam --data-urlencode "password=$rootpw" "$api/access/ticket")
# Cookie lines may start with #HttpOnly_; skip only real comments.
for t in $(awk '(!/^#/ || /^#HttpOnly_/) && NF >= 7 {print $7}' "$jar"); do echo "::add-mask::$t"; done
csrf=$(jq -r .data.CSRFPreventionToken <<<"$login")
echo "::add-mask::$csrf"
as_root() { curl -ksS -b "$jar" -H "CSRFPreventionToken: $csrf" "$@"; }
userpw=$(openssl rand -hex 16)
echo "::add-mask::$userpw"
as_root -f -X POST --data-urlencode userid=certpush@pdm --data-urlencode "password=$userpw" \
  --data-urlencode "comment=certpush e2e" "$api/access/users" >/dev/null
secret=$(as_root -f -X POST "$api/access/users/certpush@pdm/token/deploy" | jq -r .data.value)
[ -n "$secret" ] && [ "$secret" != null ] || { echo "no token secret in the reply"; exit 1; }
echo "::add-mask::$secret"
for id in certpush@pdm 'certpush@pdm!deploy'; do
  as_root -f -X PUT --data-urlencode path=/system/certificates --data-urlencode role=Administrator \
    --data-urlencode "auth-id=$id" "$api/access/acl" >/dev/null
done
as_root -f "$api/access/acl" | jq -c '.data[] | {path, ugid, roleid}' >/dev/null 2>&1
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=certpush-e2e-ca \
  -keyout ca.key -out ca.pem 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=pdm.certpush.test \
  -keyout start.key -out start.csr 2>/dev/null
printf 'subjectAltName=DNS:pdm.certpush.test,IP:127.0.0.1\n' >start.ext
openssl x509 -req -in start.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile start.ext -out start.pem 2>/dev/null
as_root -f -X POST -H 'Content-Type: application/json' \
  -d "$(jq -n --rawfile c start.pem --rawfile k start.key '{certificates: $c, key: $k, force: true, restart: true}')" \
  "$api/nodes/localhost/certificates/custom" | jq -c '.data[0] | {subject, issuer}' >/dev/null 2>&1
rm -f ca.key start.key "$jar"
for i in $(seq 30); do
  curl -sf --cacert ca.pem -o /dev/null https://127.0.0.1:8443/ && break
  sleep 2
done
# Decisive: a setup problem here must not look like a certpush failure.
curl -sSf --cacert ca.pem -o /dev/null https://127.0.0.1:8443/ ||
  { echo "PDM doesn't serve the starting certificate from the local CA"; exit 1; }
echo | openssl s_client -connect 127.0.0.1:8443 2>/dev/null | openssl x509 -noout 2>/dev/null || { stamp "TLS certificate readiness failed"; exit 1; }
stamp "Starting TLS certificate served"
{
  echo "CERTPUSH_E2E_DEVICE=pdm"
  echo "CERTPUSH_E2E_DOMAIN=pdm.certpush.test"
  echo "CERTPUSH_E2E_VERIFY_TIMEOUT=2m"
  echo "CERTPUSH_PDM_URL=https://127.0.0.1:8443"
  echo "CERTPUSH_PDM_TOKEN_ID=certpush@pdm!deploy"
  echo "CERTPUSH_PDM_TOKEN_SECRET=$secret"
  echo "CERTPUSH_PDM_CA_FILE=$work/ca.pem"
  echo "PDM_WORK=$work"
  echo "CERTPUSH_E2E_ADDR=127.0.0.1:8443"
} >>"$GITHUB_ENV"
installed=$(guest "dpkg-query -W -f='\${db:Status-Status} \${Version}' proxmox-datacenter-manager" 2>/dev/null) || installed=
report_tested_version "$(tested_package_version "$installed")"
stamp "ready"
