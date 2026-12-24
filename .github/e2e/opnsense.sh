#!/bin/sh
# Boots OPNsense's official nano image (amd64, factory settings) in QEMU on
# the GitHub runner for the end-to-end test. Two virtio NICs: vtnet0 becomes
# LAN (192.168.1.1, QEMU's user-mode network set to OPNsense's default LAN)
# and vtnet1 WAN, by OPNsense's own automatic assignment on first boot.
# 127.0.0.1:8443 forwards to the web GUI (443). opnsense-setup.py then does
# what an administrator does once in the web GUI: an API key for root, a
# certificate described "certpush", selected for the web GUI.
#
# OPNSENSE_VERSION picks the release ("latest" for the newest);
# OPNSENSE_SHA256 pins the image when set. The image is also checked against
# the release's published checksums.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
ver=${OPNSENSE_VERSION:?set OPNSENSE_VERSION}
mirror=${OPNSENSE_MIRROR:-https://pkg.opnsense.org/releases}
if [ "$ver" = latest ]; then
  ver=$(curl -fsSL "$mirror/" | grep -o 'href="[0-9][0-9]\.[0-9]*/"' | grep -o '[0-9][0-9]\.[0-9]*' | sort -V | tail -1)
  echo "latest OPNsense release: $ver"
fi
work=${OPNSENSE_WORK:-$RUNNER_TEMP/opnsense}
mkdir -p "$work"
cd "$work"
start=$(date +%s)
img=OPNsense-$ver-nano-amd64.img
curl -fsSLO "$mirror/$ver/$img.bz2"
curl -fsSL "$mirror/$ver/OPNsense-$ver-checksums-amd64.sha256" -o checksums || true
got=$(sha256sum "$img.bz2" | cut -d' ' -f1)
echo "image: $mirror/$ver/$img.bz2"
echo "sha256: $got"
if [ -n "${OPNSENSE_SHA256:-}" ] && [ "$got" != "$OPNSENSE_SHA256" ]; then
  echo "sha256 doesn't match the pinned OPNSENSE_SHA256 $OPNSENSE_SHA256"
  exit 1
fi
if [ -s checksums ]; then
  grep -q "$got" checksums || { echo "sha256 isn't in the published checksums"; cat checksums; exit 1; }
  echo "matches the published checksums"
fi
bunzip2 -f "$img.bz2"
qemu-img resize -f raw "$img" 4G 2>/dev/null || true

sudo apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq qemu-system-x86 qemu-utils >/dev/null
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
qemu-system-x86_64 -machine q35,accel=$accel -cpu $cpu -smp 2 -m 2048 \
  -drive file="$img",format=raw,if=virtio \
  -netdev user,id=lan,net=192.168.1.0/24,host=192.168.1.2,dhcpstart=192.168.1.100,hostfwd=tcp:127.0.0.1:8443-192.168.1.1:443 \
  -device virtio-net-pci,netdev=lan \
  -netdev user,id=wan -device virtio-net-pci,netdev=wan \
  -display none -serial file:"$work/serial.log" -pidfile "$work/qemu.pid" -daemonize

ok=
for i in $(seq 1 180); do
  if echo | timeout 5 openssl s_client -connect 127.0.0.1:8443 2>/dev/null | openssl x509 -noout -subject >/dev/null 2>&1; then
    ok=1; break
  fi
  sleep 5
done
if [ -z "$ok" ]; then
  echo "OPNsense's web GUI didn't come up; serial console:"
  echo "(serial console: $(wc -l <"$work/serial.log") lines, not printed)"
  exit 1
fi
echo "web GUI up after $(($(date +%s) - start))s"
echo | openssl s_client -connect 127.0.0.1:8443 2>/dev/null | openssl x509 -noout 2>/dev/null || { echo "no certificate served"; exit 1; }
echo "serves a certificate"

# The certificate the web GUI starts from, as if made earlier by hand.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 365 \
  -subj /CN=opnsense.certpush.test -addext subjectAltName=DNS:opnsense.certpush.test -addext extendedKeyUsage=serverAuth \
  -keyout factory.key -out factory.crt 2>/dev/null
python3 "$here/opnsense-setup.py" https://127.0.0.1:8443 factory.crt factory.key >creds
for i in $(seq 1 60); do
  if echo | openssl s_client -connect 127.0.0.1:8443 2>/dev/null | openssl x509 -noout -subject 2>/dev/null | grep -q opnsense.certpush.test; then
    break
  fi
  sleep 2
done
echo "--- serving"
echo | openssl s_client -connect 127.0.0.1:8443 2>/dev/null | openssl x509 -noout 2>/dev/null || { echo "no certificate served"; exit 1; }
echo "serves a certificate"
key=$(sed -n 's/^KEY=//p' creds)
secret=$(sed -n 's/^SECRET=//p' creds)
echo "::add-mask::$secret"
{
  echo "CERTPUSH_E2E_DEVICE=opnsense"
  echo "CERTPUSH_E2E_DOMAIN=opnsense.certpush.test"
  echo "CERTPUSH_E2E_VERIFY_TIMEOUT=2m"
  echo "CERTPUSH_OPNSENSE_URL=https://127.0.0.1:8443"
  echo "CERTPUSH_OPNSENSE_API_KEY=$key"
  echo "CERTPUSH_OPNSENSE_API_SECRET=$secret"
  echo "CERTPUSH_OPNSENSE_INSECURE=1"
} >>"$GITHUB_ENV"
