#!/bin/sh
# Installs TrueNAS Community Edition from the official ISO into a QEMU VM on
# the GitHub runner, boots it, and makes an API key, as an admin does after
# installing. TrueNAS serves its own self-signed truenas_default certificate
# on 443, forwarded to 127.0.0.1:8443.
#
# TRUENAS_ISO_URL picks the release; TRUENAS_SHA256 (required) pins the image.
set -eu
url=${TRUENAS_ISO_URL:?set TRUENAS_ISO_URL}
work=$RUNNER_TEMP/truenas
mkdir -p "$work"
here=$(cd "$(dirname "$0")" && pwd)
sudo apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq qemu-system-x86 qemu-utils python3-pexpect >/dev/null
sudo chmod 666 /dev/kvm
cd "$work"
# TRUENAS_SHA256 is required: the image is checked before it is booted and
# before it goes into the Actions cache (TRUENAS_ISO_CACHE).
want=${TRUENAS_SHA256:?set TRUENAS_SHA256 to the sha256 of the ISO}
if [ -n "${TRUENAS_ISO_CACHE:-}" ] && [ -f "$TRUENAS_ISO_CACHE" ]; then
  got=$(sha256sum "$TRUENAS_ISO_CACHE" | cut -d' ' -f1)
  if [ "$got" != "$want" ]; then
    echo "The cached ISO $TRUENAS_ISO_CACHE has sha256 $got, not TRUENAS_SHA256 $want."
    echo "Delete the truenas-iso cache entry (Actions > Caches) or change its key, then run again."
    exit 1
  fi
  cp "$TRUENAS_ISO_CACHE" truenas.iso
else
  curl -fsSL --max-time 600 -o truenas.iso "$url"
  got=$(sha256sum truenas.iso | cut -d' ' -f1)
  if [ "$got" != "$want" ]; then
    echo "ISO $url has sha256 $got, not TRUENAS_SHA256 $want; not caching or booting it"; exit 1
  fi
  if [ -n "${TRUENAS_ISO_CACHE:-}" ]; then mkdir -p "$(dirname "$TRUENAS_ISO_CACHE")"; cp truenas.iso "$TRUENAS_ISO_CACHE"; fi
fi
echo "ISO $url sha256 $got (matches TRUENAS_SHA256)"
qemu-img create -f qcow2 disk.qcow2 32G >/dev/null
pw=$(openssl rand -hex 12)
echo "::add-mask::$pw"
if ! timeout 30m python3 "$here/truenas-install.py" truenas.iso disk.qcow2 "$pw" install.log; then
  echo "--- installer console (last 120 lines)"
  tail -n 120 install.log | sed 's/\x1b\[[0-9;?]*[A-Za-z]//g'
  exit 1
fi

echo "--- installer console at the end (last 30 lines)"
tail -n 30 install.log | sed 's/\x1b\[[0-9;?]*[A-Za-z]//g'

# Boot the installed system.
nohup qemu-system-x86_64 -enable-kvm -cpu host -smp 4 -m 6144 -nographic \
  -drive file=disk.qcow2,if=virtio,format=qcow2,cache=unsafe,discard=unmap \
  -nic user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:8443-:443,hostfwd=tcp:127.0.0.1:8080-:80 \
  >serial.log 2>&1 </dev/null &
echo $! >qemu.pid
ok=""
for i in $(seq 1 120); do
  if curl -ksf --max-time 10 -o /dev/null -u "truenas_admin:$pw" https://127.0.0.1:8443/api/v2.0/system/info; then ok=1; break; fi
  sleep 5
done
if [ -z "$ok" ]; then
  echo "--- TrueNAS did not answer its API"; tail -n 80 serial.log | sed 's/\x1b\[[0-9;?]*[A-Za-z]//g'; exit 1
fi
curl -ksfS --max-time 60 -u "truenas_admin:$pw" https://127.0.0.1:8443/api/v2.0/system/info | python3 -c 'import json,sys; d=json.load(sys.stdin); print("TrueNAS", d.get("version"))'
key=$(curl -ksfS --max-time 60 -u "truenas_admin:$pw" -X POST https://127.0.0.1:8443/api/v2.0/api_key -H 'Content-Type: application/json' \
  -d '{"name":"certpush","username":"truenas_admin"}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["key"])')
echo "::add-mask::$key"
echo | openssl s_client -connect 127.0.0.1:8443 2>/dev/null | openssl x509 -noout -subject -issuer -enddate || true
{
  echo "CERTPUSH_E2E_DEVICE=truenas"
  echo "CERTPUSH_E2E_DOMAIN=truenas.certpush.test"
  echo "CERTPUSH_TRUENAS_URL=https://127.0.0.1:8443"
  echo "CERTPUSH_TRUENAS_API_KEY=$key"
  echo "CERTPUSH_TRUENAS_INSECURE=true"
  echo "CERTPUSH_E2E_ADDR=127.0.0.1:8443"
  echo "CERTPUSH_E2E_VERIFY_TIMEOUT=3m"
} >>"$GITHUB_ENV"
