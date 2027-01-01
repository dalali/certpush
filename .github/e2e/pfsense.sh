#!/bin/bash
# Installs pfSense CE from Netgate's installer (kept in the private
# certpush-images release, never in this repo) in QEMU, adds the pfREST API
# package and makes an API key, then sets the CERTPUSH_E2E_* and
# CERTPUSH_PFSENSE_* variables for TestPebbleEnvDevice.
#
# The installer is driven over the VGA console (vga-driver.py with
# pfsense-install.steps). It accepts Netgate's installer notice (the project
# owner agreed to that for the daily test), turns on the CE repositories and
# installs pfSense CE 2.9.2. It stops if it ever sees a pfSense Plus version
# picked, or any terms or registration step.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
d="$RUNNER_TEMP/pfsense"; mkdir -p "$d"
iso="$d/netgate-installer-v1.2-RELEASE-amd64.iso"
if [ ! -f "$iso" ]; then
  [ -f "$iso.gz" ] ||
    gh release download images -R dalali/certpush-images -p netgate-installer-v1.2-RELEASE-amd64.iso.gz -D "$d"
  [ "$(sha256sum "$iso.gz" | cut -d' ' -f1)" = 184514fe7df0d339362c1e33fa051c464577a450528759b343ade894c7c57955 ]
  gunzip "$iso.gz"
fi

# The guest fetches pfsense-guest.sh from the runner (10.0.2.2 on its WAN).
(cd "$here" && exec python3 -m http.server 8000 --bind 127.0.0.1 >"$d/http.log" 2>&1) &
echo $! >"$d/http.pid"

qemu-img create -f qcow2 "$d/disk.qcow2" 16G >/dev/null
# WAN: QEMU's user network with DHCP. LAN: 192.168.1.0/24 as the installer
# sets it up (pfSense at 192.168.1.1); the runner reaches the web GUI on
# 127.0.0.1:8443 through LAN, where pfSense lets the GUI in.
qemu-system-x86_64 -enable-kvm -machine q35 -cpu host -m 2048 -smp 2 \
  -drive file="$d/disk.qcow2",if=virtio \
  -cdrom "$iso" -boot once=d \
  -netdev user,id=n0 -device e1000,netdev=n0 \
  -netdev user,id=n1,net=192.168.1.0/24,host=192.168.1.2,dhcpstart=192.168.1.100,hostfwd=tcp:127.0.0.1:8443-192.168.1.1:443 \
  -device e1000,netdev=n1 \
  -display none -vga std -monitor unix:"$d/mon",server,nowait -pidfile "$d/qemu.pid" -daemonize
python3 -I "$here/vga-driver.py" "$d/mon" "$here/pfsense-install.steps"
kill "$(cat "$d/http.pid")" 2>/dev/null || true

base=https://127.0.0.1:8443
for i in $(seq 1 60); do
  curl -fsk -u admin:pfsense "$base/api/v2/system/version" -o "$d/version.json" && break
  sleep 5
done
[ -s "$d/version.json" ] && echo "the REST API answers" || { echo "the REST API didn't answer"; exit 1; }
# Key authentication is what certpush uses; the package starts with basic
# authentication (admin and pfSense's default password) only.
curl -fsSk -u admin:pfsense -X PATCH -H 'Content-Type: application/json' \
  -d '{"auth_methods":["BasicAuth","KeyAuth"]}' "$base/api/v2/system/restapi/settings" >/dev/null
curl -fsSk -u admin:pfsense -X POST -H 'Content-Type: application/json' \
  -d '{"descr":"certpush CI"}' "$base/api/v2/auth/key" -o "$d/key.json"
key=$(python3 -I -c '
import json, sys
d = json.load(open(sys.argv[1])).get("data") or {}
if "key" not in d:
    sys.exit("no key in the reply; its fields: %s" % sorted(d))
print(d["key"])' "$d/key.json")
rm -f "$d/key.json"
echo "::add-mask::$key"
curl -fsSk -H "X-API-Key: $key" "$base/api/v2/system/certificates?limit=0" -o /dev/null && echo "API key works"
echo | openssl s_client -connect 127.0.0.1:8443 2>/dev/null | openssl x509 -noout 2>/dev/null && echo "the web configurator serves a certificate"
{
  echo "CERTPUSH_E2E_DEVICE=pfsense"
  echo "CERTPUSH_E2E_DOMAIN=pfsense.certpush.test"
  echo "CERTPUSH_E2E_VERIFY_TIMEOUT=2m"
  echo "CERTPUSH_E2E_ADDR=127.0.0.1:8443"
  echo "CERTPUSH_PFSENSE_URL=$base"
  echo "CERTPUSH_PFSENSE_API_KEY=$key"
  echo "CERTPUSH_PFSENSE_INSECURE=1"
} >>"$GITHUB_ENV"
