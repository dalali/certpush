#!/bin/bash
# Boots the licensed FortiGate VM (FortiOS 7.6.9, permanent evaluation
# licence) on the GitHub runner for the real-software test. The disk is
# Fortinet's software and may not be shared, so it comes from the private
# dalali/certpush-images release with a read-only token
# (CERTPUSH_IMAGES_TOKEN), is checked against its SHA-256, lives only in
# $RUNNER_TEMP and is never cached, uploaded or printed. Its admin password
# is read from the same private repository.
#
# The licence is tied to the VM's UUID and MAC, so both are fixed here as in
# the activation job. The script makes a REST API admin over the serial
# console and writes the CERTPUSH_FORTIGATE_* settings.
set -euo pipefail
: "${CERTPUSH_IMAGES_TOKEN:?the CERTPUSH_IMAGES_TOKEN secret is required}"
asset=fortigate-7.6.9-licensed.qcow2
want=714a5a45c5f3486464d880640239eb32639d6ff3bf98d0b2b203872b435c9109
vm_uuid=6c2a7c1e-3f4b-4d8e-9a51-0c6f2b7d9e10
vm_mac=52:54:00:c3:70:01
dir="$RUNNER_TEMP/fortigate"
mkdir -p "$dir"
here=$(cd "$(dirname "$0")" && pwd)

sudo apt-get update -qq
sudo apt-get install -y -qq qemu-system-x86 qemu-utils >/dev/null
echo 'KERNEL=="kvm", GROUP="kvm", MODE="0666", OPTIONS+="static_node=kvm"' | sudo tee /etc/udev/rules.d/99-kvm4all.rules >/dev/null
sudo udevadm control --reload-rules
sudo udevadm trigger --name-match=kvm

GH_TOKEN="$CERTPUSH_IMAGES_TOKEN" gh release download images -R dalali/certpush-images -p "$asset" -D "$dir" --clobber
got=$(sha256sum "$dir/$asset" | cut -d' ' -f1)
if [ "$got" != "$want" ]; then
  echo "FortiGate disk digest $got doesn't match the expected one; not booting it" >&2
  rm -f "$dir/$asset"
  exit 1
fi
FGT_ADMIN_PASSWORD=$(GH_TOKEN="$CERTPUSH_IMAGES_TOKEN" gh api repos/dalali/certpush-images/contents/ci/fortigate-admin-password --jq .content | base64 -d)
echo "::add-mask::$FGT_ADMIN_PASSWORD"
export FGT_ADMIN_PASSWORD
echo "FGT_ADMIN_PASSWORD=$FGT_ADMIN_PASSWORD" >> "$GITHUB_ENV"

# 1 vCPU and 2 GB: the evaluation licence's limits. port1 gets DHCP from
# QEMU's user network; HTTPS (443) is published on 127.0.0.1:8443.
qemu-system-x86_64 -enable-kvm -cpu host -smp 1 -m 2048 -uuid "$vm_uuid" \
  -drive file="$dir/$asset",if=virtio,format=qcow2 \
  -netdev user,id=n0,hostfwd=tcp:127.0.0.1:8443-:443,hostfwd=tcp:127.0.0.1:8022-:22 \
  -device virtio-net-pci,netdev=n0,mac="$vm_mac" \
  -serial telnet:127.0.0.1:4555,server,nowait -monitor none -display none \
  -daemonize -pidfile "$dir/qemu.pid"

# No log disk is attached: with a new one FortiOS formats it and reboots,
# which cut the console session short. If the key doesn't work (FortiOS
# rebooted anyway, or wasn't ready), the admin is set up again.
code=
for attempt in 1 2 3; do
  rm -f "$dir/apikey"
  python3 -I "$here/fortigate-console.py" 127.0.0.1:4555 apikey "$dir/apikey" 2>&1 | grep -v 'last output' || true
  if [ -s "$dir/apikey" ]; then
    key=$(cat "$dir/apikey"); rm -f "$dir/apikey"
    echo "::add-mask::$key"
    for i in $(seq 1 30); do
      code=$(curl -sk -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $key" https://127.0.0.1:8443/api/v2/monitor/system/status || true)
      [ "$code" = 200 ] && break 2
      sleep 3
    done
  fi
  echo "API admin setup attempt $attempt didn't give a working key (last HTTP $code); trying again"
  sleep 20
done
[ "$code" = 200 ] || { echo "FortiGate REST API didn't answer 200 (last: $code)"; exit 1; }
status=$(python3 -I "$here/fortigate-console.py" 127.0.0.1:4555 run "get system status" || true)
grep -E 'Version|Serial|License|Model' <<<"$status" || true
# The saved disk's licence: when it was made, and whether this VM has ever
# reached FortiGuard (Dec 24: it hadn't, so it can't revalidate on its own;
# Fortinet says a VM that can't validate its licence for 30 days or more
# turns invalid). Dates and counters only.
python3 -I "$here/fortigate-console.py" 127.0.0.1:4555 run "diagnose debug vm-print-license" | grep -E 'CreateDate' || true
python3 -I "$here/fortigate-console.py" 127.0.0.1:4555 run "diagnose test update info" | grep -E 'Last successful fdnsetup|Setup +counters' || true
if ! grep -q 'License Status: Valid' <<<"$status"; then
  echo "::error::The FortiGate VM's licence isn't valid any more: the saved disk needs a fresh activation (an owner step)"
  exit 1
fi
echo | openssl s_client -connect 127.0.0.1:8443 2>/dev/null | openssl x509 -noout -subject -enddate
# certpush goes over SSH: FortiOS 7.6.9 here refused every REST certificate
# import (error -327), while its CLI takes the same certificate. The API key
# above only shows that the admin interface is up; certpush doesn't get it.
kh="$RUNNER_TEMP/fortigate_known_hosts"
for i in $(seq 1 20); do ssh-keyscan -p 8022 -T 5 127.0.0.1 > "$kh" 2>/dev/null && [ -s "$kh" ] && break; sleep 3; done
[ -s "$kh" ] || { echo "FortiGate SSH didn't answer"; exit 1; }
{
  echo "CERTPUSH_E2E_DEVICE=fortigate"
  echo "CERTPUSH_E2E_DOMAIN=fortigate.certpush.test"
  echo "CERTPUSH_FORTIGATE_URL=https://127.0.0.1:8443"
  echo "CERTPUSH_FORTIGATE_SSH_USER=admin"
  echo "CERTPUSH_FORTIGATE_SSH_HOST=127.0.0.1:8022"
  echo "CERTPUSH_FORTIGATE_SSH_PASSWORD=$FGT_ADMIN_PASSWORD"
  echo "CERTPUSH_FORTIGATE_SSH_KNOWN_HOSTS=$kh"
  echo "CERTPUSH_FORTIGATE_INSECURE=true"
  echo "CERTPUSH_E2E_ADDR=127.0.0.1:8443"
  echo "CERTPUSH_E2E_CHAIN=1"
} >> "$GITHUB_ENV"
