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
qemu-img create -q -f qcow2 "$dir/log.qcow2" 4G

# 1 vCPU and 2 GB: the evaluation licence's limits. port1 gets DHCP from
# QEMU's user network; HTTPS (443) is published on 127.0.0.1:8443.
qemu-system-x86_64 -enable-kvm -cpu host -smp 1 -m 2048 -uuid "$vm_uuid" \
  -drive file="$dir/$asset",if=virtio,format=qcow2 -drive file="$dir/log.qcow2",if=virtio,format=qcow2 \
  -netdev user,id=n0,hostfwd=tcp:127.0.0.1:8443-:443 \
  -device virtio-net-pci,netdev=n0,mac="$vm_mac" \
  -serial telnet:127.0.0.1:4555,server,nowait -monitor none -display none \
  -daemonize -pidfile "$dir/qemu.pid"

# On its first boot with a new log disk FortiOS formats it and reboots,
# which can cut the console session short: try again after the reboot.
for i in 1 2 3; do
  python3 -I "$here/fortigate-console.py" 127.0.0.1:4555 apikey "$dir/apikey" 2>&1 | grep -v 'last output' && [ -s "$dir/apikey" ] && break
  echo "console session cut short (FortiOS rebooting?); trying again"
  sleep 30
done
[ -s "$dir/apikey" ] || { echo "couldn't make the API admin"; exit 1; }
key=$(cat "$dir/apikey"); rm -f "$dir/apikey"
echo "::add-mask::$key"
python3 -I "$here/fortigate-console.py" 127.0.0.1:4555 run "get system status" | grep -E 'Version|Serial|License|Model' || true

for i in $(seq 1 60); do
  code=$(curl -sk -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $key" https://127.0.0.1:8443/api/v2/monitor/system/status || true)
  [ "$code" = 200 ] && break
  sleep 3
done
if [ "$code" != 200 ]; then
  echo "FortiGate REST API didn't answer 200 (last: $code)"
  curl -sk -H "Authorization: Bearer $key" https://127.0.0.1:8443/api/v2/monitor/system/status | head -c 400; echo
  echo "with access_token: $(curl -sk -o /dev/null -w '%{http_code}' "https://127.0.0.1:8443/api/v2/monitor/system/status?access_token=$key")"
  echo "key length: ${#key}"
  python3 -I "$here/fortigate-console.py" 127.0.0.1:4555 run "show system api-user" "get system interface physical" "diagnose debug vm-print-license" | grep -v 'api-key\|ENC' | head -60
  exit 1
fi
echo | openssl s_client -connect 127.0.0.1:8443 2>/dev/null | openssl x509 -noout -subject -enddate
{
  echo "CERTPUSH_E2E_DEVICE=fortigate"
  echo "CERTPUSH_E2E_DOMAIN=fortigate.certpush.test"
  echo "CERTPUSH_FORTIGATE_URL=https://127.0.0.1:8443"
  echo "CERTPUSH_FORTIGATE_TOKEN=$key"
  echo "CERTPUSH_FORTIGATE_INSECURE=true"
  echo "CERTPUSH_E2E_ADDR=127.0.0.1:8443"
  echo "CERTPUSH_E2E_CHAIN=1"
} >> "$GITHUB_ENV"
