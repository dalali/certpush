#!/bin/bash
# Boots a prebuilt OpenBMC image in QEMU on the GitHub runner, so the
# end-to-end test can install certificates on a real Redfish service:
# OpenBMC's bmcweb with phosphor-certificate-manager behind it.
#
# The image comes from OpenBMC's public CI (jenkins.openbmc.org, job
# latest-master), which needs no account. OPENBMC_TARGET picks the machine
# (default: the first of romulus, evb-ast2500, evb-ast2600 the job builds);
# OPENBMC_IMAGE_URL skips the lookup. bmcweb's HTTPS port is forwarded to
# 127.0.0.1:2443.
set -euo pipefail

work=${OPENBMC_WORK:-$HOME/openbmc}
mkdir -p "$work"
cd "$work"
jenkins=https://jenkins.openbmc.org/job/latest-master

sudo apt-get update -qq
sudo apt-get install -y -qq qemu-system-arm >/dev/null
qemu-system-arm --version | head -1 | tee qemu-version.txt

machine_for() {
  case "$1" in
    romulus) echo romulus-bmc ;;
    evb-ast2500 | ast2500-default) echo ast2500-evb ;;
    evb-ast2600 | ast2600-default) echo ast2600-evb ;;
    witherspoon) echo witherspoon-bmc ;;
    palmetto) echo palmetto-bmc ;;
    *) echo "" ;;
  esac
}

url=${OPENBMC_IMAGE_URL:-}
target=${OPENBMC_TARGET:-}
if [ -z "$url" ]; then
  curl -gsSf --retry 3 "$jenkins/api/json?tree=activeConfigurations[name,url]" -o configs.json
  echo "latest-master configurations:"
  jq -r '.activeConfigurations[].name' configs.json
  if [ -z "$target" ]; then
    for want in romulus evb-ast2500 ast2500-default evb-ast2600 ast2600-default witherspoon palmetto; do
      if jq -e --arg w "$want" '.activeConfigurations[] | select(.name | test("target=" + $w + "($|,)"))' configs.json >/dev/null; then
        target=$want
        break
      fi
    done
  fi
  [ -n "$target" ] || { echo "no QEMU-able target in latest-master" >&2; exit 1; }
  cfg=$(jq -r --arg w "$target" '[.activeConfigurations[] | select(.name | test("target=" + $w + "($|,)"))][0].url' configs.json)
  curl -gsSf --retry 3 "${cfg}lastSuccessfulBuild/api/json?tree=id,timestamp,url,artifacts[relativePath]" -o build.json
  echo "build: $(jq -r '.url' build.json) ($(date -u -d @"$(( $(jq -r .timestamp build.json) / 1000 ))" +%FT%TZ))"
  rel=$(jq -r '.artifacts[].relativePath | select(endswith(".static.mtd"))' build.json | grep -v -- '-[0-9]\{8,\}' | head -1 || true)
  [ -n "$rel" ] || rel=$(jq -r '.artifacts[].relativePath | select(endswith(".static.mtd"))' build.json | head -1)
  [ -n "$rel" ] || { echo "no .static.mtd artifact:"; jq -r '.artifacts[].relativePath' build.json | head -50; exit 1; } >&2
  url="$(jq -r .url build.json)artifact/$rel"
fi
[ -n "$target" ] || target=$(basename "$url" | sed -n 's/^obmc-phosphor-image-\(.*\)\.static\.mtd$/\1/p')
machine=${OPENBMC_MACHINE:-$(machine_for "$target")}
[ -n "$machine" ] || { echo "no QEMU machine known for target $target" >&2; exit 1; }

echo "image: $url"
curl -gsSfL --retry 3 "$url" -o image.mtd
ls -l image.mtd
sha256sum image.mtd | tee image.sha256
{
  echo "OPENBMC_URL=$url"
  echo "OPENBMC_TARGET=$target"
  echo "OPENBMC_QEMU_MACHINE=$machine"
  echo "OPENBMC_SHA256=$(cut -d' ' -f1 image.sha256)"
} | tee image.env

mem=256
case "$machine" in ast2600-evb) mem=1024 ;; esac
start=$(date +%s)
nohup qemu-system-arm -M "$machine" -m "$mem" -nographic \
  -drive file=image.mtd,format=raw,if=mtd \
  -net nic -net user,hostfwd=tcp:127.0.0.1:2443-:443,hostfwd=tcp:127.0.0.1:2222-:22,hostname=qemu \
  </dev/null >console.log 2>&1 &
echo $! >qemu.pid

# TCG boots are slow; wait for bmcweb to answer Redfish with the default
# credentials.
deadline=$(( start + ${OPENBMC_BOOT_TIMEOUT:-1200} ))
until curl -ksf -m 20 -u root:0penBmc https://127.0.0.1:2443/redfish/v1/Managers -o managers.json; do
  if ! kill -0 "$(cat qemu.pid)" 2>/dev/null; then
    echo "QEMU exited" >&2; echo "(console: $(wc -l <console.log) lines, not printed)" >\&2; exit 1
  fi
  if [ "$(date +%s)" -gt "$deadline" ]; then
    echo "bmcweb didn't answer in time" >&2; echo "(console: $(wc -l <console.log) lines, not printed)" >\&2; exit 1
  fi
  sleep 10
done
echo "Redfish up after $(( $(date +%s) - start ))s"
grep -m1 -i 'openbmc.*release\|phosphor' console.log || true

r() { curl -ksf -m 60 -u root:0penBmc "https://127.0.0.1:2443$1"; echo; }
r /redfish/v1/Managers/bmc | jq -c '{Model, FirmwareVersion, NetworkProtocol}' || true
r /redfish/v1/Managers/bmc/NetworkProtocol | jq -c '.HTTPS' || true
r /redfish/v1/CertificateService || true
r /redfish/v1/Managers/bmc/NetworkProtocol/HTTPS/Certificates || true
echo | openssl s_client -connect 127.0.0.1:2443 2>/dev/null | openssl x509 -noout 2>/dev/null && echo "serves a certificate" || true

# What bmcweb's GenerateCSR makes of the request certpush sends by default.
curl -ksf -m 120 -u root:0penBmc -H 'Content-Type: application/json' \
  -d '{"CertificateCollection":{"@odata.id":"/redfish/v1/Managers/bmc/NetworkProtocol/HTTPS/Certificates"},"CommonName":"probe.certpush.test","AlternativeNames":["probe.certpush.test","probe2.certpush.test"],"Country":"US","State":"NA","City":"NA","Organization":"NA","OrganizationalUnit":"NA"}' \
  https://127.0.0.1:2443/redfish/v1/CertificateService/Actions/CertificateService.GenerateCSR \
  | jq -r .CSRString | openssl req -noout -text || true
# Where that subject comes from (phosphor-certificate-manager, upstream).
curl -sf -m 30 https://raw.githubusercontent.com/openbmc/phosphor-certificate-manager/master/certs_manager.cpp \
  | grep -n 'subjectAltName\|addEntry(x509Name, "algorithm\|extendedKeyUsage' || true
