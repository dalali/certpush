#!/usr/bin/env bash
# Sets up one vendor's software exactly as its daily job does, so versions and
# checksums stay in one place, and then runs the harder cases on it (hard.sh),
# or with "daily" the daily test (renewal.sh). Called by the e2e-hard workflow,
# and by hand as docs/rerun-real-tests.md says: hard-setup.sh <vendor> [daily].
set -euo pipefail
cd "$(dirname "$0")/../.."
vendor=${1:?vendor} test=${2:-harder}
if [[ $# -gt 2 || ( "$test" != harder && "$test" != daily ) ]]; then
  echo "usage: hard-setup.sh <vendor> [daily]"
  exit 1
fi
# The set-up scripts install software and change this machine's settings.
if [[ "${GITHUB_ACTIONS:-}" != true && "${CERTPUSH_E2E_DISPOSABLE:-}" != yes ]]; then
  echo "hard-setup.sh: needs CERTPUSH_E2E_DISPOSABLE=yes, for a machine that can be thrown away"
  exit 1
fi
if [ "$test" = daily ]; then
  # A slow one (openmediavault, OpenBMC) needs more than renewal.sh's 8 minutes.
  export CERTPUSH_E2E_TIMEOUT=40m
else
  # What it sets up is this run's own, so hard.sh may change it.
  export CERTPUSH_E2E_HARD=1 CERTPUSH_E2E_DISPOSABLE=yes CERTPUSH_E2E_REPLACE_CERTIFICATES=yes
fi
# GitHub's runners set these themselves.
RUNNER_TEMP=${RUNNER_TEMP:-$(mktemp -d "$HOME/certpush-e2e.XXXXXXXX")}
export RUNNER_TEMP USER="${USER:-$(id -un)}" GITHUB_WORKSPACE="${GITHUB_WORKSPACE:-$PWD}"
file=ci.yml job=e2e-$vendor script=$vendor
case "$vendor" in
gitea | forgejo) exec bash .github/e2e/git-forges.sh "$vendor" ;;
grafana | homeassistant | keycloak | rabbitmq | mosquitto | traefik) exec bash ".github/e2e/$vendor.sh" ;;
ssh) job=e2e-pebble script=ssh-nginx ;;
redfish) job=e2e-openbmc script=openbmc ;;
proxmoxbackup) script=pbs-vm ;;
proxmox | pdm | pmg | omv) script=$vendor-vm ;;
pfsense | truenas | xcpng) file=e2e-$vendor.yml ;;
adguardhome | apisix | caddy | cockpit | dataplane | gitlab | haproxy | kong | mailcow | mikrotik | npm | onepanel | openwrt | opnsense | pihole | portainer | vyos | webmin) ;;
*) echo "no daily job for $vendor"; exit 1 ;;
esac
if [[ "$(yq --version 2>&1)" != *mikefarah* ]]; then
  echo "hard-setup.sh: needs version 4 of https://github.com/mikefarah/yq"
  exit 1
fi
# The job's own settings, without the ones for its ACME test server and
# without expressions, which only a workflow can fill in.
settings() {
  yq -o=json "$1" ".github/workflows/$file" |
    jq -r 'to_entries[] | select(.key | test("^(PEBBLE_|CERTPUSH_E2E_REQUIRE)") | not)
      | select(.value | tostring | contains("${{") | not) | "\(.key)=\(.value)"'
}
# What the caller has set stays. The caches are folders of GitHub's runners.
use() {
  while IFS= read -r line; do
    [[ -v "${line%%=*}" ]] || [[ "${GITHUB_ACTIONS:-}" != true && "${line%%=*}" == *_CACHE ]] || export "${line?}"
  done
}
use < <(settings ".jobs.\"$job\".env // {}")
if [ "$vendor" = redfish ]; then
  use < <(settings ".jobs.\"$job\".steps[] | select(.env.CERTPUSH_E2E_DEVICE) | .env")
fi
if [ "$vendor" = pfsense ]; then
  sudo apt-get update -qq && sudo apt-get install -y -qq qemu-system-x86 qemu-utils tesseract-ocr imagemagick >/dev/null
  sudo chmod 666 /dev/kvm
fi
GITHUB_ENV=$(mktemp "${RUNNER_TEMP:-/tmp}/hard-env.XXXXXXXX")
export GITHUB_ENV
".github/e2e/$script.sh"
while IFS= read -r line; do export "${line?}"; done <"$GITHUB_ENV"
[ "$test" != daily ] || exec bash .github/e2e/renewal.sh
exec bash .github/e2e/hard.sh "$vendor"
