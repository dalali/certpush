#!/usr/bin/env bash
# Sets up one vendor's software for the harder cases exactly as its daily job
# does, so versions and checksums stay in one place, and then runs them
# (hard.sh). Called by the e2e-hard workflow: hard-setup.sh <vendor>.
set -euo pipefail
cd "$(dirname "$0")/../.."
vendor=${1:?vendor}
# The set-up scripts install software and change this machine's settings.
if [[ "${GITHUB_ACTIONS:-}" != true && "${CERTPUSH_E2E_DISPOSABLE:-}" != yes ]]; then
  echo "hard-setup.sh: needs CERTPUSH_E2E_DISPOSABLE=yes, for a machine that can be thrown away"
  exit 1
fi
# What it sets up is this run's own, so hard.sh may change it.
export CERTPUSH_E2E_HARD=1 CERTPUSH_E2E_DISPOSABLE=yes CERTPUSH_E2E_REPLACE_CERTIFICATES=yes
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
# The job's own settings, without the ones for its ACME test server and
# without expressions, which only a workflow can fill in.
settings() {
  yq -o=json "$1" ".github/workflows/$file" |
    jq -r 'to_entries[] | select(.key | test("^(PEBBLE_|CERTPUSH_E2E_REQUIRE)") | not)
      | select(.value | tostring | contains("${{") | not) | "\(.key)=\(.value)"'
}
while IFS= read -r line; do export "${line?}"; done < <(settings ".jobs.\"$job\".env // {}")
if [ "$vendor" = redfish ]; then
  while IFS= read -r line; do export "${line?}"; done < <(
    settings ".jobs.\"$job\".steps[] | select(.env.CERTPUSH_E2E_DEVICE) | .env")
fi
if [ "$vendor" = pfsense ]; then
  sudo apt-get update -qq && sudo apt-get install -y -qq qemu-system-x86 qemu-utils tesseract-ocr imagemagick >/dev/null
  sudo chmod 666 /dev/kvm
fi
GITHUB_ENV=$(mktemp "${RUNNER_TEMP:-/tmp}/hard-env.XXXXXXXX")
export GITHUB_ENV
".github/e2e/$script.sh"
while IFS= read -r line; do export "${line?}"; done <"$GITHUB_ENV"
exec bash .github/e2e/hard.sh "$vendor"
