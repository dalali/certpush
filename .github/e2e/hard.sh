#!/usr/bin/env bash
# Runs the harder cases (devtest.Hard) on the software a set-up script of this
# folder has started: hard.sh <provider>. The provider's settings come from
# the environment, as for the daily test. What differs between vendors is in
# the list below: how to restart the software, how to count what certpush has
# left behind, and which unusual certificates the software doesn't take.
# Nothing the software prints is shown.
#
# It changes the software's certificates, settings and state, so it only runs
# on a set-up made for it: hard-setup.sh says so after it has made one.
set -euo pipefail
device=${1:?provider name}
if [[ "${CERTPUSH_E2E_REPLACE_CERTIFICATES:-}" != yes || "${CERTPUSH_E2E_DISPOSABLE:-}" != yes ]]; then
  echo "hard.sh: needs CERTPUSH_E2E_REPLACE_CERTIFICATES=yes and CERTPUSH_E2E_DISPOSABLE=yes, for a set-up that can be thrown away"
  exit 1
fi
restart= reboot= count= refuses= stops= kept=
# Files of certpush next to the certificate, and its lock.
leftovers() { echo "sudo find $1 /tmp -maxdepth 1 -name '*.certpush-*' | wc -l"; }
# systemd leaves a unit stopped that starts more than a few times in a short
# time, and the cases restart it more often than any user would. A unit can
# have a limit of its own.
no_start_limit() {
  sudo mkdir -p /etc/systemd/system.conf.d "/etc/systemd/system/$1.service.d"
  printf '[Manager]\nDefaultStartLimitIntervalSec=0\n' | sudo tee /etc/systemd/system.conf.d/certpush-e2e.conf >/dev/null
  printf '[Unit]\nStartLimitIntervalSec=0\n' | sudo tee "/etc/systemd/system/$1.service.d/certpush-e2e.conf" >/dev/null
  sudo systemctl daemon-reexec
}
case "$device" in
adguardhome)
  restart='docker restart adguardhome' ;;
apisix)
  restart='docker restart apisix'
  count='curl -ksf -H "X-API-KEY: $CERTPUSH_APISIX_API_KEY" "$CERTPUSH_APISIX_URL/apisix/admin/ssls" | jq -e .total' ;;
caddy)
  # A restart brings back the configuration file, without what came through
  # the admin API: the provider's documentation says so. Its admin API answers
  # only to the names it knows, so the relay for broken connections gets one:
  # https://caddyserver.com/docs/json/admin/origins/
  export CERTPUSH_E2E_RELAY_PORT=12019
  curl -sf -X POST -H 'Content-Type: application/json' "$CERTPUSH_CADDY_URL/config/admin/origins" \
    -d '["localhost:2019", "localhost:12019"]' >/dev/null
  count='curl -sf "$CERTPUSH_CADDY_URL/config/apps/tls/certificates/load_pem" | jq -e "arrays | length"' ;;
kong)
  restart='docker restart kong'
  # The provider ties a certificate to its set of names and refuses to change
  # the set, and Kong finds a certificate by DNS names only.
  refuses=$'wildcard and name\n100 names\n201-character name\ninternational name and capitals\nname and IP addresses\nno key identifier, other common name'
  count='curl -ksf "$CERTPUSH_KONG_URL/certificates?size=1000" | jq -e ".data | arrays | length"' ;;
npm)
  restart='docker restart npm'
  count='docker exec npm ls /data/custom_ssl | wc -l' ;;
portainer)
  restart='docker restart portainer' ;;
gitlab)
  # Its SSH server is started by hand in the container, so a restart of the
  # whole container would lose it.
  restart='docker exec gitlab gitlab-ctl restart nginx'
  count="docker exec gitlab find /etc/gitlab/ssl /tmp -maxdepth 1 -name '*.certpush-*' | wc -l" ;;
mailcow)
  restart='sudo docker restart $(sudo docker ps -qf name=nginx-mailcow -f name=postfix-mailcow -f name=dovecot-mailcow)'
  count=$(leftovers /opt/mailcow-dockerized/data/assets/ssl) ;;
ssh)
  restart='sudo systemctl restart nginx'
  count=$(leftovers "$(dirname "$CERTPUSH_SSH_CERT_PATH")") ;;
haproxy)
  restart='sudo systemctl restart haproxy'
  count=$(leftovers /etc/haproxy/certs) ;;
cockpit)
  no_start_limit cockpit
  restart='sudo systemctl restart cockpit'
  count='sudo ls /etc/cockpit/ws-certs.d | wc -l' ;;
webmin)
  no_start_limit webmin
  restart='sudo systemctl restart webmin'
  count=$(leftovers /etc/webmin) ;;
pihole)
  no_start_limit pihole-FTL
  restart='sudo systemctl restart pihole-FTL'
  count=$(leftovers /etc/pihole) ;;
openwrt)
  remote="ssh -p 2222 -i $CERTPUSH_SSH_KEY_FILE -o UserKnownHostsFile=$CERTPUSH_SSH_KNOWN_HOSTS -o BatchMode=yes root@127.0.0.1"
  reboot="$remote reboot"
  count="$remote 'ls /etc /tmp' | { grep -c certpush- || true; }" ;;
mikrotik)
  remote="ssh -p 2222 -i $CERTPUSH_MIKROTIK_KEY_FILE -o UserKnownHostsFile=$CERTPUSH_MIKROTIK_KNOWN_HOSTS -o BatchMode=yes admin@127.0.0.1"
  reboot="$remote '/system reboot'"
  # RouterOS mixes up two certificates with the same common name when the new
  # one has no key identifier, so certpush stops while the old one is there. It
  # never removes old ones by itself: the certificates have to stay, and only
  # its temporary files are counted. Issue 784.
  stops=$'no key identifier\nanother without a key identifier\nempty subject, no key identifier\nanother with neither'
  export CERTPUSH_E2E_STOP_REASON='subject key identifier'
  kept="$remote ':foreach i in=[/certificate find] do={:put [/certificate get \$i fingerprint]}' | tr -d '\r' | grep -xE '[0-9a-f]{64}'"
  count="$remote ':put [:len [/file find where name~\"certpush-\"]]' | tr -d '\r '" ;;
opnsense)
  api="curl -ksf -u $CERTPUSH_OPNSENSE_API_KEY:$CERTPUSH_OPNSENSE_API_SECRET $CERTPUSH_OPNSENSE_URL/api"
  reboot="$api/core/system/reboot -X POST -d ''"
  count="$api/trust/cert/search | jq -e .total" ;;
pfsense)
  api="curl -ksf -H 'X-API-Key: $CERTPUSH_PFSENSE_API_KEY'"
  reboot="$api -X POST -H 'Content-Type: application/json' -d '{}' $CERTPUSH_PFSENSE_URL/api/v2/diagnostics/reboot"
  count="$api '$CERTPUSH_PFSENSE_URL/api/v2/system/certificates?limit=0' | jq -e '.data | arrays | length'" ;;
truenas)
  export CERTPUSH_TRUENAS_CLEANUP=true # so that nothing piles up
  export CERTPUSH_E2E_BUDGET=65m CERTPUSH_E2E_TIMEOUT=70m # its installs are slow
  api="curl -ksf -H 'Authorization: Bearer $CERTPUSH_TRUENAS_API_KEY' $CERTPUSH_TRUENAS_URL/api/v2.0"
  count="$api/certificate | jq -e 'arrays | length'" ;;
proxmox | proxmoxbackup | pdm | pmg | omv)
  # The Debian guests of the set-up scripts let their own key in.
  case "$device" in proxmox) dir=pve ;; proxmoxbackup) dir=pbs ;; *) dir=$device ;; esac
  remote="ssh -i $RUNNER_TEMP/$dir/id_ed25519 -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o BatchMode=yes debian@127.0.0.1"
  # An install soon after a start fails and leaves its own changes waiting,
  # and later ones refuse to go on: issue 771.
  [ "$device" != omv ] || export CERTPUSH_OMV_APPLY_PENDING=true CERTPUSH_E2E_REST=150s
  # Each install and restart takes minutes there, so it gets fewer breaks and renewals.
  [ "$device" != omv ] || export CERTPUSH_E2E_BUDGET=65m CERTPUSH_E2E_TIMEOUT=70m CERTPUSH_E2E_CUTS=6 CERTPUSH_E2E_CANCELS=3 CERTPUSH_E2E_RENEWALS=5
  [ "$device" != pdm ] || export CERTPUSH_E2E_TRUST=CERTPUSH_PDM_CA_FILE
  reboot="$remote sudo systemctl reboot" ;;
vyos)
  # The preset takes at most one intermediate: README.md.
  refuses=$'two intermediates\nthree intermediates' ;;
mosquitto)
  # Its reload loads an RSA certificate next to the ECDSA one it has, and
  # clients that take both go on getting the ECDSA one.
  export CERTPUSH_E2E_STICKY_KEYS=1 ;;&
gitea | forgejo | grafana | homeassistant | keycloak | rabbitmq | mosquitto | traefik)
  # These set-up scripts name their container and folder.
  restart="docker restart $CERTPUSH_E2E_CONTAINER"
  count=$(leftovers "$CERTPUSH_E2E_FILES") ;;
esac
export CERTPUSH_E2E_DEVICE=$device
export CERTPUSH_E2E_RESTART_CMD=${CERTPUSH_E2E_RESTART_CMD-$restart}
export CERTPUSH_E2E_REBOOT_CMD=${CERTPUSH_E2E_REBOOT_CMD-$reboot}
export CERTPUSH_E2E_COUNT_CMD=${CERTPUSH_E2E_COUNT_CMD-$count}
export CERTPUSH_E2E_REFUSES=${CERTPUSH_E2E_REFUSES-$refuses}
export CERTPUSH_E2E_STOPS=${CERTPUSH_E2E_STOPS-$stops}
export CERTPUSH_E2E_KEPT_CMD=${CERTPUSH_E2E_KEPT_CMD-$kept}
# The provider's own code that the run reaches: file names and numbers of ours.
cover=${RUNNER_TEMP:-/tmp}/hard-$device.cover
log=$(mktemp "${RUNNER_TEMP:-/tmp}/hard-log.XXXXXXXX")
trap 'rm -f -- "$log"' EXIT
rc=0
go test -tags e2e -count=1 -timeout "${CERTPUSH_E2E_TIMEOUT:-60m}" -run '^TestHardDevice$' -v \
  -coverpkg=./devices/... -coverprofile="$cover" ./devices >"$log" 2>&1 || rc=$?
# Only the script's own lines are shown: a case, what it said, how it ended,
# and the table of results. Anything else, such as a panic, stays back.
grep -E '^(=== (RUN|NAME) +TestHardDevice|ok |FAIL|coverage: )|^ *--- (PASS|FAIL|SKIP): TestHardDevice| (hard|real|hard_e2e_test)\.go:[0-9]+: |: results$|^[a-z]+: [0-9]+ cases: |^  [A-Za-z0-9].*  +(PASSED|FAILED|NOT RUN|NOT POSSIBLE)' "$log" || true
if ! grep -qE '^[a-z]+: [0-9]+ cases: ' "$log"; then
  echo "$device: the script ended without its table of results"
  [ "$rc" != 0 ] || rc=1
fi
exit "$rc"
