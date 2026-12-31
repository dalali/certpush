#!/usr/bin/env bash
# Runs the harder cases (devtest.Hard) on the software a set-up script of this
# folder has started: hard.sh <provider>. The provider's settings come from
# the environment, as for the daily test. What differs between vendors is in
# the list below: how to restart the software, how to count what certpush has
# left behind, and which unusual certificates the software doesn't take.
# Nothing the software prints is shown.
set -euo pipefail
device=${1:?provider name}
restart= count= refuses=
# Files of certpush next to the certificate, and its lock.
leftovers() { echo "sudo find $1 /tmp -maxdepth 1 -name '*.certpush-*' 2>/dev/null | wc -l"; }
case "$device" in
adguardhome)
  restart='docker restart adguardhome' ;;
apisix)
  restart='docker restart apisix'
  count='curl -ksf -H "X-API-KEY: $CERTPUSH_APISIX_API_KEY" "$CERTPUSH_APISIX_URL/apisix/admin/ssls" | jq .total' ;;
caddy)
  # A restart brings back the configuration file, without what came through
  # the admin API: the provider's documentation says so. Its admin API answers
  # only to the names it knows, so the relay for broken connections gets one:
  # https://caddyserver.com/docs/json/admin/origins/
  export CERTPUSH_E2E_RELAY_PORT=12019
  curl -sf -X POST -H 'Content-Type: application/json' "$CERTPUSH_CADDY_URL/config/admin/origins" \
    -d '["localhost:2019", "localhost:12019"]'
  count='curl -sf "$CERTPUSH_CADDY_URL/config/apps/tls/certificates/load_pem" | jq length' ;;
kong)
  restart='docker restart kong'
  count='curl -ksf "$CERTPUSH_KONG_URL/certificates?size=1000" | jq ".data | length"' ;;
npm)
  restart='docker restart npm'
  count="docker exec npm sh -c 'ls /data/custom_ssl | wc -l'" ;;
portainer)
  restart='docker restart portainer' ;;
gitlab)
  # Its SSH server is started by hand in the container, so a restart of the
  # whole container would lose it.
  restart='docker exec gitlab gitlab-ctl restart nginx'
  count="docker exec gitlab sh -c \"find /etc/gitlab/ssl /tmp -maxdepth 1 -name '*.certpush-*' | wc -l\"" ;;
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
  restart='sudo systemctl restart cockpit'
  count='sudo sh -c "ls /etc/cockpit/ws-certs.d | wc -l"' ;;
webmin)
  restart='sudo systemctl restart webmin'
  count=$(leftovers /etc/webmin) ;;
pihole)
  restart='sudo systemctl restart pihole-FTL'
  count=$(leftovers /etc/pihole) ;;
openwrt)
  remote="ssh -p 2222 -i $CERTPUSH_SSH_KEY_FILE -o UserKnownHostsFile=$CERTPUSH_SSH_KNOWN_HOSTS -o BatchMode=yes root@127.0.0.1"
  restart="$remote reboot; sleep 20"
  count="$remote 'ls /etc /tmp | grep -c certpush- || true'" ;;
mikrotik)
  remote="ssh -p 2222 -i $CERTPUSH_MIKROTIK_KEY_FILE -o UserKnownHostsFile=$CERTPUSH_MIKROTIK_KNOWN_HOSTS -o BatchMode=yes admin@127.0.0.1"
  restart="$remote '/system reboot'; sleep 20"
  # Certificates on the router: ours, its intermediates and the two it had.
  count="$remote ':put [:len [/certificate find]]' | tr -d '\r '" ;;
opnsense)
  api="curl -ksf -u $CERTPUSH_OPNSENSE_API_KEY:$CERTPUSH_OPNSENSE_API_SECRET $CERTPUSH_OPNSENSE_URL/api"
  restart="$api/core/system/reboot -X POST -d ''; sleep 30"
  count="$api/trust/cert/search | jq .total" ;;
pfsense)
  api="curl -ksf -H 'X-API-Key: $CERTPUSH_PFSENSE_API_KEY'"
  restart="$api -X POST -H 'Content-Type: application/json' -d '{}' $CERTPUSH_PFSENSE_URL/api/v2/diagnostics/reboot; sleep 30"
  count="$api '$CERTPUSH_PFSENSE_URL/api/v2/system/certificates?limit=0' | jq '.data | length'" ;;
truenas)
  api="curl -ksf -H 'Authorization: Bearer $CERTPUSH_TRUENAS_API_KEY' $CERTPUSH_TRUENAS_URL/api/v2.0"
  count="$api/certificate | jq length" ;;
proxmox | proxmoxbackup | pdm | pmg | omv)
  # The Debian guests of the set-up scripts let their own key in.
  case "$device" in proxmox) dir=pve ;; proxmoxbackup) dir=pbs ;; *) dir=$device ;; esac
  remote="ssh -i $RUNNER_TEMP/$dir/id_ed25519 -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o BatchMode=yes debian@127.0.0.1"
  restart="$remote sudo systemctl reboot; sleep 20" ;;
mosquitto)
  # Its reload loads an RSA certificate next to the ECDSA one it has, and
  # clients that take both go on getting the ECDSA one.
  export CERTPUSH_E2E_STICKY_KEYS=1 ;;&
gitea | forgejo | grafana | homeassistant | keycloak | rabbitmq | mosquitto | traefik)
  # These set-up scripts name their container and folder.
  restart="docker restart $CERTPUSH_E2E_CONTAINER"
  count=$(leftovers "$CERTPUSH_E2E_FILES") ;;
esac
export CERTPUSH_E2E_DEVICE=$device CERTPUSH_E2E_REPLACE_CERTIFICATES=yes
export CERTPUSH_E2E_RESTART_CMD=${CERTPUSH_E2E_RESTART_CMD-$restart}
export CERTPUSH_E2E_COUNT_CMD=${CERTPUSH_E2E_COUNT_CMD-$count}
export CERTPUSH_E2E_REFUSES=${CERTPUSH_E2E_REFUSES-$refuses}
# The provider's own code that the run reaches: file names and numbers of ours.
cover=${RUNNER_TEMP:-/tmp}/hard-$device.cover
rc=0
go test -tags e2e -count=1 -timeout "${CERTPUSH_E2E_TIMEOUT:-60m}" -run '^TestHardDevice$' -v \
  -coverpkg=./devices/... -coverprofile="$cover" ./devices || rc=$?
exit "$rc"
