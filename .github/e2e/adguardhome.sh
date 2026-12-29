#!/bin/sh
# Runs the official AdGuard Home container (adguard/adguardhome) on the
# GitHub runner for the end-to-end test, set up the way a user does it in
# the first-run wizard and Settings > Encryption: an admin login, the web
# interface on 3000, DNS on 5354 (the runner's resolver holds 53), and HTTPS
# on 8443 with a self-signed certificate.
set -eu
. "$(dirname "$0")/tested-version.sh"
image=adguard/adguardhome:${ADGUARD_VERSION:-latest}
docker pull -q "$image"
docker run -d --name adguardhome --network host "$image"
pw=$(openssl rand -hex 16)
echo "::add-mask::$pw"
for i in $(seq 1 60); do
  curl -fsS -o /dev/null http://127.0.0.1:3000/ && break
  sleep 1
done
curl -fsS -X POST http://127.0.0.1:3000/control/install/configure -H 'Content-Type: application/json' \
  -d "{\"web\":{\"ip\":\"0.0.0.0\",\"port\":3000},\"dns\":{\"ip\":\"0.0.0.0\",\"port\":5354},\"username\":\"admin\",\"password\":\"$pw\"}" >/dev/null
for i in $(seq 1 60); do
  curl -fsS -o /dev/null -u "admin:$pw" http://127.0.0.1:3000/control/status && break
  sleep 1
done
status=$(curl -fsS --max-time 5 -u "admin:$pw" http://127.0.0.1:3000/control/status 2>/dev/null) || status=
detected=$(printf '%s\n' "$status" | tested_adguard_version 2>/dev/null) || detected=
report_tested_version "$detected"

# The certificate it starts from: self-signed, as made by hand.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 365 \
  -subj /CN=adguard.certpush.test -addext subjectAltName=DNS:adguard.certpush.test \
  -keyout /tmp/agh.key -out /tmp/agh.crt 2>/dev/null
body=$(python3 -c '
import base64, json
c = base64.b64encode(open("/tmp/agh.crt", "rb").read()).decode()
k = base64.b64encode(open("/tmp/agh.key", "rb").read()).decode()
print(json.dumps({"enabled": True, "server_name": "adguard.certpush.test", "force_https": False,
  "port_https": 8443, "port_dns_over_tls": 0, "port_dns_over_quic": 0,
  "certificate_chain": c, "private_key": k, "certificate_path": "", "private_key_path": ""}))')
curl -fsS -u "admin:$pw" -X POST http://127.0.0.1:3000/control/tls/configure -H 'Content-Type: application/json' -d "$body" >/dev/null
for i in $(seq 1 30); do
  if echo | openssl s_client -connect 127.0.0.1:8443 2>/dev/null | openssl x509 -noout 2>/dev/null; then
    break
  fi
  sleep 1
done
{
  echo "CERTPUSH_E2E_DEVICE=adguardhome"
  echo "CERTPUSH_E2E_DOMAIN=adguard.certpush.test"
  echo "CERTPUSH_ADGUARD_URL=http://127.0.0.1:3000"
  echo "CERTPUSH_ADGUARD_USERNAME=admin"
  echo "CERTPUSH_ADGUARD_PASSWORD=$pw"
  echo "CERTPUSH_ADGUARD_HTTPS_ADDR=127.0.0.1:8443"
  echo "CERTPUSH_E2E_ADDR=127.0.0.1:8443"
} >>"$GITHUB_ENV"
