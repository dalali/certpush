#!/bin/sh
# Runs Apache APISIX (the official apache/apisix image) with etcd on the
# GitHub runner for the end-to-end test, set up the way an operator does it:
# an admin key, the Admin API over HTTPS on 9180 with its own self-signed
# certificate, and the gateway's TLS listener on 9443 serving a self-signed
# certificate for apisix.certpush.test from SSL resource "certpush".
set -eu
apisix=apache/apisix:${APISIX_VERSION:-3.21.0-debian}
etcd=quay.io/coreos/etcd:${ETCD_VERSION:-v3.5.17}
work=$RUNNER_TEMP/apisix
mkdir -p "$work"
key=$(openssl rand -hex 16)
echo "::add-mask::$key"

docker pull -q "$etcd"
docker run -d --name etcd --network host "$etcd" etcd \
  --listen-client-urls http://127.0.0.1:2379 --advertise-client-urls http://127.0.0.1:2379 \
  --listen-peer-urls http://127.0.0.1:2380 --data-dir /tmp/etcd >/dev/null

# The Admin API's own certificate (self-signed, as on most installs).
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
  -subj /CN=apisix-admin -keyout "$work/admin.key" -out "$work/admin.crt" 2>/dev/null
chmod 644 "$work/admin.key" "$work/admin.crt"
cat >"$work/config.yaml" <<YAML
apisix:
  ssl:
    enable: true
    listen:
      - port: 9443
deployment:
  role: traditional
  role_traditional:
    config_provider: etcd
  etcd:
    host:
      - "http://127.0.0.1:2379"
  admin:
    admin_key_required: true
    admin_key:
      - name: admin
        key: $key
        role: admin
    allow_admin:
      - 0.0.0.0/0
    admin_listen:
      ip: 127.0.0.1
      port: 9180
    https_admin: true
    admin_api_mtls:
      admin_ssl_cert: /usr/local/apisix/conf/certpush-admin.crt
      admin_ssl_cert_key: /usr/local/apisix/conf/certpush-admin.key
YAML
docker pull -q "$apisix"
docker run -d --name apisix --network host \
  -v "$work/config.yaml:/usr/local/apisix/conf/config.yaml:ro" \
  -v "$work/admin.crt:/usr/local/apisix/conf/certpush-admin.crt:ro" \
  -v "$work/admin.key:/usr/local/apisix/conf/certpush-admin.key:ro" \
  "$apisix" >/dev/null
ok=""
for i in $(seq 1 60); do
  if curl -ksf -o /dev/null -H "X-API-KEY: $key" https://127.0.0.1:9180/apisix/admin/ssls; then ok=1; break; fi
  sleep 2
done
if [ -z "$ok" ]; then
  echo "--- APISIX Admin API did not answer"; docker logs --tail 80 apisix; exit 1
fi
docker exec apisix apisix version 2>/dev/null || docker image inspect "$apisix" --format '{{.Id}}'

# The certificate it starts from: self-signed, as made by hand.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
  -subj /CN=apisix.certpush.test -addext subjectAltName=DNS:apisix.certpush.test \
  -keyout "$work/site.key" -out "$work/site.crt" 2>/dev/null
body=$(python3 -c '
import json, sys
print(json.dumps({"cert": open(sys.argv[1]).read(), "key": open(sys.argv[2]).read(), "snis": ["apisix.certpush.test"]}))' "$work/site.crt" "$work/site.key")
curl -ksfS -X PUT -H "X-API-KEY: $key" -H 'Content-Type: application/json' \
  https://127.0.0.1:9180/apisix/admin/ssls/certpush -d "$body" >/dev/null
for i in $(seq 1 30); do
  if echo | openssl s_client -connect 127.0.0.1:9443 -servername apisix.certpush.test 2>/dev/null | openssl x509 -noout -subject -issuer -enddate; then
    break
  fi
  sleep 1
done
{
  echo "CERTPUSH_E2E_DEVICE=apisix"
  echo "CERTPUSH_E2E_DOMAIN=apisix.certpush.test"
  echo "CERTPUSH_APISIX_URL=https://127.0.0.1:9180"
  echo "CERTPUSH_APISIX_API_KEY=$key"
  echo "CERTPUSH_APISIX_SSL_ID=certpush"
  echo "CERTPUSH_APISIX_VERIFY_ADDR=127.0.0.1:9443"
  echo "CERTPUSH_APISIX_INSECURE=true"
  echo "CERTPUSH_E2E_ADDR=127.0.0.1:9443"
} >>"$GITHUB_ENV"
