#!/bin/bash
# Runs HAProxy 3.2 with its Data Plane API 3.2 (HAProxy Technologies' S6
# image, pinned by digest) on the GitHub runner: the API on HTTPS 6443 with a
# certificate from a throwaway local CA, Basic auth, and a TLS frontend on
# 8443 that serves certpush.pem from the API's certificate storage, starting
# with a self-signed certificate. Then points the end-to-end test at it.
#
# "diag" as the first argument prints the container's logs instead.
set -euo pipefail
work=${DATAPLANE_WORK:-$RUNNER_TEMP/dataplane}
name=certpush-dataplane
image=haproxytech/haproxy-debian@sha256:d826edffabdc2ae15a6f3c88a514a4c5e179c3665f200b67fa02bdb12a598499
stamp() { echo "== $(date -u +%H:%M:%S) $*"; }

if [ "${1:-}" = diag ]; then
  timeout 20 docker logs --tail 120 "$name" 2>&1 || true
  timeout 20 docker exec "$name" ls -la /usr/local/etc/haproxy/ssl 2>&1 || true
  exit 0
fi

# On any setup failure, show where it stopped and what the container said.
trap 'rc=$?; [ $rc = 0 ] || { echo "setup failed at line $LINENO (exit $rc)"; timeout 20 docker logs --tail 80 "$name" 2>&1 || true; }' EXIT
mkdir -p "$work/ssl" "$work/api"
cd "$work"
domain=dataplane.certpush.test
pw=$(openssl rand -hex 16)
echo "::add-mask::$pw"

stamp "certificates: the API's from a local CA, the site's self-signed"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=certpush-e2e-ca \
  -keyout ca.key -out ca.pem 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=127.0.0.1 \
  -keyout api/api.key -out api.csr 2>/dev/null
printf 'subjectAltName=IP:127.0.0.1\n' >api.ext
openssl x509 -req -in api.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile api.ext -out api/api.pem 2>/dev/null
rm -f ca.key
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=$domain" \
  -addext "subjectAltName=DNS:$domain" -keyout site.key -out site.pem 2>/dev/null
cat site.pem site.key >ssl/certpush.pem
rm -f site.key
chmod 0777 ssl
chmod 0644 ssl/certpush.pem api/api.pem api/api.key

cat >haproxy.cfg <<'CFG'
global
  daemon
  master-worker
  pidfile /var/run/haproxy.pid
  stats socket /var/run/haproxy-runtime-api.sock level admin expose-fd listeners
  default-path config

defaults
  mode http
  timeout connect 5s
  timeout client 30s
  timeout server 30s

frontend site
  bind *:8443 ssl crt /usr/local/etc/haproxy/ssl/certpush.pem
  http-request return status 200 content-type text/plain string ok
CFG
# The image's own dataplaneapi.yml, with HTTPS only and a random password.
cat >dataplaneapi.yml <<YML
dataplaneapi:
  host: 0.0.0.0
  port: 5555
  scheme:
    - https
  tls:
    tls_host: 0.0.0.0
    tls_port: 6443
    tls_certificate: /etc/dpapi/api.pem
    tls_key: /etc/dpapi/api.key
  resources:
    maps_dir: /usr/local/etc/haproxy/maps
    ssl_certs_dir: /usr/local/etc/haproxy/ssl
    general_storage_dir: /usr/local/etc/haproxy/general
    spoe_dir: /usr/local/etc/haproxy/spoe
    dataplane_storage_dir: /usr/local/var/lib/dataplaneapi/storage
  transaction:
    transaction_dir: /usr/local/var/lib/dataplaneapi/transactions
    backups_number: 10
    backups_dir: /usr/local/var/lib/dataplaneapi/backups
  user:
    - name: certpush
      insecure: true
      password: $pw
haproxy:
  master_runtime: /var/run/haproxy-master.sock
  master_worker_mode: true
  config_file: /usr/local/etc/haproxy/haproxy.cfg
  haproxy_bin: /usr/local/sbin/haproxy
  reload:
    reload_delay: 5
    reload_strategy: custom
    reload_cmd: /usr/local/bin/gopherd signal haproxy USR2
    restart_cmd: /usr/local/bin/gopherd restart haproxy
    stop_cmd: /usr/local/bin/gopherd stop haproxy
    status_cmd: /usr/local/bin/gopherd status haproxy
log_targets:
  - log_to: stdout
    log_level: info
    log_types:
      - app
YML
chmod 0644 haproxy.cfg dataplaneapi.yml

stamp "starting HAProxy with the Data Plane API"
docker run -d --name "$name" -p 127.0.0.1:6443:6443 -p 127.0.0.1:8443:8443 \
  -v "$work/haproxy.cfg:/usr/local/etc/haproxy/haproxy.cfg" \
  -v "$work/dataplaneapi.yml:/usr/local/etc/haproxy/dataplaneapi.yml" \
  -v "$work/ssl:/usr/local/etc/haproxy/ssl" -v "$work/api:/etc/dpapi:ro" "$image" >/dev/null
for i in $(seq 60); do
  curl -sf --cacert ca.pem -u "certpush:$pw" -o /dev/null https://127.0.0.1:6443/v3/info && break
  sleep 2
done
if ! curl -sf --cacert ca.pem -u "certpush:$pw" -o /dev/null https://127.0.0.1:6443/v3/info; then
  echo "The API doesn't answer; what runs in the container:"
  timeout 20 docker exec "$name" sh -c 'ps -ef 2>/dev/null || ls /proc | head; ls -la /etc/gopherd* /usr/local/etc/gopherd* 2>/dev/null; cat /etc/gopherd*/*.y*ml 2>/dev/null | head -60' || true
  echo "dataplaneapi in the foreground for 15 seconds:"
  timeout 25 docker exec "$name" timeout 15 dataplaneapi -f /usr/local/etc/haproxy/dataplaneapi.yml 2>&1 | grep -v -i password | tail -30 || true
fi
curl -sSf --cacert ca.pem -u "certpush:$pw" https://127.0.0.1:6443/v3/info | jq -c '{api: .api.version, system: .system.version}' ||
  { docker logs --tail 60 "$name"; exit 1; }
echo | openssl s_client -connect 127.0.0.1:8443 -servername "$domain" 2>/dev/null | openssl x509 -noout -subject -issuer

{
  echo "CERTPUSH_E2E_DEVICE=dataplane"
  echo "CERTPUSH_E2E_DOMAIN=$domain"
  echo "CERTPUSH_E2E_VERIFY_TIMEOUT=1m"
  echo "CERTPUSH_DATAPLANE_URL=https://127.0.0.1:6443"
  echo "CERTPUSH_DATAPLANE_USERNAME=certpush"
  echo "CERTPUSH_DATAPLANE_PASSWORD=$pw"
  echo "CERTPUSH_DATAPLANE_CA_FILE=$work/ca.pem"
  echo "CERTPUSH_DATAPLANE_CERT_NAME=certpush.pem"
  echo "CERTPUSH_DATAPLANE_VERIFY_ADDR=127.0.0.1:8443"
  echo "CERTPUSH_E2E_ADDR=127.0.0.1:8443"
  echo "DATAPLANE_WORK=$work"
} >>"$GITHUB_ENV"
stamp "ready"
