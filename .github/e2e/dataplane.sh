#!/bin/bash
# Runs HAProxy 3.2 with its Data Plane API 3.2 on the GitHub runner, as
# HAProxy's "install on HAProxy" page describes: the API on HTTPS 6443 with a
# certificate from a throwaway local CA, Basic auth, and a TLS frontend on
# 8443 that serves certpush.pem from the API's certificate storage, starting
# with a self-signed certificate. Then points the end-to-end test at it.
#
# "diag" as the first argument prints our own status checks instead. The job
# never prints the API's or HAProxy's own logs or answers.
set -euo pipefail
work=${DATAPLANE_WORK:-$RUNNER_TEMP/dataplane}
dpver=${DATAPLANE_VERSION:-3.2.24}
stamp() { echo "== $(date -u +%H:%M:%S) $*"; }

status() {
  if pgrep -x haproxy >/dev/null; then echo "haproxy: running"; else echo "haproxy: not running"; fi
  if pgrep -x dataplaneapi >/dev/null; then echo "data plane api: running"; else echo "data plane api: not running"; fi
  code=$(curl -s -o /dev/null -w '%{http_code}' -k https://127.0.0.1:6443/v3/info || true)
  echo "data plane api https answer: ${code:-none}"
  echo "files in /etc/haproxy/ssl: $(sudo ls /etc/haproxy/ssl 2>/dev/null | wc -l)"
}
if [ "${1:-}" = diag ]; then
  status
  exit 0
fi

# On any setup failure, say where it stopped, with our own checks only.
trap 'rc=$?; [ $rc = 0 ] || { echo "setup failed at line $LINENO (exit $rc)"; status; }' EXIT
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
  bind *:8443 ssl crt /etc/haproxy/ssl/certpush.pem
  http-request return status 200 content-type text/plain string ok
CFG
# Our own minimal dataplaneapi.yml, written from HAProxy's public
# configuration file reference
# (https://www.haproxy.com/documentation/haproxy-data-plane-api/reference/configuration-file/):
# HTTPS only on 6443, one user with a random password, certificate storage in
# /etc/haproxy/ssl, and a custom reload command.
cat >dataplaneapi.yml <<YML
dataplaneapi:
  host: 127.0.0.1
  port: 5555
  scheme:
    - https
  tls:
    tls_host: 127.0.0.1
    tls_port: 6443
    tls_certificate: /etc/dpapi/api.pem
    tls_key: /etc/dpapi/api.key
  resources:
    ssl_certs_dir: /etc/haproxy/ssl
    dataplane_storage_dir: /var/lib/dataplaneapi/storage
  transaction:
    transaction_dir: /var/lib/dataplaneapi/transactions
  user:
    - name: certpush
      insecure: true
      password: $pw
haproxy:
  master_runtime: /var/run/haproxy-master.sock
  master_worker_mode: true
  config_file: /etc/haproxy/haproxy.cfg
  haproxy_bin: /usr/sbin/haproxy
  reload:
    reload_delay: 5
    reload_strategy: custom
    reload_cmd: /usr/local/bin/haproxy-reload
    restart_cmd: /usr/local/bin/haproxy-reload
YML
chmod 0644 haproxy.cfg dataplaneapi.yml

stamp "installing HAProxy 3.2 and the Data Plane API $dpver on the runner"
# HAProxy 3.2 from the haproxy-3.2 PPA that HAProxy's Debian/Ubuntu page
# points to; the Data Plane API from HAProxy Technologies' GitHub release,
# checked against that release's checksums file.
sudo add-apt-repository -y ppa:vbernat/haproxy-3.2 >/dev/null 2>&1
sudo apt-get install -y -qq haproxy=3.2.\* >/dev/null
echo "haproxy 3.2 installed"
sudo systemctl stop haproxy
rel=https://github.com/haproxytech/dataplaneapi/releases/download/v$dpver
tgz=dataplaneapi_${dpver}_linux_x86_64.tar.gz
curl -fsSL "$rel/$tgz" -o "$tgz"
curl -fsSL "$rel/checksums.txt" -o dp-checksums.txt
grep " $tgz\$" dp-checksums.txt | sha256sum -c -
tar xzf "$tgz" dataplaneapi
sudo install -m 0755 dataplaneapi /usr/local/bin/dataplaneapi
printf '#!/bin/sh\nexec kill -USR2 "$(cat /var/run/haproxy.pid)"\n' | sudo tee /usr/local/bin/haproxy-reload >/dev/null
sudo chmod 0755 /usr/local/bin/haproxy-reload
sudo mkdir -p /etc/haproxy/ssl /etc/dpapi /var/lib/dataplaneapi/storage /var/lib/dataplaneapi/transactions /var/lib/dataplaneapi/backups
sudo cp ssl/certpush.pem /etc/haproxy/ssl/certpush.pem
sudo cp api/api.pem api/api.key /etc/dpapi/
sudo cp haproxy.cfg /etc/haproxy/haproxy.cfg
sudo cp dataplaneapi.yml /etc/haproxy/dataplaneapi.yml
sudo haproxy -c -q -f /etc/haproxy/haproxy.cfg >"$work/haproxy-check.log" 2>&1 ||
  { echo "haproxy rejected our configuration (its output stays on the runner)"; exit 1; }
echo "haproxy accepts our configuration"
sudo haproxy -W -D -S /var/run/haproxy-master.sock -f /etc/haproxy/haproxy.cfg -p /var/run/haproxy.pid >"$work/haproxy-start.log" 2>&1 ||
  { echo "haproxy didn't start (its output stays on the runner)"; exit 1; }
echo "haproxy started"
sudo sh -c 'nohup /usr/local/bin/dataplaneapi -f /etc/haproxy/dataplaneapi.yml >/var/log/dataplaneapi.log 2>&1 &'
for i in $(seq 60); do
  curl -sf --cacert ca.pem -u "certpush:$pw" -o /dev/null https://127.0.0.1:6443/v3/info && break
  sleep 2
done
curl -sf --cacert ca.pem -u "certpush:$pw" -o /dev/null https://127.0.0.1:6443/v3/info ||
  { echo "the data plane api didn't answer over HTTPS with the CA we made"; exit 1; }
echo "data plane api answers over HTTPS"
echo | openssl s_client -connect 127.0.0.1:8443 -servername "$domain" 2>/dev/null | openssl x509 -noout >/dev/null ||
  { echo "the TLS frontend on 8443 serves no certificate"; exit 1; }
echo "TLS frontend on 8443 serves a certificate"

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
