#!/bin/sh
# Runs the official Nginx Proxy Manager container (jc21/nginx-proxy-manager)
# on the GitHub runner for the end-to-end test, set up the way a user does
# it: an admin login, a custom ("other") certificate named certpush with a
# self-signed certificate in it, and a proxy host npm.certpush.test that
# uses that certificate. NPM's HTTPS is mapped to 8443 and its admin UI to
# 8081.
set -eu
. "$(dirname "$0")/tested-version.sh"
image=jc21/nginx-proxy-manager:${NPM_VERSION:-latest}
pw=$(openssl rand -hex 16)
echo "::add-mask::$pw"
email=ci@certpush.test
docker pull -q "$image"
# On any failure, say how much the container logged without printing it.
on_exit() {
  rc=$?
  if [ "$rc" -ne 0 ]; then
    echo "npm container state: $(docker inspect -f '{{.State.Status}}' npm 2>/dev/null || echo missing)"
    echo "(npm log: $(docker logs npm 2>&1 | wc -l) lines, not printed)"
  fi
  exit "$rc"
}
trap on_exit EXIT
docker run -d --name npm -p 8080:80 -p 8443:443 -p 8081:81 \
  -v npm-data:/data -v npm-letsencrypt:/etc/letsencrypt \
  -e INITIAL_ADMIN_EMAIL=$email -e INITIAL_ADMIN_PASSWORD="$pw" "$image"
api=http://127.0.0.1:8081/api
for i in $(seq 1 120); do
  curl -fsS -o /dev/null "$api/" && break
  sleep 2
done
curl -fsS -o /dev/null "$api/" && echo "NPM API answers"
token=""
for i in $(seq 1 30); do
  token=$(curl -fsS -X POST "$api/tokens" -H 'Content-Type: application/json' \
    -d "{\"identity\":\"$email\",\"secret\":\"$pw\"}" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])') && break
  sleep 2
done
[ -n "$token" ]
echo "::add-mask::$token"
auth="Authorization: Bearer $token"

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 365 \
  -subj /CN=npm.certpush.test -addext subjectAltName=DNS:npm.certpush.test \
  -keyout /tmp/npm.key -out /tmp/npm.crt 2>/dev/null
id=$(curl -fsS -X POST "$api/nginx/certificates" -H "$auth" -H 'Content-Type: application/json' \
  -d '{"provider":"other","nice_name":"certpush"}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
curl -fsS -X POST "$api/nginx/certificates/$id/upload" -H "$auth" \
  -F certificate=@/tmp/npm.crt -F certificate_key=@/tmp/npm.key >/dev/null
curl -fsS -X POST "$api/nginx/proxy-hosts" -H "$auth" -H 'Content-Type: application/json' -d "{
  \"domain_names\":[\"npm.certpush.test\"],\"forward_scheme\":\"http\",\"forward_host\":\"127.0.0.1\",
  \"forward_port\":81,\"certificate_id\":$id,\"ssl_forced\":false,\"access_list_id\":0,
  \"block_exploits\":false,\"caching_enabled\":false,\"allow_websocket_upgrade\":false,
  \"http2_support\":false,\"hsts_enabled\":false,\"hsts_subdomains\":false,
  \"advanced_config\":\"\",\"locations\":[],\"meta\":{}}" >/dev/null
for i in $(seq 1 30); do
  if echo | openssl s_client -connect 127.0.0.1:8443 -servername npm.certpush.test 2>/dev/null |
    openssl x509 -noout 2>/dev/null; then
    break
  fi
  sleep 1
done
detected=$(curl -fsS --max-time 5 "$api/" 2>/dev/null | tested_npm_version 2>/dev/null) || detected=
report_tested_version "$detected"
{
  echo "CERTPUSH_E2E_DEVICE=npm"
  echo "CERTPUSH_E2E_DOMAIN=npm.certpush.test"
  echo "CERTPUSH_NPM_URL=http://127.0.0.1:8081"
  echo "CERTPUSH_NPM_EMAIL=$email"
  echo "CERTPUSH_NPM_PASSWORD=$pw"
  echo "CERTPUSH_NPM_HTTPS_ADDR=127.0.0.1:8443"
  echo "CERTPUSH_E2E_ADDR=127.0.0.1:8443"
} >>"$GITHUB_ENV"
