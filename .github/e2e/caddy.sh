#!/bin/sh
# Runs Caddy (the official caddy image) on the GitHub runner for the
# end-to-end test: the admin API on its default localhost:2019, and a site
# for caddy.certpush.test on 8443 that starts out with a certificate from
# Caddy's own internal CA (as a fresh "tls internal" site has).
set -eu
image=caddy:${CADDY_VERSION:-2.11.9-alpine}
work=$RUNNER_TEMP/caddy
mkdir -p "$work"
cat >"$work/caddy.json" <<'JSON'
{
  "admin": {"listen": "localhost:2019"},
  "apps": {
    "http": {"servers": {"site": {
      "listen": [":8443"],
      "routes": [{"match": [{"host": ["caddy.certpush.test"]}],
                  "handle": [{"handler": "static_response", "body": "certpush e2e"}]}],
      "automatic_https": {"disable_redirects": true}
    }}},
    "tls": {"automation": {"policies": [{"issuers": [{"module": "internal"}]}]}}
  }
}
JSON
docker pull -q "$image"
docker run -d --name caddy --network host -v "$work/caddy.json:/etc/caddy/caddy.json:ro" \
  "$image" caddy run --config /etc/caddy/caddy.json >/dev/null
ok=""
for i in $(seq 1 30); do
  if curl -sf -o /dev/null http://localhost:2019/config/; then ok=1; break; fi
  sleep 1
done
if [ -z "$ok" ]; then
  echo "--- Caddy admin API did not answer"; echo "(caddy log: $(docker logs caddy 2>\&1 | wc -l) lines, not printed)"; exit 1
fi
served=""
for i in $(seq 1 30); do
  if echo | openssl s_client -connect 127.0.0.1:8443 -servername caddy.certpush.test 2>/dev/null | openssl x509 -noout 2>/dev/null; then
    served=1; break
  fi
  sleep 1
done
if [ -z "$served" ]; then
  echo "--- Caddy did not serve its internal certificate on 8443 within 30 s"; echo "(caddy log: $(docker logs caddy 2>\&1 | wc -l) lines, not printed)"; exit 1
fi
{
  echo "CERTPUSH_E2E_DEVICE=caddy"
  echo "CERTPUSH_E2E_DOMAIN=caddy.certpush.test"
  echo "CERTPUSH_CADDY_URL=http://localhost:2019"
  echo "CERTPUSH_CADDY_VERIFY_ADDR=127.0.0.1:8443"
  echo "CERTPUSH_CADDY_TAG=certpush-e2e"
  echo "CERTPUSH_E2E_ADDR=127.0.0.1:8443"
} >>"$GITHUB_ENV"
