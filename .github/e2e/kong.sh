#!/bin/sh
# Runs Kong Gateway (the official kong image, open-source edition) with
# PostgreSQL on the GitHub runner for the end-to-end test: the Admin API over
# HTTPS on 8444 with Kong's own self-signed certificate, and the proxy's TLS
# listener on 8443, which serves Kong's default self-signed certificate until
# a certificate is bound to kong.certpush.test.
set -eu
kong=kong:${KONG_VERSION:-3.9.5}
pg=postgres:${PG_VERSION:-16-alpine}
pw=$(openssl rand -hex 16)
echo "::add-mask::$pw"
docker pull -q "$pg"
docker run -d --name kong-db --network host -e POSTGRES_USER=kong -e POSTGRES_DB=kong \
  -e POSTGRES_PASSWORD="$pw" "$pg" >/dev/null
for i in $(seq 1 60); do
  docker exec kong-db pg_isready -U kong -h 127.0.0.1 >/dev/null 2>&1 && break
  sleep 1
done
docker pull -q "$kong"
env="-e KONG_DATABASE=postgres -e KONG_PG_HOST=127.0.0.1 -e KONG_PG_USER=kong -e KONG_PG_PASSWORD=$pw"
# shellcheck disable=SC2086
docker run --rm --network host $env "$kong" kong migrations bootstrap >/dev/null
# shellcheck disable=SC2086
docker run -d --name kong --network host $env \
  -e KONG_ADMIN_LISTEN="127.0.0.1:8444 ssl" \
  -e KONG_PROXY_LISTEN="127.0.0.1:8000, 127.0.0.1:8443 ssl" \
  -e KONG_ADMIN_GUI_LISTEN=off \
  "$kong" >/dev/null
ok=""
for i in $(seq 1 60); do
  if curl -ksf -o /dev/null https://127.0.0.1:8444/status; then ok=1; break; fi
  sleep 2
done
if [ -z "$ok" ]; then
  echo "--- Kong Admin API did not answer"; echo "(kong log: $(docker logs kong 2>\&1 | wc -l) lines, not printed)"; exit 1
fi
curl -ksfS -o /dev/null https://127.0.0.1:8444/ && echo "the Admin API answers"
echo | openssl s_client -connect 127.0.0.1:8443 -servername kong.certpush.test 2>/dev/null | openssl x509 -noout 2>/dev/null && echo "serves a certificate" || true
{
  echo "CERTPUSH_E2E_DEVICE=kong"
  echo "CERTPUSH_E2E_DOMAIN=kong.certpush.test"
  echo "CERTPUSH_KONG_URL=https://127.0.0.1:8444"
  echo "CERTPUSH_KONG_VERIFY_ADDR=127.0.0.1:8443"
  echo "CERTPUSH_KONG_INSECURE=true"
  echo "CERTPUSH_E2E_ADDR=127.0.0.1:8443"
} >>"$GITHUB_ENV"
