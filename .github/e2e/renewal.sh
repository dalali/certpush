#!/usr/bin/env bash
# The whole renewal on software that a set-up script of this folder has
# started: renewal.sh <provider> <name in the certificate>. The provider's
# settings come from the environment, as for the rotation test before it.
# Installs Pebble when the job hasn't.
set -euo pipefail
# Providers whose only endpoints are the SSH host and the address certpush
# verifies, which the test checks to be this machine's.
case "${1:-}" in
gitea | forgejo | grafana | keycloak | homeassistant | rabbitmq | mosquitto | traefik) ;;
*) echo "renewal.sh: not for ${1:-no provider}" >&2; exit 1 ;;
esac
if [[ -z "${PEBBLE_DIR:-}" ]]; then
  version=v2.10.3
  go install "github.com/letsencrypt/pebble/v2/cmd/pebble@$version" \
    "github.com/letsencrypt/pebble/v2/cmd/pebble-challtestsrv@$version"
  PATH="$(go env GOPATH)/bin:$PATH"
  PEBBLE_DIR="$(go env GOMODCACHE)/github.com/letsencrypt/pebble/v2@$version"
  export PATH PEBBLE_DIR
fi
# Every certificate must be served with exactly the chain that was issued.
CERTPUSH_E2E_DEVICE=$1 CERTPUSH_E2E_DOMAIN=$2 CERTPUSH_E2E_REQUIRE=1 CERTPUSH_E2E_REQUIRE_DEVICE=1 \
  CERTPUSH_E2E_CHAIN=1 CERTPUSH_E2E_EXACT_CHAIN=1 CERTPUSH_E2E_LOOPBACK=1 CERTPUSH_E2E_VERIFY_TIMEOUT=2m \
  bash .github/e2e/quiet-test.sh --require-go-test TestPebbleEnvDevice \
  go test -json -tags e2e -count=1 -timeout 8m -run '^TestPebbleEnvDevice$' ./legoflow
