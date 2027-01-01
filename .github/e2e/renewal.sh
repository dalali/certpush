#!/usr/bin/env bash
# The whole renewal on software that a set-up script of this folder has
# started, with the provider's settings from the environment:
#
#   renewal.sh                         a set-up that names its own provider
#                                      (CERTPUSH_E2E_DEVICE and so on)
#   renewal.sh <provider> <domain>     the presets that swap a certificate
#                                      twice first: every certificate must
#                                      then be served with exactly the chain
#                                      that was issued
#
# Installs Pebble when the job hasn't.
set -euo pipefail
if [[ $# == 2 ]]; then
  # Providers whose only endpoints are the SSH host and the address certpush
  # verifies, which the test checks to be this machine's.
  case "$1" in
  gitea | forgejo | grafana | keycloak | homeassistant | rabbitmq | mosquitto | traefik) ;;
  *) echo "renewal.sh: not for $1" >&2; exit 1 ;;
  esac
  export CERTPUSH_E2E_DEVICE=$1 CERTPUSH_E2E_DOMAIN=$2 CERTPUSH_E2E_CHAIN=1 CERTPUSH_E2E_EXACT_CHAIN=1 \
    CERTPUSH_E2E_LOOPBACK=1 CERTPUSH_E2E_VERIFY_TIMEOUT=2m
fi
if [[ -z "${PEBBLE_DIR:-}" ]]; then
  export PEBBLE_VERSION=v2.10.3
  go install "github.com/letsencrypt/pebble/v2/cmd/pebble@$PEBBLE_VERSION" \
    "github.com/letsencrypt/pebble/v2/cmd/pebble-challtestsrv@$PEBBLE_VERSION"
  PATH="$(go env GOPATH)/bin:$PATH"
  PEBBLE_DIR="$(go env GOMODCACHE)/github.com/letsencrypt/pebble/v2@$PEBBLE_VERSION"
  export PATH PEBBLE_DIR
  case "${CERTPUSH_E2E_DEVICE:-}" in # as their daily jobs do
  redfish) bash .github/e2e/pebble-patch.sh cn ;;
  mikrotik) bash .github/e2e/pebble-patch.sh ski ;;
  esac
fi
CERTPUSH_E2E_REQUIRE=1 CERTPUSH_E2E_REQUIRE_DEVICE=1 \
  bash .github/e2e/quiet-test.sh --require-go-test TestPebbleEnvDevice \
  go test -json -tags e2e -count=1 -timeout "${CERTPUSH_E2E_TIMEOUT:-8m}" -run '^TestPebbleEnvDevice$' ./legoflow
