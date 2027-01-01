#!/usr/bin/env bash
# Local integration fixture for the public Traefik File provider.
# The provider's source docs are referenced in devices/traefik.
set -euo pipefail
work=$(mktemp -d "${RUNNER_TEMP:-$HOME}/certpush-traefik.XXXXXXXX")
container="certpush-traefik-${work##*.}"
cleanup() {
  docker rm -f "$container" >/dev/null 2>&1 || true
  if [[ -s "$work/sshd.pid" ]]; then
    sudo kill "$(cat "$work/sshd.pid")" >/dev/null 2>&1 || true
  fi
  rm -rf -- "$work"
}
trap cleanup EXIT
stage() {
  local name=$1
  shift
  if "$@" >>"$work/stages.log" 2>&1; then
    printf '%s: passed\n' "$name"
  else
    printf '%s: failed\n' "$name" >&2
    return 1
  fi
}
if [[ ! -x /usr/sbin/sshd ]]; then
  stage 'Refresh Ubuntu package metadata' sudo apt-get update -qq
  stage 'Install the SSH fixture dependency' sudo apt-get install -y -qq openssh-server
fi
mkdir -m 0700 "$work/certs" "$work/dynamic"
stage 'SSH fixture key generation' ssh-keygen -q -t ed25519 -N '' -f "$work/client_key"
stage 'SSH fixture host key generation' ssh-keygen -q -t ed25519 -N '' -f "$work/host_key"
cp "$work/client_key.pub" "$work/authorized_keys"
chmod 0600 "$work/authorized_keys"
awk '{print "[127.0.0.1]:2229", $1, $2}' "$work/host_key.pub" >"$work/known_hosts"
cat >"$work/sshd_config" <<CONFIG
Port 2229
ListenAddress 127.0.0.1
HostKey $work/host_key
PidFile $work/sshd.pid
AuthorizedKeysFile $work/authorized_keys
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM yes
StrictModes yes
PermitRootLogin no
AllowUsers $(id -un)
LogLevel ERROR
CONFIG
stage 'Create SSH fixture runtime directory' sudo mkdir -p /run/sshd
stage 'SSH fixture configuration' sudo /usr/sbin/sshd -t -f "$work/sshd_config"
stage 'Start SSH fixture' sudo /usr/sbin/sshd -E "$work/sshd.log" -f "$work/sshd_config"

# This is an original, minimal local fixture; the user-facing test proves
# that the public file provider has loaded the intended TLS chain.
cat >"$work/dynamic/route.yml" <<'YAML'
http:
  routers:
    tls-fixture:
      rule: Host(`traefik.example.test`)
      entryPoints:
        - test
      service: fixture-backend
      tls: {}
  services:
    fixture-backend:
      loadBalancer:
        servers:
          - url: http://127.0.0.1:9
YAML
image=traefik:v3.6.2
stage 'Fetch the official Traefik image' docker pull "$image"
stage 'Start Traefik on the loopback test port' docker run -d --name "$container" -p 127.0.0.1:8449:8443 \
  -v "$work/dynamic:/certpush-fixture/dynamic:ro" -v "$work/certs:/certpush-fixture/certs:ro" "$image" \
  --entrypoints.test.address=:8443 --providers.file.directory=/certpush-fixture/dynamic \
  --providers.file.watch=true --log.level=ERROR

export CERTPUSH_TRAEFIK_HOST=127.0.0.1 CERTPUSH_TRAEFIK_PORT=2229 CERTPUSH_TRAEFIK_USER
CERTPUSH_TRAEFIK_USER=$(id -un)
export CERTPUSH_TRAEFIK_KEY_FILE="$work/client_key" CERTPUSH_TRAEFIK_KNOWN_HOSTS="$work/known_hosts"
export CERTPUSH_TRAEFIK_CONFIG_FILE="$work/dynamic/certpush.yml" CERTPUSH_TRAEFIK_CERT_DIR="$work/certs"
export CERTPUSH_TRAEFIK_SERVICE_CERT_DIR=/certpush-fixture/certs CERTPUSH_TRAEFIK_VERIFY_ADDR=127.0.0.1:8449
export CERTPUSH_TRAEFIK_REAL_TEST=1
if [[ -n "${CERTPUSH_E2E_HARD:-}" ]]; then # the harder cases, in place of the daily test
  CERTPUSH_E2E_DOMAIN=traefik.example.test CERTPUSH_E2E_CONTAINER=$container CERTPUSH_E2E_FILES="$work/certs" \
    bash .github/e2e/hard.sh traefik
  exit
fi
bash .github/e2e/quiet-test.sh --require-go-test TestTraefikFileProviderReal \
  go test -json -tags e2e -count=1 -timeout 3m -run '^TestTraefikFileProviderReal$' ./devices/traefik
bash .github/e2e/renewal.sh traefik traefik.example.test
