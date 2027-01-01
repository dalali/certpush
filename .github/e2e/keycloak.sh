#!/usr/bin/env bash
# Independent Keycloak HTTPS certificate rotation smoke test, on loopback only.
set -euo pipefail
image=quay.io/keycloak/keycloak:26.5.0
work=$(mktemp -d "${RUNNER_TEMP:-$HOME}/certpush-keycloak.XXXXXXXX")
container="certpush-keycloak-${work##*.}"
cleanup() {
  docker rm -f "$container" >/dev/null 2>&1 || true
  if [[ -s "$work/sshd.pid" ]]; then
    sudo kill "$(cat "$work/sshd.pid")" >/dev/null 2>&1 || true
  fi
  rm -rf -- "$work"
}
trap cleanup EXIT
stage() {
  local label=$1
  shift
  if "$@" >>"$work/stages.log" 2>&1; then
    printf '%s: passed\n' "$label"
  else
    printf '%s: failed\n' "$label" >&2
    return 1
  fi
}
if [[ ! -x /usr/sbin/sshd ]]; then
  stage 'Refresh Ubuntu package metadata' sudo apt-get update -qq
  stage 'Install the SSH fixture dependency' sudo apt-get install -y -qq openssh-server
fi
mkdir -m 0700 "$work/files" "$work/data"
stage 'Generate the initial fixture certificate' openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=keycloak.example.test \
  -addext subjectAltName=DNS:keycloak.example.test -keyout "$work/files/key.pem" -out "$work/files/chain.pem"
chmod 0600 "$work/files/key.pem"
stage 'Generate SSH fixture login key' ssh-keygen -q -t ed25519 -N '' -f "$work/login_key"
stage 'Generate SSH fixture host key' ssh-keygen -q -t ed25519 -N '' -f "$work/host_key"
cp "$work/login_key.pub" "$work/authorized_keys"
chmod 0600 "$work/authorized_keys"
awk '{print "[127.0.0.1]:2233", $1, $2}' "$work/host_key.pub" > "$work/known_hosts"
cat >"$work/sshd_config" <<CONFIG
Port 2233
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
stage 'Check local SSH configuration' sudo /usr/sbin/sshd -t -f "$work/sshd_config"
stage 'Start the local SSH fixture' sudo /usr/sbin/sshd -E "$work/sshd.log" -f "$work/sshd_config"
stage 'Fetch the official Keycloak image' docker pull "$image"
# Use the documented PEM flags and keep the test listener on loopback.
# https://www.keycloak.org/server/containers
# https://www.keycloak.org/server/enabletls
stage 'Start Keycloak on the loopback test port' docker run -d --name "$container" -p 127.0.0.1:8452:8443 \
  --user "$(id -u):0" -v "$work/files:/fixture:ro" -v "$work/data:/opt/keycloak/data" "$image" \
  start --hostname=https://keycloak.example.test:8452 --http-enabled=false --db=dev-file \
  --https-certificate-file=/fixture/chain.pem --https-certificate-key-file=/fixture/key.pem

export CERTPUSH_SSH_HOST=127.0.0.1:2233 CERTPUSH_SSH_USER
CERTPUSH_SSH_USER=$(id -un)
export CERTPUSH_SSH_KEY_FILE="$work/login_key" CERTPUSH_SSH_KNOWN_HOSTS="$work/known_hosts"
export CERTPUSH_SSH_CERT_PATH="$work/files/chain.pem" CERTPUSH_SSH_KEY_PATH="$work/files/key.pem"
export CERTPUSH_SSH_HTTPS_ADDR=127.0.0.1:8452 CERTPUSH_KEYCLOAK_REAL_TEST=1
export CERTPUSH_SSH_RELOAD_CMD="docker restart $container >/dev/null 2>&1"
if [[ -n "${CERTPUSH_E2E_HARD:-}" ]]; then # the harder cases, in place of the daily test
  CERTPUSH_E2E_DOMAIN=keycloak.example.test CERTPUSH_E2E_CONTAINER=$container CERTPUSH_E2E_FILES="$work/files" \
    bash .github/e2e/hard.sh keycloak
  exit
fi
bash .github/e2e/quiet-test.sh --require-go-test TestKeycloakSSHPresetReal \
  go test -json -tags e2e -count=1 -timeout 7m -run '^TestKeycloakSSHPresetReal$' ./devices/sshdev
bash .github/e2e/renewal.sh keycloak keycloak.example.test
