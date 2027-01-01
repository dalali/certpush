#!/usr/bin/env bash
# Independent Home Assistant HTTPS certificate rotation smoke test, on loopback only.
set -euo pipefail
image=ghcr.io/home-assistant/home-assistant:2026.7.4
work=$(mktemp -d "${RUNNER_TEMP:-$HOME}/certpush-homeassistant.XXXXXXXX")
container="certpush-homeassistant-${work##*.}"
cleanup() {
  docker rm -f "$container" >/dev/null 2>&1 || true
  if [[ -s "$work/sshd.pid" ]]; then
    sudo kill "$(cat "$work/sshd.pid")" >/dev/null 2>&1 || true
  fi
  sudo rm -rf -- "$work" >/dev/null 2>&1 || true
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
stage 'Generate the initial fixture certificate' openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=homeassistant.example.test \
  -addext subjectAltName=DNS:homeassistant.example.test -keyout "$work/files/key.pem" -out "$work/files/chain.pem"
chmod 0600 "$work/files/key.pem"
stage 'Generate SSH fixture login key' ssh-keygen -q -t ed25519 -N '' -f "$work/login_key"
stage 'Generate SSH fixture host key' ssh-keygen -q -t ed25519 -N '' -f "$work/host_key"
cp "$work/login_key.pub" "$work/authorized_keys"
chmod 0600 "$work/authorized_keys"
awk '{print "[127.0.0.1]:2234", $1, $2}' "$work/host_key.pub" > "$work/known_hosts"
cat >"$work/sshd_config" <<CONFIG
Port 2234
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
# This pinned release still accepts HTTP TLS paths in YAML. Releases
# from 2026.8 configure the same file paths through the network settings UI.
# https://www.home-assistant.io/integrations/http/#migrating-from-yaml
cat >"$work/data/configuration.yaml" <<'CONF'
http:
  ssl_certificate: /fixture/chain.pem
  ssl_key: /fixture/key.pem
CONF
stage 'Fetch the official Home Assistant image' docker pull "$image"
stage 'Start Home Assistant on the loopback test port' docker run -d --name "$container" -p 127.0.0.1:8453:8123 \
  -v "$work/files:/fixture:ro" -v "$work/data:/config" "$image"

export CERTPUSH_SSH_HOST=127.0.0.1:2234 CERTPUSH_SSH_USER
CERTPUSH_SSH_USER=$(id -un)
export CERTPUSH_SSH_KEY_FILE="$work/login_key" CERTPUSH_SSH_KNOWN_HOSTS="$work/known_hosts"
export CERTPUSH_SSH_CERT_PATH="$work/files/chain.pem" CERTPUSH_SSH_KEY_PATH="$work/files/key.pem"
export CERTPUSH_SSH_HTTPS_ADDR=127.0.0.1:8453 CERTPUSH_HOMEASSISTANT_REAL_TEST=1
export CERTPUSH_SSH_RELOAD_CMD="docker restart $container >/dev/null 2>&1"
if [[ -n "${CERTPUSH_E2E_HARD:-}" ]]; then # the harder cases, in place of the daily test
  CERTPUSH_E2E_DOMAIN=homeassistant.example.test CERTPUSH_E2E_CONTAINER=$container CERTPUSH_E2E_FILES="$work/files" \
    bash .github/e2e/hard.sh homeassistant
  exit
fi
bash .github/e2e/quiet-test.sh --require-go-test TestHomeAssistantSSHPresetReal \
  go test -json -tags e2e -count=1 -timeout 4m -run '^TestHomeAssistantSSHPresetReal$' ./devices/sshdev
bash .github/e2e/renewal.sh homeassistant homeassistant.example.test
