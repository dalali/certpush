#!/usr/bin/env bash
# Independent RabbitMQ AMQPS certificate rotation smoke test, on loopback only.
set -euo pipefail
image=rabbitmq:4.2.1
work=$(mktemp -d "${RUNNER_TEMP:-$HOME}/certpush-rabbitmq.XXXXXXXX")
container="certpush-rabbitmq-${work##*.}"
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
stage 'Generate the initial fixture certificate' openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=rabbitmq.example.test \
  -addext subjectAltName=DNS:rabbitmq.example.test -keyout "$work/files/key.pem" -out "$work/files/chain.pem"
chmod 0600 "$work/files/key.pem"
stage 'Generate SSH fixture login key' ssh-keygen -q -t ed25519 -N '' -f "$work/login_key"
stage 'Generate SSH fixture host key' ssh-keygen -q -t ed25519 -N '' -f "$work/host_key"
cp "$work/login_key.pub" "$work/authorized_keys"
chmod 0600 "$work/authorized_keys"
awk '{print "[127.0.0.1]:2235", $1, $2}' "$work/host_key.pub" > "$work/known_hosts"
cat >"$work/sshd_config" <<CONFIG
Port 2235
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
# First-party loopback config. The independent peer trust fixture
# stays untouched when certpush rotates the server identity.
# https://www.rabbitmq.com/docs/ssl
stage 'Generate a separate fixture peer CA' openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=rabbitmq-peer-ca.example.test \
  -addext basicConstraints=critical,CA:TRUE -keyout "$work/peer-ca.key" -out "$work/files/peer-ca.pem"
rm -f "$work/peer-ca.key"
sha256sum "$work/files/peer-ca.pem" >"$work/peer-ca.sha256"
cat >"$work/files/rabbitmq.conf" <<'CONF'
listeners.tcp = none
listeners.ssl.default = 5671
ssl_options.cacertfile = /fixture/peer-ca.pem
ssl_options.certfile = /fixture/chain.pem
ssl_options.keyfile = /fixture/key.pem
ssl_options.verify = verify_none
ssl_options.fail_if_no_peer_cert = false
CONF
stage 'Fetch the official RabbitMQ image' docker pull "$image"
stage 'Start RabbitMQ on the loopback test port' docker run -d --name "$container" --hostname certpush-rabbitmq \
  -p 127.0.0.1:8454:5671 --user "$(id -u):$(id -g)" \
  -v "$work/files:/fixture:ro" -v "$work/files/rabbitmq.conf:/etc/rabbitmq/rabbitmq.conf:ro" \
  -v "$work/data:/var/lib/rabbitmq" "$image"

export CERTPUSH_SSH_HOST=127.0.0.1:2235 CERTPUSH_SSH_USER
CERTPUSH_SSH_USER=$(id -un)
export CERTPUSH_SSH_KEY_FILE="$work/login_key" CERTPUSH_SSH_KNOWN_HOSTS="$work/known_hosts"
export CERTPUSH_SSH_CERT_PATH="$work/files/chain.pem" CERTPUSH_SSH_KEY_PATH="$work/files/key.pem"
export CERTPUSH_SSH_HTTPS_ADDR=127.0.0.1:8454 CERTPUSH_RABBITMQ_REAL_TEST=1
export CERTPUSH_SSH_RELOAD_CMD="docker restart $container >/dev/null 2>&1"
if [[ -n "${CERTPUSH_E2E_HARD:-}" ]]; then # the harder cases, in place of the daily test
  CERTPUSH_E2E_DOMAIN=rabbitmq.example.test CERTPUSH_E2E_CONTAINER=$container CERTPUSH_E2E_FILES="$work/files" \
    bash .github/e2e/hard.sh rabbitmq
  exit
fi
bash .github/e2e/quiet-test.sh --require-go-test TestRabbitMQSSHPresetReal \
  go test -json -tags e2e -count=1 -timeout 4m -run '^TestRabbitMQSSHPresetReal$' ./devices/sshdev
bash .github/e2e/renewal.sh rabbitmq rabbitmq.example.test
stage 'Verify server rotation left the peer trust file unchanged'   sha256sum --check --status "$work/peer-ca.sha256"
