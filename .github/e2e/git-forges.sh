#!/usr/bin/env bash
# First install and renewal of a certificate on one test forge per job.
# Both use the same SSH path; only the documented container settings differ.
set -euo pipefail
kind=${1:?gitea or forgejo}
case "$kind" in
  gitea) image=docker.gitea.com/gitea:1.25.4; ini=GITEA ;;
  forgejo) image=codeberg.org/forgejo/forgejo:17.0.5; ini=FORGEJO ;;
  *) printf '%s\n' 'Unsupported test forge' >&2; exit 2 ;;
esac
work=$(mktemp -d "${RUNNER_TEMP:-$HOME}/certpush-forge.XXXXXXXX")
container="certpush-forge-${work##*.}"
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
mkdir -m 0700 "$work/files"
stage 'Generate the initial fixture certificate' openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=forge.example.test \
  -addext subjectAltName=DNS:forge.example.test -keyout "$work/files/key.pem" -out "$work/files/chain.pem"
chmod 0600 "$work/files/key.pem"
stage 'Generate SSH fixture login key' ssh-keygen -q -t ed25519 -N '' -f "$work/login_key"
stage 'Generate SSH fixture host key' ssh-keygen -q -t ed25519 -N '' -f "$work/host_key"
cp "$work/login_key.pub" "$work/authorized_keys"
chmod 0600 "$work/authorized_keys"
awk '{print "[127.0.0.1]:2230", $1, $2}' "$work/host_key.pub" > "$work/known_hosts"
cat >"$work/sshd_config" <<CONFIG
Port 2230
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
stage 'Fetch the official forge image' docker pull "$image"
stage 'Start the test forge' docker run -d --name "$container" -p 127.0.0.1:8450:3000 \
  -e "USER_UID=$(id -u)" -e "USER_GID=$(id -g)" \
  -e "${ini}__server__PROTOCOL=https" -e "${ini}__server__HTTP_PORT=3000" \
  -e "${ini}__server__DOMAIN=forge.example.test" -e "${ini}__server__ROOT_URL=https://forge.example.test:8450/" \
  -e "${ini}__server__CERT_FILE=/fixture/chain.pem" -e "${ini}__server__KEY_FILE=/fixture/key.pem" \
  -e "${ini}__server__ENABLE_ACME=false" -e "${ini}__server__DISABLE_SSH=true" -e "${ini}__database__DB_TYPE=sqlite3" \
  -e "${ini}__security__INSTALL_LOCK=true" -e "${ini}__service__DISABLE_REGISTRATION=true" \
  -v "$work/files:/fixture:ro" "$image"

export CERTPUSH_SSH_HOST=127.0.0.1:2230 CERTPUSH_SSH_USER
CERTPUSH_SSH_USER=$(id -un)
export CERTPUSH_SSH_KEY_FILE="$work/login_key" CERTPUSH_SSH_KNOWN_HOSTS="$work/known_hosts"
export CERTPUSH_SSH_CERT_PATH="$work/files/chain.pem" CERTPUSH_SSH_KEY_PATH="$work/files/key.pem"
export CERTPUSH_SSH_HTTPS_ADDR=127.0.0.1:8450 CERTPUSH_FORGE_TEST="$kind"
export CERTPUSH_SSH_RELOAD_CMD="docker restart $container >/dev/null 2>&1"
if [[ -n "${CERTPUSH_E2E_HARD:-}" ]]; then # the harder cases, in place of the daily test
  CERTPUSH_E2E_DOMAIN=forge.example.test CERTPUSH_E2E_CONTAINER=$container CERTPUSH_E2E_FILES="$work/files" \
    bash .github/e2e/hard.sh "$kind"
  exit
fi
bash .github/e2e/quiet-test.sh --require-go-test TestForgeSSHPresetReal \
  go test -json -tags e2e -count=1 -timeout 4m -run '^TestForgeSSHPresetReal$' ./devices/sshdev
bash .github/e2e/renewal.sh "$kind" forge.example.test
