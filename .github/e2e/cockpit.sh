#!/bin/sh
# Sets up the GitHub runner as a real Cockpit host for the end-to-end test:
# Cockpit from Ubuntu's packages on 9090 with its own self-signed
# certificate, and root SSH login by key. Only the SSH host, key, known_hosts
# and HTTPS address are set; the cockpit preset's user, paths and restart
# command are used unchanged.
set -eu
. "$(dirname "$0")/tested-version.sh"
sudo apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssh-server cockpit >/dev/null
installed=$(dpkg-query -W -f='${db:Status-Status} ${Version}' cockpit 2>/dev/null) || installed=
report_tested_version "$(tested_package_version "$installed")"
# Ubuntu's default, stated in case the runner image changed it.
echo 'PermitRootLogin prohibit-password' | sudo tee /etc/ssh/sshd_config.d/00-certpush-e2e.conf >/dev/null
sudo systemctl restart ssh || sudo systemctl restart sshd
sudo systemctl enable --now cockpit.socket

mkdir -p -m 700 "$HOME/.ssh"
ssh-keygen -q -t ed25519 -N '' -f "$HOME/.ssh/certpush_cockpit"
sudo install -d -m 700 /root/.ssh
sudo tee -a /root/.ssh/authorized_keys <"$HOME/.ssh/certpush_cockpit.pub" >/dev/null
sudo chmod 600 /root/.ssh/authorized_keys
ssh-keyscan -t ed25519 127.0.0.1 >"$HOME/.ssh/certpush_cockpit_known_hosts" 2>/dev/null
ssh -i "$HOME/.ssh/certpush_cockpit" -o UserKnownHostsFile="$HOME/.ssh/certpush_cockpit_known_hosts" \
  -o StrictHostKeyChecking=yes -o BatchMode=yes root@127.0.0.1 'id -un'

# The factory certificate: Cockpit makes its self-signed one on first start.
for i in $(seq 1 30); do
  if echo | openssl s_client -connect 127.0.0.1:9090 2>/dev/null | openssl x509 -noout 2>/dev/null; then
    break
  fi
  sleep 1
done
{
  echo "CERTPUSH_E2E_DEVICE=cockpit"
  echo "CERTPUSH_E2E_DOMAIN=cockpit.certpush.test"
  echo "CERTPUSH_SSH_HOST=127.0.0.1"
  echo "CERTPUSH_SSH_KEY_FILE=$HOME/.ssh/certpush_cockpit"
  echo "CERTPUSH_SSH_KNOWN_HOSTS=$HOME/.ssh/certpush_cockpit_known_hosts"
  echo "CERTPUSH_SSH_HTTPS_ADDR=127.0.0.1:9090"
} >>"$GITHUB_ENV"
