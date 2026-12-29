#!/bin/sh
# Sets up the GitHub runner as a real Webmin host for the end-to-end test:
# Webmin from its official repository (webmin-setup-repo.sh), serving its
# own self-signed certificate on 10000, and root SSH login by key. Only the
# SSH host, key, known_hosts and HTTPS address are set; the webmin preset's
# user, paths and reload command are used unchanged.
set -eu
. "$(dirname "$0")/tested-version.sh"
sudo apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssh-server curl >/dev/null
echo 'PermitRootLogin prohibit-password' | sudo tee /etc/ssh/sshd_config.d/00-certpush-e2e.conf >/dev/null
sudo systemctl restart ssh || sudo systemctl restart sshd
curl -fsSL https://raw.githubusercontent.com/webmin/webmin/master/webmin-setup-repo.sh -o /tmp/webmin-setup-repo.sh
sudo sh /tmp/webmin-setup-repo.sh --force
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --install-recommends webmin >/dev/null
installed=$(dpkg-query -W -f='${db:Status-Status} ${Version}' webmin 2>/dev/null) || installed=
report_tested_version "$(tested_package_version "$installed")"
sudo systemctl enable --now webmin

mkdir -p -m 700 "$HOME/.ssh"
ssh-keygen -q -t ed25519 -N '' -f "$HOME/.ssh/certpush_webmin"
sudo install -d -m 700 /root/.ssh
sudo tee -a /root/.ssh/authorized_keys <"$HOME/.ssh/certpush_webmin.pub" >/dev/null
sudo chmod 600 /root/.ssh/authorized_keys
ssh-keyscan -t ed25519 127.0.0.1 >"$HOME/.ssh/certpush_webmin_known_hosts" 2>/dev/null
ssh -i "$HOME/.ssh/certpush_webmin" -o UserKnownHostsFile="$HOME/.ssh/certpush_webmin_known_hosts" \
  -o StrictHostKeyChecking=yes -o BatchMode=yes root@127.0.0.1 'id -un'

for i in $(seq 1 60); do
  if echo | openssl s_client -connect 127.0.0.1:10000 2>/dev/null | openssl x509 -noout 2>/dev/null; then
    break
  fi
  sleep 1
done
{
  echo "CERTPUSH_E2E_DEVICE=webmin"
  echo "CERTPUSH_E2E_DOMAIN=webmin.certpush.test"
  echo "CERTPUSH_SSH_HOST=127.0.0.1"
  echo "CERTPUSH_SSH_KEY_FILE=$HOME/.ssh/certpush_webmin"
  echo "CERTPUSH_SSH_KNOWN_HOSTS=$HOME/.ssh/certpush_webmin_known_hosts"
  echo "CERTPUSH_SSH_HTTPS_ADDR=127.0.0.1:10000"
} >>"$GITHUB_ENV"
printf "CERTPUSH_E2E_ADDR=127.0.0.1:10000\nCERTPUSH_E2E_CHAIN=1\n" >>"$GITHUB_ENV"
