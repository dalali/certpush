#!/bin/sh
# Sets up the GitHub runner as a real Pi-hole v6 host for the end-to-end
# test: Pi-hole's own installer in unattended mode, its FTL web server on
# 443 with the self-signed certificate it makes on first start, and root
# SSH login by key. Only the SSH host, key, known_hosts and HTTPS address are
# set; the pihole preset's user, path and restart command are used unchanged.
# DNS listens on 5353 because the runner's systemd-resolved holds port 53.
set -eu
sudo apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssh-server curl >/dev/null
echo 'PermitRootLogin prohibit-password' | sudo tee /etc/ssh/sshd_config.d/00-certpush-e2e.conf >/dev/null
sudo systemctl restart ssh || sudo systemctl restart sshd

sudo install -d -m 755 /etc/pihole
sudo tee /etc/pihole/pihole.toml >/dev/null <<'TOML'
[dns]
  upstreams = ["9.9.9.9"]
  port = 5353
TOML
curl -sSL https://install.pi-hole.net -o /tmp/pihole-install.sh
sudo PIHOLE_SKIP_OS_CHECK=true bash /tmp/pihole-install.sh --unattended

mkdir -p -m 700 "$HOME/.ssh"
ssh-keygen -q -t ed25519 -N '' -f "$HOME/.ssh/certpush_pihole"
sudo install -d -m 700 /root/.ssh
sudo tee -a /root/.ssh/authorized_keys <"$HOME/.ssh/certpush_pihole.pub" >/dev/null
sudo chmod 600 /root/.ssh/authorized_keys
ssh-keyscan -t ed25519 127.0.0.1 >"$HOME/.ssh/certpush_pihole_known_hosts" 2>/dev/null
ssh -i "$HOME/.ssh/certpush_pihole" -o UserKnownHostsFile="$HOME/.ssh/certpush_pihole_known_hosts" \
  -o StrictHostKeyChecking=yes -o BatchMode=yes root@127.0.0.1 'id -un'

# The factory certificate: FTL makes its self-signed one on first start.
for i in $(seq 1 60); do
  if echo | openssl s_client -connect 127.0.0.1:443 2>/dev/null | openssl x509 -noout -subject -issuer -enddate; then
    break
  fi
  sleep 1
done
echo "--- versions"
pihole version || true
. /etc/os-release && echo "$PRETTY_NAME"
sudo ls -l /etc/pihole/
{
  echo "CERTPUSH_E2E_DEVICE=pihole"
  echo "CERTPUSH_E2E_DOMAIN=pihole.certpush.test"
  echo "CERTPUSH_SSH_HOST=127.0.0.1"
  echo "CERTPUSH_SSH_KEY_FILE=$HOME/.ssh/certpush_pihole"
  echo "CERTPUSH_SSH_KNOWN_HOSTS=$HOME/.ssh/certpush_pihole_known_hosts"
  echo "CERTPUSH_SSH_HTTPS_ADDR=127.0.0.1:443"
} >>"$GITHUB_ENV"
