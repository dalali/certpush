#!/bin/sh
# Sets up the GitHub runner as a real HAProxy host for the end-to-end test:
# Ubuntu's haproxy package with a TLS frontend on 127.0.0.1:8443 that reads
# /etc/haproxy/certs/certpush.pem (a self-signed one to start with), and
# root SSH login by key. The haproxy preset's user, path and reload command
# are used unchanged.
set -eu
. "$(dirname "$0")/tested-version.sh"
sudo apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssh-server haproxy >/dev/null
installed=$(dpkg-query -W -f='${db:Status-Status} ${Version}' haproxy 2>/dev/null) || installed=
report_tested_version "$(tested_package_version "$installed")"
echo 'PermitRootLogin prohibit-password' | sudo tee /etc/ssh/sshd_config.d/00-certpush-e2e.conf >/dev/null
sudo systemctl restart ssh || sudo systemctl restart sshd
sudo install -d -m 700 /etc/haproxy/certs
tmp=$(mktemp -d)
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=haproxy-factory \
  -keyout "$tmp/k.pem" -out "$tmp/c.pem" 2>/dev/null
cat "$tmp/c.pem" "$tmp/k.pem" | sudo tee /etc/haproxy/certs/certpush.pem >/dev/null
sudo chmod 600 /etc/haproxy/certs/certpush.pem
sudo tee -a /etc/haproxy/haproxy.cfg >/dev/null <<'CFG'

frontend certpush_e2e
    bind 127.0.0.1:8443 ssl crt /etc/haproxy/certs/certpush.pem
    mode http
    http-request return status 200 content-type text/plain string "certpush e2e\n"
CFG
sudo haproxy -c -f /etc/haproxy/haproxy.cfg
sudo systemctl restart haproxy

mkdir -p -m 700 "$HOME/.ssh"
ssh-keygen -q -t ed25519 -N '' -f "$HOME/.ssh/certpush_haproxy"
sudo install -d -m 700 /root/.ssh
sudo tee -a /root/.ssh/authorized_keys <"$HOME/.ssh/certpush_haproxy.pub" >/dev/null
sudo chmod 600 /root/.ssh/authorized_keys
ssh-keyscan -t ed25519 127.0.0.1 >"$HOME/.ssh/certpush_haproxy_known_hosts" 2>/dev/null
ssh -i "$HOME/.ssh/certpush_haproxy" -o UserKnownHostsFile="$HOME/.ssh/certpush_haproxy_known_hosts" \
  -o StrictHostKeyChecking=yes -o BatchMode=yes root@127.0.0.1 'id -un'
echo | openssl s_client -connect 127.0.0.1:8443 2>/dev/null | openssl x509 -noout 2>/dev/null || { echo "no certificate served"; exit 1; }
echo "serves a certificate"
{
  echo "CERTPUSH_E2E_DEVICE=haproxy"
  echo "CERTPUSH_E2E_DOMAIN=haproxy.certpush.test"
  echo "CERTPUSH_SSH_HOST=127.0.0.1"
  echo "CERTPUSH_SSH_KEY_FILE=$HOME/.ssh/certpush_haproxy"
  echo "CERTPUSH_SSH_KNOWN_HOSTS=$HOME/.ssh/certpush_haproxy_known_hosts"
  echo "CERTPUSH_SSH_HTTPS_ADDR=127.0.0.1:8443"
} >>"$GITHUB_ENV"
printf "CERTPUSH_E2E_ADDR=127.0.0.1:8443\nCERTPUSH_E2E_CHAIN=1\n" >>"$GITHUB_ENV"
