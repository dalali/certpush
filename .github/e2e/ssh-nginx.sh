#!/bin/sh
# Sets up the GitHub runner as a real SSH + nginx host for the end-to-end
# test: certpush logs in over SSH as the runner user, writes the certificate
# and key, and reloads nginx, which serves nginx.certpush.test on 8443.
set -eu
sudo apt-get update -qq
sudo apt-get install -y -qq openssh-server nginx >/dev/null
dir=/srv/certpush
sudo mkdir -p "$dir"
sudo chown "$USER" "$dir"
# A placeholder certificate so nginx starts.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
  -subj /CN=nginx.certpush.test -keyout "$dir/key.pem" -out "$dir/cert.pem" 2>/dev/null
sudo tee /etc/nginx/conf.d/certpush.conf >/dev/null <<CONF
server {
  listen 127.0.0.1:8443 ssl;
  server_name nginx.certpush.test;
  ssl_certificate $dir/cert.pem;
  ssl_certificate_key $dir/key.pem;
  return 204;
}
CONF
sudo nginx -t
sudo systemctl restart nginx
sudo systemctl start ssh || sudo systemctl start sshd
ssh-keygen -q -t ed25519 -N '' -f "$HOME/.ssh/certpush_e2e"
cat "$HOME/.ssh/certpush_e2e.pub" >> "$HOME/.ssh/authorized_keys"
chmod 600 "$HOME/.ssh/authorized_keys"
ssh-keyscan -t ed25519 127.0.0.1 > "$HOME/.ssh/certpush_known_hosts" 2>/dev/null
{
  echo "CERTPUSH_E2E_DEVICE=ssh"
  echo "CERTPUSH_E2E_DOMAIN=nginx.certpush.test"
  echo "CERTPUSH_SSH_HOST=127.0.0.1"
  echo "CERTPUSH_SSH_USER=$USER"
  echo "CERTPUSH_SSH_KEY_FILE=$HOME/.ssh/certpush_e2e"
  echo "CERTPUSH_SSH_KNOWN_HOSTS=$HOME/.ssh/certpush_known_hosts"
  echo "CERTPUSH_SSH_CERT_PATH=$dir/cert.pem"
  echo "CERTPUSH_SSH_KEY_PATH=$dir/key.pem"
  echo "CERTPUSH_SSH_RELOAD_CMD=sudo nginx -s reload"
  echo "CERTPUSH_SSH_HTTPS_ADDR=127.0.0.1:8443"
} >> "$GITHUB_ENV"
