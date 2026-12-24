#!/bin/bash
# Sets up the GitHub runner as a real mailcow: dockerized host for the
# end-to-end test: mailcow release 2026-12a cloned to the documented folder
# /opt/mailcow-dockerized, configured with its own generate_config.sh, with
# Let's Encrypt off (SKIP_LETS_ENCRYPT=y, as mailcow's "own certificates"
# page asks), ClamAV, SOGo and full-text search off to save time, unbound's
# own health check off (its probes of outside names failed on the runner), and the
# web interface on 127.0.0.1:8443. Root SSH login by key lets the mailcow
# preset run unchanged: it writes data/assets/ssl/cert.pem and key.pem and
# restarts postfix, dovecot and nginx with docker.
set -eu
tag=2026-12a
host=mail.certpush.test
dir=/opt/mailcow-dockerized
sudo apt-get update -qq >/dev/null 2>&1 || { echo "mailcow package metadata refresh failed"; exit 1; }
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssh-server jq >/dev/null 2>&1 || { echo "mailcow test prerequisites failed to install"; exit 1; }
echo 'PermitRootLogin prohibit-password' | sudo tee /etc/ssh/sshd_config.d/00-certpush-e2e.conf >/dev/null
sudo systemctl restart ssh || sudo systemctl restart sshd

sudo git clone -q --depth 1 --branch "$tag" https://github.com/mailcow/mailcow-dockerized "$dir"
cd "$dir"
# generate_config.sh checks out the branch named in MAILCOW_BRANCH: a local
# branch at the release tag keeps the release.
sudo git switch -q -c certpush-e2e
sudo env MAILCOW_HOSTNAME="$host" MAILCOW_TZ=UTC MAILCOW_BRANCH=certpush-e2e SKIP_CLAMD=y ENABLE_IPV6=false ./generate_config.sh </dev/null >/dev/null 2>&1 || { echo "mailcow configuration generation failed"; exit 1; }
sudo sed -i \
  -e 's/^SKIP_LETS_ENCRYPT=.*/SKIP_LETS_ENCRYPT=y/' \
  -e 's/^SKIP_SOGO=.*/SKIP_SOGO=y/' \
  -e 's/^SKIP_FTS=.*/SKIP_FTS=y/' \
  -e 's/^SKIP_UNBOUND_HEALTHCHECK=.*/SKIP_UNBOUND_HEALTHCHECK=y/' \
  -e 's/^HTTP_PORT=.*/HTTP_PORT=8080/' -e 's/^HTTP_BIND=.*/HTTP_BIND=127.0.0.1/' \
  -e 's/^HTTPS_PORT=.*/HTTPS_PORT=8443/' -e 's/^HTTPS_BIND=.*/HTTPS_BIND=127.0.0.1/' \
  mailcow.conf
sudo docker compose pull -q >/dev/null 2>&1 || { echo "mailcow image download failed"; exit 1; }
sudo docker compose up -d --quiet-pull >/dev/null 2>&1 || { echo "mailcow containers failed to start"; exit 1; }

# Wait for nginx-mailcow to serve the web interface, at most 8 minutes.
i=0
until code=$(curl -sk -o /dev/null -w '%{http_code}' --resolve "$host:8443:127.0.0.1" "https://$host:8443/") && [ "$code" = 200 ]; do
  i=$((i + 1))
  if [ $i -gt 96 ]; then
    echo "mailcow web interface not up after 8 minutes" >&2
    exit 1
  fi
  sleep 5
done
echo "mailcow up after about $((i * 5)) s"

mkdir -p -m 700 "$HOME/.ssh"
ssh-keygen -q -t ed25519 -N '' -f "$HOME/.ssh/certpush_mailcow"
sudo install -d -m 700 /root/.ssh
sudo tee -a /root/.ssh/authorized_keys <"$HOME/.ssh/certpush_mailcow.pub" >/dev/null
sudo chmod 600 /root/.ssh/authorized_keys
ssh-keyscan -t ed25519 127.0.0.1 >"$HOME/.ssh/certpush_mailcow_known_hosts" 2>/dev/null
ssh -i "$HOME/.ssh/certpush_mailcow" -o UserKnownHostsFile="$HOME/.ssh/certpush_mailcow_known_hosts" \
  -o StrictHostKeyChecking=yes -o BatchMode=yes -l root 127.0.0.1 'id -un' >/dev/null 2>&1 || { echo "mailcow SSH check failed"; exit 1; }
echo | openssl s_client -connect 127.0.0.1:8443 -servername "$host" 2>/dev/null | openssl x509 -noout 2>/dev/null || { echo "mailcow certificate readiness failed"; exit 1; }
echo "mailcow TLS and SSH setup passed"
{
  echo "CERTPUSH_E2E_DEVICE=mailcow"
  echo "CERTPUSH_E2E_DOMAIN=$host"
  echo "CERTPUSH_SSH_HOST=127.0.0.1"
  echo "CERTPUSH_SSH_KEY_FILE=$HOME/.ssh/certpush_mailcow"
  echo "CERTPUSH_SSH_KNOWN_HOSTS=$HOME/.ssh/certpush_mailcow_known_hosts"
  echo "CERTPUSH_SSH_HTTPS_ADDR=127.0.0.1:8443"
} >>"$GITHUB_ENV"
printf "CERTPUSH_E2E_ADDR=127.0.0.1:8443\nCERTPUSH_E2E_CHAIN=1\n" >>"$GITHUB_ENV"
