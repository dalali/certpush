#!/bin/sh
# Starts the official GitLab CE image as a real GitLab host for the
# end-to-end test: external_url https://gitlab.certpush.test, GitLab's own
# Let's Encrypt off and a self-signed certificate to start with, as GitLab's
# "Configure SSL for a Linux package installation" describes. HTTPS is
# published on 127.0.0.1:8443. The image's own sshd only lets the git user
# in, so a second sshd on port 2222 inside the container takes root logins by
# key (test setup only). The gitlab preset's paths and "gitlab-ctl hup
# nginx" are used unchanged.
set -eu
image=gitlab/gitlab-ce:19.7.0-ce.0
host=gitlab.certpush.test
cfg=$(mktemp -d)
sudo install -d -m 755 "$cfg/ssl"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=gitlab-factory \
  -keyout "$cfg/k.pem" -out "$cfg/c.pem" 2>/dev/null
sudo install -m 644 "$cfg/c.pem" "$cfg/ssl/$host.crt"
sudo install -m 600 "$cfg/k.pem" "$cfg/ssl/$host.key"
rm -f "$cfg/k.pem" "$cfg/c.pem"

docker pull -q "$image" >/dev/null 2>&1 || { echo "GitLab image download failed"; exit 1; }
docker run -d --name gitlab --hostname "$host" --shm-size 256m \
  -p 127.0.0.1:8443:443 -p 127.0.0.1:2222:2222 \
  -v "$cfg:/etc/gitlab" \
  -e GITLAB_OMNIBUS_CONFIG="external_url 'https://$host'; letsencrypt['enable'] = false; prometheus_monitoring['enable'] = false" \
  "$image" >/dev/null 2>&1 || { echo "GitLab container failed to start"; exit 1; }

# Wait for GitLab to be healthy, at most 11 minutes. /-/health answers only
# from GitLab's monitoring allowlist (127.0.0.0/8), so ask from inside the
# container: through the published port it sees the bridge address and
# answers 404.
i=0
until code=$(docker exec gitlab /opt/gitlab/embedded/bin/curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1/-/health 2>/dev/null) && [ "$code" = 200 ]; do
  i=$((i + 1))
  if [ $i -gt 132 ]; then
    echo "GitLab not healthy after 11 minutes" >&2
    exit 1
  fi
  sleep 5
done
echo "GitLab healthy after about $((i * 5)) s"
curl -sk -o /dev/null https://127.0.0.1:8443/users/sign_in 2>/dev/null || { echo "GitLab sign-in listener did not answer"; exit 1; }

mkdir -p -m 700 "$HOME/.ssh"
ssh-keygen -q -t ed25519 -N '' -f "$HOME/.ssh/certpush_gitlab"
docker exec -i gitlab sh -c 'install -d -m 700 /root/.ssh && cat > /root/.ssh/authorized_keys && chmod 600 /root/.ssh/authorized_keys && mkdir -p /run/sshd' \
  <"$HOME/.ssh/certpush_gitlab.pub" >/dev/null 2>&1 || { echo "GitLab SSH key setup failed"; exit 1; }
docker exec gitlab /usr/sbin/sshd -p 2222 -h /etc/gitlab/ssh_host_ed25519_key \
  -o PermitRootLogin=prohibit-password -o PasswordAuthentication=no -o UsePAM=no \
  -o AuthorizedKeysFile=/root/.ssh/authorized_keys -o AuthorizedKeysCommand=none -o PidFile=/run/sshd-certpush.pid >/dev/null 2>&1 || { echo "GitLab test SSH server failed to start"; exit 1; }
for i in 1 2 3 4 5; do
  ssh-keyscan -p 2222 -t ed25519 127.0.0.1 >"$HOME/.ssh/certpush_gitlab_known_hosts" 2>/dev/null && [ -s "$HOME/.ssh/certpush_gitlab_known_hosts" ] && break
  sleep 1
done
ssh -p 2222 -i "$HOME/.ssh/certpush_gitlab" -o UserKnownHostsFile="$HOME/.ssh/certpush_gitlab_known_hosts" \
  -o StrictHostKeyChecking=yes -o BatchMode=yes -l root 127.0.0.1 'id -un && gitlab-ctl status nginx' >/dev/null 2>&1 || { echo "GitLab SSH/service check failed"; exit 1; }
echo | openssl s_client -connect 127.0.0.1:8443 -servername "$host" 2>/dev/null | openssl x509 -noout 2>/dev/null || { echo "GitLab certificate readiness failed"; exit 1; }
echo "GitLab TLS and SSH setup passed"
{
  echo "CERTPUSH_E2E_DEVICE=gitlab"
  echo "CERTPUSH_E2E_DOMAIN=$host"
  echo "CERTPUSH_SSH_HOST=127.0.0.1:2222"
  echo "CERTPUSH_SSH_KEY_FILE=$HOME/.ssh/certpush_gitlab"
  echo "CERTPUSH_SSH_KNOWN_HOSTS=$HOME/.ssh/certpush_gitlab_known_hosts"
  echo "CERTPUSH_SSH_HTTPS_ADDR=127.0.0.1:8443"
} >>"$GITHUB_ENV"
printf "CERTPUSH_E2E_ADDR=127.0.0.1:8443\nCERTPUSH_E2E_CHAIN=1\n" >>"$GITHUB_ENV"
