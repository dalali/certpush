#!/bin/sh
# Sets up UniFi OS Server (Ubiquiti's free self-hosted UniFi OS; no UI
# account needed) on the GitHub runner as a real UniFi OS host for the
# end-to-end test. It installs from Ubiquiti's firmware API and checks the
# published sha256. UniFi OS Server runs the same unifi-core as the UniFi
# OS consoles (UDM, UCG, Cloud Key) in a rootless podman container, but
# unlike the consoles it has no SSH server. So OpenSSH is added inside the
# container, and the runner reaches it through `podman exec ... sshd -i`
# behind socat on 127.0.0.1:2222. The unifi preset's user, paths and reload
# command (systemctl restart unifi-core) run unchanged, and the test checks
# the certificate that UniFi OS then serves on 11443.
set -eu
sudo apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq podman uidmap slirp4netns jq socat >/dev/null
api="https://fw-update.ubnt.com/api/firmware-latest?filter=eq~~product~~unifi-os-server&filter=eq~~platform~~linux-x64"
meta=$(curl -fsS "$api")
url=$(echo "$meta" | jq -r '._embedded.firmware[0]._links.data.href')
sha=$(echo "$meta" | jq -r '._embedded.firmware[0].sha256_checksum')
ver=$(echo "$meta" | jq -r '._embedded.firmware[0].version')
echo "UniFi OS Server $ver from $url"
cd "$RUNNER_TEMP"
curl -fsSL -o uos.bin "$url"
echo "$sha  uos.bin" | sha256sum -c
chmod +x uos.bin
yes y | sudo ./uos.bin || true
# The container runs rootless as the uosserver user.
uid=$(id -u uosserver)
env="XDG_RUNTIME_DIR=/run/user/$uid XDG_CONFIG_HOME=/home/uosserver/.config XDG_DATA_HOME=/home/uosserver/.local/share"
uos() { sudo -iu uosserver bash -c "export $env; cd ~; $*"; }
sudo loginctl enable-linger uosserver || true
for i in $(seq 1 60); do
  uos podman ps --format '{{.Names}}' 2>/dev/null | grep -q uosserver && break
  sleep 5
done
for i in $(seq 1 60); do
  curl -ks -o /dev/null -w '%{http_code}\n' https://127.0.0.1:11443/ | grep -qE '^(200|302|301)$' && break
  sleep 5
done
echo "--- factory certificate"
echo | openssl s_client -connect 127.0.0.1:11443 2>/dev/null | openssl x509 -noout -subject -issuer -enddate || true

mkdir -p -m 700 "$HOME/.ssh"
ssh-keygen -q -t ed25519 -N '' -f "$HOME/.ssh/certpush_unifi"
pub=$(cat "$HOME/.ssh/certpush_unifi.pub")
cat >/tmp/inside.sh <<IN
set -e
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
# Keep the package from starting or enabling sshd as a service; the runner
# starts one per connection instead.
printf '#!/bin/sh\nexit 101\n' >/usr/sbin/policy-rc.d
chmod +x /usr/sbin/policy-rc.d
# openssh-server's post-install script fails in this container ("cp:
# preserving permissions ... Invalid argument", from the ACLs on its
# volumes), after the files are in place; finish its one needed step here.
apt-get install -y -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold openssh-server >/tmp/apt.log 2>&1 || tail -n 8 /tmp/apt.log
test -x /usr/sbin/sshd
[ -s /etc/ssh/sshd_config ] || cp --no-preserve=all /usr/share/openssh/sshd_config /etc/ssh/sshd_config
rm -f /usr/sbin/policy-rc.d
ssh-keygen -A
mkdir -p /run/sshd /root/.ssh
chmod 700 /root/.ssh
echo '$pub' >/root/.ssh/authorized_keys
chmod 600 /root/.ssh/authorized_keys
ls -l /data/unifi-core/config/unifi-core.crt /data/unifi-core/config/unifi-core.key
systemctl is-active unifi-core
IN
uos "podman exec -i uosserver sh" </tmp/inside.sh
# sshd in inetd mode, one per connection, inside the container.
cat >/tmp/uos-sshd.sh <<IN
#!/bin/sh
exec sudo -iu uosserver bash -c "export $env; podman exec -i uosserver /usr/sbin/sshd -i -o PermitRootLogin=prohibit-password"
IN
chmod +x /tmp/uos-sshd.sh
nohup socat TCP-LISTEN:2222,bind=127.0.0.1,reuseaddr,fork EXEC:/tmp/uos-sshd.sh >/tmp/socat.log 2>&1 &
sleep 2
ssh-keyscan -p 2222 -t ed25519 127.0.0.1 >"$HOME/.ssh/certpush_unifi_known_hosts" 2>/dev/null
ssh -p 2222 -i "$HOME/.ssh/certpush_unifi" -o UserKnownHostsFile="$HOME/.ssh/certpush_unifi_known_hosts" \
  -o StrictHostKeyChecking=yes -o BatchMode=yes root@127.0.0.1 'id -un; cat /etc/debian_version'
{
  echo "CERTPUSH_E2E_DEVICE=unifi"
  echo "CERTPUSH_E2E_DOMAIN=unifi.certpush.test"
  echo "CERTPUSH_SSH_HOST=127.0.0.1:2222"
  echo "CERTPUSH_SSH_KEY_FILE=$HOME/.ssh/certpush_unifi"
  echo "CERTPUSH_SSH_KNOWN_HOSTS=$HOME/.ssh/certpush_unifi_known_hosts"
  echo "CERTPUSH_SSH_HTTPS_ADDR=127.0.0.1:11443"
  echo "CERTPUSH_E2E_ADDR=127.0.0.1:11443"
  echo "CERTPUSH_E2E_VERIFY_TIMEOUT=2m"
  echo "CERTPUSH_E2E_CHAIN=1"
  echo "CERTPUSH_E2E_RSA_ONLY=1"
} >>"$GITHUB_ENV"
