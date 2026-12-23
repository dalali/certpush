#!/bin/sh
# Installs UniFi OS Server (Ubiquiti's free self-hosted UniFi OS, no UI
# account needed) on the GitHub runner, from Ubiquiti's firmware API with its
# published sha256. Discovery stage: report what the console runs.
set -eu
sudo apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq podman uidmap slirp4netns jq >/dev/null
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
uos() { sudo -iu uosserver bash -c "export XDG_RUNTIME_DIR=/run/user/$uid XDG_CONFIG_HOME=/home/uosserver/.config XDG_DATA_HOME=/home/uosserver/.local/share; cd ~; $*"; }
sudo loginctl enable-linger uosserver || true
uos 'echo HOME=$HOME; id' || true
for i in $(seq 1 60); do
  uos podman ps --format '{{.Names}}' 2>/dev/null | grep -q uosserver && break
  sleep 5
done
uos podman ps || true
for i in $(seq 1 60); do
  curl -ks -o /dev/null -w '%{http_code}\n' https://127.0.0.1:11443/ | grep -qE '^(200|302|301)$' && break
  sleep 5
done
echo "--- served certificate"
echo | openssl s_client -connect 127.0.0.1:11443 2>/dev/null | openssl x509 -noout -subject -issuer -enddate || true
echo "--- inside"
cat >/tmp/inside.sh <<'IN'
head -3 /etc/os-release
ls -la /data/unifi-core/config/
systemctl is-active unifi-core
command -v sshd dropbear
ls /etc/ssh | head
ps aux | grep -E 'ssh|nginx|unifi-core' | grep -v grep | head
ls /data
grep -rn ssl_certificate /etc/nginx 2>/dev/null | head
IN
uos "podman exec -i uosserver sh" </tmp/inside.sh || true
