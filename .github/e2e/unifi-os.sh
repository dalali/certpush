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
uos() { sudo su -s /bin/sh uosserver -c "cd ~; $*"; }
for i in $(seq 1 60); do
  uos podman ps --format '{{.Names}}' | grep -q uosserver && break
  sleep 5
done
uos podman ps
ex() { uos podman exec uosserver sh -c "'$1'"; }
for i in $(seq 1 60); do
  curl -ks -o /dev/null -w '%{http_code}\n' https://127.0.0.1:11443/ | grep -qE '^(200|302|301)$' && break
  sleep 5
done
echo "--- served certificate"
echo | openssl s_client -connect 127.0.0.1:11443 2>/dev/null | openssl x509 -noout -subject -issuer -enddate || true
echo "--- inside"
ex "cat /etc/os-release | head -3; ls -la /data/unifi-core/config/ 2>&1; systemctl is-active unifi-core 2>&1; command -v sshd dropbear 2>&1; ls /etc/ssh 2>&1 | head; ps aux | grep -E \"ssh|nginx|unifi-core\" | grep -v grep | head; ls /data 2>&1; grep -rn ssl_certificate /etc/nginx 2>/dev/null | head"
