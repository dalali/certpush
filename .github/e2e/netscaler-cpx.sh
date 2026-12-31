#!/bin/sh
# Runs NetScaler CPX Express (quay.io/netscaler/netscaler-cpx, the free
# container edition, licensed by default) on the GitHub runner for the
# end-to-end test. CPX speaks the same NITRO API as NetScaler VPX and MPX.
# Starting it needs EULA=yes, NetScaler's licence agreement, which the
# project owner accepted for these CI runs on 2026-12-23.
#
# Setup, as an admin does it: a certificate-key pair "certpush" with a
# self-signed certificate, an SSL load-balancing virtual server on the CPX's
# address port 443 that uses it, and a plain HTTP backend on the runner so
# the virtual server is UP.
set -eu
repo=quay.io/netscaler/netscaler-cpx
tag=${CPX_TAG:-}
if [ -z "$tag" ]; then
  # Newest 14.1 build on quay.io.
  tag=$(curl -fsS "https://quay.io/api/v1/repository/netscaler/netscaler-cpx/tag/?limit=100&onlyActiveTags=true" |
    python3 -c '
import json, re, sys
tags = [t["name"] for t in json.load(sys.stdin)["tags"] if re.fullmatch(r"14\.1-\d+\.\d+", t["name"])]
key = lambda n: [int(x) for x in re.split(r"[.-]", n)]
print(sorted(tags, key=key)[-1])')
fi
echo "NetScaler CPX $tag"
docker pull -q "$repo:$tag"
on_exit() {
  rc=$?
  if [ "$rc" -ne 0 ]; then
    echo "cpx container state: $(docker inspect -f '{{.State.Status}}' cpx 2>/dev/null || echo missing)"
    echo "(cpx log: $(docker logs cpx 2>&1 | wc -l) lines, not printed)"
  fi
  exit "$rc"
}
trap on_exit EXIT
docker run -dt --name cpx --privileged --ulimit core=-1 -e EULA=yes -e CPX_CORES=1 "$repo:$tag"
ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' cpx)
gw=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.Gateway}}{{end}}' cpx)
echo "CPX at $ip, runner at $gw"

# A backend for the virtual server.
mkdir -p /tmp/backend && echo ok >/tmp/backend/index.html
nohup python3 -m http.server 8000 --bind 0.0.0.0 --directory /tmp/backend >/tmp/backend.log 2>&1 &

cli() { docker exec cpx /var/netscaler/bins/cli_script.sh "$1"; }
for i in $(seq 1 90); do
  cli "show ns version" >/dev/null 2>&1 && break
  sleep 2
done
cli "show ns version"
cli "show ns license" | grep -iE "lb|ssl|model|express" || true

# The nsroot password CPX made at first boot.
pw=""
for i in $(seq 1 30); do
  pw=$(docker exec cpx cat /var/deviceinfo/random_id 2>/dev/null || true)
  [ -n "$pw" ] && break
  sleep 2
done
[ -n "$pw" ]
echo "::add-mask::$pw"

# NITRO over HTTPS on CPX's management port: the provider refuses http://.
# Its management certificate is the container's own self-signed one, so
# the provider's insecure setting is on for this job only.
url=""
for i in $(seq 1 60); do
  for u in "https://$ip:9443"; do
    if curl -fsSk -o /dev/null -H "X-NITRO-USER: nsroot" -H "X-NITRO-PASS: $pw" "$u/nitro/v1/config/nsversion"; then
      url=$u; break 2
    fi
  done
  sleep 2
done
[ -n "$url" ]
echo "NITRO at $url"

openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
  -subj /CN=netscaler.certpush.test -addext subjectAltName=DNS:netscaler.certpush.test \
  -keyout /tmp/cpx.key -out /tmp/cpx.crt 2>/dev/null
docker cp /tmp/cpx.crt cpx:/nsconfig/ssl/factory.crt
docker cp /tmp/cpx.key cpx:/nsconfig/ssl/factory.key
cli "enable ns feature lb ssl"
cli "add ssl certKey certpush -cert factory.crt -key factory.key"
cli "add service backend $gw HTTP 8000"
cli "add lb vserver vs-certpush SSL $ip 443"
cli "bind lb vserver vs-certpush backend"
cli "bind ssl vserver vs-certpush -certkeyName certpush"
for i in $(seq 1 60); do
  cli "show lb vserver vs-certpush" | grep -q "State: UP" && break
  sleep 2
done
cli "show lb vserver vs-certpush" | grep -E "State|IP|Port" || true
for i in $(seq 1 30); do
  if echo | openssl s_client -connect "$ip:443" -servername netscaler.certpush.test 2>/dev/null |
    openssl x509 -noout -subject -issuer -enddate; then
    break
  fi
  sleep 1
done
{
  echo "CERTPUSH_E2E_DEVICE=netscaler"
  echo "CERTPUSH_E2E_DOMAIN=netscaler.certpush.test"
  echo "CERTPUSH_NETSCALER_URL=$url"
  echo "CERTPUSH_NETSCALER_USERNAME=nsroot"
  echo "CERTPUSH_NETSCALER_PASSWORD=$pw"
  echo "CERTPUSH_NETSCALER_INSECURE=1"
  echo "CERTPUSH_NETSCALER_VERIFY_ADDR=$ip:443"
  echo "CERTPUSH_E2E_ADDR=$ip:443"
} >>"$GITHUB_ENV"
