#!/bin/bash
# Installs 1Panel v2 on the GitHub runner from its own release package
# (checked against the published checksums), installs OpenResty from
# 1Panel's app store, makes one static website with HTTPS on a throwaway
# certificate, and points the end-to-end test at that website through the
# panel's API (API key auth, the panel on its own self-signed HTTPS).
#
# "diag" as the first argument prints 1Panel's logs instead.
set -euo pipefail
work=${ONEPANEL_WORK:-$RUNNER_TEMP/onepanel}
stamp() { echo "== $(date -u +%H:%M:%S) $*"; }

if [ "${1:-}" = diag ]; then
  sudo systemctl status --no-pager 1panel-core 1panel-agent || true
  sudo journalctl --no-pager -n 120 -u 1panel-core -u 1panel-agent || true
  sudo docker ps -a || true
  sudo find /opt/1panel/log -name '*.log' -newer "$work/stamp" -exec tail -n 40 {} + 2>/dev/null || true
  exit 0
fi

version=${ONEPANEL_VERSION:-v2.6.1}
pinned=15e6c31dabd54cebc5aea67dfe7f207789aa25f79744af48ad27af364f56b276
base=https://resource.fit2cloud.com/1panel/package/v2/stable
pkg=1panel-$version-linux-amd64
mkdir -p "$work"
cd "$work"
touch stamp

stamp "downloading 1Panel $version"
curl -fsSL "$base/$version/release/checksums.txt" -o checksums.txt
curl -fsSL "$base/$version/release/$pkg.tar.gz" -o "$pkg.tar.gz"
grep " $pkg.tar.gz\$" checksums.txt | sha256sum -c -
if [ -z "${ONEPANEL_VERSION:-}" ]; then
  echo "$pinned  $pkg.tar.gz" | sha256sum -c -
fi
tar zxf "$pkg.tar.gz"

stamp "installing 1Panel (non-interactive, Docker already on the runner)"
pw=$(openssl rand -hex 12)
echo "::add-mask::$pw"
entrance=$(openssl rand -hex 6)
echo "::add-mask::$entrance"
port=10086
(cd "$pkg" && sudo PANEL_NON_INTERACTIVE=true PANEL_LANG=en PANEL_INSTALL_DIR=/opt PANEL_PORT=$port \
  PANEL_ENTRANCE="$entrance" PANEL_USERNAME=certpush PANEL_PASSWORD="$pw" PANEL_INSTALL_DOCKER=n \
  bash install.sh --non-interactive) >install.log 2>&1 || { tail -n 60 install.log; exit 1; }
grep -v -i 'password\|entrance\|http' install.log | tail -n 15 || true
sudo systemctl is-active 1panel-core 1panel-agent

# Setup only: turn the API on with a key, for 127.0.0.1, in 1Panel's own
# settings table (the panel's API-key screen writes the same three values),
# then restart the core so nothing stale is cached.
stamp "turning on the API"
key=$(openssl rand -hex 16)
echo "::add-mask::$key"
command -v sqlite3 >/dev/null || sudo apt-get install -y -qq sqlite3 >/dev/null
db=/opt/1panel/db/core.db
setting() {
  sudo sqlite3 "$db" "UPDATE settings SET value='$2' WHERE key='$1';"
  [ "$(sudo sqlite3 "$db" "SELECT count(*) FROM settings WHERE key='$1';")" = 1 ] ||
    sudo sqlite3 "$db" "INSERT INTO settings (key, value) VALUES ('$1', '$2');"
}
setting ApiInterfaceStatus Enable
setting ApiKey "$key"
setting IpWhiteList 127.0.0.1
setting ApiKeyValidityTime 120
sudo sqlite3 "$db" "SELECT key FROM settings WHERE key LIKE 'Api%' OR key = 'IpWhiteList';"
sudo systemctl restart 1panel-core
panel=http://127.0.0.1:$port

# api METHOD PATH [JSON]: one signed API call; prints the reply's data and
# fails on any code but 200.
api() {
  local ts tok out
  ts=$(date +%s)
  tok=$(printf '1panel%s%s' "$key" "$ts" | md5sum | cut -d' ' -f1)
  out=$(curl -ksS -X "$1" -H "1Panel-Token: $tok" -H "1Panel-Timestamp: $ts" \
    -H 'Content-Type: application/json' ${3:+--data "$3"} "$panel$2")
  if [ "$(jq -r .code <<<"$out" 2>/dev/null)" != 200 ]; then
    # Only the call and its code: a message could echo what was sent.
    echo "API $1 $2: code $(jq -r '.code // "none"' <<<"$out" 2>/dev/null || echo unreadable)" >&2
    return 1
  fi
  jq -c '.data' <<<"$out"
}
# The core answers before the agent is up; most calls go through the agent's
# socket.
for i in $(seq 60); do
  sudo test -S /etc/1panel/agent.sock && break
  sleep 2
done
sudo test -S /etc/1panel/agent.sock
for i in $(seq 30); do
  api POST /api/v2/core/settings/search '{}' >/dev/null 2>&1 && break
  sleep 2
done
sleep 5

stamp "panel HTTPS on its own self-signed certificate"
api POST /api/v2/core/settings/ssl/update '{"ssl":"Enable","sslType":"self","domain":"127.0.0.1"}' >/dev/null
panel=https://127.0.0.1:$port
for i in $(seq 30); do
  curl -ksf -o /dev/null "$panel/" && break
  sleep 2
done
echo | openssl s_client -connect 127.0.0.1:$port 2>/dev/null | openssl x509 -noout -subject -issuer

stamp "OpenResty from the app store"
api POST /api/v2/apps/sync/remote '{}' >/dev/null || true
for i in $(seq 60); do
  app=$(api GET /api/v2/apps/openresty 2>/dev/null) && [ "$(jq -r '.id // empty' <<<"$app")" != "" ] && break
  sleep 5
done
# OpenResty comes from the live app store: its newest version, which can
# change from one day to the next (1Panel itself is pinned above).
appid=$(jq -r '.id // empty' <<<"${app:-}")
over=$(jq -r '.versions[0] // empty' <<<"${app:-}")
[ -n "$appid" ] && [ -n "$over" ] || { echo "setup: OpenResty isn't in 1Panel's app store"; exit 1; }
echo "openresty app $appid, version $over"
detail=$(api GET "/api/v2/apps/detail/$appid/$over/app")
did=$(jq -r '.id // empty' <<<"$detail")
[ -n "$did" ] || { echo "setup: no app detail for OpenResty $over"; exit 1; }
# Every form field at its default, as the install form fills them, then the
# two ports.
params=$(jq -c '[(.params.formFields // [])[] | {(.envKey): .default}] | add // {}
  | .PANEL_APP_PORT_HTTP = 80 | .PANEL_APP_PORT_HTTPS = 443
  | if (.WEBSITE_DIR // "") == "" then .WEBSITE_DIR = "/opt/1panel/www" else . end' <<<"$detail")
echo "openresty params: $(jq -c 'keys' <<<"$params")"
api POST /api/v2/apps/install "$(jq -nc --argjson d "$did" --argjson p "$params" '{appDetailId: $d, name: "openresty",
  params: $p, advanced: false, pullImage: true}')" >/dev/null
for i in $(seq 90); do
  st=$(api POST /api/v2/apps/installed/search '{"page":1,"pageSize":10,"type":"openresty"}' 2>/dev/null |
    jq -r '.items[0].status // empty') || true
  [ "$st" = Running ] && break
  sleep 5
done
echo "openresty: ${st:-unknown}"
[ "$st" = Running ]

stamp "a static website with HTTPS"
domain=onepanel.certpush.test
gid=$(api POST /api/v2/groups/search '{"type":"website"}' | jq -r '[.[] | select(.isDefault)][0].id // .[0].id')
api POST /api/v2/websites "$(jq -nc --argjson g "$gid" --arg d "$domain" '{type: "static", alias: "certpush",
  webSiteGroupID: $g, domains: [{domain: $d, port: 80, ssl: false}], appType: "installed"}')" >/dev/null
wid=$(api POST /api/v2/websites/search '{"page":1,"pageSize":10,"name":"certpush","order":"null","orderBy":"created_at"}' |
  jq -r '.items[0].id')
echo "website $wid"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=$domain" \
  -addext "subjectAltName=DNS:$domain" -keyout start.key -out start.pem 2>/dev/null
api POST "/api/v2/websites/$wid/https" "$(jq -nc --argjson w "$wid" --rawfile c start.pem --rawfile k start.key '{websiteId: $w,
  enable: true, type: "manual", importType: "paste", certificate: $c, privateKey: $k, httpConfig: "HTTPAlso",
  SSLProtocol: ["TLSv1.3", "TLSv1.2"],
  algorithm: "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:!aNULL:!eNULL:!EXPORT:!DSS:!DES:!RC4:!3DES:!MD5:!PSK",
  hsts: false, hstsIncludeSubDomains: false, http3: false, httpsPorts: [443]}')" >/dev/null
rm -f start.key
for i in $(seq 30); do
  echo | openssl s_client -connect 127.0.0.1:443 -servername "$domain" 2>/dev/null | grep -q 'BEGIN CERTIFICATE' && break
  sleep 2
done
echo | openssl s_client -connect 127.0.0.1:443 -servername "$domain" 2>/dev/null | openssl x509 -noout -subject -issuer

{
  echo "CERTPUSH_E2E_DEVICE=onepanel"
  echo "CERTPUSH_E2E_DOMAIN=$domain"
  echo "CERTPUSH_E2E_VERIFY_TIMEOUT=2m"
  echo "CERTPUSH_ONEPANEL_URL=$panel"
  echo "CERTPUSH_ONEPANEL_API_KEY=$key"
  echo "CERTPUSH_ONEPANEL_WEBSITE_ID=$wid"
  echo "CERTPUSH_ONEPANEL_VERIFY_ADDR=127.0.0.1:443"
  echo "CERTPUSH_ONEPANEL_INSECURE=true"
  echo "CERTPUSH_E2E_ADDR=127.0.0.1:443"
  echo "ONEPANEL_WORK=$work"
} >>"$GITHUB_ENV"
stamp "ready"
