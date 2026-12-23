#!/bin/sh
# Runs Portainer CE (the official portainer/portainer-ce image) on the
# GitHub runner for the end-to-end test, set up the way an admin does it:
# the first admin user, then an API access token. Portainer serves its own
# self-signed certificate on 9443.
set -eu
image=portainer/portainer-ce:${PORTAINER_VERSION:-2.45.6}
docker pull -q "$image"
docker run -d --name portainer --network host -v /var/run/docker.sock:/var/run/docker.sock \
  "$image" >/dev/null
pw=$(openssl rand -hex 16)
echo "::add-mask::$pw"
ok=""
for i in $(seq 1 60); do
  if curl -ksf -o /dev/null https://127.0.0.1:9443/api/system/status; then ok=1; break; fi
  sleep 1
done
if [ -z "$ok" ]; then
  echo "--- Portainer did not answer"; docker logs --tail 80 portainer; exit 1
fi
curl -ksfS https://127.0.0.1:9443/api/system/status | python3 -c 'import json,sys; print("Portainer", json.load(sys.stdin).get("Version"))'
# Portainer applies CSRF protection to requests without an API key or bearer
# token (the first admin's setup and the login), as a browser sees them: a
# token from a GET, with its cookie, and a same-origin Referer.
base=https://127.0.0.1:9443
jar=$RUNNER_TEMP/portainer.jar
csrf=$(curl -ks -c "$jar" -D - -o /dev/null "$base/" | tr -d '\r' | sed -n 's/^[Xx]-[Cc][Ss][Rr][Ff]-[Tt]oken: *//p' | head -1)
post() { # path body [extra header]
  out=$(curl -ks -b "$jar" -c "$jar" -X POST "$base$1" -H 'Content-Type: application/json' \
    -H "X-CSRF-Token: $csrf" -H "Referer: $base/" -H "Origin: $base" ${3:+-H "$3"} \
    -d "$2" -w '\n%{http_code}')
  code=$(printf '%s\n' "$out" | tail -n1)
  body=$(printf '%s\n' "$out" | sed '$d')
  case "$code" in 2*) printf '%s' "$body" ;; *) echo "POST $1: HTTP $code: $(printf '%s' "$body" | head -c 300)" >&2; return 1 ;; esac
}
# Newer Portainer prints a one-time setup token in its log at startup and
# wants it with the first admin's setup, as the setup page asks for it.
setup=$(docker logs portainer 2>&1 | sed 's/\x1b\[[0-9;]*m//g' | sed -n 's/^ *setup_token=\([A-Za-z0-9_-]*\).*/\1/p' | tail -n1)
if [ -n "$setup" ]; then
  echo "::add-mask::$setup"
  echo "using the setup token from Portainer's log"
  post /api/users/admin/init "{\"Username\":\"admin\",\"Password\":\"$pw\"}" "X-Setup-Token: $setup" >/dev/null
else
  post /api/users/admin/init "{\"Username\":\"admin\",\"Password\":\"$pw\"}" >/dev/null
fi
jwt=$(post /api/auth "{\"Username\":\"admin\",\"Password\":\"$pw\"}" | python3 -c 'import json,sys; print(json.load(sys.stdin)["jwt"])')
echo "::add-mask::$jwt"
key=$(post /api/users/1/tokens "{\"password\":\"$pw\",\"description\":\"certpush\"}" "Authorization: Bearer $jwt" |
  python3 -c 'import json,sys; print(json.load(sys.stdin)["rawAPIKey"])')
echo "::add-mask::$key"
echo | openssl s_client -connect 127.0.0.1:9443 2>/dev/null | openssl x509 -noout -subject -issuer -enddate || true
{
  echo "CERTPUSH_E2E_DEVICE=portainer"
  echo "CERTPUSH_E2E_DOMAIN=portainer.certpush.test"
  echo "CERTPUSH_PORTAINER_URL=https://127.0.0.1:9443"
  echo "CERTPUSH_PORTAINER_API_KEY=$key"
  echo "CERTPUSH_PORTAINER_INSECURE=true"
  echo "CERTPUSH_E2E_ADDR=127.0.0.1:9443"
} >>"$GITHUB_ENV"
