#!/bin/bash
# Installs XCP-ng from the official ISO into a QEMU VM on the GitHub runner
# with an answer file (XCP-ng's documented unattended install), boots it and
# writes the CERTPUSH_XCPNG_* settings for the end-to-end test. XAPI serves
# its own self-signed certificate on 443, forwarded to 127.0.0.1:8443.
#
# XCPNG_ISO_URL picks the release; XCPNG_SHA256 (required) pins the image.
# $RUNNER_TEMP/xcpng/disk.qcow2 and rootpw, if both are there, are an
# already installed host and the install is skipped (for local reruns).
set -euo pipefail
url=${XCPNG_ISO_URL:?set XCPNG_ISO_URL}
want=${XCPNG_SHA256:?set XCPNG_SHA256 to the sha256 of the ISO}
work=$RUNNER_TEMP/xcpng
mkdir -p "$work"
cd "$work"
sudo apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq qemu-system-x86 qemu-utils libarchive-tools >/dev/null
sudo chmod 666 /dev/kvm

# The root password is made here for this run and stored next to the disk,
# so a cached disk keeps working; it never leaves the runner.
if [ -f disk.qcow2 ] && [ -f rootpw ]; then
  echo "Using the installed XCP-ng disk from the cache"
else
  rm -f disk.qcow2 rootpw
  curl -fsSL --max-time 900 -o xcpng.iso "$url"
  got=$(sha256sum xcpng.iso | cut -d' ' -f1)
  if [ "$got" != "$want" ]; then
    echo "ISO $url has sha256 $got, not XCPNG_SHA256 $want; not booting it"; exit 1
  fi
  echo "ISO $url sha256 $got (matches XCPNG_SHA256)"
  bsdtar -xf xcpng.iso boot/xen.gz boot/vmlinuz install.img
  gunzip -f boot/xen.gz
  openssl rand -hex 12 > rootpw
  pw=$(cat rootpw)
  echo "::add-mask::$pw"
  mkdir -p www
  cat > www/answerfile.xml <<XML
<?xml version="1.0"?>
<installation mode="fresh" srtype="ext">
  <primary-disk guest-storage="no">sda</primary-disk>
  <keymap>us</keymap>
  <root-password type="plaintext">$pw</root-password>
  <source type="local"/>
  <admin-interface name="eth0" proto="dhcp"/>
  <timezone>UTC</timezone>
</installation>
XML
  (cd www && python3 -m http.server 8099 --bind 127.0.0.1 >/dev/null 2>&1 &)
  qemu-img create -f qcow2 disk.qcow2 64G >/dev/null
  # Xen boots by multiboot with the installer's kernel and image as modules;
  # the answer file comes from the runner (10.0.2.2 inside QEMU's network).
  # -no-reboot makes QEMU exit when the installer reboots.
  echo "Installing XCP-ng (log: $work/install.log)"
  if ! timeout 25m qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 4096 -no-reboot \
      -kernel boot/xen -append "dom0_mem=2048M,max:2048M com1=115200,8n1 console=com1,vga" \
      -initrd "boot/vmlinuz console=hvc0 answerfile=http://10.0.2.2:8099/answerfile.xml install,install.img" \
      -drive file=xcpng.iso,media=cdrom,if=ide,index=1 \
      -device ahci,id=ahci -drive file=disk.qcow2,if=none,id=d0,format=qcow2 -device ide-hd,drive=d0,bus=ahci.0 \
      -netdev user,id=n0 -device e1000,netdev=n0 \
      -display none -serial file:install.log -monitor none; then
    echo "The install did not finish in 25 minutes"; tail -c 4000 install.log; exit 1
  fi
  tail -c 1500 install.log
  rm -f xcpng.iso install.img
fi
pw=$(cat rootpw)
echo "::add-mask::$pw"

qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 4096 \
  -device ahci,id=ahci -drive file=disk.qcow2,if=none,id=d0,format=qcow2 -device ide-hd,drive=d0,bus=ahci.0 \
  -netdev user,id=n0,hostfwd=tcp:127.0.0.1:8443-:443 -device e1000,netdev=n0 \
  -display none -serial file:boot.log -monitor none -daemonize -pidfile qemu.pid

echo "Waiting for XAPI on 127.0.0.1:8443"
ok=
for i in $(seq 1 120); do
  if curl -sk -o /dev/null --max-time 5 https://127.0.0.1:8443/; then ok=1; break; fi
  sleep 5
done
[ -n "$ok" ] || { echo "XAPI did not answer in 10 minutes"; tail -c 3000 boot.log; exit 1; }
# XAPI answers HTTPS before it takes logins; retry the login for a while.
uuid=
for i in $(seq 1 60); do
  uuid=$(PW="$pw" python3 -I - <<'PY' || true
import json, os, re, ssl, urllib.request
ctx = ssl._create_unverified_context()
def call(method, *params):
    req = urllib.request.Request("https://127.0.0.1:8443/jsonrpc",
        data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params)}).encode(),
        headers={"Content-Type": "application/json"})
    r = json.load(urllib.request.urlopen(req, context=ctx, timeout=20))
    if r.get("error"):
        # Only the method and, if it is a plain name, the error code: the
        # rest of XAPI's error can hold the session or other data.
        msg = r["error"].get("message", "") if isinstance(r["error"], dict) else ""
        known = {"SESSION_AUTHENTICATION_FAILED", "SESSION_INVALID", "HOST_IS_SLAVE",
                 "PERMISSION_DENIED", "RBAC_PERMISSION_DENIED", "UUID_INVALID",
                 "HANDLE_INVALID", "MESSAGE_METHOD_UNKNOWN", "HOST_OFFLINE",
                 "MESSAGE_PARAMETER_COUNT_MISMATCH", "INTERNAL_ERROR"}
        code = msg if msg in known else "an error"
        raise SystemExit("xapi: %s failed: %s" % (method, code))
    return r["result"]
s = call("session.login_with_password", "root", os.environ["PW"], "1.0", "certpush-ci")
hosts = call("host.get_all", s)
import sys, datetime
t = call("host.get_servertime", s, hosts[0])
sys.stderr.write("XCP-ng host time %s, runner time %s\n" % (t, datetime.datetime.utcnow().strftime("%Y%m%dT%H:%M:%SZ")))
print(call("host.get_uuid", s, hosts[0]))
call("session.logout", s)
PY
)
  [ -n "$uuid" ] && break
  sleep 5
done
[ -n "$uuid" ] || { echo "Could not log in to XAPI"; exit 1; }
echo "XCP-ng host $uuid"
echo | openssl s_client -connect 127.0.0.1:8443 2>/dev/null | openssl x509 -noout -subject -enddate
{
  echo "CERTPUSH_E2E_DEVICE=xcpng"
  echo "CERTPUSH_E2E_DOMAIN=xcpng.certpush.test"
  echo "CERTPUSH_XCPNG_URL=https://127.0.0.1:8443"
  echo "CERTPUSH_XCPNG_USERNAME=root"
  echo "CERTPUSH_XCPNG_PASSWORD=$pw"
  echo "CERTPUSH_XCPNG_HOST_UUID=$uuid"
  echo "CERTPUSH_XCPNG_INSECURE=true"
  echo "CERTPUSH_E2E_ADDR=127.0.0.1:8443"
  echo "CERTPUSH_E2E_CHAIN=1"
  echo "CERTPUSH_E2E_RSA_ONLY=1"
} >> "$GITHUB_ENV"
