#!/bin/sh
# Boots MikroTik's Cloud Hosted Router (RouterOS 7 for virtual machines) in
# QEMU on the GitHub runner for the end-to-end test. CHR runs at its free
# licence level without an account (1 Mbit/s upload per interface). On first
# boot, as an administrator would: admin gets an SSH key and a random
# password, and www-ssl gets a self-signed certificate made on the router.
# QEMU forwards 127.0.0.1:2222 to SSH (22) and 127.0.0.1:8443 to www-ssl
# (443).
#
# CHR_VERSION picks the release ("stable" for the newest stable one);
# CHR_SHA256 pins the image when set.
set -eu
ver=${CHR_VERSION:?set CHR_VERSION}
if [ "$ver" = stable ]; then
  ver=$(curl -fsSL https://upgrade.mikrotik.com/routeros/NEWESTa7.stable | cut -d' ' -f1)
  echo "newest stable RouterOS: $ver"
fi
mkdir -p -m 700 "$HOME/.ssh"
work=${CHR_WORK:-$RUNNER_TEMP/chr}
mkdir -p "$work"
cd "$work"
start=$(date +%s)
url=https://download.mikrotik.com/routeros/$ver/chr-$ver.img.zip
curl -fsSLO "$url"
got=$(sha256sum "chr-$ver.img.zip" | cut -d' ' -f1)
echo "image: $url"
echo "sha256: $got"
if [ -n "${CHR_SHA256:-}" ] && [ "$got" != "$CHR_SHA256" ]; then
  echo "sha256 doesn't match the pinned CHR_SHA256 $CHR_SHA256"
  exit 1
fi
unzip -o -q "chr-$ver.img.zip"

sudo apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq qemu-system-x86 sshpass >/dev/null
accel=tcg
if [ -e /dev/kvm ]; then
  echo 'KERNEL=="kvm", GROUP="kvm", MODE="0666", OPTIONS+="static_node=kvm"' | sudo tee /etc/udev/rules.d/99-kvm4all.rules >/dev/null
  sudo udevadm control --reload-rules
  sudo udevadm trigger --name-match=kvm
  sleep 1
  [ -w /dev/kvm ] || sudo chmod 666 /dev/kvm
  [ -w /dev/kvm ] && accel=kvm
fi
echo "accelerator: $accel"
cpu=max
[ "$accel" = kvm ] && cpu=host
qemu-system-x86_64 -machine q35,accel=$accel -cpu $cpu -smp 2 -m 512 \
  -drive file="chr-$ver.img",format=raw,if=virtio \
  -netdev user,id=wan,hostfwd=tcp:127.0.0.1:2222-:22,hostfwd=tcp:127.0.0.1:8443-:443 \
  -device virtio-net-pci,netdev=wan \
  -display none -serial file:"$work/serial.log" -pidfile "$work/qemu.pid" -daemonize

kh=$HOME/.ssh/certpush_mikrotik_known_hosts
key=$HOME/.ssh/certpush_mikrotik
ssh-keygen -q -t ed25519 -N '' -f "$key"
first() { # admin with the factory blank password
  sshpass -p '' ssh -p 2222 -o UserKnownHostsFile="$kh" -o StrictHostKeyChecking=yes \
    -o PreferredAuthentications=password,keyboard-interactive -o PubkeyAuthentication=no \
    -o ConnectTimeout=5 admin@127.0.0.1 "$@"
}
sshw() {
  ssh -p 2222 -i "$key" -o UserKnownHostsFile="$kh" -o StrictHostKeyChecking=yes \
    -o BatchMode=yes -o ConnectTimeout=5 admin@127.0.0.1 "$@"
}
ok=
for i in $(seq 1 120); do
  if ssh-keyscan -T 3 -p 2222 127.0.0.1 >"$kh.tmp" 2>/dev/null && [ -s "$kh.tmp" ]; then
    mv "$kh.tmp" "$kh"
    if first '/system resource print' 2>/dev/null; then ok=1; break; fi
  fi
  sleep 2
done
if [ -z "$ok" ]; then
  echo "CHR didn't accept SSH; serial console:"
  cat "$work/serial.log"
  exit 1
fi
echo "booted and SSH ready after $(($(date +%s) - start))s"

sshpass -p '' scp -P 2222 -o UserKnownHostsFile="$kh" -o StrictHostKeyChecking=yes \
  -o PreferredAuthentications=password,keyboard-interactive -o PubkeyAuthentication=no \
  "$key.pub" admin@127.0.0.1:certpush.pub
first '/user ssh-keys import public-key-file=certpush.pub user=admin'
sleep 1
sshw '/user ssh-keys print'
pw=$(openssl rand -hex 16)
sshw "/user set admin password=$pw"
if first ':put x' 2>/dev/null; then echo "admin still logs in without a password"; exit 1; fi

# The factory certificate: a local CA and a server certificate signed by
# it, made on the router as the RouterOS manual shows for www-ssl.
# RouterOS prints console errors without an exit status, so check output.
ros() {
  out=$(sshw "$@")
  printf '%s\n' "$out"
  case "$out" in *failure*|*"no such item"*|*"does not match"*|*"syntax error"*|*"bad command"*) echo "RouterOS refused: $*"; exit 1 ;; esac
}
ros '/certificate add name=factory-ca common-name=factory-ca days-valid=365 key-usage=key-cert-sign,crl-sign'
ros '/certificate sign factory-ca'
ros '/certificate add name=factory common-name=mikrotik.certpush.test subject-alt-name=DNS:mikrotik.certpush.test days-valid=365 key-usage=digital-signature,key-encipherment,tls-server'
ros '/certificate sign factory ca=factory-ca'
for i in $(seq 1 30); do
  [ "$(sshw ':put [/certificate get [find where name=factory] private-key]' | tr -d '\r\n ')" = true ] && break
  sleep 2
done
ros '/ip service set www-ssl certificate=factory disabled=no'
for i in $(seq 1 30); do
  if echo | openssl s_client -connect 127.0.0.1:8443 2>/dev/null | openssl x509 -noout -subject -issuer -enddate; then
    break
  fi
  sleep 2
done
echo "--- versions"
sshw '/system resource print; /system license print'
sshw '/ip service print; /certificate print'
{
  echo "CERTPUSH_E2E_DEVICE=mikrotik"
  echo "CERTPUSH_E2E_DOMAIN=mikrotik.certpush.test"
  echo "CERTPUSH_E2E_VERIFY_TIMEOUT=1m"
  echo "CERTPUSH_MIKROTIK_HOST=127.0.0.1:2222"
  echo "CERTPUSH_MIKROTIK_USER=admin"
  echo "CERTPUSH_MIKROTIK_KEY_FILE=$key"
  echo "CERTPUSH_MIKROTIK_KNOWN_HOSTS=$kh"
  echo "CERTPUSH_MIKROTIK_HTTPS_ADDR=127.0.0.1:8443"
} >>"$GITHUB_ENV"
