#!/bin/bash
# Boots the latest VyOS rolling live ISO (vyos/vyos-nightly-build on GitHub)
# under QEMU on the runner for the end-to-end test, with its kernel's console
# on the serial port, and turns on the HTTPS API (self-signed certificate to
# start) and SSH for the vyos user by key. HTTPS is published on
# 127.0.0.1:8443 and SSH on 127.0.0.1:8022; the vyos preset runs unchanged.
set -euo pipefail
dir="$RUNNER_TEMP/vyos"
mkdir -p "$dir"
sudo apt-get update -qq
sudo apt-get install -y -qq qemu-system-x86 libarchive-tools >/dev/null
echo 'KERNEL=="kvm", GROUP="kvm", MODE="0666", OPTIONS+="static_node=kvm"' | sudo tee /etc/udev/rules.d/99-kvm4all.rules >/dev/null
sudo udevadm control --reload-rules
sudo udevadm trigger --name-match=kvm

tag=$(gh release view -R vyos/vyos-nightly-build --json tagName -q .tagName)
gh release download "$tag" -R vyos/vyos-nightly-build -p '*-generic-amd64.iso' -D "$dir"
iso=$(ls "$dir"/*-generic-amd64.iso)
echo "VyOS $tag: $(basename "$iso")"
bsdtar -xf "$iso" -C "$dir" live/vmlinuz live/initrd.img boot/grub/grub.cfg 2>/dev/null || bsdtar -xf "$iso" -C "$dir"
ls "$dir/live" | head
# The live entry's kernel options, with the console moved to the serial port.
opts=$(grep -m1 -E '^\s*linux\s+/live/vmlinuz' "$dir/boot/grub/grub.cfg" | sed -E 's/^\s*linux\s+\/live\/vmlinuz[^ ]*\s*//; s/console=[^ ]*//g; s/findiso=[^ ]*//g')
[ -n "$opts" ] || opts="boot=live components hostname=vyos username=live nopersistence noautologin nonetworking union=overlay"
echo "kernel options: $opts console=ttyS0,115200"
qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 2048 \
  -kernel "$dir/live/vmlinuz" -initrd "$dir/live/initrd.img" -append "$opts console=ttyS0,115200" \
  -cdrom "$iso" \
  -netdev user,id=n0,hostfwd=tcp:127.0.0.1:8443-:443,hostfwd=tcp:127.0.0.1:8022-:22 -device virtio-net-pci,netdev=n0 \
  -serial telnet:127.0.0.1:4556,server,nowait -monitor none -display none \
  -daemonize -pidfile "$dir/qemu.pid"

VYOS_API_KEY="ci$(openssl rand -hex 16)"
echo "::add-mask::$VYOS_API_KEY"
export VYOS_API_KEY
mkdir -p -m 700 "$HOME/.ssh"
ssh-keygen -q -t ed25519 -N '' -f "$HOME/.ssh/certpush_vyos"
VYOS_SSH_PUBKEY=$(cut -d' ' -f2 "$HOME/.ssh/certpush_vyos.pub")
export VYOS_SSH_PUBKEY
python3 -I .github/e2e/vyos-console.py 127.0.0.1:4556
for i in $(seq 1 60); do
  if curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:8443/retrieve --form data='{"op":"showConfig","path":["service","https"]}' --form-string key="$VYOS_API_KEY" | grep -q 200; then break; fi
  sleep 2
done
echo | openssl s_client -connect 127.0.0.1:8443 2>/dev/null | openssl x509 -noout -subject -enddate
for i in $(seq 1 30); do
  ssh-keyscan -p 8022 -t ed25519 127.0.0.1 >"$HOME/.ssh/certpush_vyos_known_hosts" 2>/dev/null && [ -s "$HOME/.ssh/certpush_vyos_known_hosts" ] && break
  sleep 2
done
ssh -p 8022 -i "$HOME/.ssh/certpush_vyos" -o UserKnownHostsFile="$HOME/.ssh/certpush_vyos_known_hosts" \
  -o StrictHostKeyChecking=yes -o BatchMode=yes vyos@127.0.0.1 'id -un; id -Gn'
{
  echo "CERTPUSH_E2E_DEVICE=vyos"
  echo "CERTPUSH_E2E_DOMAIN=vyos.certpush.test"
  echo "CERTPUSH_SSH_HOST=127.0.0.1:8022"
  echo "CERTPUSH_SSH_KEY_FILE=$HOME/.ssh/certpush_vyos"
  echo "CERTPUSH_SSH_KNOWN_HOSTS=$HOME/.ssh/certpush_vyos_known_hosts"
  echo "CERTPUSH_SSH_HTTPS_ADDR=127.0.0.1:8443"
  echo "CERTPUSH_E2E_ADDR=127.0.0.1:8443"
  echo "CERTPUSH_E2E_CHAIN=1"
} >>"$GITHUB_ENV"
