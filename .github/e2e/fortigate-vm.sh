#!/bin/bash
# Boots the FortiGate VM for KVM on the GitHub runner, for the real-software
# test. The image is Fortinet's and may not be shared, so it comes from the
# private dalali/certpush-images release with a read-only token
# (CERTPUSH_IMAGES_TOKEN), is checked against its SHA-256, lives only in
# $RUNNER_TEMP and is never cached, uploaded or printed.
#
# This first version boots the VM, sets a random admin password over the
# serial console and prints the licence status. The FortiGate-VM permanent
# evaluation licence (FortiCloud account) is activated separately; until
# then the VM's web interface and API stay locked.
set -euo pipefail
: "${CERTPUSH_IMAGES_TOKEN:?the CERTPUSH_IMAGES_TOKEN secret is required}"
asset=FGT_VM64_KVM-v7.6.9.M-build3752-FORTINET.out.kvm.zip
want=d3724fc1fb162628663c7d2e4585a7cf7d149db9d2d5e4a1a70726296106a749
dir="$RUNNER_TEMP/fortigate"
mkdir -p "$dir"

sudo apt-get update -qq
sudo apt-get install -y -qq qemu-system-x86 qemu-utils unzip >/dev/null
echo 'KERNEL=="kvm", GROUP="kvm", MODE="0666", OPTIONS+="static_node=kvm"' | sudo tee /etc/udev/rules.d/99-kvm4all.rules >/dev/null
sudo udevadm control --reload-rules
sudo udevadm trigger --name-match=kvm

GH_TOKEN="$CERTPUSH_IMAGES_TOKEN" gh release download images -R dalali/certpush-images -p "$asset" -D "$dir" --clobber
got=$(sha256sum "$dir/$asset" | cut -d' ' -f1)
if [ "$got" != "$want" ]; then
  echo "FortiGate image digest $got doesn't match the expected one; not booting it" >&2
  rm -f "$dir/$asset"
  exit 1
fi
unzip -q -o "$dir/$asset" -d "$dir"
rm -f "$dir/$asset"
disk=$(find "$dir" -name 'fortios.qcow2' | head -1)
[ -n "$disk" ] || { echo "no fortios.qcow2 in the zip" >&2; ls -la "$dir" >&2; exit 1; }
qemu-img create -q -f qcow2 "$dir/log.qcow2" 4G

# 1 vCPU and 2 GB: the evaluation licence's limits. port1 gets DHCP from
# QEMU's user network; HTTPS (443) is published on 127.0.0.1:8443.
qemu-system-x86_64 -enable-kvm -cpu host -smp 1 -m 2048 -nographic \
  -drive file="$disk",if=virtio,format=qcow2 -drive file="$dir/log.qcow2",if=virtio,format=qcow2 \
  -netdev user,id=n0,hostfwd=tcp:127.0.0.1:8443-:443,hostfwd=tcp:127.0.0.1:8022-:22 \
  -device virtio-net-pci,netdev=n0 \
  -serial telnet:127.0.0.1:4555,server,nowait -monitor none -display none \
  -daemonize -pidfile "$dir/qemu.pid"

FGT_ADMIN_PASSWORD="Cp$(openssl rand -hex 12)!"
echo "::add-mask::$FGT_ADMIN_PASSWORD"
echo "FGT_ADMIN_PASSWORD=$FGT_ADMIN_PASSWORD" >>"$GITHUB_ENV"
export FGT_ADMIN_PASSWORD
python3 -I .github/e2e/fortigate-console.py 127.0.0.1:4555 login
python3 -I .github/e2e/fortigate-console.py 127.0.0.1:4555 run "get system status" "get system interface physical" "diagnose debug vm-print-license"
