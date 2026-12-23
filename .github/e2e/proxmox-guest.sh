#!/bin/bash
# Runs as root inside the Debian VM (see proxmox-vm.sh). Stage "install"
# follows Proxmox's "Install Proxmox VE on Debian" wiki page with the free
# pve-no-subscription repository; stage "token" runs after the reboot into
# the Proxmox kernel and makes a least-privilege API token for certpush.
set -euo pipefail
stage=$1
node=pve
domain=pve.certpush.test
export DEBIAN_FRONTEND=noninteractive
apt_opts=(-y -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold)

case "$stage" in
install)
  . /etc/os-release
  echo "guest: Debian $(cat /etc/debian_version) ($VERSION_CODENAME), kernel $(uname -r)"
  # Proxmox needs the node name to resolve to a non-loopback address.
  ip=$(ip -4 -o route get 1.1.1.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p')
  hostnamectl set-hostname "$node"
  cat >/etc/hosts <<EOF
127.0.0.1 localhost
$ip $domain $node
EOF
  hostname --ip-address

  case "$VERSION_CODENAME" in
  trixie)
    key=proxmox-archive-keyring-trixie.gpg
    key_sha256=136673be77aba35dcce385b28737689ad64fd785a797e57897589aed08db6e45
    keyring=/usr/share/keyrings/proxmox-archive-keyring.gpg
    ;;
  bookworm)
    key=proxmox-release-bookworm.gpg
    key_sha256=13a87cec79f2d05f40f125629e4b509080a5c0286608bea273e36be9809ecaba
    keyring=/etc/apt/trusted.gpg.d/proxmox-release-bookworm.gpg
    ;;
  *) echo "unsupported Debian $VERSION_CODENAME"; exit 1 ;;
  esac
  apt-get update -q
  apt-get install "${apt_opts[@]}" curl ca-certificates
  curl -fsSL "https://enterprise.proxmox.com/debian/$key" -o "$keyring"
  echo "proxmox key sha256: $(sha256sum "$keyring" | cut -d' ' -f1)"
  echo "proxmox key sha512: $(sha512sum "$keyring" | cut -d' ' -f1)"
  if [ -n "$key_sha256" ]; then
    echo "$key_sha256  $keyring" | sha256sum -c -
  fi
  cat >/etc/apt/sources.list.d/pve-install-repo.sources <<EOF
Types: deb
URIs: http://download.proxmox.com/debian/pve
Suites: $VERSION_CODENAME
Components: pve-no-subscription
Signed-By: $keyring
EOF
  apt-get update -q
  apt-get full-upgrade "${apt_opts[@]}"
  echo "postfix postfix/main_mailer_type select No configuration" | debconf-set-selections
  # The Proxmox kernel brings Proxmox's grub-pc; QEMU boots by BIOS from vda.
  echo "grub-pc grub-pc/install_devices multiselect /dev/vda" | debconf-set-selections
  # The wiki installs the kernel, reboots, then installs proxmox-ve; doing
  # both before the one reboot gives the same result.
  apt-get install "${apt_opts[@]}" proxmox-default-kernel
  apt-get install "${apt_opts[@]}" proxmox-ve postfix open-iscsi chrony
  apt-get remove -y -q os-prober || true
  ;;
token)
  echo "guest kernel: $(uname -r)"
  for s in pve-cluster pvedaemon pveproxy; do
    for i in $(seq 60); do systemctl is-active -q "$s" && break; sleep 2; done
    systemctl is-active "$s"
  done
  pveversion -v
  # A user with only Sys.Modify on its node, the privilege the custom
  # certificate API asks for, and a privilege-separated token with the same.
  pveum role add CertPush --privs Sys.Modify
  pveum user add certpush@pve --comment "certpush e2e"
  pveum acl modify "/nodes/$node" --users certpush@pve --roles CertPush
  pveum user token add certpush@pve deploy --privsep 1 --output-format json >/root/token.json
  pveum acl modify "/nodes/$node" --tokens 'certpush@pve!deploy' --roles CertPush
  python3 -c 'import json; print(json.load(open("/root/token.json"))["value"])' >/root/token-secret
  chmod 600 /root/token-secret
  ;;
*) echo "unknown stage $stage"; exit 2 ;;
esac
