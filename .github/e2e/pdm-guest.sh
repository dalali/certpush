#!/bin/bash
# Runs as root inside the Debian 13 VM (see pdm-vm.sh): installs Proxmox
# Datacenter Manager as its "Install Proxmox Datacenter Manager on Debian"
# documentation says, with the free pdm-no-subscription repository and the
# minimal container-meta package (keeps the Debian kernel), and sets the
# root password the host script uses to make certpush's user and token.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt_opts=(-y -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold)
. /etc/os-release
echo "guest: Debian $(cat /etc/debian_version) ($VERSION_CODENAME), kernel $(uname -r)"
ip=$(ip -4 -o route get 1.1.1.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p')
hostnamectl set-hostname pdm
cat >/etc/hosts <<HOSTS
127.0.0.1 localhost
$ip pdm.certpush.test pdm
HOSTS
keyring=/usr/share/keyrings/proxmox-archive-keyring.gpg
apt-get update -q
apt-get install "${apt_opts[@]}" curl ca-certificates
curl -fsSL https://enterprise.proxmox.com/debian/proxmox-archive-keyring-trixie.gpg -o "$keyring"
echo "136673be77aba35dcce385b28737689ad64fd785a797e57897589aed08db6e45  $keyring" | sha256sum -c -
cat >/etc/apt/sources.list.d/proxmox.sources <<SRC
Types: deb
URIs: http://download.proxmox.com/debian/pdm
Suites: $VERSION_CODENAME
Components: pdm-no-subscription
Signed-By: $keyring
SRC
apt-get update -q
echo "postfix postfix/main_mailer_type select No configuration" | debconf-set-selections
# Without recommends, so the Proxmox kernel isn't pulled in; if it is, grub
# needs to know the boot disk or its install stops apt.
echo "grub-pc grub-pc/install_devices multiselect /dev/vda" | debconf-set-selections
apt-get install "${apt_opts[@]}" --no-install-recommends proxmox-datacenter-manager-container-meta
dpkg-query -W 'proxmox-datacenter-*' || true
systemctl list-units --no-pager 'proxmox-datacenter*' || true
echo "root:$(cat /root/root-pw)" | chpasswd
rm -f /root/root-pw
