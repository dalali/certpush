#!/bin/bash
# Runs as root inside the Debian 13 VM (see pbs-vm.sh): installs Proxmox
# Backup Server as Proxmox's "Install Proxmox Backup Server on Debian"
# documentation says, with the free pbs-no-subscription repository, then
# makes a user and a privilege-separated API token for certpush with the
# Admin role only on /system/certificates (the custom certificate API asks
# for Sys.Modify there).
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt_opts=(-y -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold)
. /etc/os-release
echo "guest: Debian $(cat /etc/debian_version) ($VERSION_CODENAME), kernel $(uname -r)"
ip=$(ip -4 -o route get 1.1.1.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p')
hostnamectl set-hostname pbs
cat >/etc/hosts <<HOSTS
127.0.0.1 localhost
$ip pbs.certpush.test pbs
HOSTS
keyring=/usr/share/keyrings/proxmox-archive-keyring.gpg
apt-get update -q
apt-get install "${apt_opts[@]}" curl ca-certificates
curl -fsSL https://enterprise.proxmox.com/debian/proxmox-archive-keyring-trixie.gpg -o "$keyring"
echo "136673be77aba35dcce385b28737689ad64fd785a797e57897589aed08db6e45  $keyring" | sha256sum -c -
cat >/etc/apt/sources.list.d/pbs-install-repo.sources <<SRC
Types: deb
URIs: http://download.proxmox.com/debian/pbs
Suites: $VERSION_CODENAME
Components: pbs-no-subscription
Signed-By: $keyring
SRC
apt-get update -q
echo "postfix postfix/main_mailer_type select No configuration" | debconf-set-selections
apt-get install "${apt_opts[@]}" proxmox-backup-server
for s in proxmox-backup proxmox-backup-proxy; do
  for i in $(seq 60); do systemctl is-active -q "$s" && break; sleep 2; done
  systemctl is-active "$s"
done
proxmox-backup-manager versions
proxmox-backup-manager user create certpush@pbs --comment "certpush e2e"
# generate-token takes no --output-format; it prints "Result: {...json...}".
proxmox-backup-manager user generate-token certpush@pbs deploy >/root/token.out
proxmox-backup-manager acl update /system/certificates Admin --auth-id certpush@pbs
proxmox-backup-manager acl update /system/certificates Admin --auth-id 'certpush@pbs!deploy'
proxmox-backup-manager acl list
python3 -c 'import json; t=open("/root/token.out").read(); print(json.loads(t[t.index("{"):t.rindex("}")+1])["value"])' >/root/token-secret
rm -f /root/token.out
chmod 600 /root/token-secret
