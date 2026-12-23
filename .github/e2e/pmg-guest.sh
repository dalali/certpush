#!/bin/bash
# Runs as root inside the Debian 13 VM (see pmg-vm.sh): installs Proxmox
# Mail Gateway from the free pmg-no-subscription repository, as Proxmox's
# "Install Proxmox Mail Gateway on Debian" documentation says, then makes a
# PMG user with the admin role for certpush (the custom certificate API asks
# for that role). Falls back to root@pam when the user can't be made.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt_opts=(-y -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold)
. /etc/os-release
echo "guest: Debian $(cat /etc/debian_version) ($VERSION_CODENAME), kernel $(uname -r)"
ip=$(ip -4 -o route get 1.1.1.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p')
# Postfix takes its domain from the host name, so give the VM a full one.
hostnamectl set-hostname pmg.certpush.test
cat >/etc/hosts <<HOSTS
127.0.0.1 localhost
$ip pmg.certpush.test pmg
HOSTS
# PMG takes Postfix's mydomain from the search domain in /etc/resolv.conf.
ns=$(awk '/^nameserver/ {print $2; exit}' /run/systemd/resolve/resolv.conf 2>/dev/null || true)
rm -f /etc/resolv.conf
printf 'search certpush.test\nnameserver %s\n' "${ns:-10.0.2.3}" >/etc/resolv.conf
keyring=/usr/share/keyrings/proxmox-archive-keyring.gpg
apt-get update -q
apt-get install "${apt_opts[@]}" curl ca-certificates
curl -fsSL https://enterprise.proxmox.com/debian/proxmox-archive-keyring-trixie.gpg -o "$keyring"
echo "136673be77aba35dcce385b28737689ad64fd785a797e57897589aed08db6e45  $keyring" | sha256sum -c -
cat >/etc/apt/sources.list.d/pmg-install-repo.sources <<SRC
Types: deb
URIs: http://download.proxmox.com/debian/pmg
Suites: $VERSION_CODENAME
Components: pmg-no-subscription
Signed-By: $keyring
SRC
apt-get update -q
echo "postfix postfix/main_mailer_type select Internet with smarthost" | debconf-set-selections
echo "postfix postfix/mailname string pmg.certpush.test" | debconf-set-selections
# proxmox-mailgateway pulls in grub-pc; the cloud image boots from /dev/vda.
echo "grub-pc grub-pc/install_devices multiselect /dev/vda" | debconf-set-selections
apt-get install "${apt_opts[@]}" proxmox-mailgateway
for s in pmgproxy pmgdaemon; do
  for i in $(seq 90); do systemctl is-active -q "$s" && break; sleep 2; done
  systemctl is-active "$s"
done
pmgversion -v || true
echo "host: $(hostname) domain: $(hostname -d)"
# Write Postfix's configuration again now that the host name has a domain.
pmgconfig sync --restart 1
systemctl restart postfix
systemctl is-active postfix
if pmgsh create /access/users --userid certpush@pmg --password "$PMG_PASSWORD" --role admin --enable 1 --comment "certpush e2e"; then
  echo certpush@pmg >/root/pmg-user
else
  echo "::warning::could not make a PMG admin user; using root@pam"
  echo "root:$PMG_PASSWORD" | chpasswd
  echo root@pam >/root/pmg-user
fi
cat /root/pmg-user
