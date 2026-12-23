# How each provider was validated

Last full check: December 23, 2026. No vendor hardware or vendor VM images were available, so each provider got the strongest check that was free and possible:

| Level | What it means |
|---|---|
| **Verified on real software** | certpush installed a certificate on the real software (not a fake) and the device then served it, with the chain. RSA and ECDSA certificates were both tried. |
| **Partly verified on real software** | Part of the flow ran on the real software; the rest was checked against the vendor's docs. |
| **Checked against official docs** | Every request certpush sends was compared, field by field, with the vendor's official API or CLI documentation and with open-source tools known to work on the device (acme.sh deploy hooks, vendor Ansible collections, Terraform providers, vendor scripts). CI runs it against a fake device that replays the documented requests and replies. Not yet run on a real device. |
| **Partly official docs** | The vendor documents only part of the flow; the rest follows open-source tools known to work on the device. Not yet run on a real device. |

Every provider was checked twice: once by reading the vendor's documentation and once against working tools. The six providers added on December 22 (Cisco, SonicWall, NetApp, Eaton) were then checked a second time by an independent review, which found and fixed 12 more problems.

**Second full review, December 23, 2026.** A code review of the whole repository, the ACME client side included (checked against Let's Encrypt's [integration guide](https://letsencrypt.org/docs/integration-guide/) and RFC 9773), found and fixed:

- `certpush run` failed for every upload device: the default `--key-type` was passed to lego as a name it doesn't know, after the DNS challenge had already run.
- A first run could leave a factory or self-signed certificate that carries the right name (Proxmox, VMCA) in place as "not due". A served certificate now counts only if a trusted CA issued it for the name.
- A failed install, or a device that doesn't serve its new certificate, made every run order another one. Runs now wait after failures (1, 10, 100 minutes, then daily, honoring Retry-After) and don't reorder for a week while the device doesn't serve what was issued.
- The order was retried without the ARI `replaces` field after any error, so one failure could issue two certificates. Now only when the CA refuses that field.
- Settings that hold a password, API key or private key followed redirects to other hosts on most API providers; Proxmox ignored `HTTPS_PROXY`. Redirects to another host or to plain http are now refused everywhere.
- Smaller fixes: CSR devices (Redfish, iLO) now get the leaf and chain split as the BMC expects; SSH installs upload every file before replacing any; MikroTik cleanup removes only certpush's own timestamped leaves that no service uses; APC no longer reports a reboot that didn't happen; one-time passphrases and session IDs are kept out of error messages; job polling on Palo Alto, NetApp and TrueNAS has a time limit; SonicWall stops if it can't check for others' pending changes; NetScaler reads the NITRO error code; BIG-IP removes an uploaded key when a later upload fails.

Test coverage went from 65% to 75% of statements (71% to 80% when every test counts for every package); the renewal core went from 25% to 80% and the CLI from 0% to 50%. Not yet covered by any test: the calls into a real ACME server (lego's client against a CA), which only a run against Let's Encrypt staging or Pebble would exercise.

**Help wanted:** if you run any of these devices, a [hardware test report](https://github.com/dalali/certpush/issues/new?template=hardware-test-report.yml) moves it up to "verified on hardware".

## Tests that run on every change (since December 23, 2026)

Every push runs the whole renewal life against Pebble, Let's Encrypt's ACME test server, with real DNS-01 challenges through pebble-challtestsrv. For each device: the first run replaces the device's own self-signed certificate; a second run changes nothing because Pebble's renewal info (ARI) says it isn't due; a third run renews, with the ARI `replaces` field, once Pebble opens the renewal window; a forced run renews again. Every install is checked by a TLS handshake to the real web server. All five key types are issued too.

| Job | Real software | Found |
|---|---|---|
| `e2e-pebble` | OpenSSH 9.6 + nginx on the CI runner (`ssh`); an in-process TLS server and CSR device | |
| `e2e-pihole` | Pi-hole v6 (Core 6.7, Web 6.6.2, FTL 6.9.1) installed on the runner by Pi-hole's own installer, unattended; preset path and `systemctl restart pihole-FTL` unchanged | |
| `e2e-mikrotik` | MikroTik Cloud Hosted Router, RouterOS 7.25.3 (free licence level, no account), in QEMU: SSH, SCP, `/certificate import`, `www-ssl` | Setting `www-ssl` straight after the key import failed with "input does not match any value of certificate"; certpush now waits until the certificate shows its key |
| `e2e-opnsense` | OPNsense 26.7 official nano image (amd64) in QEMU, factory settings; API key, a certificate described "certpush" and its selection for the web GUI made once through the web GUI, as the README asks | The web GUI restart call never answered (the web server restarts before it replies), so certpush reported a failed install; a dropped connection now counts as the restart and verification decides. Intermediates imported as authorities are served with the leaf, as designed |
| `e2e-cockpit` | Cockpit 314 (Ubuntu 24.04), preset paths and restart unchanged | |
| `e2e-webmin` | Webmin 2.680 from Webmin's own apt repository on Ubuntu 24.04, port 10000 | Webmin served only the leaf until the preset set `extracas`; now the intermediate is served too |
| `e2e-adguardhome` | AdGuard Home v1.0.3, the official `adguard/adguardhome` container, set up through its first-run API; HTTPS on 8443 with a self-signed certificate to start | |
| `e2e-npm` | Nginx Proxy Manager 2.17.1, the official `jc21/nginx-proxy-manager` container, with a proxy host that uses the certpush certificate | NPM saves an uploaded certificate without reloading nginx, so certpush has NPM rewrite a host that uses it |
| `e2e-openwrt` | OpenWrt 25.12.7 x86-64 official image in QEMU: dropbear, uci, uhttpd | A fresh OpenWrt with no root password lets any SSH key in; set a password |
| `e2e-proxmox` | Proxmox VE 9.3 (Debian 13) and 8.4 (Debian 12), installed from the no-subscription repository in QEMU | pveproxy's old workers keep serving the old certificate for about 5 s after a reload; verify now waits until it's stable |
| `e2e-proxmoxbackup` | Proxmox Backup Server 4.2.16 on Debian 13 in QEMU, from the free pbs-no-subscription repository; token with the Admin role on `/system/certificates` only | |
| `e2e-openbmc` | OpenBMC (romulus, newest CI image) in QEMU: bmcweb Redfish CertificateService, GenerateCSR and ReplaceCertificate | OpenBMC puts CSR alternative names in the subject, so only one name per BMC; certpush now refuses such a CSR before ordering. Allowed to fail, since it uses OpenBMC's newest image |

What can't run here: the vendors' own firmware and appliances (iDRAC, iLO, XCC, Supermicro, FortiGate, Palo Alto, BIG-IP, NetScaler, Cisco, SonicWall, NetApp, vCenter, ESXi, Synology, QNAP, UniFi, APC, Eaton) need hardware, a vendor account or a licence acceptance. sushy-tools' Redfish emulator only handles virtual-media certificates, and govmomi's vcsim has no certificate API. A test against Let's Encrypt's real staging service (`e2e-le-staging`: DNS-01 through deSEC, the real CA's renewal info, a forced renewal) is in CI and starts running once the repository has its `DESEC_TOKEN` secret; until then it skips.

## Real-software test setup

- `ssh`: Ubuntu 24.04 container under systemd, OpenSSH 9.6p1, nginx 1.24.0. Key and password login, RSA and ECDSA certificates with an intermediate. Found and fixed one bug: when `known_hosts` held only the ed25519 key (as OpenSSH writes it), the server offered ECDSA first and the login failed with "key mismatch".
- `cockpit`: Cockpit 314 (Ubuntu 24.04 packages) under systemd. The preset's files and `systemctl restart cockpit` ran unchanged; Cockpit's own `cockpit-certificate-ensure --check` picked the certpush certificate and port 9090 served it with the chain.
- `webmin`: Webmin 2.680 from Webmin's apt repository on Ubuntu 24.04 under systemd, in every CI run (`e2e-webmin`): the preset wrote the certificate, key and chain to `/etc/webmin/certpush-*.pem`, set `certfile`, `keyfile` and `extracas` in `miniserv.conf` once, restarted Webmin, and the new certificate was served on 10000 with the intermediate, for RSA and ECDSA keys.
- `adguardhome`: the official `adguard/adguardhome` container (v1.0.3) in every CI run (`e2e-adguardhome`): first-run setup through `/control/install/configure`, then a self-signed certificate on 8443. certpush validated and saved the new chain and key through `/control/tls/validate` and `/control/tls/configure`, and AdGuard Home served the new certificate with the intermediate, for RSA and ECDSA keys.
- `pihole`: Pi-hole's own installer on Ubuntu 24.04 (Core 6.7, Web 6.6.2, FTL 6.9.1) under systemd, in every CI run (`e2e-pihole`): FTL's own self-signed `pi.hole` certificate replaced, `systemctl restart pihole-FTL` run unchanged, the new certificate served on 443 with the chain. DNS listens on 5353 in CI because the runner's resolver holds 53. Earlier (Dec 22) the official `pihole/pihole` container image also served it, for RSA and ECDSA.
- `openwrt`: official `openwrt/rootfs:x86-64` image (snapshot r39606). certpush logged in to the real dropbear SSH server, wrote `/etc/uhttpd.crt` and `/etc/uhttpd.key` through BusyBox, and the preset's `uci` commands ran on real uci. Not run: the uhttpd restart and serving, because the official container image has no uhttpd and the package server wasn't reachable.

Tried and not possible here: vcsim (govmomi's vCenter simulator) has no certificate-management API; the DMTF Redfish Interface Emulator has no CertificateService; pfSense and TrueNAS images couldn't be downloaded from this test environment (MikroTik CHR, OPNsense and Proxmox now run in CI instead). FortiGate, Palo Alto, NetScaler, BIG-IP, vCenter, ESXi, Cisco, SonicWall and NetApp VM images all need a vendor account or trial, so they were not used.

## Every device

| Device | Provider | Level | How it was checked | Bugs fixed on Dec 22 | Still needs a real device to confirm |
|---|---|---|---|---|---|
| Any Linux box or appliance with SSH | `ssh` | Verified on real software | OpenSSH 9.6 + nginx, every CI run (see below) | Host key type selection; password via keyboard-interactive | Nothing specific |
| Cockpit web console | `cockpit` | Verified on real software | Cockpit 314 under systemd, every CI run (see below) | None needed | Nothing specific |
| Pi-hole v6 | `pihole` | Verified on real software | Pi-hole's installer on Ubuntu 24.04 in CI, systemd restart included | None needed | Raspberry Pi OS and Debian installs |
| Webmin | `webmin` | Verified on real software | Webmin 2.680 under systemd in CI, every run | Serve the chain through `extracas` (Dec 23) | Usermin and Virtualmin, which have their own config files |
| AdGuard Home | `adguardhome` | Verified on real software | Official container v1.0.3 in CI, every run | New provider (Dec 23) | DNS-over-TLS and DNS-over-QUIC clients, which use the same certificate |
| Nginx Proxy Manager | `npm` | Verified on real software | Official container 2.17.1 in CI, every run | New provider (Dec 23) | Redirection and 404 hosts that use the certificate |
| OpenWrt (LuCI / uhttpd) | `openwrt` | Verified on real software | Official OpenWrt 25.12.7 x86-64 image in QEMU, every CI run (see below) | None needed | Other architectures; settings kept across a firmware upgrade |
| Any Redfish BMC | `redfish` | Verified on real software | OpenBMC (bmcweb, phosphor-certificate-manager) in QEMU, every CI run; DMTF CertificateService schema, DSP0266 | Chains sent as `PEMchain` where offered; action targets read from the service; optional reset; Dec 23: leaf and chain split for the BMC, CSRs that leave out a requested name refused | Vendor firmware (iDRAC, iLO, XCC, Supermicro have their own rows) |
| Dell iDRAC8, 9, 10 | `idrac` | Checked against official docs | Dell iDRAC-Redfish-Scripting, dellemc.openmanage `idrac_certificates` | All SANs in one entry; string links and automatic reset on older firmware | Firmware-specific quirks |
| HPE iLO 5, 6, 7 | `ilo` | Checked against official docs | HPE iLO Redfish resource maps (servermanagementportal.ext.hpe.com), python-ilorest-library | Rewritten to use HpeHttpsCert: iLO 5 and 6 have no standard HTTPS certificate collection, so the old flow could not have worked | Whether iLO accepts a chain (only the leaf is sent) |
| Lenovo XCC, XCC2, XCC3 | `xcc` | Checked against official docs | Lenovo XCC REST API pages (pubs.lenovo.com), lenovo/python-redfish-lenovo | None needed | Whether a BMC restart is needed |
| Supermicro X10/H11 and later | `supermicro` | Checked against official docs | Supermicro Redfish User Guide, Certificate Service | None needed | Oldest firmware with the service; reset |
| Proxmox VE | `proxmox` | Verified on real software | Proxmox VE 8.4 and 9.3 installed on Debian in QEMU, every CI run, with a token holding only Sys.Modify on the node | Dec 23: uses HTTPS_PROXY like the other providers; verify waits until every pveproxy worker serves the new certificate | Clusters; uploading through one node for another |
| Proxmox Backup Server | `proxmoxbackup` | Verified on real software | Proxmox Backup Server 4.2.16 on Debian 13 in QEMU, every CI run, with a token limited to `/system/certificates` | New provider (Dec 23) | Older PBS 3.x |
| VMware vCenter 7.0 U2+ | `vcenter` | Checked against official docs | Broadcom vSphere Automation API reference, KB 403973, community.vmware | Refuses non-RSA keys up front (vSphere takes RSA only) | Whether `root_cert` may omit the root |
| VMware ESXi | `esxi` | Partly official docs | Broadcom KB 317244 and 341649 for paths; w2c/letsencrypt-esxi for the reload | Reload now resets rhttpproxy (which serves 443) and saves /etc with auto-backup.sh | ECDSA keys |
| Synology DSM 7 | `synology` | Checked against official docs | Synology Web API guides, acme.sh `synology_dsm.sh` | Keeps the default-certificate flag; error hints; SynoToken on every call | DSM 6; unattended 2-step verification |
| TrueNAS SCALE / CORE | `truenas` | Checked against official docs | api.truenas.com (v26), TrueNAS deprecation notes, acme.sh, truenas/api_client | Added the JSON-RPC WebSocket API (REST is removed in TrueNAS 26); https only | WebSocket path on a live system |
| QNAP QTS / QuTS hero | `qnap` | Checked against official docs | QNAP "replace SSL certificate manually on SSH console" article, acme.sh `qnap.sh` | None needed | Nothing specific |
| Unraid | `unraid` | Checked against official docs | docs.unraid.net, Limetech staff forum guidance | None needed | Server name capitalisation |
| Fortinet FortiGate | `fortigate` | Checked against official docs | Fortinet docs and KB, fortinet.fortios Ansible, Terraform provider, acme.sh `fortigate.sh` | Intermediates imported to the CA store; errors in the reply body now fail the run | SSL VPN reload on first run |
| Palo Alto PAN-OS, Panorama | `paloalto` | Checked against official docs | PAN-OS XML API docs, pan-os-ansible, acme.sh `panos.sh` | Panorama profile path; optional partial commit (`CERTPUSH_PALOALTO_COMMIT_ADMIN`) | Chain kept from one keypair file |
| pfSense (with pfSense-pkg-RESTAPI v2) | `pfsense` | Checked against official docs | pfSense-pkg-RESTAPI v2.10.2 source and docs | None needed | Nothing specific |
| OPNsense 24.7+ | `opnsense` | Verified on real software | OPNsense 26.7 nano image in QEMU in CI; docs.opnsense.org Trust API, opnsense/core source | Only the leaf in the certificate field (OPNsense refuses a chain there); intermediates added as authorities; Dec 23: a web GUI restart that drops the connection isn't an error | Releases 24.7 to 26.1; the first-run selection in the GUI stays a manual step |
| MikroTik RouterOS 7 | `mikrotik` | Verified on real software | RouterOS 7.25.3 CHR in QEMU in CI; MikroTik manual (Certificates, IP Services), acme.sh `routeros.sh` | Leaf imported alone; cleanup keeps intermediates in use; import counters and service read-back checked; Dec 23: cleanup matches only certpush's timestamped names and skips certificates a service uses, and the install waits for the key before setting `www-ssl` | Hardware routers (ARM, MIPS) and older RouterOS 7 releases |
| UniFi OS consoles | `unifi` | Partly official docs | acme.sh `unifi.sh`, udm-le (Ubiquiti publishes no doc for this) | None needed | UniFi OS 5.x certificate manager may override the files |
| F5 BIG-IP | `bigip` | Checked against official docs | F5 iControl REST docs, F5 Ansible `bigip_ssl_key_cert`, Terraform provider | Key, certificate and chain replaced in one transaction (renewal failed with 01070317); uploaded key deleted; Dec 23: the profile keeps its other key-type entries (an RSA plus ECDSA profile lost one before) | Old releases; HA sync |
| NetScaler ADC | `netscaler` | Checked against official docs | NITRO API reference, NetScaler Ansible collection, Terraform provider | Intermediates linked as their own pairs and relinked on renewal | Update with the old link in place; HA sync |
| APC NMC3 | `apc` | Checked against official docs | Schneider NMC3 CLI Guide 990-91149L, gregtwallace/apc-p15-tool | E001/E002 counted as success; CSR and certificate in /ssl; one SSH connection per step | CSR file name; chain acceptance |
| Cisco ASA | `ciscoasa` | Checked against official docs | Cisco doc 220282, ASA command reference; getssl and community scripts | Line endings and paste prompt (second review) | ECDSA import; failover |
| Cisco IOS XE (Catalyst 9000, 9800, ISR/C8000) | `ciscoiosxe` | Checked against official docs | Cisco docs 220422, 223258, 220471, IOS XE command reference | Line endings; no needless HTTPS restart on rerun (second review) | Exact `pkcs12 terminal` paste prompt |
| Cisco FTD managed by FDM | `ciscoftd` | Checked against official docs | Cisco FTD API reference, FTD Ansible, Cisco doc 215850 | Re-checks pending changes before each deploy; key format; redirect guard (second review) | Whether FDM needs the root in the trust chain |
| SonicWall SonicOS 7 | `sonicwall` | Partly official docs | SonicOS 7 API reference PDF for login and commit; SonicWall staff forum answers and a 7.3 script for the import | Read-back after commit; `restart_required "FALSE"`; refuses to run with other pending changes; tries the 7.3 import form (second review) | Which import form each release takes |
| NetApp ONTAP 9.8+ | `netapp` | Checked against official docs | ONTAP REST API reference (docs.netapp.com), netapp.ontap Ansible | Key sent as PKCS #8 (second review) | EC keys |
| Eaton Network-M2 | `eaton` | Partly official docs | Eaton Network-M2 REST API (Postman collection) and user guide; FoxDenHome devicecert.py; EatonM2Management | Redirect guard (second review) | The `cacbCompliance` CSR option; Network-M3 |

