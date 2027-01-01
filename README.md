# certpush

> Work in progress. The first release is planned for January 2027, and settings may still change until then.

**Website: [device-cert-renewal.vercel.app](https://device-cert-renewal.vercel.app)**, with device guides covering firmware support, known traps and certificate renewal.

Install TLS certificates on devices that can't run an ACME client themselves: server BMCs, hypervisors, NAS boxes, firewalls, load balancers, UPS cards and anything you can reach over SSH.

[lego](https://github.com/go-acme/lego) gets the certificate. certpush puts it on the device and then checks that the device serves it. Each device type is a provider, the way each DNS service is a provider in lego.

Why now: Let's Encrypt's default certificates drop to 64 days on February 10, 2027, and every public certificate is capped at 100 days from March 15, 2027 (47 days from 2029). Uploading certificates to BMCs and appliances by hand stops being practical.

Per-device background (which firmware supports what, known traps, sources) lives on [device-cert-renewal.vercel.app](https://device-cert-renewal.vercel.app).

> Thirty-six providers have scheduled and on-demand real-software CI jobs. All of them go through the whole renewal against Pebble (Let's Encrypt's test CA), with real DNS-01 challenges and renewal info: `ssh` (OpenSSH + nginx), `cockpit`, `pihole` (Pi-hole v6.7), `webmin`, `haproxy`, `adguardhome`, `npm`, `openwrt` (OpenWrt 25.12), `mikrotik` (RouterOS 7.25 CHR), `opnsense` (OPNsense 26.7), `pfsense` (pfSense CE 2.9.2 with pfSense-pkg-RESTAPI 2.11), `proxmox`, `proxmoxbackup`, `pmg`, `pdm`, `omv`, `truenas` (TrueNAS SCALE 25.10), `xcpng` (XCP-ng 8.3), `apisix` (Apache APISIX 3.21), `kong` (Kong Gateway 3.9), `gitlab` (GitLab CE 19.7), `mailcow` (mailcow 2026-12a; web, IMAP and SMTP), `vyos` (VyOS rolling, the latest nightly ISO), `caddy` (Caddy 2.11), `portainer` (Portainer CE 2.45), `onepanel` (a website on 1Panel 2.6, served by its OpenResty), `dataplane` (HAProxy 3.2 with its Data Plane API 3.2), `traefik` (Traefik 3.6), `gitea` (Gitea 1.25), `forgejo` (Forgejo 17), `grafana` (Grafana 12.3), `mosquitto` (Mosquitto 2.0), `keycloak` (Keycloak 26.5), `homeassistant` (Home Assistant 2026.7), `rabbitmq` (RabbitMQ 4.2) and `redfish` (OpenBMC's Redfish server). F5 BIG-IP 21.1.1 also passed one run on the real software, on AWS on December 25, 2026; it isn't one of the daily runs. Every other provider was checked call by call against the vendor's official documentation and against open-source tools known to work on the device, and runs against a fake device in CI, but **has not been run on real hardware yet**. [VALIDATION.md](VALIDATION.md) says exactly how each one was checked. If you run one of these devices, please try it on a lab unit and [file a hardware test report](https://github.com/dalali/certpush/issues/new?template=hardware-test-report.yml).

## Devices

Test levels: **real software** = installed on the real software and served; **partly real** = part of the flow ran on the real software; **official docs** = checked against the vendor's official docs and working tools, not yet run on a device; **partly docs** = the vendor documents only part of it, the rest follows working community tools; **community tested** = a community member ran it on a real device, not in certpush's CI. Details in [VALIDATION.md](VALIDATION.md).

### Server management (BMC)

| Device | Provider | How it works | Test level |
|---|---|---|---|
| Dell iDRAC8, iDRAC9, iDRAC10 | `idrac` | Device makes the key and CSR (Redfish GenerateCSR), certpush has it signed, then ReplaceCertificate; older firmware is reset afterwards | official docs |
| HPE iLO 5, 6, 7 | `ilo` | HPE's HpeHttpsCert Redfish resource: iLO makes a CSR (common name only, no extra SANs), then imports and resets itself | official docs |
| HPE iLO 4 (Gen8, Gen9) | `ilo4` | RIBCL: the iLO 4 makes the key and CSR (`CERTIFICATE_SIGNING_REQUEST`), certpush has it signed, then `IMPORT_CERTIFICATE`; the device resets itself. One exact-name certificate per iLO 4, no wildcard. Contributed by karegyudon | community tested |
| Lenovo XClarity Controller | `xcc` | Redfish CSR flow (documented by Lenovo for XCC, XCC2, XCC3) | official docs |
| Supermicro X10/H11 and later | `supermicro` | Redfish CSR flow | official docs |
| Any Redfish BMC | `redfish` | DMTF Redfish CertificateService | real software (OpenBMC) |
| Dell OpenManage Enterprise appliance | `ome` | REST API: the appliance makes the key and CSR (`GenerateCSR`), certpush has it signed, then `UploadCertificate`. Dell's API takes only the leaf, so the appliance serves no intermediate, and clients that don't already have it (browsers included) may fail to connect. So certpush stops before it asks the appliance for a CSR unless you set `CERTPUSH_OME_ALLOW_LEAF_ONLY=true`; to serve the full chain, upload it in OME's web UI instead | official docs |
| VMware Avi Load Balancer controller | `avi` | REST API: replaces the controller portal's own certificate (one portal certificate, not a virtual service). Intermediates must already exist as CA objects; give their UUIDs in `CERTPUSH_AVI_CA_UUIDS` (import each intermediate into Avi once, as a CA certificate, and copy its UUID). `CERTPUSH_AVI_ALLOW_PORTAL_CHANGE=true` is required | official docs |
| IBM DataPower Gateway | `datapower` | REST management interface: new key, certificate and identification credentials, then switches a dedicated web-management TLS server profile to them and saves the default domain, which writes every pending change in it, not only certpush's: run it in a maintenance window of its own. REST management must use a separate profile; `CERTPUSH_DATAPOWER_ALLOW_SAVE_DEFAULT=true` is required | official docs |
| Fortinet FortiManager | `fortimanager` | API token: replaces the appliance's HTTPS and web service certificate; managed FortiGates are not touched. Leaf only, so `CERTPUSH_FORTIMANAGER_ALLOW_LEAF_ONLY=true` is required. After the first install, certpush's own next connection sees that leaf alone, so put the CA's intermediate in `CERTPUSH_FORTIMANAGER_CA_FILE` (or use a system that already trusts it) | official docs |
| Imperva Cloud WAF site | `imperva` | API ID and key: uploads one existing site's custom certificate. The API's answer doesn't prove every edge serves it yet | official docs |
| HPE OneView appliance | `oneview` | REST API: the appliance makes the key and CSR, certpush has it signed and imports it with its chain; the appliance restarts its web services, and certpush checks the served certificate if that drops the connection | official docs |

### Virtualization

| Device | Provider | How it works | Test level |
|---|---|---|---|
| Proxmox VE | `proxmox` | Uploads cert and key to the node's custom certificate API, restarts pveproxy | real software |
| Proxmox Backup Server | `proxmoxbackup` | Uploads cert and key to the custom certificate API, restarts the proxy | real software |
| Proxmox Datacenter Manager | `pdm` | Uploads cert and key to the custom certificate API with an API token; PDM reloads the certificate itself | real software |
| Proxmox Mail Gateway | `pmg` | Signs in for a ticket, uploads cert and key to the custom certificate API for the web interface and, if asked, SMTP TLS, restarts the services | real software |
| openmediavault 7, 8 | `omv` | JSON-RPC API: adds the certificate, switches the web interface's HTTPS to it, applies the changes, removes the one from the last run | real software |
| VMware vCenter Server 7.0 U2+ | `vcenter` | REST API: `PUT /api/vcenter/certificate-management/vcenter/tls` (RSA keys only); vCenter restarts its services (allow 10+ minutes) | official docs |
| XCP-ng / Citrix Hypervisor 8.2+ | `xcpng` | XAPI JSON-RPC: logs in to the pool coordinator, finds the host by UUID, `host.install_server_certificate` with the key, leaf and chain, logs out. RSA keys only (XCP-ng 8.3 refuses ECDSA) | real software (8.3) |
| VMware ESXi | `esxi` | SSH: writes `/etc/vmware/ssl/rui.crt` and `rui.key`, restarts hostd and rhttpproxy (and vpxa, the vCenter agent), saves with `auto-backup.sh` | partly docs |

### Storage and NAS

| Device | Provider | How it works | Test level |
|---|---|---|---|
| NetApp ONTAP 9.8+ | `netapp` | ONTAP REST API: installs a server certificate, switches cluster (or SVM) web management to it, deletes older certpush ones | official docs |
| Synology DSM 7 | `synology` | DSM web API: replaces the certificate with your description in place (creates it on the first run) | official docs |
| TrueNAS SCALE / Community Edition / CORE | `truenas` | JSON-RPC WebSocket API (REST v2.0 before 25.04): imports a new certificate, makes it the UI certificate, restarts the UI | real software (SCALE 25.10) |
| QNAP QTS / QuTS hero | `qnap` | SSH: the steps from QNAP's "replace SSL certificate manually on SSH console" article: writes `/etc/stunnel/stunnel.pem` and `uca.pem`, restarts the web services (only a failed stunnel restart fails the run; the other two are best effort, and the served-certificate check, `--verify`, on by default, is what catches a QNAP that doesn't serve it) | official docs |
| Unraid | `unraid` | SSH: writes `/boot/config/ssl/certs/<servername>_unraid_bundle.pem` (the custom certificate path in Unraid's docs), reloads nginx | official docs |

### Firewalls and routers

| Device | Provider | How it works | Test level |
|---|---|---|---|
| Cisco ASA | `ciscoasa` | SSH: imports a PKCS #12 into a new trustpoint, `ssl trust-point`, `write memory`, removes old certpush trustpoints | official docs |
| Cisco Firepower Threat Defense (managed by FDM) | `ciscoftd` | FDM REST API: certificate object, web UI certificate, deploy (refuses if someone else has pending changes) | official docs |
| HPE Aruba Networking CX switches (AOS-CX 10.x) | `arubacx` | SSH: imports the certificate and key into a new certpush entry (`import terminal`, validated against a trust-anchor profile you already have), binds it to `https-server`, checks the switch serves it, `write memory`, then attempts to remove the previous certpush entry if no application still uses it; certificates you made by hand are never removed | official docs |
| Cisco IOS XE (Catalyst 9000, 9800 WLC, ISR/C8000) | `ciscoiosxe` | SSH: imports a PKCS #12, `ip http secure-trustpoint`, restarts the HTTPS server, `write memory` | official docs |
| Fortinet FortiGate | `fortigate` | Over SSH (recommended): FortiOS's CLI imports the intermediates and a new local certificate (`config vpn certificate local`) and sets it for the admin GUI (and SSL VPN if asked). Or the FortiOS REST API with a token, checked against Fortinet's public docs only | checked against official docs |
| Palo Alto Networks (PAN-OS, Panorama) | `paloalto` | XML API: imports cert and encrypted key under a fixed name, optionally sets an SSL/TLS service profile, commits | official docs |
| SonicWall SonicOS 7 | `sonicwall` | SonicOS API: imports a PKCS #12, sets it as the HTTPS management certificate, commits (refuses if other changes are pending) | partly docs |
| pfSense | `pfsense` | Needs the community pfSense-pkg-RESTAPI package (v2): creates or updates the certificate, selects it for the web GUI | real software (pfSense CE 2.9.2) |
| OPNsense 24.7+ | `opnsense` | Trust API: adds intermediates as authorities, updates the certificate in place, restarts the web GUI (select it once in the GUI after the first run) | real software |
| MikroTik RouterOS 7 | `mikrotik` | SSH + SCP: imports the leaf and intermediates, sets it on `www-ssl` (and `api-ssl` if asked), retains older certificates | real software |
| OpenWrt (LuCI) | `openwrt` | SSH: writes `/etc/uhttpd.crt` and `uhttpd.key`, points uhttpd's `cert` and `key` options at them, restarts uhttpd | real software (25.12) |
| UniFi OS consoles (UDM, UDR, UCG, Cloud Key Gen2+) and UniFi OS Server | `unifi` | SSH: writes the unifi-core certificate and key, restarts unifi-core. RSA keys only | checked against official docs |

### Load balancers

| Device | Provider | How it works | Test level |
|---|---|---|---|
| F5 BIG-IP | `bigip` | iControl REST: replaces key, cert and chain in one transaction, optionally updates a client SSL profile, saves config | real software (BIG-IP 21.1.1, one run on Dec 25, 2026, not daily) |
| NetScaler ADC (Citrix ADC) | `netscaler` | NITRO API: uploads the leaf and key, updates (or creates) a certificate-key pair, links intermediates, saves config, then removes its own older files of that pair from `/nsconfig/ssl` (kept when saving is off; a refused update removes the files it just uploaded) | checked against official docs |
| Apache APISIX (gateway TLS for your sites) | `apisix` | Admin API: puts the chain, key and the certificate's names (SNIs) on one SSL resource ID that certpush owns; certpush then checks the gateway's TLS listener | real software (3.21) |
| Kong Gateway (gateway TLS for your sites, with a database) | `kong` | Admin API: creates one certificate with the certificate's names (SNIs), tagged as certpush's, and updates it in place on renewal; stops without changing anything if a name belongs to another certificate | real software (3.9) |
| Traefik (TLS for your sites) | `traefik` | Over SSH: writes the chain and key to a new folder and swaps in one managed dynamic YAML in a folder the file provider already watches; Traefik loads it without a restart. Leaves ACME, routes and other files alone | real software (Traefik 3.6.2) |
| Caddy (TLS for your sites) | `caddy` | Admin API: loads the certificate and key as one `load_pem` entry with a certpush tag, replacing only that entry, guarded by the config's ETag so a change made in between fails safely. Survives config changes made through the API, not a reload from the Caddyfile | real software (2.11) |

### Power and other appliances

| Device | Provider | How it works | Test level |
|---|---|---|---|
| Shelly Gen2+ devices (firmware 2.0+) | `shelly` | RPC API with Digest login: uploads the chain and key in parts (`Shelly.PutHTTPServerCert`, `PutHTTPServerKey`), reboots only when the device accepts them as a pair | official docs |
| JetKVM (Classic, firmware 0.5.12+) | `jetkvm` | Admin-token API: replaces the custom TLS certificate and key, which the web interface serves without a restart | official docs |
| Raritan / Legrand PDUs (Xerus firmware) | `raritan` | Uploads the certificate and key as a pending pair, then installs it with the JSON-RPC API's `installPendingKeyPair`; leaves an existing pending pair or CSR alone | official docs |
| APC Network Management Card 3 | `apc` | SSH: card makes the key and CSR (`ssl csr`), certpush has it signed, copies it back with SCP, `ssl cert -i`, reboot | official docs |
| Eaton Network-M2 card | `eaton` | REST API: card makes the key and CSR, certpush has it signed and imports it (no reboot) | partly docs |
| AVM FRITZ!Box | `fritzbox` | Web interface: signs in with FRITZ!OS's challenge login, imports one PEM file (key, then chain), signs out. RSA keys only | partly docs |
| Kemp LoadMaster | `kemp` | RESTful API: replaces a named certificate in place (virtual services that use it pick it up); adds its intermediates | partly docs |
| A website hosted on 1Panel | `onepanel` | 1Panel v2 API: reads the website's HTTPS settings, pastes in the new certificate and key, keeps the rest (HTTPS must already be on for the site) | real software (2.6) |
| Portainer (its own web interface) | `portainer` | API: uploads the certificate and key to Portainer's SSL settings; Portainer restarts its HTTPS listener | real software (CE 2.45) |
| AdGuard Home | `adguardhome` | HTTP API: validates, then saves the certificate chain and key in the encryption settings (turns on HTTPS only if it was off) | real software |
| Nginx Proxy Manager | `npm` | API: uploads the certificate, key and chain to a custom certificate named certpush, then has NPM rewrite a host that uses it so nginx reloads | real software |
| Pi-hole v6 | `pihole` | SSH: writes `/etc/pihole/tls.pem` (certificate chain, then key) owned by the `pihole` user, restarts pihole-FTL and checks that HTTPS listens on IPv4 again (on the port of `CERTPUSH_SSH_HTTPS_ADDR`, default 443; with that setting, a missing listener is accepted, since the address may be a proxy, and only the served-certificate check, `--verify`, on by default, catches a Pi-hole that doesn't serve it) | real software |
| Webmin | `webmin` | SSH: writes the certificate, key and chain under `/etc/webmin/`, points `certfile`, `keyfile` and `extracas` in `miniserv.conf` at them, restarts Webmin | real software |
| HAProxy | `haproxy` | SSH: writes the chain and key to one PEM file (`/etc/haproxy/certs/certpush.pem`; point a `bind ... ssl crt` line at that file, not at its folder, since a folder would also load the `.certpush-old` copy kept during the reload), checks the configuration, reloads HAProxy; puts the old file back if the check or the reload fails | real software |
| HAProxy through its Data Plane API | `dataplane` | Data Plane API v3 over HTTPS: replaces a `.pem` in its certificate storage and reloads HAProxy; the frontend's `bind ... ssl crt` must already use that file. The API must be on HTTPS (its `tls` settings, see [HAProxy's setup page](https://www.haproxy.com/documentation/haproxy-data-plane-api/installation/install-on-haproxy/)) | real software (3.2) |
| Cockpit web console | `cockpit` | SSH: writes a certificate and key to `/etc/cockpit/ws-certs.d/`, restarts cockpit. Cockpit uses the last `.cert` file in that folder by name, so remove other files there that sort after `certpush.cert` | real software |
| GitLab (Linux package / Omnibus, gitlab-ce Docker image) | `gitlab` | SSH: writes the full chain and key to `/etc/gitlab/ssl/<host>.crt` and `.key` (named after the certificate's first name, as GitLab's SSL docs name them after `external_url`), runs `gitlab-ctl hup nginx`. Needs `external_url "https://..."` and `letsencrypt['enable'] = false` in `gitlab.rb` | real software (CE 19.7) |
| mailcow: dockerized | `mailcow` | SSH: writes `data/assets/ssl/cert.pem` (with the chain) and `key.pem` under `/opt/mailcow-dockerized` (override with `CERTPUSH_SSH_CERT_PATH` and `CERTPUSH_SSH_KEY_PATH`), restarts postfix, dovecot and nginx, as mailcow's "own certificates" page says. Needs `SKIP_LETS_ENCRYPT=y` in `mailcow.conf`. Writes the default certificate only: with `ENABLE_SSL_SNI=y`, mailcow's per-name certificates in `data/assets/ssl/<name>/` aren't touched | real software (2026-12a; web, IMAP and SMTP) |
| VyOS 1.4+ | `vyos` | SSH: writes `/config/auth/certpush.crt` and `.key`, then a VyOS configuration script (the docs' `script-template`) loads them into VyOS's PKI as `certpush` (key as PKCS #8, first intermediate as `certpush-ca`), points `service https certificates` at them, commits and saves (it keeps a copy of the running configuration first, and if the save fails, or VyOS reports success but `config.boot` lacks the new certificate, it puts that copy back, so the router is left as it was). Takes the certificate and at most one intermediate. Covers the HTTPS service (the web API); the user needs to be in the `vyattacfg` group, as `vyos` is | real software (rolling) |
| Gitea | `gitea` | SSH: writes the certificate and key to the paths you already set in its own TLS settings (`CERTPUSH_SSH_CERT_PATH`, `CERTPUSH_SSH_KEY_PATH`), runs your reload or restart command, then checks that the new certificate is served; certpush doesn't change its configuration | real software (Gitea 1.25.4 (official image)) |
| Forgejo | `forgejo` | SSH: writes the certificate and key to the paths you already set in its own TLS settings (`CERTPUSH_SSH_CERT_PATH`, `CERTPUSH_SSH_KEY_PATH`), runs your reload or restart command, then checks that the new certificate is served; certpush doesn't change its configuration | real software (Forgejo 17.0.5 (official image)) |
| Grafana | `grafana` | SSH: writes the certificate and key to the paths you already set in its own TLS settings (`CERTPUSH_SSH_CERT_PATH`, `CERTPUSH_SSH_KEY_PATH`), runs your reload or restart command, then checks that the new certificate is served; certpush doesn't change its configuration | real software (Grafana 12.3.1 (official image)) |
| Eclipse Mosquitto | `mosquitto` | SSH: writes the certificate and key to the paths you already set in its own TLS settings (`CERTPUSH_SSH_CERT_PATH`, `CERTPUSH_SSH_KEY_PATH`), runs your reload or restart command, then checks that the new certificate is served; certpush doesn't change its configuration | real software (Mosquitto 2.0.22 (official image)) |
| Keycloak | `keycloak` | SSH: writes the certificate and key to the paths you already set in its own TLS settings (`CERTPUSH_SSH_CERT_PATH`, `CERTPUSH_SSH_KEY_PATH`), runs your reload or restart command, then checks that the new certificate is served; certpush doesn't change its configuration | real software (Keycloak 26.5.0 (official image)) |
| Home Assistant | `homeassistant` | SSH: writes the certificate and key to the paths you already set in its own TLS settings (`CERTPUSH_SSH_CERT_PATH`, `CERTPUSH_SSH_KEY_PATH`), runs your reload or restart command, then checks that the new certificate is served; certpush doesn't change its configuration. On 2026.8+, set those paths in [Home Assistant's HTTP server settings](https://www.home-assistant.io/integrations/http/#http-server-settings) | real software (Home Assistant 2026.7.4 (official image)) |
| RabbitMQ | `rabbitmq` | SSH: writes the certificate and key to the paths you already set in its own TLS settings (`CERTPUSH_SSH_CERT_PATH`, `CERTPUSH_SSH_KEY_PATH`), runs your reload or restart command, then checks that the new certificate is served; certpush doesn't change its configuration | real software (RabbitMQ 4.2.1 (official image)) |
| Anything else with SSH | `ssh` | Writes cert and key to paths you choose, runs your reload command | real software |

Contributions welcome, small ones included: a hardware test report from a real device helps most, and a provider is one package that implements `certpush.Uploader` or `certpush.CSRDevice`. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Common questions it answers

- **iDRAC Let's Encrypt / iDRAC certificate renewal:** `certpush run --device idrac` has the iDRAC9 or iDRAC10 make its own CSR, gets it signed through lego (DNS-01) and imports the result.
- **iLO Let's Encrypt / iLO certificate renewal automation:** `--device ilo` uses the same Redfish CSR flow. Useful on iLO 7, which dropped automatic certificate enrollment (SCEP).
- **Lenovo XClarity Controller (XCC) SSL certificate automation:** `--device xcc`, Redfish CSR flow for XCC, XCC2 and XCC3.
- **Supermicro IPMI / BMC SSL certificate:** `--device supermicro`, Redfish CSR flow for X10/H11 boards and later.
- **Proxmox ACME certificate with DNS for a node that can't reach the internet, or a cluster:** `--device proxmox` uploads through the API with a token, no root SSH needed. Works as a lego deploy hook.
- **vCenter Let's Encrypt / replace vCenter machine SSL certificate automatically:** `--device vcenter` uses the REST API. Set `CERTPUSH_VCENTER_ROOT_CERT_FILE` to the CA's root and use `--verify-timeout 15m`.
- **ESXi Let's Encrypt certificate:** `--device esxi` writes rui.crt and rui.key over SSH (enable SSH on the host first).
- **Synology Let's Encrypt with DNS-01 / for a NAS not reachable from the internet:** `--device synology` replaces the certificate in DSM through its API.
- **TrueNAS Let's Encrypt with a DNS provider TrueNAS doesn't support:** `--device truenas` imports through the API with an API key.
- **QNAP or Unraid custom certificate renewal:** `--device qnap` or `--device unraid` over SSH.
- **FortiGate Let's Encrypt for the admin GUI or SSL VPN with DNS-01:** `--device fortigate` with an SSH login (`CERTPUSH_FORTIGATE_SSH_USER` and a key or password) or a REST API token; `CERTPUSH_FORTIGATE_SSLVPN=true` for SSL VPN.
- **Palo Alto certificate renewal automation / GlobalProtect Let's Encrypt:** `--device paloalto` re-imports under the same name and commits, so GlobalProtect and the management profile pick it up.
- **pfSense or OPNsense web GUI certificate from a central ACME client:** `--device pfsense` (needs pfSense-pkg-RESTAPI) or `--device opnsense`.
- **MikroTik Let's Encrypt for www-ssl with DNS-01:** `--device mikrotik` over SSH.
- **UniFi OS / UDM custom SSL certificate:** `--device unifi` over SSH.
- **Cisco ASA Let's Encrypt for ASDM or AnyConnect / Secure Client:** `--device ciscoasa` over SSH. **Cisco IOS XE / Catalyst 9800 web UI certificate:** `--device ciscoiosxe`. **FTD managed by FDM:** `--device ciscoftd`.
- **SonicWall Let's Encrypt with DNS-01 for the management interface:** `--device sonicwall` (SonicOS 7).
- **NetApp ONTAP System Manager certificate renewal:** `--device netapp` through the ONTAP REST API.
- **Eaton Network-M2 UPS card SSL certificate:** `--device eaton` runs the card's own CSR flow.
- **FRITZ!Box Let's Encrypt certificate with DNS-01 (no port 80 needed):** `--device fritzbox`, with an RSA key.
- **Kemp LoadMaster virtual service certificate renewal:** `--device kemp`.
- **F5 BIG-IP or NetScaler Let's Encrypt automation:** `--device bigip` or `--device netscaler`.
- **APC UPS NMC3 Let's Encrypt / SSL certificate:** `--device apc` runs the card's own CSR flow over SSH.
- **Pi-hole, Cockpit, OpenWrt or Webmin HTTPS certificate:** `--device pihole`, `--device cockpit`, `--device openwrt` or `--device webmin` over SSH.
- **HAProxy TLS certificate:** `--device haproxy` over SSH, with `bind :443 ssl crt /etc/haproxy/certs/certpush.pem` in `haproxy.cfg`.
- **GitLab self-managed custom SSL certificate renewal:** `--device gitlab` over SSH writes `/etc/gitlab/ssl/<host>.crt` and `.key` and reloads NGINX with `gitlab-ctl hup nginx`, for setups where GitLab's built-in Let's Encrypt can't be used (DNS-01, internal names).
- **mailcow own certificate (Let's Encrypt with DNS-01):** `--device mailcow` over SSH writes `data/assets/ssl/cert.pem` and `key.pem` and restarts postfix, dovecot and nginx.
- **VyOS HTTPS API certificate (Let's Encrypt with DNS-01):** `--device vyos` over SSH loads the certificate into VyOS's PKI and sets `service https certificates certificate`, then commits and saves, so the router's API serves a trusted certificate.
- **Push a renewed certificate to any Linux box or appliance over SSH:** `--device ssh` with your own cert path and reload command.

Each answer is a lego certificate plus a certpush install. Run `certpush run` twice a day: it only gets a new certificate when the current one is due, or when the CA asks for an early renewal. If you already use lego, certpush also works as its deploy hook (see "As a lego hook" for the differences).

## Install

```sh
go install github.com/dalali/certpush/cmd/certpush@latest
bin_dir="$(go env GOBIN)"
if [ -z "$bin_dir" ]; then
  go_path="$(go env GOPATH)"
  bin_dir="${go_path%%:*}/bin"
fi
sudo install "$bin_dir/certpush" /usr/local/bin/certpush
```

This needs Go 1.27.5 or later (`go install` fetches it by itself if your Go is 1.21 or newer). [Go installs binaries](https://go.dev/doc/code) in `GOBIN` when set, otherwise in the first `GOPATH` directory's `bin` (usually `~/go/bin`). The last command copies certpush to the fixed path that the [schedule examples](#run-it-on-a-schedule) use. Run the block again to update it.

## Use it

### All in one: get a certificate and install it

certpush calls lego for you. DNS-01 validation works for devices that aren't reachable from the internet. DNS credentials use lego's normal variables for your provider (see [lego's DNS providers](https://go-acme.github.io/lego/dns/)).

```sh
export CF_DNS_API_TOKEN=...                       # lego's Cloudflare settings
export CERTPUSH_REDFISH_URL=https://bmc01.example.com
export CERTPUSH_REDFISH_USERNAME=root
export CERTPUSH_REDFISH_PASSWORD=...
export CERTPUSH_REDFISH_INSECURE=true             # first run, while the BMC has its factory certificate

certpush run --device idrac --domains bmc01.example.com \
  --email you@example.com --dns cloudflare --accept-tos --staging
```

**`--staging` is a real install, not a dry run.** The certificate comes from Let's Encrypt's test CA, which browsers and other clients don't trust, and it takes the place of the one the device has. Try it on a lab device or in a maintenance window, and know how to put the old certificate back. Once it works, run the same command without `--staging`: that replaces the test certificate with a trusted one. `--accept-tos` records that you accept the CA's terms of service.

Each run first checks the certificate the device serves and asks the CA for its renewal info ([ARI](https://www.rfc-editor.org/rfc/rfc9773.html)). It gets a new certificate only when that info says to renew, for example because the CA plans to revoke the current one, or, if the CA gives none, once a third of the lifetime is left. Otherwise it changes nothing on the device. Let's Encrypt asks clients to check renewal info at least twice a day, so run it twice a day (see [Run it on a schedule](#run-it-on-a-schedule)), and a certificate the CA plans to revoke is replaced within hours.

It also renews when the device serves a certificate certpush didn't install and no trusted CA issued for the name: a factory, self-signed or private-CA certificate (Proxmox's own, VMware VMCA) counts as "needs one", not as "not due".

### What happens after a failure

When something fails, certpush follows Let's Encrypt's [integration guide](https://letsencrypt.org/docs/integration-guide/) instead of trying again on every run:

- **Failed attempts wait:** after a failure it waits 1, 10 and 100 minutes, then a day, between attempts, longer if the CA asked for that with a rate limit. A run inside the wait exits with an error that says when the last failure was and in which step (the certificate authority, the DNS step or the device); the full error text is only in the output of the run that failed.
- **Grace period before another order:** after backoff, certpush checks what the device serves. If renewal is due but the device is not serving a recently issued replacement, certpush can defer another order for up to a week from that replacement's validity start, or half its lifetime if shorter. If the replacement itself is due, the grace period doesn't prevent an order. The grace period doesn't apply to a default Let's Encrypt staging certificate when switching to production.
- **Urgent exceptions:** the grace period can be skipped when the served certificate is in the last quarter of its life (at most three days), or the CA's renewal window is open and there is no newer replacement. An observed certificate that expired within the last 24 hours and was trusted for the requested names just before expiry can get one recovery-order attempt per renewal state and observed certificate during the grace period. These exceptions don't skip failure backoff.
- **Lost reply versus confirmed failure:** if the install reply was lost, a later run can record the install as successful when it sees the exact certificate it issued. A confirmed failure, such as a refused save or binding, stays recorded even if the device is unreachable or starts serving the new certificate. Serving it doesn't prove that the failed step completed.
- **The login is tried first over SSH:** for devices reached over SSH, certpush logs in before it orders. The file-based SSH provider also checks for unresolved recovery copies and an active or abandoned install lock. A wrong password, an unknown host key or a wrong address then costs no certificate, and the next run tries again at once. Other upload devices are first contacted after the certificate is issued, and Let's Encrypt gives out only five identical ones a week, so get their settings right with `--staging`.
- **`--force`** gets a new certificate now and skips both waits, for when you have fixed the device.

`--state-dir` (default `~/.certpush`) keeps the ACME account key, and for each device the last certificate issued, the last one installed and any recent failures. Keep it between runs. Schedulers managing the same device must share this state directory and use the same configured HTTPS hostname or IP and port. The device lock prevents overlap even with `--force`, but it does not resolve DNS aliases or translate service names into port numbers.

Older pre-release builds used local renewal filenames that could match more than one device, domain, or CA. The new format leaves those ambiguous files untouched and starts a separate renewal history; no migration is required. Existing long filenames already bound to the full identity remain usable.

For devices that start a new history, the old issued and installed records, failure backoff, and pending verification don't carry forward. The ACME account key and the certificate on the device aren't changed by the format update. An earlier expiry-recovery claim can still prevent another recovery order for the same observed certificate.

On the first run, certpush can use a currently trusted certificate it sees on the device to decide whether renewal is due. If the HTTPS probe can't see the device, there is no old installed record to fall back to, so the run may try to order a certificate, subject to the normal preflight checks. Stop older scheduled runs before switching versions so they don't make decisions from separate histories.

For CSR devices (the BMCs), the private key never leaves the device: certpush asks the device for a CSR and has lego sign that CSR.

### Run it on a schedule

Spread renewals out instead of running at the top of the hour, as Let's Encrypt asks of ACME clients. A systemd timer with a random delay does it:

```ini
# /etc/systemd/system/certpush-bmc01.service
[Service]
Type=oneshot
EnvironmentFile=/etc/certpush/bmc01.env
ExecStart=/usr/local/bin/certpush run --device idrac --domains bmc01.example.com \
  --email you@example.com --dns cloudflare --accept-tos --state-dir /var/lib/certpush

# /etc/systemd/system/certpush-bmc01.timer
[Timer]
OnCalendar=*-*-* 00,12:00:00
RandomizedDelaySec=6h
Persistent=true

[Install]
WantedBy=timers.target
```

```sh
systemctl enable --now certpush-bmc01.timer
```

With cron (here as a line in `/etc/cron.d/certpush`, twice a day), add a random sleep in front:

```sh
0 3,15 * * * root sleep $(shuf -i 0-21600 -n 1); set -a; . /etc/certpush/bmc01.env; set +a; /usr/local/bin/certpush run --device idrac --domains bmc01.example.com --email you@example.com --dns cloudflare --accept-tos --state-dir /var/lib/certpush
```

`/etc/certpush/bmc01.env` holds the `CERTPUSH_*` and DNS variables, readable only by root (`chmod 600`). Put every value in single quotes, which systemd and cron's shell both understand; without them, cron's shell cuts a value at a space and treats characters such as `$`, `&` and `;` as commands:

```sh
CERTPUSH_SSH_HOST='nas01.example.com'
CERTPUSH_SSH_PASSWORD='pa$$word & more'
CERTPUSH_SSH_RELOAD_CMD='systemctl reload nginx'
```

(A value that has a single quote in it can't be written this way: use an SSH key, or a password without one.)

For a device reached over SSH, the host key must be known to the user the job runs as, here root: see [SSH host keys](#ssh-host-keys).

A run that finds nothing due only checks the device and asks the CA; it doesn't touch the device or count against Let's Encrypt's limits.

### As a lego hook

If you already run lego, let it call certpush after each renewal (upload devices only). `lego run` renews only when the certificate is due, and checks the CA's renewal info too, so run it twice a day. With lego v5:

```sh
lego run --accept-tos --email you@example.com --dns cloudflare -d pve01.example.com \
  --deploy-hook "certpush install --device proxmox --from-lego-env" \
  --deploy-hook-timeout 20m
```

With lego v4, the global flags come first and the command is `renew`: `lego --accept-tos --email you@example.com --dns cloudflare -d pve01.example.com renew --renew-hook "certpush install --device proxmox --from-lego-env" --renew-hook-timeout 20m`. `--from-lego-env` reads the paths that either version hands its hook, and turns lego v5's PKCS #8 keys into the form devices take.

lego stops a hook after 2 minutes unless you set the timeout. certpush's own check that the device serves the new certificate can take 3 minutes, and some devices (vCenter) take 15 to restart, so give the hook 20 minutes.

lego calls the hook once, right after it gets a certificate. It doesn't rerun a failed hook. Check what the device serves and fix the cause, then install the files lego saved by hand if needed: `certpush install --device proxmox --cert .lego/certificates/pve01.example.com.crt --key .lego/certificates/pve01.example.com.key`. When you use `certpush run` instead, it records failed attempts, honors backoff and rechecks the device on later runs. It does not automatically replay the same upload. See [what happens after a failure](#what-happens-after-a-failure) before requesting a new certificate with `--force`.

`certpush run` doesn't need a lego program: it has lego v4.35.2 built in as a library.

### Step by step for CSR devices

```sh
certpush csr --device ilo --cn ilo01.example.com --out ilo01.csr
lego run --accept-tos --email you@example.com --dns cloudflare --csr ilo01.csr
certpush import --device ilo --cert .lego/certificates/ilo01.example.com.crt
```

### Check what a device serves

```sh
certpush verify --addr bmc01.example.com:443
certpush verify --addr bmc01.example.com:443 --cert bmc01.crt --timeout 2m
```

A wildcard such as `*.example.test` is a certificate name pattern, not an SNI hostname. If a certificate check would use a wildcard, it uses the configured address instead: a DNS address supplies its hostname, and an IP address sends no SNI. If the endpoint needs a different hostname to select the certificate, give `verify` the actual hostname you want to check:

```sh
certpush verify --addr 192.0.2.10:443 --server-name app.example.test --cert wildcard.pem
```

With `--cert`, the command checks that the served leaf matches the expected certificate. It does not establish certificate trust.

If the TLS connection fails, first check that the port actually serves HTTPS. If the error doesn't identify a cause, check the appliance's TLS settings: an older appliance may need a software or configuration update to support current TLS versions. certpush does not retry the connection with older TLS settings.

`certpush devices` lists every provider and its settings.

### SSH host keys

The providers that work over SSH check who they talk to, like `ssh` does: the host's key must be in `~/.ssh/known_hosts` of the user certpush runs as (for the schedule examples, root's), or in the file named by the provider's `..._KNOWN_HOSTS` setting. To add it, log in once with `ssh` as that user, and compare the fingerprint it shows with the one on the device before you answer yes:

```sh
sudo ssh admin@nas01.example.com
```

Every `..._HOST` setting for SSH takes `host` or `host:port` (port 22 by default). Where a provider has `..._INSECURE_HOST_KEY`, setting it to `true` turns the check off, so a machine pretending to be the device would receive the login and the new private key: use it only on a lab network.

## Settings

| Provider | Variables |
|---|---|
| `redfish`, `idrac`, `ilo`, `xcc`, `supermicro` | `CERTPUSH_REDFISH_URL`, `CERTPUSH_REDFISH_USERNAME`, `CERTPUSH_REDFISH_PASSWORD`, optional `CERTPUSH_REDFISH_INSECURE`, `CERTPUSH_REDFISH_CERT_COLLECTION`, `CERTPUSH_REDFISH_CERT_URI`, `CERTPUSH_REDFISH_RESET` (auto, always or never) |
| `ilo4` | `CERTPUSH_ILO4_URL`, `CERTPUSH_ILO4_USERNAME`, `CERTPUSH_ILO4_PASSWORD`, optional `CERTPUSH_ILO4_INSECURE` |
| `proxmox` | `CERTPUSH_PROXMOX_URL` (https://host:8006), `CERTPUSH_PROXMOX_NODE`, `CERTPUSH_PROXMOX_TOKEN_ID` (user@realm!token; a token whose role has only `Sys.Modify` on `/nodes/<node>` is enough), `CERTPUSH_PROXMOX_TOKEN_SECRET`, optional `CERTPUSH_PROXMOX_INSECURE` |
| `proxmoxbackup` | `CERTPUSH_PBS_URL` (https://host:8007), `CERTPUSH_PBS_TOKEN_ID` (user@realm!token; a token with the Admin role on `/system/certificates` is enough), `CERTPUSH_PBS_TOKEN_SECRET`, optional `CERTPUSH_PBS_NODE` (default localhost), `CERTPUSH_PBS_INSECURE` |
| `pdm` | `CERTPUSH_PDM_URL` (https://host:8443), `CERTPUSH_PDM_TOKEN_ID` (user@realm!token; a token with the Administrator role on `/system/certificates` is enough), `CERTPUSH_PDM_TOKEN_SECRET`, optional `CERTPUSH_PDM_CA_FILE` (trust the appliance's current certificate or its CA; there is no option to skip the check) |
| `dataplane` | `CERTPUSH_DATAPLANE_URL` (the API over HTTPS, e.g. https://host:6443), `CERTPUSH_DATAPLANE_USERNAME`, `CERTPUSH_DATAPLANE_PASSWORD` (a user from the API's configuration), `CERTPUSH_DATAPLANE_CERT_NAME` (a `.pem` file name in its certificate storage), `CERTPUSH_DATAPLANE_VERIFY_ADDR` (the HAProxy TLS listener, host:port), optional `CERTPUSH_DATAPLANE_CA_FILE` |
| `pmg` | `CERTPUSH_PMG_URL` (https://host:8006), `CERTPUSH_PMG_USERNAME` (with realm, e.g. `certpush@pmg`; PMG has no API tokens, and the certificate API needs the admin role), `CERTPUSH_PMG_PASSWORD`, optional `CERTPUSH_PMG_NODE` (default the first node), `CERTPUSH_PMG_TYPES` (`api`, `smtp` or `api,smtp`; default `api`), `CERTPUSH_PMG_INSECURE` |
| `omv` | `CERTPUSH_OMV_URL` (the web interface, e.g. `http://nas.lan`), `CERTPUSH_OMV_USERNAME` and `CERTPUSH_OMV_PASSWORD` (an administrator without a second factor), optional `CERTPUSH_OMV_COMMENT` (default `certpush`), `CERTPUSH_OMV_HTTPS_ADDR` (OMV's own HTTPS listener, directly or through a port forward or TCP passthrough, never a proxy that terminates TLS itself: it also confirms an apply whose answer was cut), `CERTPUSH_OMV_APPLY_PENDING`, `CERTPUSH_OMV_INSECURE`. openmediavault applies all pending changes at once, so certpush stops when changes are already waiting to be applied; `CERTPUSH_OMV_APPLY_PENDING=true` goes on and applies them too |
| `ssh` | `CERTPUSH_SSH_HOST`, `CERTPUSH_SSH_USER`, `CERTPUSH_SSH_KEY_FILE` or `CERTPUSH_SSH_PASSWORD`, `CERTPUSH_SSH_CERT_PATH`, `CERTPUSH_SSH_KEY_PATH`, optional `CERTPUSH_SSH_RELOAD_CMD`, `CERTPUSH_SSH_KNOWN_HOSTS`, `CERTPUSH_SSH_INSECURE_HOST_KEY`, `CERTPUSH_SSH_HTTPS_ADDR`, `CERTPUSH_SSH_COMBINED_PATH` (key and chain in one file), `CERTPUSH_SSH_CHAIN_PATH` |
| `synology` | `CERTPUSH_SYNOLOGY_URL` (https://host:5001), `CERTPUSH_SYNOLOGY_USERNAME`, `CERTPUSH_SYNOLOGY_PASSWORD`, optional `CERTPUSH_SYNOLOGY_OTP`, `CERTPUSH_SYNOLOGY_DESCRIPTION` (default certpush), `CERTPUSH_SYNOLOGY_AS_DEFAULT` (default true), `CERTPUSH_SYNOLOGY_INSECURE` |
| `vcenter` | `CERTPUSH_VCENTER_URL`, `CERTPUSH_VCENTER_USERNAME`, `CERTPUSH_VCENTER_PASSWORD`, optional `CERTPUSH_VCENTER_ROOT_CERT_FILE`, `CERTPUSH_VCENTER_INSECURE` |
| `fortigate` | `CERTPUSH_FORTIGATE_URL` (the admin address; certpush checks the new certificate there), then either SSH: `CERTPUSH_FORTIGATE_SSH_USER` with `CERTPUSH_FORTIGATE_SSH_KEY_FILE` or `CERTPUSH_FORTIGATE_SSH_PASSWORD` (the password also answers FortiOS if it asks for the administrator password again), optional `CERTPUSH_FORTIGATE_SSH_HOST` (default the URL's host, port 22) and `CERTPUSH_FORTIGATE_SSH_KNOWN_HOSTS`; or `CERTPUSH_FORTIGATE_TOKEN` (REST API). Optional `CERTPUSH_FORTIGATE_NAME_PREFIX`, `CERTPUSH_FORTIGATE_ADMIN_GUI` (default true), `CERTPUSH_FORTIGATE_SSLVPN`, `CERTPUSH_FORTIGATE_CLEANUP` (needs the token), `CERTPUSH_FORTIGATE_INSECURE` |
| `pfsense` | `CERTPUSH_PFSENSE_URL`, `CERTPUSH_PFSENSE_API_KEY`, optional `CERTPUSH_PFSENSE_DESCRIPTION`, `CERTPUSH_PFSENSE_WEBGUI` (default true), `CERTPUSH_PFSENSE_INSECURE` |
| `opnsense` | `CERTPUSH_OPNSENSE_URL`, `CERTPUSH_OPNSENSE_API_KEY`, `CERTPUSH_OPNSENSE_API_SECRET`, optional `CERTPUSH_OPNSENSE_DESCRIPTION`, `CERTPUSH_OPNSENSE_RESTART_WEBGUI` (default true), `CERTPUSH_OPNSENSE_INSECURE` |
| `apc` | `CERTPUSH_APC_HOST`, `CERTPUSH_APC_USER`, `CERTPUSH_APC_PASSWORD` or `CERTPUSH_APC_KEY_FILE`, optional `CERTPUSH_APC_REBOOT` (default true), `CERTPUSH_APC_KNOWN_HOSTS`, `CERTPUSH_APC_INSECURE_HOST_KEY`, `CERTPUSH_APC_HTTPS_ADDR` |
| `truenas` | `CERTPUSH_TRUENAS_URL`, `CERTPUSH_TRUENAS_API_KEY`, optional `CERTPUSH_TRUENAS_NAME_PREFIX`, `CERTPUSH_TRUENAS_CLEANUP`, `CERTPUSH_TRUENAS_API` (auto, websocket or rest), `CERTPUSH_TRUENAS_JOB_TIMEOUT` (default 10m), `CERTPUSH_TRUENAS_INSECURE` |
| `paloalto` | `CERTPUSH_PALOALTO_URL`, `CERTPUSH_PALOALTO_API_KEY`, optional `CERTPUSH_PALOALTO_CERT_NAME` (default certpush), `CERTPUSH_PALOALTO_TLS_PROFILE`, `CERTPUSH_PALOALTO_COMMIT` (default true), `CERTPUSH_PALOALTO_COMMIT_ADMIN` (the API key's admin user name; certpush commits only its changes, and needs it to commit), `CERTPUSH_PALOALTO_FULL_COMMIT` (default false; true commits other admins' pending changes too; refused together with `COMMIT_ADMIN`), `CERTPUSH_PALOALTO_COMMIT_TIMEOUT` (default 10m), `CERTPUSH_PALOALTO_INSECURE` |
| `netscaler` | `CERTPUSH_NETSCALER_URL`, `CERTPUSH_NETSCALER_USERNAME`, `CERTPUSH_NETSCALER_PASSWORD`, optional `CERTPUSH_NETSCALER_CERTKEY` (default certpush), `CERTPUSH_NETSCALER_VERIFY_ADDR`, `CERTPUSH_NETSCALER_SAVE` (default true), `CERTPUSH_NETSCALER_INSECURE`. Saving writes the whole running configuration, other people's unsaved changes included, so run it when nobody else is changing the appliance, or set `CERTPUSH_NETSCALER_SAVE=false` and save yourself |
| `bigip` | `CERTPUSH_BIGIP_URL`, `CERTPUSH_BIGIP_USERNAME`, `CERTPUSH_BIGIP_PASSWORD`, optional `CERTPUSH_BIGIP_OBJECT_NAME`, `CERTPUSH_BIGIP_PROFILE`, `CERTPUSH_BIGIP_VERIFY_ADDR`, `CERTPUSH_BIGIP_SAVE` (default true), `CERTPUSH_BIGIP_INSECURE` |
| `mikrotik` | `CERTPUSH_MIKROTIK_HOST`, `CERTPUSH_MIKROTIK_USER`, `CERTPUSH_MIKROTIK_KEY_FILE` or `CERTPUSH_MIKROTIK_PASSWORD`, optional `CERTPUSH_MIKROTIK_NAME_PREFIX`, `CERTPUSH_MIKROTIK_API_SSL`, `CERTPUSH_MIKROTIK_KNOWN_HOSTS`, `CERTPUSH_MIKROTIK_INSECURE_HOST_KEY`, `CERTPUSH_MIKROTIK_HTTPS_ADDR` |
| `ciscoasa` | `CERTPUSH_CISCOASA_HOST`, `CERTPUSH_CISCOASA_USER`, `CERTPUSH_CISCOASA_KEY_FILE` or `CERTPUSH_CISCOASA_PASSWORD`, optional `CERTPUSH_CISCOASA_ENABLE_PASSWORD`, `CERTPUSH_CISCOASA_INTERFACES` (comma-separated nameif list; default: fallback trustpoint), `CERTPUSH_CISCOASA_NAME_PREFIX`, `CERTPUSH_CISCOASA_KEEP_OLD`, `CERTPUSH_CISCOASA_KNOWN_HOSTS`, `CERTPUSH_CISCOASA_INSECURE_HOST_KEY`, `CERTPUSH_CISCOASA_HTTPS_ADDR`, `CERTPUSH_CISCOASA_TIMEOUT` |
| `arubacx` | `CERTPUSH_ARUBACX_HOST`, `CERTPUSH_ARUBACX_USER`, `CERTPUSH_ARUBACX_KEY_FILE` or `CERTPUSH_ARUBACX_PASSWORD`, `CERTPUSH_ARUBACX_TA_PROFILE` (an existing trust-anchor profile with the issuing CA), optional `CERTPUSH_ARUBACX_KNOWN_HOSTS`, `CERTPUSH_ARUBACX_HTTPS_ADDR`. `write memory` saves the whole running configuration, so run it when nobody else is changing the switch. Installation has a two-minute limit. An interrupted cleanup can leave an unused entry without invalidating the saved rotation; check application references before removing any leftover entry manually |
| `ciscoiosxe` | `CERTPUSH_CISCOIOSXE_HOST`, `CERTPUSH_CISCOIOSXE_USER`, `CERTPUSH_CISCOIOSXE_KEY_FILE` or `CERTPUSH_CISCOIOSXE_PASSWORD`, optional `CERTPUSH_CISCOIOSXE_ENABLE_PASSWORD`, `CERTPUSH_CISCOIOSXE_TRANSFER` (terminal or scp), `CERTPUSH_CISCOIOSXE_FILESYSTEM`, `CERTPUSH_CISCOIOSXE_NAME_PREFIX`, `CERTPUSH_CISCOIOSXE_KEEP_OLD`, `CERTPUSH_CISCOIOSXE_KNOWN_HOSTS`, `CERTPUSH_CISCOIOSXE_INSECURE_HOST_KEY`, `CERTPUSH_CISCOIOSXE_HTTPS_ADDR`, `CERTPUSH_CISCOIOSXE_TIMEOUT` |
| `ciscoftd` | `CERTPUSH_CISCOFTD_URL`, `CERTPUSH_CISCOFTD_USERNAME`, `CERTPUSH_CISCOFTD_PASSWORD`, optional `CERTPUSH_CISCOFTD_API_VERSION`, `CERTPUSH_CISCOFTD_NAME_PREFIX`, `CERTPUSH_CISCOFTD_ALLOW_PENDING`, `CERTPUSH_CISCOFTD_KEEP_OLD`, `CERTPUSH_CISCOFTD_DEPLOY_TIMEOUT`, `CERTPUSH_CISCOFTD_ROOT_FILE` (a PEM file with the CA's root certificate, because FDM wants the whole chain; only needed for a CA that this machine doesn't trust, such as a private one), `CERTPUSH_CISCOFTD_INSECURE` |
| `sonicwall` | `CERTPUSH_SONICWALL_URL`, `CERTPUSH_SONICWALL_USERNAME`, `CERTPUSH_SONICWALL_PASSWORD`, optional `CERTPUSH_SONICWALL_NAME_PREFIX`, `CERTPUSH_SONICWALL_OVERRIDE`, `CERTPUSH_SONICWALL_IMPORT_FORM` (7.0, the default, or 7.3 for SonicOS 7.3 and later), `CERTPUSH_SONICWALL_INSECURE` |
| `netapp` | `CERTPUSH_NETAPP_URL`, `CERTPUSH_NETAPP_USERNAME`, `CERTPUSH_NETAPP_PASSWORD`, optional `CERTPUSH_NETAPP_SVM` (default: cluster management), `CERTPUSH_NETAPP_VERIFY_ADDR` (required with an SVM: that SVM's own address, host or host:port, where the new certificate is checked), `CERTPUSH_NETAPP_NAME_PREFIX`, `CERTPUSH_NETAPP_CLEANUP` (default true), `CERTPUSH_NETAPP_JOB_TIMEOUT`, `CERTPUSH_NETAPP_ROOT_FILE` (a PEM file with the CA's root certificate, because ONTAP wants the whole chain; only needed for a CA that this machine doesn't trust, such as a private one), `CERTPUSH_NETAPP_INSECURE`. The user must be allowed to install certificates and to change the web services (`security ssl modify`); an SVM's own `vsadmin` may not do the second, so use a cluster administrator or a role with both |
| `ome` | `CERTPUSH_OME_URL`, `CERTPUSH_OME_USERNAME`, `CERTPUSH_OME_PASSWORD`, `CERTPUSH_OME_ALLOW_LEAF_ONLY=true` (required for CSR generation, so for every automatic run; a standalone import of an issued leaf works without it, a bundle still needs it; this is because the appliance gets only the leaf, see above), optional `CERTPUSH_OME_CA_FILE` (to trust the appliance's current certificate), `CERTPUSH_OME_EMAIL` (CSR subject email). For every automatic run also your organization's details, which OME's CSR takes and a schedule can't ask for: `CERTPUSH_OME_ORGANIZATION`, `CERTPUSH_OME_ORG_UNIT`, `CERTPUSH_OME_CITY`, `CERTPUSH_OME_STATE`, `CERTPUSH_OME_COUNTRY` (two letters). RSA 2048 or 4096 keys only |
| `avi` | `CERTPUSH_AVI_URL`, `CERTPUSH_AVI_USERNAME`, `CERTPUSH_AVI_PASSWORD`, `CERTPUSH_AVI_API_VERSION` (32.1.3 or later), `CERTPUSH_AVI_ALLOW_PORTAL_CHANGE=true`, optional `CERTPUSH_AVI_CA_FILE` and `CERTPUSH_AVI_CA_UUIDS` |
| `datapower` | `CERTPUSH_DATAPOWER_URL` (REST management, port 5554 by default), `CERTPUSH_DATAPOWER_USERNAME`, `CERTPUSH_DATAPOWER_PASSWORD`, `CERTPUSH_DATAPOWER_PROFILE` (the web-management TLS server profile), `CERTPUSH_DATAPOWER_VERIFY_ADDR` (the web management host:port), `CERTPUSH_DATAPOWER_ALLOW_SAVE_DEFAULT=true`, optional `CERTPUSH_DATAPOWER_CA_FILE` |
| `fortimanager` | `CERTPUSH_FORTIMANAGER_URL`, `CERTPUSH_FORTIMANAGER_TOKEN`, `CERTPUSH_FORTIMANAGER_ALLOW_LEAF_ONLY=true`, optional `CERTPUSH_FORTIMANAGER_CA_FILE` |
| `imperva` | `CERTPUSH_IMPERVA_API_ID`, `CERTPUSH_IMPERVA_API_KEY`, `CERTPUSH_IMPERVA_SITE_ID`, `CERTPUSH_IMPERVA_HOST` (a hostname the site serves) |
| `oneview` | `CERTPUSH_ONEVIEW_URL`, `CERTPUSH_ONEVIEW_USERNAME`, `CERTPUSH_ONEVIEW_PASSWORD`, optional `CERTPUSH_ONEVIEW_DOMAIN` (login domain), `CERTPUSH_ONEVIEW_CA_FILE`, `CERTPUSH_ONEVIEW_CNSA` (ask for a CNSA-compliant CSR) |
| `eaton` | `CERTPUSH_EATON_URL`, `CERTPUSH_EATON_USERNAME`, `CERTPUSH_EATON_PASSWORD`, optional `CERTPUSH_EATON_CABF_COMPLIANCE` (default true: keeps the card's IP address out of the CSR), `CERTPUSH_EATON_INSECURE` |
| `fritzbox` | `CERTPUSH_FRITZBOX_URL` (e.g. `https://192.168.178.1`), `CERTPUSH_FRITZBOX_PASSWORD`, optional `CERTPUSH_FRITZBOX_USERNAME` (empty on boxes that sign in with the password alone; the user needs the FRITZ!Box settings right), `CERTPUSH_FRITZBOX_HTTPS_ADDR`, `CERTPUSH_FRITZBOX_INSECURE` |
| `kemp` | `CERTPUSH_KEMP_URL`, `CERTPUSH_KEMP_API_KEY` (or `CERTPUSH_KEMP_USERNAME` and `CERTPUSH_KEMP_PASSWORD`), `CERTPUSH_KEMP_CERT_NAME` (the certificate's name on the LoadMaster), `CERTPUSH_KEMP_HTTPS_ADDR` (a virtual service that uses it, host:port), optional `CERTPUSH_KEMP_INSECURE` |
| `adguardhome` | `CERTPUSH_ADGUARD_URL` (the web interface, e.g. `http://192.168.1.2:3000`), `CERTPUSH_ADGUARD_USERNAME`, `CERTPUSH_ADGUARD_PASSWORD`, optional `CERTPUSH_ADGUARD_HTTPS_PORT` (used only when HTTPS is off; default 443), `CERTPUSH_ADGUARD_HTTPS_ADDR` (where to check, default the URL's host and the HTTPS port), `CERTPUSH_ADGUARD_INSECURE` |
| `npm` | `CERTPUSH_NPM_URL` (the admin interface, e.g. `http://npm.lan:81`), `CERTPUSH_NPM_EMAIL`, `CERTPUSH_NPM_PASSWORD` (a user that can manage certificates and hosts; two-factor sign-in isn't supported), optional `CERTPUSH_NPM_NAME` (default certpush), `CERTPUSH_NPM_HTTPS_ADDR` (host:port of a site that uses the certificate), `CERTPUSH_NPM_INSECURE` |
| `apisix` | `CERTPUSH_APISIX_URL` (the Admin API over HTTPS, e.g. `https://gw.lan:9180`), `CERTPUSH_APISIX_API_KEY`, `CERTPUSH_APISIX_SSL_ID` (an SSL resource ID kept for certpush; the PUT replaces whatever is there), `CERTPUSH_APISIX_VERIFY_ADDR` (the gateway's TLS listener, e.g. `gw.lan:9443`), optional `CERTPUSH_APISIX_INSECURE` (turns off checking who the Admin API is, not just its expiry date: use it only on a trusted private network, and prefer giving the Admin API a certificate certpush can check) |
| `kong` | `CERTPUSH_KONG_URL` (the Admin API over HTTPS, e.g. `https://gw.lan:8444`, plus `/<workspace>` if you use one), `CERTPUSH_KONG_VERIFY_ADDR` (the proxy's TLS listener, e.g. `gw.lan:8443`), optional `CERTPUSH_KONG_ADMIN_TOKEN` (Enterprise RBAC), `CERTPUSH_KONG_INSECURE` (turns off checking who the Admin API is, not just its expiry date: use it only on a trusted private network) |
| `onepanel` | `CERTPUSH_ONEPANEL_URL` (the panel over HTTPS), `CERTPUSH_ONEPANEL_API_KEY` (Panel settings > API interface), `CERTPUSH_ONEPANEL_WEBSITE_ID`, `CERTPUSH_ONEPANEL_VERIFY_ADDR` (the website, e.g. `www.example.com:443`), optional `CERTPUSH_ONEPANEL_INSECURE` (turns off checking who the panel is, not just its expiry date: use it only on a trusted private network, and prefer giving the panel a certificate certpush can check) |
| `traefik` | `CERTPUSH_TRAEFIK_HOST`, optional `CERTPUSH_TRAEFIK_PORT`, `CERTPUSH_TRAEFIK_USER`, `CERTPUSH_TRAEFIK_PASSWORD` or `CERTPUSH_TRAEFIK_KEY_FILE`, optional `CERTPUSH_TRAEFIK_KNOWN_HOSTS`, `CERTPUSH_TRAEFIK_CONFIG_FILE` (a YAML file of its own in a folder Traefik's file provider watches), `CERTPUSH_TRAEFIK_CERT_DIR`, optional `CERTPUSH_TRAEFIK_SERVICE_CERT_DIR` (the same folder as Traefik sees it, for a container), `CERTPUSH_TRAEFIK_VERIFY_ADDR` |
| `caddy` | `CERTPUSH_CADDY_URL` (the admin API, by default `http://localhost:2019`; plain HTTP only on the same machine, otherwise HTTPS), `CERTPUSH_CADDY_VERIFY_ADDR` (the site's TLS listener, e.g. `web.lan:443`), `CERTPUSH_CADDY_TAG` (a tag kept for this certificate, starting `certpush-`) |
| `portainer` | `CERTPUSH_PORTAINER_URL` (e.g. `https://portainer.lan:9443`), `CERTPUSH_PORTAINER_API_KEY` (an admin's access token), optional `CERTPUSH_PORTAINER_INSECURE` (turns off checking who the server is, not just its expiry date, for Portainer's first self-signed certificate: use it only on a trusted private network) |
| `unifi`, `esxi`, `qnap`, `unraid`, `openwrt`, `cockpit`, `pihole`, `webmin`, `haproxy`, `gitlab`, `mailcow`, `vyos` | SSH presets: `CERTPUSH_SSH_HOST` and `CERTPUSH_SSH_KEY_FILE` or `CERTPUSH_SSH_PASSWORD`; the user, paths and reload command have defaults (see `certpush devices`); see the preset override notes below |
| `gitea`, `forgejo`, `grafana`, `mosquitto`, `keycloak`, `homeassistant`, `rabbitmq` | SSH presets for software whose TLS files you set up yourself, so nothing has a default: `CERTPUSH_SSH_HOST`, `CERTPUSH_SSH_USER`, `CERTPUSH_SSH_KEY_FILE` or `CERTPUSH_SSH_PASSWORD`, `CERTPUSH_SSH_CERT_PATH` and `CERTPUSH_SSH_KEY_PATH` (the files its own TLS settings point to) and `CERTPUSH_SSH_RELOAD_CMD` are all required |
| `xcpng` | `CERTPUSH_XCPNG_URL` (the pool coordinator over HTTPS), `CERTPUSH_XCPNG_USERNAME`, `CERTPUSH_XCPNG_PASSWORD`, `CERTPUSH_XCPNG_HOST_UUID` (the host to update; `xe host-list`), `CERTPUSH_XCPNG_VERIFY_ADDR` (that host's HTTPS address, needed when it isn't the coordinator), optional `CERTPUSH_XCPNG_INSECURE` (turns off checking who the coordinator is: only on a trusted private network) |
| `shelly` | `CERTPUSH_SHELLY_URL` (the device over HTTPS), `CERTPUSH_SHELLY_PASSWORD` (the device's admin password; Digest login must be on), optional `CERTPUSH_SHELLY_CA_FILE` (recommended for the first run: the CA, or the device's own certificate, that the device serves now) or `CERTPUSH_SHELLY_INSECURE`. `INSECURE` turns off checking who the device is, so a machine pretending to be the device would receive the new certificate's private key; use it only on a network you trust, for the first run, and turn it off once the device serves the certpush certificate. A device without its own HTTPS certificate serves plain HTTP only: give it a first certificate in the web interface (Settings > TLS configuration) |
| `jetkvm` | `CERTPUSH_JETKVM_URL` (the device over HTTPS, with a certificate certpush can check, so set up the first one in the web interface), `CERTPUSH_JETKVM_ADMIN_TOKEN`, optional `CERTPUSH_JETKVM_CA_FILE` (must trust both the current and the renewed certificate) |
| `raritan` | `CERTPUSH_RARITAN_URL` (the PDU over HTTPS), `CERTPUSH_RARITAN_USERNAME`, `CERTPUSH_RARITAN_PASSWORD` (a user allowed to change security settings), optional `CERTPUSH_RARITAN_CA_FILE` (must trust the current certificate) |

SSH presets use `CERTPUSH_SSH_KNOWN_HOSTS` to override the known-hosts file. Path overrides must still match what the service loads: for example, changing the Pi-hole bundle destination alone does not configure FTL to read it. Some presets require a matching `CERTPUSH_SSH_RELOAD_CMD` when file paths change.

For SSH uploads, configure destinations as all absolute paths or all relative paths; do not mix the two. Relative paths must stay within the remote SSH working directory when cleaned lexically. certpush checks the paths again after expanding templates, before writing files. These checks do not detect remote symlink or hard-link aliases.

OpenBMC (bmcweb) puts the CSR's alternative names in the subject instead of a subjectAltName extension, so on OpenBMC-based BMCs certpush can get a certificate for one name only; it refuses a CSR that leaves out a requested name before ordering.

If discovery of the Redfish certificate collection fails on your firmware, set `CERTPUSH_REDFISH_CERT_COLLECTION` (for example `/redfish/v1/Managers/1/NetworkProtocol/HTTPS/Certificates`) and, if needed, `CERTPUSH_REDFISH_CERT_URI`.

When a later run confirms a previously unverified certificate, it needs a full 10-second stretch of matching TLS handshakes. For that recovery check, set `--verify-timeout` above 10 seconds (the default is 3 minutes). This does not change the timeout behavior for a new install.

Device notes:

- **HPE OneView** refuses a certificate whose CA it doesn't have. Add your CA's root and intermediate certificates to OneView's trusted certificates before the first run, and again when the CA starts using other intermediates.
- **vCenter** restarts its services after the change. Use `--verify-timeout 15m`.
- **APC NMC3** reboots to load the certificate (the UPS output isn't affected). Use `--verify-timeout 5m`. The `ssl` command needs recent NMC3 firmware.
- **OPNsense**: after the first run, select the "certpush" certificate once under System > Settings > Administration. Later runs replace it in place.
- **AdGuard Home**: certpush keeps your DNS-over-TLS and DNS-over-QUIC ports as they are. If encryption was off, it turns on HTTPS only and uses the certificate's first name as the server name.
- **Nginx Proxy Manager**: after the first run, select the "certpush" certificate once for your proxy hosts or streams (SSL tab). Later runs update it in place and reload nginx. For streams, `certificate_id` on `PUT /nginx/streams/{id}` is documented in NPM's published API schema (`backend/schema/paths/nginx/streams/streamID/put.json` and `backend/schema/components/stream-object.json`, v2.12.6); that saving a stream reloads nginx on a real NPM is not confirmed yet.
- **pfSense** has no built-in REST API; install the community pfSense-pkg-RESTAPI package and create an API key first. Avoid adding or removing other certificate entries during rotation: the API updates an existing entry by its list position. If certpush reports a different certificate reference in the reply, it has not asked to switch the web GUI. Check which entry was updated before retrying; certpush cannot undo that write.
- **APISIX** replaces the entire SSL resource at the configured ID. If the gateway fails the TLS check afterwards, certpush does not restore the old resource. Keep a protected backup of the previous resource and check the live binding before retrying.
- **Caddy** replaces the tagged entry in the live configuration on renewal. If the TLS check fails after the Admin API accepts the update, certpush does not restore the old entry. Keep the previous configuration in protected storage because it includes the private key.
- **Kong** matches a managed certificate to its exact set of DNS names. If a changed set overlaps existing bindings, certpush stops without writing. Check which certificates own the names in [Kong's SNI configuration](https://developer.konghq.com/gateway/entities/sni/) and plan the binding change there; don't retag a certificate just to bypass the check.
- **Imperva** replaces the site's custom certificate without automatic rollback. An edge can still serve the old certificate while the update propagates, and one successful TLS check does not confirm every edge. Check the deployment and verify again before uploading another certificate.
- **FortiGate** and **TrueNAS** can't overwrite a certificate in use, so each run imports a new one with a timestamp. Set `..._CLEANUP=true` to delete older certpush certificates. On FortiGate, cleanup uses the configured `prefix-YYYYMMDD-HHMMSS` name alone to decide whether a certificate belongs to certpush. When cleanup is enabled, do not give manually managed certificates names in that format with the configured prefix. On TrueNAS, each import also has a random attempt identifier; cleanup considers only the configured prefix with certpush's old timestamp or new timestamp-and-attempt format. Reserve that prefix for certpush-managed certificates (TrueNAS prefix maximum 78 bytes); same-second and newer attempt names are never pruned. An interrupted mutation is not replayed; the WebSocket path may reconcile a lost create reply by looking up its exact unique name on a new authenticated connection.
- **FortiManager** creates a new local certificate alias on each rotation and retains previous aliases. Record the active admin HTTPS certificate alias before rotating. If the outcome is uncertain, check which alias the admin HTTPS setting actually points to before retrying. certpush does not roll back the binding or determine which older aliases are unused.
- **vCenter**, **FRITZ!Box** and **UniFi OS** take RSA keys only: use `--key-type rsa2048` with lego. certpush refuses other key types for them before changing anything.
- **HPE iLO** CSRs carry only the common name (no extra SANs), and iLO resets itself after the import. Use `--verify-timeout 5m`.
- **iDRAC and iLO** can accept a new certificate and keep serving the old one until the management controller restarts. If a BMC still serves its old certificate when `--verify-timeout` runs out, `certpush run` resets it once (Redfish `Manager.Reset`, GracefulRestart; the server itself keeps running) and checks again for up to 10 minutes. `CERTPUSH_REDFISH_RESET=never` turns this off.
- **HPE iLO 4** (Gen8/Gen9) takes RIBCL scripts over HTTPS and keeps its own key: every iLO 4 needs its own certificate, signed from the CSR that iLO 4 generated. Give it an exact DNS name (the RIBCL CSR carries one DNS name equal to the common name and no IP name, so a wildcard would make every certificate identical for rate limits, and an IP address never matches). The device resets itself after the import. Use `--verify-timeout 5m`. certpush imports only the server certificate: iLO 4 serves no intermediate, so clients that don't fetch it themselves may not trust the chain. This provider came from karegyudon's fork, who ran it on a real iLO 4 (firmware 2.82); it doesn't run in certpush's CI.
- **Cisco ASA** shows an ECDSA certificate to clients that can use one, even when the interface also has an RSA one. When your key type changes, certpush takes its own earlier `ssl trust-point` entry off the interface. An entry you made yourself for the other key type stays if the ASA keeps it beside the new one. To keep an RSA and an ECDSA certificate side by side, give each run its own `CERTPUSH_CISCOASA_NAME_PREFIX`. If a binding command is refused, certpush attempts to restore and read back the affected bindings, but it may not be able to confirm restoration. After a failed binding, it does not automatically delete the imported trustpoint or key. Check all references before removing either; an object that is no longer on an HTTPS interface can still be in use elsewhere.
- **Cisco IOS XE** before 17.12.1 rejects SHA-256 PKCS #12 files, so certpush builds them with 3DES/SHA-1. Use RSA keys. If your release doesn't take the terminal import, set `CERTPUSH_CISCOIOSXE_TRANSFER=scp` (needs `ip scp server enable`).
- **Cisco ASA and Cisco IOS XE**: `write memory` saves the whole running configuration, including other administrators’ unsaved changes, not just the certificate settings. Coordinate before running a renewal.
- **Cisco FTD**, **SonicWall** and **openmediavault** apply every pending change when they deploy, commit or apply, so certpush stops if anyone else has pending changes (openmediavault can't tell whose they are, so there it stops on any pending change).
- **MikroTik RouterOS** validates the leaf/key pair before SSH and uses an attempt-unique imported name. RouterOS 7.25.3 can serve the wrong certificate or key when a new leaf lacks a subject key identifier (SKI) and another certificate has the same common name, including an empty name. certpush stops before uploading in that case. Use the reported read-only fingerprint lookup to identify the matching certificate by name on the router, then inspect all references (including VPN, CAPsMAN and RADIUS) before manual migration or removal, or request a certificate with an SKI (such as Let's Encrypt's classic profile). The tlsserver and shortlived profiles omit SKI, so they require manual conflict resolution on repeated renewals. Older certificates are retained; only exact fresh keyless leaves from an unambiguously failed current attempt may be compensated. Temporary key files are still removed.
- **Eaton Network-M2** keeps its own key: you can only import a certificate signed from its latest CSR. Set the card's host and domain name first; the CSR is built from them.
- **SSH and its presets** serialize installs on hosts sharing the same writable remote `/tmp`. New files are staged in a private per-install directory under `/tmp/.certpush-ssh-install`. Each existing target has a backup (`<file>.certpush-old`) until reload succeeds. The configured reload command must wait for its work to finish. A confirmed write or reload refusal rolls the files back; the service may still need a manual reload. If SSH loses a reply during a write, reload or cleanup, certpush does not replay the command or race it with rollback. Check that no install, reload, or recovery command is still running, identify the correct active certificate and key, and reconcile the backups before clearing an abandoned lock. Its private staging may still contain key material. Do not clear a live lock. This lock does not cover older certpush clients, external tools, or clients in separate remote `/tmp` namespaces. After a reboot, which may clear `/tmp`, recovery copies still block installs at their original destinations.
- **Eclipse Mosquitto** takes a new certificate on SIGHUP, but a key of another type (RSA, ECDSA) is added to the one it already has: after a switch from ECDSA to RSA, most clients still get the old ECDSA certificate, and certpush reports that the new one isn't served. Restart the broker when the key type changes (seen on 2.0.22).
- **Home Assistant**: CI uses 2026.7.4, with TLS file paths configured in YAML. [From 2026.8](https://www.home-assistant.io/blog/2026/08/05/release-20268/#what-this-means-for-yaml) those paths are set in the network settings UI; use the actual configured paths. That newer setup is not covered by this CI job.
- **NetApp ONTAP** removes older entries with certpush’s name prefix in the same scope by default, only after confirming the new HTTPS certificate. Reserve the prefix for certpush-managed entries; if another service uses them, set `CERTPUSH_NETAPP_CLEANUP=false`. FortiGate and TrueNAS keep earlier entries by default.
- **F5 BIG-IP**: with `CERTPUSH_BIGIP_SAVE=true` (the default), saving writes the whole running configuration, not just the certificate changes. Coordinate with other admins, or set it to `false` and save separately.
- **Palo Alto**: the import lands in the candidate configuration; certpush commits it unless `CERTPUSH_PALOALTO_COMMIT=false`. The commit is a partial commit of `CERTPUSH_PALOALTO_COMMIT_ADMIN`'s changes, so another admin's work in progress isn't committed with it. A full commit needs `CERTPUSH_PALOALTO_FULL_COMMIT=true` and can also commit other administrators’ pending changes. Coordinate before using it.
- **Plain http:// URLs**: `redfish` (and `idrac`, `ilo`, `xcc`, `supermicro`), `proxmox`, `proxmoxbackup`, `pmg`, `opnsense`, `synology`, `netscaler`, `fritzbox` and `eaton` refuse them, because these devices always have HTTPS and over http:// the password and the private key would cross the network unencrypted. `adguardhome`, `npm` and `omv` often start without HTTPS, so they take http://; use it only on the same machine (127.0.0.1) or a network you trust, since anyone who can watch that network sees the login and the new private key, and switch to the https:// address once the first certificate is in place.

Use an account with the least rights that can manage certificates, and keep these variables out of shell history (an env file readable only by the user running certpush works).

## Use it as a library

```go
import (
	"github.com/dalali/certpush"
	"github.com/dalali/certpush/devices/proxmox"
)

dev, _ := proxmox.New(proxmox.Config{BaseURL: "https://pve01:8006", Node: "pve01", TokenID: id, TokenSecret: secret})
_ = dev.Install(ctx, certpush.Certificate{CertPEM: chain, KeyPEM: key})
_ = certpush.Verify(ctx, dev.Address(), "pve01.example.com", chain)
```

The shared management HTTP client honors `HTTPS_PROXY` and `NO_PROXY`; for example, the default Proxmox client uses it. Do not assume that every provider or transport follows those settings. If lego uses a proxy to reach the CA and management connections should remain direct, put the device addresses in `NO_PROXY` for clients that honor it.

The "default true" settings in the table above are defaults of each provider's `ConfigFromEnv`. When you fill in a `Config` yourself, set them: a zero `Config` means, for example, no commit on Palo Alto and no save on NetScaler or BIG-IP.

`legoflow.Run` does the whole lego + device flow if you want it from Go, including the renewal check, the failure waits and the state kept in `StateDir`; its `Result` says whether it renewed and why, and `errors.Is(err, legoflow.ErrBackoff)` or `legoflow.ErrNotServed` tell you a run skipped ordering on purpose, and `legoflow.ErrInstallIncomplete` that the device serves the last certificate but its install ended with a failure.

## Writing a provider

Implement one of:

```go
type Uploader interface {
	Device
	Install(ctx context.Context, cert Certificate) error
}

type CSRDevice interface {
	Device
	GenerateCSR(ctx context.Context, req CSRRequest) ([]byte, error)
	ImportSigned(ctx context.Context, cert Certificate) error
}
```

Add it to `devices/devices.go`, read settings from `CERTPUSH_<NAME>_*` variables, and test it against a fake server (see `devices/redfish/redfish_test.go`).

## License

MIT
