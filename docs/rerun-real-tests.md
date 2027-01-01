# Rerunning the real-software tests

How to repeat, months from now and without new research, the tests that run
certpush on the real software of 36 providers. [VALIDATION.md](../VALIDATION.md)
says what was tested and what it showed; this page says how to do it again.

## What a test does

A set-up script in [`.github/e2e`](../.github/e2e) installs the real software
and gives it a throwaway certificate. Then `TestPebbleEnvDevice`
([source](../legoflow/e2e_pebble_test.go)) starts
[Pebble](https://github.com/letsencrypt/pebble), Let's Encrypt's test CA, and
certpush:

1. orders a certificate and installs it;
2. runs again and must leave it alone, because it isn't due;
3. runs when the CA's renewal info says it's time, and must renew it;
4. renews once more because it's told to;
5. installs an ECDSA certificate, where the product takes one.

After each step the product must serve the new certificate, and go on serving
it for 10 seconds. **The expected result is a green job whose test passed.**
Quiet jobs print `certpush test passed`, the others Go's own `PASS`.

The harder cases ([source](../internal/devtest/hard.go)) go further on the same
set-up: unusual, wrong and cut-off certificates and keys, renewals in a row and
at the same moment, connections that break at each step, restarts, and wrong
settings. Each vendor gets 65 to 74 of them (the Redfish one 24).

## On GitHub

Needs write access to the repository. Under **Actions**:

| What | Workflow | Inputs |
|---|---|---|
| One product, or a few | `e2e-hard` | vendors: `kong npm`, test: `daily` |
| The harder cases of one product | `e2e-hard` | vendors: `kong`, test: `harder` |
| One part of the harder cases | `e2e-hard` | parts: `certificates`, `repeat`, `connection` or `settings` |
| All daily tests in `ci.yml` | `ci` | none |
| pfSense, TrueNAS, XCP-ng as they run daily | `e2e-pfsense`, `e2e-truenas`, `e2e-xcpng` | none |

The same from a terminal:

```
gh workflow run e2e-hard.yml -f vendors=kong -f test=daily
```

Run it on a branch (`--ref`) to try a changed set-up before it's merged. The
daily tests run by themselves every night, the harder cases every Sunday. Pull
requests don't start either.

On a fork, everything works the same except pfSense, which needs a private
installer (see its entry).

## On your own machine

Use a machine that can be thrown away: the scripts install packages, change the
SSH server's settings and add keys to root's `authorized_keys`. What they expect
is what GitHub's `ubuntu-24.04` runner has:

- Ubuntu 24.04 on x86-64, as a normal user with `sudo` that asks for no password
  and, for the container products, membership of the `docker` group;
- Docker with the compose plugin, Go (the version in `go.mod`), `git`, `curl`,
  `jq`, `python3`, `openssl`, `gh` and
  [mikefarah's `yq`](https://github.com/mikefarah/yq) version 4;
- for the products in virtual machines, KVM (`/dev/kvm`), 8 GB of memory and
  40 GB of free disk;
- a connection to the internet. Nothing has to be reachable from outside.

From the root of the repository:

```
export CERTPUSH_E2E_DISPOSABLE=yes     # yes, this machine can be thrown away
bash .github/e2e/hard-setup.sh kong daily     # the daily test
bash .github/e2e/hard-setup.sh kong           # or the harder cases
```

Run one product at a time: they share ports (8443, 2222) and Pebble's. Some
set-ups leave their containers or virtual machine running, so start the next
run, or another product, on a fresh machine, or remove them first. The scripts
print lines like `::add-mask::…`: on GitHub they hide the throwaway passwords,
on your own terminal they just show them.

The container products also run on a machine without KVM. VyOS needs `GH_TOKEN`
(any GitHub login) to look up its newest image.

## When it fails

A quiet test prints one line, `certpush test failed: stage=… category=…`:

| Stage | Where to look |
|---|---|
| `setup`, `readiness` | The set-up, not certpush: the software didn't start, or a setting is missing |
| `first-install` | The product refused the certificate or didn't serve it. After an update of the product, this is the usual one |
| `recheck` | certpush wanted to renew a certificate that wasn't due |
| `renewal`, `rsa-install`, `ecdsa-install` | Installing over certpush's own earlier certificate, or a change of key type |
| `verification` | Installed, but another certificate or an incomplete chain is served |

`outcome-unknown` means that certpush couldn't tell whether the product took the
certificate. To see everything, run it on your own machine and replace
`quiet-test.sh … go test -json` in `renewal.sh` by plain `go test -v`. Don't
paste what the product prints into the repository, an issue or a CI log: public
text about a product is written in our own words.

**When a new version of the product breaks a test:**

1. Find out that it is the version. Run the pinned version again; where the
   test follows the newest one, the log says `tested version:` and the last
   green run has the one that worked. Most versions can be set by hand, with the
   variable in the table below; where there is a checksum, set both:
   `CHR_VERSION=7.25.3 CHR_SHA256=… bash .github/e2e/hard-setup.sh mikrotik daily`.
2. Read the vendor's release notes for the certificate settings or the API that
   the provider uses. Each provider's source names the documents it was written
   from.
3. If the set-up broke, fix the script. If certpush broke, open an issue with
   the version, the stage and the document that changed, and fix the provider
   with a test on its fake device first.
4. Move the pin (version and checksum together), run `daily` and `harder` on
   the branch, and update the version in `README.md`, `VALIDATION.md` and below.

Never loosen a test to get it green. A download that is gone is a broken
set-up too: take the nearest release that the vendor still offers.

## The products

Times are for a whole job on GitHub, set-up included, in minutes. "Newest" means
that the version isn't pinned and can change from one day to the next.

| Product | Daily job | Script | Version, and where it's set | From | Daily | Harder |
|---|---|---|---|---|---|---|
| `adguardhome` | `e2e-adguardhome` | `adguardhome.sh` | newest; `ADGUARD_VERSION` | Docker Hub `adguard/adguardhome` | 3 | 6 |
| `apisix` | `e2e-apisix` | `apisix.sh` | 3.21.0, etcd 3.5.17; `APISIX_VERSION`, `ETCD_VERSION` | Docker Hub `apache/apisix`, Quay `coreos/etcd` | 3 | 5 |
| `caddy` | `e2e-caddy` | `caddy.sh` | 2.11.9; `CADDY_VERSION` | Docker Hub `caddy` | 3 | 4 |
| `cockpit` | `e2e-cockpit` | `cockpit.sh` | newest in Ubuntu 24.04 | Ubuntu's packages | 4 | 7 |
| `dataplane` | `e2e-dataplane` | `dataplane.sh` | API 3.2.24, newest HAProxy 3.2; `DATAPLANE_VERSION` | HAProxy Technologies' GitHub release, the `haproxy-3.2` PPA | 3 | 5 |
| `forgejo` | `e2e-git-forges` | `git-forges.sh` | 17.0.5, in the script | Codeberg's registry | 4 | 14 |
| `gitea` | `e2e-git-forges` | `git-forges.sh` | 1.25.4, in the script | Gitea's registry | 3 | 11 |
| `gitlab` | `e2e-gitlab` | `gitlab.sh` | CE 19.7.0, in the script | Docker Hub `gitlab/gitlab-ce` | 7 | 19 |
| `grafana` | `e2e-grafana` | `grafana.sh` | 12.3.1, in the script | Docker Hub `grafana/grafana` | 3 | 12 |
| `haproxy` | `e2e-haproxy` | `haproxy.sh` | newest in Ubuntu 24.04 | Ubuntu's packages | 4 | 8 |
| `homeassistant` | `e2e-homeassistant` | `homeassistant.sh` | 2026.7.4, in the script | GitHub's registry `home-assistant/home-assistant` | 4 | 19 |
| `keycloak` | `e2e-keycloak` | `keycloak.sh` | 26.5.0, in the script | Quay `keycloak/keycloak` | 4 | 26 |
| `kong` | `e2e-kong` | `kong.sh` | 3.9.5, PostgreSQL 16; `KONG_VERSION`, `PG_VERSION` | Docker Hub `kong`, `postgres` | 3 | 7 |
| `mailcow` | `e2e-mailcow` | `mailcow.sh` | 2026-12a, in the script | GitHub `mailcow/mailcow-dockerized` | 6 | 29 |
| `mikrotik` | `e2e-mikrotik` | `mikrotik.sh` | RouterOS 7.25.3 CHR; `CHR_VERSION`, `CHR_SHA256` in `ci.yml` | download.mikrotik.com | 4 | 14 |
| `mosquitto` | `e2e-mosquitto` | `mosquitto.sh` | 2.0.22, in the script | Docker Hub `eclipse-mosquitto` | 4 | 11 |
| `npm` | `e2e-npm` | `npm.sh` | newest; `NPM_VERSION` | Docker Hub `jc21/nginx-proxy-manager` | 4 | 9 |
| `omv` | `e2e-omv` | `omv-vm.sh` | newest 8.x; `OMV_INSTALL_COMMIT`, Debian image `DEBIAN_IMAGE_VERSION` | openmediavault's own `install.sh` and repository | 11 | 70 |
| `onepanel` | `e2e-onepanel` | `onepanel.sh` | 2.6.1 and checksum, newest OpenResty; `ONEPANEL_VERSION` | resource.fit2cloud.com, 1Panel's app store | 4 | 6 |
| `openwrt` | `e2e-openwrt` | `openwrt.sh` | 25.12.7; `OPENWRT_VERSION`, `OPENWRT_SHA256` in `ci.yml` | downloads.openwrt.org | 4 | 20 |
| `opnsense` | `e2e-opnsense` | `opnsense.sh` | 26.7 nano; `OPNSENSE_VERSION`, `OPNSENSE_SHA256` in `ci.yml` | pkg.opnsense.org | 6 | 27 |
| `pdm` | `e2e-pdm` | `pdm-vm.sh` | newest 1.x; Debian image as for `omv` | Proxmox's `pdm-no-subscription` repository | 4 | 13 |
| `pfsense` | `e2e-pfsense` | `pfsense.sh` | CE 2.9.2, pfREST 2.11.1, both with checksums in the scripts | Netgate's installer (private copy), pfREST's GitHub release | 10 | 41 |
| `pihole` | `e2e-pihole` | `pihole.sh` | newest v6 | Pi-hole's own installer | 3 | 23 |
| `pmg` | `e2e-pmg` | `pmg-vm.sh` | newest 9.x; Debian image as for `omv` | Proxmox's `pmg-no-subscription` repository | 9 | 19 |
| `portainer` | `e2e-portainer` | `portainer.sh` | CE 2.45.6; `PORTAINER_VERSION` | Docker Hub `portainer/portainer-ce` | 4 | 8 |
| `proxmox` | `e2e-proxmox` | `proxmox-vm.sh` | newest 9.x and 8.x; `DEBIAN_RELEASE` = `trixie` or `bookworm` | Proxmox's `pve-no-subscription` repository | 8 | 21 |
| `proxmoxbackup` | `e2e-proxmoxbackup` | `pbs-vm.sh` | newest 4.x; Debian image as for `omv` | Proxmox's `pbs-no-subscription` repository | 4 | 23 |
| `rabbitmq` | `e2e-rabbitmq` | `rabbitmq.sh` | 4.2.1, in the script | Docker Hub `rabbitmq` | 4 | 18 |
| `redfish` | `e2e-openbmc` | `openbmc.sh` | newest build; `OPENBMC_IMAGE_URL`, `OPENBMC_TARGET` | OpenBMC's public CI, jenkins.openbmc.org | 5 | 7 |
| `ssh` | `e2e-pebble` | `ssh-nginx.sh` | newest in Ubuntu 24.04 | Ubuntu's packages | 8 | 9 |
| `traefik` | `e2e-traefik` | `traefik.sh` | 3.6.2, in the script | Docker Hub `traefik` | 3 | 10 |
| `truenas` | `e2e-truenas` | `truenas.sh` | SCALE 25.10.10; `TRUENAS_ISO_URL`, `TRUENAS_SHA256` in `e2e-truenas.yml` | download.sys.truenas.net | 7 | 60 |
| `vyos` | `e2e-vyos` | `vyos.sh` | newest nightly build | GitHub `vyos/vyos-nightly-build` | 4 | 11 |
| `webmin` | `e2e-webmin` | `webmin.sh` | newest | Webmin's own repository | 4 | 21 |
| `xcpng` | `e2e-xcpng` | `xcpng.sh` | 8.3.0-20260806; `XCPNG_ISO_URL`, `XCPNG_SHA256` in `e2e-xcpng.yml` | updates.xcp-ng.org | 11 | 19 |

### Set over SSH on the machine itself

`ssh`, `cockpit`, `haproxy`, `pihole` and `webmin` run as services of the
machine, because certpush's SSH provider has to log in, write the files and
restart a real service. Root logs in by a key made for the run; the presets'
own user, paths and restart command stay as shipped, so that they are what is
tested.

- **`ssh`** (OpenSSH and nginx): the runner's own user writes to
  `/srv/certpush` and reloads nginx, which serves 8443. Its job also runs every
  other Pebble test, hence the 8 minutes. Harder cases known to fail: #743,
  #749.
- **`cockpit`**: serves 9090 with its own self-signed certificate until the
  first install. Harder: #749.
- **`haproxy`**: a TLS frontend on 8443 reads `/etc/haproxy/certs/certpush.pem`.
  All harder cases pass.
- **`pihole`**: installed unattended by Pi-hole's own installer, which needs
  `PIHOLE_SKIP_OS_CHECK=true`. DNS listens on 5353, because the system's own
  resolver holds 53. The installer fetches the newest version, so a failure
  that appears overnight is often a Pi-hole release. Harder: #743, and it
  doesn't take Ed25519 keys.
- **`webmin`**: serves 10000. It sends the intermediate only through
  `extracas`, not from `certfile`; the preset sets that. Harder: #743, #749.

systemd stops a service that restarts too often in a short time. The harder
cases do that on purpose, so `hard.sh` lifts the limit for these services.

### Set over SSH, the software in a container

`gitea`, `forgejo`, `grafana`, `keycloak`, `homeassistant`, `rabbitmq`,
`mosquitto` and `traefik` share one pattern: the official image on a loopback
port, its certificate files in a folder of the machine, and an SSH server of
their own on a loopback port that only takes the key made for the run. certpush
writes the files over SSH and restarts the container. The script first swaps
two certificates from a throwaway CA (`Test…Real` in `devices/sshdev` or
`devices/traefik`), then runs `renewal.sh`. Here the served chain must be
exactly the one issued, intermediate included.

The container runs as the machine's user, so that it can read a key with mode
0600. That's why the scripts must not run as root: Mosquitto, for one, then
gives up root and can't read its key, and the job ends at `readiness`. The
working folder (`RUNNER_TEMP`, or the home folder) must not be under `/tmp`:
the SSH server ignores a list of keys in a folder that everybody can write to,
and the login fails.

- **`gitea`**, **`forgejo`**: the same script, told apart by its argument. The
  settings go in as environment variables (`GITEA__server__…`,
  `FORGEJO__server__…`), with `INSTALL_LOCK` so that no set-up page shows.
  Harder: #749.
- **`grafana`**: first admin and sign-up are off. Harder: #749.
- **`keycloak`**: `start` with `--db=dev-file` and the PEM options from
  Keycloak's TLS guide. It's the slowest to start. Harder: #749, #754, and it
  doesn't take Ed25519 keys.
- **`homeassistant`**: pinned to 2026.7.4, the last line whose certificate paths
  are set in `configuration.yaml`. From 2026.8 they are set in the web
  interface, so a newer image needs another set-up, not only another number.
  Harder: #749.
- **`rabbitmq`**: AMQPS only, on 5671. A second CA file for clients must stay
  untouched, which the script checks at the end. Harder: #749.
- **`mosquitto`**: reloaded with SIGHUP, as its manual says. After that it keeps
  the key it had of the other type: when it goes from ECDSA to RSA, most
  clients still get the ECDSA certificate until a restart. So the script
  restarts it with its first certificate before the renewal. Harder: #749.
- **`traefik`**: the file provider with `watch`, so nothing restarts. Every
  harder case that can be tried passes.

### Set over SSH, larger set-ups

- **`gitlab`**: the official image with `external_url` on HTTPS, GitLab's own
  Let's Encrypt off. It takes about 5 minutes to be healthy. `/-/health`
  answers only from inside the container; through the published port it says
  404. The image's SSH server only lets the `git` user in, so a second one on
  2222 takes root. It's started by hand in the container, so restart nginx in
  it and never the container, or the login is gone. Harder: #743, #749, #754.
- **`mailcow`**: the release is cloned to `/opt/mailcow-dockerized` and
  configured by its own `generate_config.sh`, which checks out the branch named
  in `MAILCOW_BRANCH`; a local branch at the release tag keeps the release.
  ClamAV, SOGo and full-text search are off to save time, and unbound's own
  health check because its lookups fail on GitHub. The
  daily job also checks that IMAP (993) and SMTP (465) serve the new
  certificate; `hard-setup.sh mailcow daily` leaves that last check out.
  Harder: #743, #749, #754.
- **`vyos`**: the live image, started in QEMU with its kernel's console on a
  serial port, which `vyos-console.py` types on. The kernel options are read
  from the image. The download from GitHub sometimes takes over 10 minutes, and
  then the daily job reaches its time limit: run it again. certpush goes over
  SSH because a certificate changed through VyOS's own API left the API
  hanging. VyOS's nginx wants the key as PKCS #8, its `save` can fail and still
  exit 0, and a live image forgets everything when it restarts, so the restart
  cases aren't possible. Harder: #743, #751.
- **`openwrt`**: the official x86-64 image in QEMU. Before it starts, an SSH key
  and a random root password go into the image: without a password OpenWrt lets
  any key in, and the test would prove nothing. `gzip` exits with 2 on these
  images, because a signature follows the data; that's normal. Harder: #743,
  #749, and it doesn't take Ed25519 keys.
- **`mikrotik`**: Cloud Hosted Router at its free licence level, which needs no
  account. On the first start admin gets a key and a password, and `www-ssl` a
  certificate made on the router. RouterOS lists an imported key a moment late,
  and its console reports errors without an exit status, so the script reads
  the output. It can mix up two certificates of the same name when one
  lacks a key identifier, so certpush refuses to renew with those. Pebble makes
  only those, unlike Let's Encrypt's default profile, so `pebble-patch.sh ski`
  rebuilds it. Harder: #798.

### Set through an API, the software in a container

These use the machine's network, so their ports must be free.

- **`adguardhome`**: set up through the calls of its first-run page. DNS on
  5354, because 53 is taken. All harder cases pass.
- **`apisix`**: with etcd, an admin key, and the Admin API on HTTPS with its own
  certificate (hence `CERTPUSH_APISIX_INSECURE`). All harder cases pass.
- **`caddy`**: starts with a certificate of Caddy's internal CA. What comes in
  through its admin API is gone after a restart, as its documentation says, so
  the restart cases aren't possible. The admin API answers only to the host
  names it knows.
- **`kong`**: the open-source image with PostgreSQL; `kong migrations bootstrap`
  runs once before the start. The provider refuses a changed set of names, so
  some unusual certificates are expected to be refused. Harder: #754.
- **`npm`** (Nginx Proxy Manager): needs volumes for `/data` and
  `/etc/letsencrypt`, or it doesn't start. It saves a new certificate without
  reloading nginx, so a proxy host must use the certificate for certpush to
  trigger it.
- **`portainer`**: the first admin needs the setup token that Portainer writes
  to its log, and its CSRF check wants the cookie, the token and a matching
  Referer. All harder cases pass.
- **`dataplane`** (HAProxy Data Plane API): both parts are installed on the
  machine. HAProxy's own container image never brought the API up. HAProxy runs
  in master-worker mode, and a small script sends it the reload signal. Nothing
  can restart it here, so the restart cases aren't possible.
- **`onepanel`** (1Panel): the release package, installed without questions. The
  API is turned on in the panel's own settings table, since there's no command
  for it. Wait for the agent's socket, not only for the panel, before the first
  call. OpenResty comes from the app store in whatever version is newest, so
  this set-up can break without a change here; now and then one of its calls
  fails once and passes on the next run.

### Set through an API, the software in a virtual machine

All of these need KVM. `proxmox`, `proxmoxbackup`, `pmg`, `pdm` and `omv` start
Debian's official cloud image and install the product in it as its own
documentation says; `*-guest.sh` is the part that runs inside. Debian deletes
old image builds: the script then takes the newest, checks it against Debian's
checksums and says so. Move `DEBIAN_IMAGE_VERSION` and its checksum when that
shows in the log. `<script>.sh diag` says whether the machine still answers.

- **`proxmox`**: both Proxmox VE 9 (Debian 13) and 8 (Debian 12) run daily. By
  hand, `hard-setup.sh proxmox daily` takes 9; for 8, put
  `DEBIAN_RELEASE=bookworm` in front of it, or run the `ci` workflow for both. The
  node's name must resolve to an address that isn't loopback, and the Proxmox
  kernel's grub asks for its disk, which is answered beforehand. The token has
  only `Sys.Modify` on its node. After a reload the old workers serve the old
  certificate for about 5 seconds. All harder cases pass.
- **`proxmoxbackup`**: `generate-token` has no option for JSON output, so the
  script reads its plain text. All harder cases pass.
- **`pmg`** (Proxmox Mail Gateway): needs a full host name and a search domain
  in `resolv.conf`, or Postfix has no domain and the SMTP certificate fails.
  Harder: #754.
- **`pdm`** (Proxmox Datacenter Manager): installed without recommended
  packages, which would bring the Proxmox kernel. certpush checks this
  product's own certificate, so the set-up first gives it one of a local CA,
  and cases that leave it with an untrusted one aren't possible.
- **`omv`** (openmediavault): only members of its `_ssh` group may log in over
  SSH after the install. certpush adds a new certificate each time and switches
  to it, because one changed in place wasn't served. An install soon after the
  start can fail and leave its changes waiting, and then every later one is
  refused: #771. That also fails the daily test on some days, at
  `first-install` with `outcome-unknown`. The harder cases wait longer and take
  over an hour.
- **`opnsense`**: the nano image with factory settings. `opnsense-setup.py` does
  by web form what an administrator does once: an API key, and a certificate
  named `certpush` selected for the web interface. The restart call never gets
  an answer, which is expected. Harder: #782, which keeps the later cases from
  running.
- **`pfsense`**: the installer is Netgate's and is never published. The
  maintainers keep a copy in a private release, which the repository's secret
  opens. Without it, get `netgate-installer-v1.2-RELEASE-amd64.iso.gz` from
  Netgate and put it, still packed, where the script looks; it stops if the
  SHA-256 isn't the one it expects:

  ```
  export RUNNER_TEMP=$HOME/certpush-e2e
  mkdir -p "$RUNNER_TEMP/pfsense"   # the file goes in here
  bash .github/e2e/hard-setup.sh pfsense daily
  ```

  The run accepts Netgate's installer notice, so read it first. `vga-driver.py`
  reads the screen with `tesseract` and presses the keys listed in
  `pfsense-install.steps`. It picks
  CE 2.9.2 by reading the highlighted row, and stops at anything that looks
  like pfSense Plus, a licence or a registration. The pfREST package must match
  the pfSense version. Harder: #754.
- **`truenas`**: `truenas-install.py` answers the installer on the serial
  console, with No to EFI, since QEMU starts with a BIOS here. The disk runs
  with `cache=unsafe`; without it the install takes over 10 minutes. GitHub
  keeps the image in its cache; when its checksum changes, delete that
  cache entry. Nothing here can restart it. The harder cases take an hour.
- **`xcpng`**: installed from an answer file served on the machine's port 8099.
  It takes RSA keys only, which the test checks. Its clock can be a moment
  behind, so a certificate issued that second is "not valid yet" once, and
  certpush tries again.
- **`redfish`** (OpenBMC): no KVM needed, because it emulates an ARM board, so
  the start is slow. OpenBMC puts all names into the CSR's subject, which
  Pebble doesn't read: `pebble-patch.sh cn` rebuilds Pebble with that one rule
  of RFC 8555. The image is the newest build of OpenBMC's own CI and can be gone
  or broken, so the daily job may fail without turning the run red: look at the
  job itself. Only 24 harder cases, since the device makes its own keys.
