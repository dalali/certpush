package sshdev

import (
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
)

// Preset fills in where a known appliance keeps its web certificate and how
// to reload it, so only the host and login are needed. Every value can still
// be overridden with the usual CERTPUSH_SSH_* variables.
type Preset struct {
	Name              string
	Summary           string
	User              string
	CertPath          string
	KeyPath           string
	CombinedPath      string
	CombinedCertFirst bool
	ChainPath         string
	ReloadCmd         string
	HTTPSPort         string
	// RSAOnly refuses certificates with other key types before anything on
	// the device changes, for software that takes RSA keys only.
	RSAOnly bool
	// OperatorTLS requires explicit paths, user and reload, with a verified PEM pair.
	OperatorTLS bool
	// FixedPaths means the device serves only the preset's own files: other
	// paths are refused unless the reload command is changed too.
	FixedPaths bool
	// EmptyChain writes ChainPath empty for a certificate without
	// intermediates, so an old chain doesn't stay in use.
	EmptyChain bool
}

// esxiReload runs after rui.crt and rui.key are written. It stops if
// either file is empty, restarts hostd (Broadcom's "Replace the Default
// Certificate and Key from the ESXi Shell" and KB 320280) and rhttpproxy,
// which serves port 443 (KB 317560), then vpxa, and saves /etc to the boot
// bank with auto-backup.sh (KB 317244, KB 405426). A failed hostd or
// rhttpproxy restart or a failed save stops the command with a non-zero
// status; vpxa, the vCenter agent, may not restart on a host without
// vCenter, so that only prints a note and the save still runs. Messages go
// to standard error, which certpush shows when the command fails.
const esxiReload = `[ -s /etc/vmware/ssl/rui.crt ] && [ -s /etc/vmware/ssl/rui.key ] || { echo "esxi: certificate or key file missing" >&2; exit 1; }; for s in hostd rhttpproxy; do /etc/init.d/$s restart >/dev/null 2>&1 || { echo "esxi: restart of $s failed" >&2; exit 1; }; done; /etc/init.d/vpxa restart >/dev/null 2>&1 || echo "esxi: vpxa did not restart (normal on a host without vCenter)" >&2; /sbin/auto-backup.sh >/dev/null 2>&1 || { echo "esxi: saving configuration failed" >&2; exit 1; }; echo "esxi: services restarted, configuration saved"`

// piholeReload restarts pihole-FTL and checks that HTTPS listens on IPv4
// again on the HTTPS port (see the pihole preset), on any address. After one
// more restart it checks again. A failed restart fails the command. When the
// listener still isn't there, {listener_missing} decides: it fails, unless
// CERTPUSH_SSH_HTTPS_ADDR names where the certificate is served, which may
// be a proxy in front of Pi-hole. Then the missing listener is accepted
// without a word (a command's output is shown only when it fails), and only
// the check of the served certificate (--verify, on by default) catches a
// Pi-hole that doesn't serve it.
const piholeReload = "chown pihole:pihole {combined} && systemctl restart pihole-FTL || exit 1; " +
	"up() { for i in 1 2 3 4 5 6 7 8 9 10; do sleep 1; " +
	"if ss -Hltn 'sport = :{https_port}' 2>/dev/null | grep -qE '(^|[[:space:]])(([0-9]{1,3}\\.){3}[0-9]{1,3}|\\*):{https_port}([[:space:]]|$)'; then return 0; fi; done; return 1; }; " +
	"up && exit 0; systemctl restart pihole-FTL || exit 1; up && exit 0; " +
	"echo 'pihole: after two restarts, pihole-FTL does not listen for HTTPS on IPv4 port {https_port}' >&2; {listener_missing}"

// qnapReload runs the three restarts of QNAP's article in order. Only
// stunnel serves the certificate, so only its restart fails the command. The
// article doesn't say what the other two scripts' exit codes mean, and one
// may be off on some models: a failure there is accepted without a word (a
// command's output is shown only when it fails), and the check of the
// served certificate (--verify, on by default) is what catches a QNAP that
// doesn't serve it.
const qnapReload = "/etc/init.d/Qthttpd.sh restart || echo 'qnap: the Qthttpd restart failed; going on, the served certificate is checked' >&2; " +
	"/etc/init.d/thttpd.sh restart || echo 'qnap: the thttpd restart failed; going on, the served certificate is checked' >&2; " +
	"/etc/init.d/stunnel.sh restart || { echo 'qnap: the stunnel restart failed' >&2; exit 1; }"

// webminReload rewrites only the three TLS settings in a private staging
// directory next to miniserv.conf. POSIX awk writes complete lines even when
// the original last line lacks a newline; no in-place sed dialect is needed.
// Copy before editing, and preserve the ordinary file's owner, group and
// mode. Reject links and nonordinary mode markers. Move a same-basename
// staged file into the parent directory and verify the resulting bytes
// and metadata. Restore the exact original after a failed restart only
// if the file still matches the change we published. An unconfirmed
// replacement or rollback retains the private recovery copy for inspection.
// Exit 76 means replacement/rollback cannot be confirmed, while 77 means
// restart succeeded and private staging cleanup was incomplete. These
// statuses have special meaning only for this exact built-in reload command.
// The configuration directory is assumed to be controlled by the operator;
// the SSH install lock serializes certpush, not unrelated administrator writes.
const webminReload = `m='/etc/webmin/miniserv.conf'
dir=${m%/*}; base=${m##*/}
c=; [ ! -s {chain} ] || c={chain}
prep_failed() { echo 'webmin: could not prepare miniserv.conf, so nothing was changed' >&2; exit 1; }
regular() { [ -f "$1" ] && [ ! -L "$1" ]; }
# POSIX ls numeric long format: type/mode, link count, owner, group.
# Reject hard links and nonordinary mode markers (ACLs etc.), since
# portable cp -p cannot guarantee preservation of additional metadata.
metadata() {
  regular "$1" || return 1
  details=$(LC_ALL=C ls -ldn "$1" 2>/dev/null) || return 1
  printf '%s\n' "$details" | LC_ALL=C awk 'NR == 1 && NF >= 4 && length($1) == 10 && substr($1,1,1) == "-" && $2 == 1 && $3 ~ /^[0-9]+$/ && $4 ~ /^[0-9]+$/ { print $1, $3, $4; ok=1 } END { if (!ok) exit 1 }'
}
[ -d "$dir" ] && [ ! -L "$dir" ] || prep_failed
mode=$(metadata "$m") || prep_failed
umask 077
tmp=$(mktemp -d "$m.certpush.XXXXXX" 2>/dev/null) || prep_failed
case "$tmp" in "$m".certpush.??????) ;; *) prep_failed;; esac
[ -d "$tmp" ] && [ ! -L "$tmp" ] || prep_failed
keep=0
clean() {
  [ -d "$tmp" ] && [ ! -L "$tmp" ] || return 1
  rm -f "$tmp/original" "$tmp/expected" "$tmp/$base" 2>/dev/null && rmdir "$tmp" 2>/dev/null
}
cleanup() {
  [ "$keep" = 0 ] || return 0
  clean || echo 'webmin: private configuration staging cleanup incomplete' >&2
}
trap cleanup 0
original="$tmp/original"; candidate="$tmp/$base"; expected="$tmp/expected"
cp -p "$m" "$original" 2>/dev/null && [ "$(metadata "$original")" = "$mode" ] || prep_failed
cp -p "$original" "$candidate" 2>/dev/null || prep_failed
# awk prints a newline even for a final unterminated input line.
LC_ALL=C awk '!/^keyfile=/ && !/^certfile=/ && !/^extracas=/ { print }' "$original" 2>/dev/null > "$candidate" || prep_failed
printf 'keyfile=%s\ncertfile=%s\nextracas=%s\n' {key} {cert} "$c" 2>/dev/null >> "$candidate" || prep_failed
[ "$(metadata "$candidate")" = "$mode" ] && cp -p "$candidate" "$expected" 2>/dev/null && cmp -s "$candidate" "$expected" || prep_failed
unchanged() { [ -d "$dir" ] && [ ! -L "$dir" ] && [ "$(metadata "$m")" = "$mode" ] && cmp -s "$m" "$1"; }
unchanged "$original" || prep_failed
# Move into the parent directory with the exact original basename, so a
# replacement directory at the target cannot turn this into a move inside it.
keep=1
if ! mv -f "$candidate" "$dir/" 2>/dev/null || ! unchanged "$expected"; then
  echo 'webmin: miniserv.conf replacement not confirmed; private recovery copy retained' >&2
  exit 76
fi
if systemctl restart webmin; then
  if ! unchanged "$expected"; then
    echo 'webmin: service restarted, but published configuration was not confirmed; private recovery copy retained' >&2
    exit 76
  fi
  if clean; then exit 0; fi
  echo 'webmin: service restarted, private configuration staging cleanup incomplete' >&2
  exit 77
fi
if unchanged "$expected" && [ ! -e "$candidate" ] && [ ! -L "$candidate" ] &&
   cp -p "$original" "$candidate" 2>/dev/null && [ "$(metadata "$candidate")" = "$mode" ] && cmp -s "$candidate" "$original" &&
   unchanged "$expected" && mv -f "$candidate" "$dir/" 2>/dev/null && unchanged "$original"; then
  keep=0
  echo 'webmin: miniserv did not restart; its keyfile, certfile and extracas lines were set back' >&2
  exit 1
fi
echo 'webmin: miniserv did not restart, and setting its keyfile, certfile and extracas lines back was not confirmed: private recovery copy retained' >&2
exit 76`

// mailcowReload restarts the three containers that serve mailcow's
// certificate, as mailcow's "Use own certificates" page says. docker
// restart alone would succeed with one of them missing, so each one must be
// found first.
const mailcowReload = "p=$(docker ps -qaf name=postfix-mailcow) && d=$(docker ps -qaf name=dovecot-mailcow) && " +
	"n=$(docker ps -qaf name=nginx-mailcow) && " +
	"{ [ -n \"$p\" ] && [ -n \"$d\" ] && [ -n \"$n\" ] || { echo 'mailcow: postfix, dovecot or nginx container not found' >&2; exit 1; }; } && " +
	"docker restart $p $d $n >/dev/null"

// vyosApply loads the files certpush wrote into VyOS's PKI and points the
// HTTPS service (web API) at them, in a VyOS configuration script
// (script-template, as the VyOS docs' command scripting page shows), then
// commits and saves. VyOS's PKI takes each certificate and the PKCS #8 key
// as one base64 line (the PKI and HTTPS pages of the VyOS docs); the
// intermediate, if there is one, becomes the CA that the HTTPS service
// appends. {cert} and {key} are replaced by the paths the files were
// written to. Changing the API's certificate through the API itself left
// VyOS rolling's API server hung in CI, so this goes over SSH.
//
// Errors name the step, never VyOS's own output for a command that carries
// the key. A failed commit leaves VyOS as it was (commits are atomic); a
// failed save after a good commit loads back a copy of the running
// configuration taken before any change, so the router is left as it was,
// unsaved changes of its own included.
//
// The key is an argument of a "set pki" command while that command runs, so
// for that moment another user logged in to the router could see it in the
// process list. VyOS's PKI takes the key only as a configuration value, so
// this can't be avoided here; give only trusted people shell access to a
// router that serves the web API.
const vyosApply = `exec 1>&2; f=$(mktemp) || builtin exit 1; cat > "$f" <<'CERTPUSH_VYOS'
source /opt/vyatta/etc/functions/script-template
# script-template makes "exit" a configuration command (an "exit 1" there
# is "Invalid command" and the script goes on), so leave with builtin exit.
C={cert}
KF={key}
n=$(grep -c -- '-----BEGIN CERTIFICATE-----' "$C" 2>/dev/null)
case "$n" in
1|2) ;;
*) echo "vyos: the certificate file holds ${n:-no} certificates; VyOS takes the certificate and at most one intermediate"; builtin exit 1 ;;
esac
L=$(openssl x509 -in "$C" -outform DER 2>/dev/null | base64 -w0)
K=$(openssl pkcs8 -topk8 -nocrypt -in "$KF" -outform DER 2>/dev/null | base64 -w0)
[ -n "$L" ] && [ -n "$K" ] || { echo "vyos: couldn't read the certificate or key file"; builtin exit 1; }
I=
if [ "$n" = 2 ]; then
  I=$(awk 'f;/END CERTIFICATE/{f=1}' "$C" | openssl x509 -outform DER 2>/dev/null | base64 -w0)
  [ -n "$I" ] || { echo "vyos: couldn't read the intermediate certificate"; builtin exit 1; }
fi
configure
# A copy of the running configuration as it is now, so a failed save can put
# back exactly this, unsaved changes of the router's own included.
save "$B" >/dev/null 2>&1 && [ -s "$B" ] || { echo "vyos: couldn't keep a copy of the running configuration, so nothing was changed"; builtin exit 1; }
set pki certificate certpush certificate "$L" >/dev/null 2>&1 || { echo "vyos: VyOS refused the certificate"; builtin exit 1; }
set pki certificate certpush private key "$K" >/dev/null 2>&1 || { echo "vyos: VyOS refused the private key"; builtin exit 1; }
if [ -n "$I" ]; then
  set pki ca certpush-ca certificate "$I" >/dev/null 2>&1 || { echo "vyos: VyOS refused the intermediate certificate"; builtin exit 1; }
  set service https certificates ca-certificate certpush-ca || builtin exit 1
elif [ "$(cli-shell-api returnValue service https certificates ca-certificate 2>/dev/null)" = certpush-ca ]; then
  # No intermediate this time: drop the one an earlier run set.
  delete service https certificates ca-certificate || builtin exit 1
fi
set service https certificates certificate certpush || builtin exit 1
commit || { echo "vyos: the commit failed; VyOS kept its running configuration"; builtin exit 1; }
# VyOS's save can fail and still exit 0 (seen on VyOS rolling when it
# couldn't replace config.boot), so check the saved file holds the new
# certificate too.
if ! save || ! grep -qF -- "$L" /config/config.boot 2>/dev/null; then
  if load "$B" >/dev/null 2>&1 && commit >/dev/null 2>&1; then
    echo "vyos: the save failed, so the change was undone (the running configuration is as it was before)"
  else
    echo "vyos: the save failed and undoing the change failed too: the running configuration has the new certificate, the saved one doesn't"
  fi
  builtin exit 1
fi
exit
CERTPUSH_VYOS
# A new file in a folder of its own: VyOS's save asks before it overwrites one.
D=$(mktemp -d) || { rm -f "$f"; exit 1; }
B="$D/running.config" /bin/vbash "$f"; rc=$?; rm -rf "$f" "$D"; exit $rc`

// Presets are the appliances certpush knows how to update over SSH.
var Presets = map[string]Preset{
	"mosquitto": {
		Name: "mosquitto", Summary: "Eclipse Mosquitto MQTT TLS listener (operator-configured certfile, keyfile and SIGHUP) over SSH",
		HTTPSPort: "8883", OperatorTLS: true,
	},
	"grafana": {
		Name: "grafana", Summary: "Grafana native HTTPS (operator-configured certificate, key and restart) over SSH",
		HTTPSPort: "3000", OperatorTLS: true,
	},
	"unifi": {
		Name: "unifi", Summary: "UniFi OS consoles (UDM, UDR, UCG, Cloud Key Gen2+) over SSH",
		User: "root", CertPath: "/data/unifi-core/config/unifi-core.crt", KeyPath: "/data/unifi-core/config/unifi-core.key",
		ReloadCmd: "systemctl restart unifi-core",
		// Another kind of key is refused before anything is uploaded.
		RSAOnly: true,
	},
	"esxi": {
		Name: "esxi", Summary: "VMware ESXi host certificate (rui.crt) over SSH",
		User: "root", CertPath: "/etc/vmware/ssl/rui.crt", KeyPath: "/etc/vmware/ssl/rui.key",
		// Paths from Broadcom KB 317244 and 341649; the reload is esxiReload.
		ReloadCmd:  esxiReload,
		FixedPaths: true,
	},
	"qnap": {
		Name: "qnap", Summary: "QNAP QTS / QuTS hero web certificate (stunnel.pem) over SSH",
		User: "admin", CombinedPath: "/etc/stunnel/stunnel.pem", CombinedCertFirst: true, ChainPath: "/etc/stunnel/uca.pem", EmptyChain: true,
		// The steps in QNAP's "replace SSL certificate manually on SSH console" article.
		// All three run, and a failure of any of them fails the command.
		ReloadCmd: qnapReload,
	},
	"unraid": {
		Name: "unraid", Summary: "Unraid web UI custom certificate (<servername>_unraid_bundle.pem) over SSH",
		User: "root", CombinedPath: "/boot/config/ssl/certs/{hostname}_unraid_bundle.pem", CombinedCertFirst: true,
		ReloadCmd: "/etc/rc.d/rc.nginx reload",
	},
	"openwrt": {
		Name: "openwrt", Summary: "OpenWrt LuCI web interface (uhttpd) over SSH",
		User: "root", CertPath: "/etc/uhttpd.crt", KeyPath: "/etc/uhttpd.key",
		// Point uhttpd at the files certpush writes (the acme package can
		// leave uhttpd.main.cert elsewhere), then restart it. The two
		// settings are read first; when the restart fails they are set back
		// (or removed, if they weren't set) before the command fails, since
		// certpush then puts the old files back and uhttpd must not keep
		// naming the new ones. The message says whether setting them back
		// worked. The section is read first: only once it reads is a missing
		// option taken as not set.
		ReloadCmd: "if ! uci -q get uhttpd.main >/dev/null; then echo 'openwrt: could not read the uhttpd.main section, so nothing was changed' >&2; exit 1; fi; " +
			"hc=0; hk=0; oc=$(uci -q get uhttpd.main.cert) && hc=1; ok=$(uci -q get uhttpd.main.key) && hk=1; " +
			"if uci set uhttpd.main.cert={cert} && uci set uhttpd.main.key={key} && uci commit uhttpd && /etc/init.d/uhttpd restart; then :; else " +
			"w=0; if [ $hc = 1 ]; then uci set uhttpd.main.cert=\"$oc\" || w=1; else uci -q delete uhttpd.main.cert || [ -z \"$(uci -q get uhttpd.main.cert)\" ] || w=1; fi; " +
			"if [ $hk = 1 ]; then uci set uhttpd.main.key=\"$ok\" || w=1; else uci -q delete uhttpd.main.key || [ -z \"$(uci -q get uhttpd.main.key)\" ] || w=1; fi; " +
			"uci commit uhttpd || w=1; if [ $w = 0 ]; then echo 'openwrt: uhttpd did not restart; its cert and key settings were set back' >&2; " +
			"else echo 'openwrt: uhttpd did not restart, and setting its cert and key settings back was not confirmed: check uhttpd.main.cert and uhttpd.main.key' >&2; fi; exit 1; fi",
	},
	// The configured HTTP server reads separate files for TLS certificate and key.
	// https://www.home-assistant.io/integrations/http/
	"homeassistant": {
		Name: "homeassistant", Summary: "Home Assistant native HTTPS (operator-configured TLS files and restart) over SSH",
		HTTPSPort: "8123", OperatorTLS: true,
	},
	"cockpit": {
		Name: "cockpit", Summary: "Cockpit web console on Linux servers over SSH",
		User: "root", CertPath: "/etc/cockpit/ws-certs.d/certpush.cert", KeyPath: "/etc/cockpit/ws-certs.d/certpush.key",
		ReloadCmd: "systemctl restart cockpit", HTTPSPort: "9090",
	},
	"webmin": {
		Name: "webmin", Summary: "Webmin and Virtualmin web interface (miniserv) over SSH",
		// Separate key, certificate and chain files, as Webmin's own SSL
		// settings take them: miniserv.conf's keyfile, certfile and extracas
		// point at them (set again on every run, so the step is idempotent)
		// and the restart loads them. miniserv sends only the first
		// certificate of certfile, so the intermediates go in extracas. A
		// certificate without intermediates empties the chain file, and
		// extracas is then left empty, so an old chain isn't sent with it.
		// The complete configuration is kept in a private staging directory
		// before editing. Failed restart restores it only when the current
		// file still matches the published configuration.
		User: "root", CertPath: "/etc/webmin/certpush-cert.pem", KeyPath: "/etc/webmin/certpush-key.pem",
		ChainPath: "/etc/webmin/certpush-chain.pem", EmptyChain: true,
		ReloadCmd: webminReload,
		HTTPSPort: "10000",
	},
	"pihole": {
		Name: "pihole", Summary: "Pi-hole v6 web interface (tls.pem) over SSH",
		// Certificate chain first, then the key; pihole-FTL runs as the
		// pihole user, which must be able to read the file. In CI, FTL now
		// and then came back from the restart listening for HTTPS on IPv6
		// only (it skips an "optional" port it can't bind), so the command
		// waits up to 10 s for the IPv4 listener and restarts once more if
		// it never shows.
		User: "root", CombinedPath: "/etc/pihole/tls.pem", CombinedCertFirst: true,
		ReloadCmd: piholeReload,
	},
	// Built-in HTTPS, not a reverse proxy. The operator preconfigures
	// app.ini [server] PROTOCOL=https and points CERT_FILE/KEY_FILE at the
	// supplied paths, with built-in ACME disabled. Do not modify app.ini.
	// https://docs.gitea.com/administration/https-setup/
	// https://forgejo.org/docs/latest/admin/config-cheat-sheet/#server-server
	"gitea":   {Name: "gitea", Summary: "Gitea built-in HTTPS certificate over SSH", HTTPSPort: "3000", OperatorTLS: true},
	"forgejo": {Name: "forgejo", Summary: "Forgejo built-in HTTPS certificate over SSH", HTTPSPort: "3000", OperatorTLS: true},

	// Keycloak reads the two native PEM settings without a keystore.
	// https://www.keycloak.org/server/enabletls
	"keycloak": {
		Name: "keycloak", Summary: "Keycloak native HTTPS (operator-configured PEM files and restart) over SSH",
		HTTPSPort: "8443", OperatorTLS: true,
	},
	"gitlab": {
		Name: "gitlab", Summary: "GitLab (Linux package / Omnibus, also the gitlab-ce Docker image) web certificate over SSH",
		// GitLab's "Configure SSL for a Linux package installation":
		// /etc/gitlab/ssl/<host>.crt holds the full chain and <host>.key
		// the key, named after external_url's host; with gitlab.rb
		// unchanged, "gitlab-ctl hup nginx" makes NGINX load the renewed
		// files (a reconfigure doesn't). external_url must already be
		// https:// and letsencrypt['enable'] = false, or GitLab's own
		// Let's Encrypt client overwrites the files.
		User: "root", CertPath: "/etc/gitlab/ssl/{domain}.crt", KeyPath: "/etc/gitlab/ssl/{domain}.key",
		ReloadCmd: "gitlab-ctl hup nginx",
	},
	"mailcow": {
		Name: "mailcow", Summary: "mailcow: dockerized (web, IMAP and SMTP certificate) over SSH",
		// mailcow's "Use own certificates": data/assets/ssl/cert.pem holds
		// the certificate with its chain and key.pem the key, copied in
		// (never symlinked), with SKIP_LETS_ENCRYPT=y in mailcow.conf;
		// then postfix, dovecot and nginx are restarted. The paths assume
		// the documented install folder /opt/mailcow-dockerized; set
		// CERTPUSH_SSH_CERT_PATH and CERTPUSH_SSH_KEY_PATH for another. They
		// are the default (non-SNI) certificate; with ENABLE_SSL_SNI=y,
		// mailcow also reads per-name certificates from data/assets/ssl/<name>/,
		// which this preset doesn't write.
		User: "root", CertPath: "/opt/mailcow-dockerized/data/assets/ssl/cert.pem",
		KeyPath:   "/opt/mailcow-dockerized/data/assets/ssl/key.pem",
		ReloadCmd: mailcowReload,
	},
	"vyos": {
		Name: "vyos", Summary: "VyOS 1.4+ HTTPS service (web API) certificate over SSH, through VyOS's own configuration session",
		User: "vyos", CertPath: "/config/auth/certpush.crt", KeyPath: "/config/auth/certpush.key",
		ReloadCmd: vyosApply,
	},
	// The AMQPS listener's certfile and keyfile are separate from the
	// cacertfile, which remains managed by the operator for peer trust.
	// https://www.rabbitmq.com/docs/ssl
	"rabbitmq": {
		Name: "rabbitmq", Summary: "RabbitMQ AMQPS listener (operator-configured TLS paths and reload) over SSH",
		HTTPSPort: "5671", OperatorTLS: true,
	},
	"haproxy": {
		Name: "haproxy", Summary: "HAProxy TLS frontend (one PEM file for 'bind ... ssl crt') over SSH",
		// HAProxy reads the certificate chain and the key from one file.
		// The configuration is checked before the reload, so a bad file is
		// never loaded; a failed check fails the reload command, and certpush
		// then puts the old file back, so the next restart doesn't trip over
		// it either. A reload keeps open connections.
		User: "root", CombinedPath: "/etc/haproxy/certs/certpush.pem", CombinedCertFirst: true,
		ReloadCmd: "haproxy -c -q -f /etc/haproxy/haproxy.cfg && systemctl reload haproxy",
	},
}

// PresetNames returns the preset names, sorted.
func PresetNames() []string {
	var out []string
	for n := range Presets {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// Describe returns where a preset writes and what it runs, for docs.
func (p Preset) Describe() string {
	if p.OperatorTLS {
		return "requires explicit SSH user, full-chain certificate path, separate key path and reload command"
	}
	var parts []string
	if p.CertPath != "" {
		parts = append(parts, "writes "+p.CertPath+" and "+p.KeyPath)
	}
	if p.CombinedPath != "" {
		parts = append(parts, "writes "+p.CombinedPath)
	}
	if p.ChainPath != "" {
		parts = append(parts, "and "+p.ChainPath)
	}
	parts = append(parts, "runs '"+p.ReloadCmd+"'")
	return strings.Join(parts, ", ")
}

// fillPaths puts the quoted paths of c into a preset's reload command.
// Paths that are only known at install time ({domain}, {hostname}) can't
// be used there.
func fillPaths(cmd string, c Config) (string, error) {
	for _, f := range []struct{ placeholder, path, env string }{
		{"{cert}", c.CertPath, EnvCertPath}, {"{key}", c.KeyPath, EnvKeyPath},
		{"{combined}", c.CombinedPath, EnvCombinedPath}, {"{chain}", c.ChainPath, EnvChainPath},
	} {
		if !strings.Contains(cmd, f.placeholder) {
			continue
		}
		if strings.Contains(f.path, "{domain}") || strings.Contains(f.path, "{hostname}") {
			return "", fmt.Errorf("%s can't use {domain} or {hostname} with this preset's reload command", f.env)
		}
		cmd = strings.ReplaceAll(cmd, f.placeholder, shellQuote(f.path))
	}
	if strings.Contains(cmd, "{listener_missing}") {
		missing := "exit 1"
		if c.HTTPSAddr != "" {
			missing = "echo 'pihole: CERTPUSH_SSH_HTTPS_ADDR is set, so the served certificate is checked instead' >&2; exit 0"
		}
		cmd = strings.ReplaceAll(cmd, "{listener_missing}", missing)
	}
	if strings.Contains(cmd, "{https_port}") {
		// A bare number, so it can stand inside the command's own quotes.
		// The port of CERTPUSH_SSH_HTTPS_ADDR comes first: it is the only
		// setting for another port.
		port := c.HTTPSPort
		if c.HTTPSAddr != "" {
			if _, p, err := net.SplitHostPort(c.HTTPSAddr); err == nil {
				port = p
			}
		}
		if port == "" {
			port = "443"
		}
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
			return "", fmt.Errorf("the HTTPS port %q is not a port number", port)
		}
		cmd = strings.ReplaceAll(cmd, "{https_port}", port)
	}
	return cmd, nil
}

// PresetConfigFromEnv builds the config for a preset, letting CERTPUSH_SSH_*
// variables override its defaults.
func PresetConfigFromEnv(name string) (Config, error) {
	p, ok := Presets[name]
	if !ok {
		return Config{}, fmt.Errorf("ssh: unknown preset %q", name)
	}
	get := func(env, def string) string {
		if v := os.Getenv(env); v != "" {
			return v
		}
		return def
	}
	budget, err := operationTimeoutFromEnv()
	if err != nil {
		return Config{}, err
	}
	c := Config{
		OperationTimeout:  budget,
		Host:              os.Getenv(EnvHost),
		User:              get(EnvUser, p.User),
		KeyFile:           os.Getenv(EnvKeyFile),
		Password:          os.Getenv(EnvPassword),
		KnownHosts:        os.Getenv(EnvKnownHosts),
		CertPath:          get(EnvCertPath, p.CertPath),
		KeyPath:           get(EnvKeyPath, p.KeyPath),
		CombinedPath:      get(EnvCombinedPath, p.CombinedPath),
		CombinedCertFirst: p.CombinedCertFirst,
		ChainPath:         get(EnvChainPath, p.ChainPath),
		ReloadCmd:         get(EnvReloadCmd, p.ReloadCmd),
		HTTPSAddr:         os.Getenv(EnvHTTPSAddr),
		Preset:            p.Name,
		HTTPSPort:         p.HTTPSPort,
		RSAOnly:           p.RSAOnly,
		EmptyChain:        p.EmptyChain,
	}
	// A preset's own reload command may name the files with {cert}, {key},
	// {combined} and {chain}: use the paths the files are written to,
	// overrides included.
	if c.ReloadCmd == p.ReloadCmd {
		cmd, err := fillPaths(c.ReloadCmd, c)
		if err != nil {
			return c, fmt.Errorf("%s: %w", name, err)
		}
		c.ReloadCmd = cmd
	}
	if p.FixedPaths && c.ReloadCmd == p.ReloadCmd && (c.CertPath != p.CertPath || c.KeyPath != p.KeyPath) {
		return c, fmt.Errorf("%s: the device serves only %s and %s; to write other paths, set %s too", name, p.CertPath, p.KeyPath, EnvReloadCmd)
	}
	if v := os.Getenv(EnvInsecureHostKey); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return c, fmt.Errorf("%s: %s: %w", name, EnvInsecureHostKey, err)
		}
		c.InsecureHostKey = b
	}
	if err := p.validateOperatorTLS(c); err != nil {
		return c, err
	}
	var missing []string
	if c.Host == "" {
		missing = append(missing, EnvHost)
	}
	if c.KeyFile == "" && c.Password == "" {
		missing = append(missing, EnvKeyFile+" or "+EnvPassword)
	}
	if len(missing) > 0 {
		return c, fmt.Errorf("%s: missing settings: %s", name, strings.Join(missing, ", "))
	}
	return c, nil
}
