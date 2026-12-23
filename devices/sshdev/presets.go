package sshdev

import (
	"fmt"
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
}

// esxiReload persists /etc/vmware/ssl and reloads the certificate in every
// ESXi service that serves it. A failed reload of rhttpproxy, which serves
// port 443, fails the command even when the backup succeeds; other services
// that fail to reload show up when certpush verifies the served certificate.
// A failed backup fails the command too.
const esxiReload = "rc=0; for s in /etc/init.d/*; do if $s 2>&1 | grep -q ssl_reset; then " +
	"$s ssl_reset || { [ \"${s##*/}\" = rhttpproxy ] && rc=1; }; fi; done; " +
	"/sbin/auto-backup.sh >/dev/null && [ $rc -eq 0 ]"

// piholeReload restarts pihole-FTL and checks that HTTPS listens on IPv4
// again (see the pihole preset).
const piholeReload = "chown pihole:pihole /etc/pihole/tls.pem && systemctl restart pihole-FTL && " +
	"for i in 1 2 3 4 5 6 7 8 9 10; do sleep 1; " +
	"if ss -Hltn 'sport = :443' 2>/dev/null | grep -q -e '0\\.0\\.0\\.0:443' -e '\\*:443'; then exit 0; fi; done; " +
	"systemctl restart pihole-FTL"

// mailcowReload restarts the three containers that serve mailcow's
// certificate, as mailcow's "Use own certificates" page says. docker
// restart alone would succeed with one of them missing, so each one must be
// found first.
const mailcowReload = "p=$(docker ps -qaf name=postfix-mailcow) && d=$(docker ps -qaf name=dovecot-mailcow) && " +
	"n=$(docker ps -qaf name=nginx-mailcow) && " +
	"{ [ -n \"$p\" ] && [ -n \"$d\" ] && [ -n \"$n\" ] || { echo 'mailcow: postfix, dovecot or nginx container not found' >&2; exit 1; }; } && " +
	"docker restart $p $d $n >/dev/null"

// vyosApply loads the files certpush wrote into VyOS's PKI and points the
// HTTPS service (web API) at them, in a VyOS configuration script (script-template, as the
// VyOS docs' command scripting page shows), then commits and saves. VyOS's PKI takes each
// certificate and the PKCS #8 key as one base64 line (the PKI and HTTPS
// pages of the VyOS docs); the first intermediate becomes the CA that the
// HTTPS service appends. Changing the API's certificate through the API
// itself left VyOS rolling's API server hung in CI, so this goes over SSH.
const vyosApply = `exec 1>&2; f=$(mktemp) || exit 1; cat > "$f" <<'CERTPUSH_VYOS'
source /opt/vyatta/etc/functions/script-template
L=$(openssl x509 -in /config/auth/certpush.crt -outform DER | base64 -w0)
K=$(openssl pkcs8 -topk8 -nocrypt -in /config/auth/certpush.key -outform DER | base64 -w0)
[ -n "$L" ] && [ -n "$K" ] || exit 1
I=$(awk 'f;/END CERTIFICATE/{f=1}' /config/auth/certpush.crt | openssl x509 -outform DER 2>/dev/null | base64 -w0)
configure
set pki certificate certpush certificate "$L" || exit 1
set pki certificate certpush private key "$K" || exit 1
if [ -n "$I" ]; then
  set pki ca certpush-ca certificate "$I" || exit 1
  set service https certificates ca-certificate certpush-ca || exit 1
fi
set service https certificates certificate certpush || exit 1
commit || exit 1
save || exit 1
exit
CERTPUSH_VYOS
/bin/vbash "$f"; rc=$?; rm -f "$f"; exit $rc`

// Presets are the appliances certpush knows how to update over SSH.
var Presets = map[string]Preset{
	"unifi": {
		Name: "unifi", Summary: "UniFi OS consoles (UDM, UDR, UCG, Cloud Key Gen2+) over SSH",
		User: "root", CertPath: "/data/unifi-core/config/unifi-core.crt", KeyPath: "/data/unifi-core/config/unifi-core.key",
		ReloadCmd: "systemctl restart unifi-core",
		// UniFi OS Server 6.0.24 in CI (the same unifi-core as the consoles)
		// threw an ECDSA certificate away on restart and made a new
		// self-signed one; RSA renewals are served with the chain.
		RSAOnly: true,
	},
	"esxi": {
		Name: "esxi", Summary: "VMware ESXi host certificate (rui.crt) over SSH",
		User: "root", CertPath: "/etc/vmware/ssl/rui.crt", KeyPath: "/etc/vmware/ssl/rui.key",
		// HTTPS on 443 is served by the rhttpproxy reverse proxy, not hostd,
		// so every service whose init script offers ssl_reset reloads the
		// certificate, as w2c/letsencrypt-esxi does. /etc is restored from
		// the boot bank at reboot: auto-backup.sh then saves the new files,
		// as Broadcom KB 317244 says, instead of at the next hourly backup.
		ReloadCmd: esxiReload,
	},
	"qnap": {
		Name: "qnap", Summary: "QNAP QTS / QuTS hero web certificate (stunnel.pem) over SSH",
		User: "admin", CombinedPath: "/etc/stunnel/stunnel.pem", CombinedCertFirst: true, ChainPath: "/etc/stunnel/uca.pem",
		// The steps in QNAP's "replace SSL certificate manually on SSH console" article.
		ReloadCmd: "/etc/init.d/Qthttpd.sh restart; /etc/init.d/thttpd.sh restart; /etc/init.d/stunnel.sh restart",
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
		// leave uhttpd.main.cert elsewhere), then restart it.
		ReloadCmd: "uci set uhttpd.main.cert=/etc/uhttpd.crt && uci set uhttpd.main.key=/etc/uhttpd.key && uci commit uhttpd && /etc/init.d/uhttpd restart",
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
		// certificate of certfile, so the intermediates go in extracas.
		User: "root", CertPath: "/etc/webmin/certpush-cert.pem", KeyPath: "/etc/webmin/certpush-key.pem",
		ChainPath: "/etc/webmin/certpush-chain.pem",
		ReloadCmd: "sed -i -e '/^keyfile=/d' -e '/^certfile=/d' -e '/^extracas=/d' /etc/webmin/miniserv.conf && " +
			"printf 'keyfile=/etc/webmin/certpush-key.pem\\ncertfile=/etc/webmin/certpush-cert.pem\\nextracas=/etc/webmin/certpush-chain.pem\\n' >> /etc/webmin/miniserv.conf && " +
			"systemctl restart webmin",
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
	"haproxy": {
		Name: "haproxy", Summary: "HAProxy TLS frontend (one PEM file for 'bind ... ssl crt') over SSH",
		// HAProxy reads the certificate chain and the key from one file.
		// The configuration is checked before the reload, so a bad file never
		// takes the proxy down; a reload keeps open connections.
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
	c := Config{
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
	}
	if v := os.Getenv(EnvInsecureHostKey); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return c, fmt.Errorf("%s: %s: %w", name, EnvInsecureHostKey, err)
		}
		c.InsecureHostKey = b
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
