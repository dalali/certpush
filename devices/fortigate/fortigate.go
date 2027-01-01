// Package fortigate imports a certificate into a FortiGate through the
// FortiOS REST API and points the admin web interface (and optionally SSL
// VPN) at it.
//
// FortiOS doesn't let you overwrite a certificate that is in use, so every
// run imports a new one named <prefix>-<timestamp> and switches to it.
// Old certpush certificates are left in place; delete them in the GUI or
// with --cleanup when you're happy with the new one.
//
// FortiOS only sends the intermediate certificates that are in its CA
// store, not the ones inside the imported certificate file, so each
// intermediate is also imported as a CA certificate (as acme.sh's fortigate
// deploy hook does).
package fortigate

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/envcfg"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/served"
	"github.com/dalali/certpush/internal/sshx"
)

// Config holds the settings for one FortiGate.
type Config struct {
	// BaseURL is the admin address, for example https://fw01.example.com:8443.
	BaseURL string
	// Token is a REST API administrator token. Not needed when SSH is set,
	// except for Cleanup.
	Token string
	// SSH, when its User is set, imports the certificate and points the
	// admin GUI and SSL VPN at it through FortiOS's CLI over SSH instead
	// of the REST API (see ssh.go for why). Host defaults to BaseURL's host.
	SSH sshx.Config
	// NamePrefix names imported certificates. Default "certpush".
	NamePrefix string
	// AdminGUI points the admin web interface at the new certificate.
	// ConfigFromEnv defaults it to true; callers of New must set it, since
	// false leaves the admin interface on its old certificate.
	AdminGUI bool
	// SSLVPN also points SSL VPN at it.
	SSLVPN bool
	// Cleanup deletes older certificates named NamePrefix-YYYYMMDD-HHMMSS
	// after switching. Reserve that name pattern for certpush; use another
	// prefix for manually managed certificates.
	Cleanup    bool
	Insecure   bool
	HTTPClient *http.Client
	now        func() time.Time
	settle     time.Duration // how long the web server gets to come back
}

// EnvVars lists the settings for 'certpush devices'.
var EnvVars = []string{"CERTPUSH_FORTIGATE_URL", "CERTPUSH_FORTIGATE_TOKEN",
	"CERTPUSH_FORTIGATE_NAME_PREFIX (optional, default certpush; reserve prefix-YYYYMMDD-HHMMSS for certpush if cleanup is enabled)", "CERTPUSH_FORTIGATE_ADMIN_GUI (optional, default true)",
	"CERTPUSH_FORTIGATE_SSLVPN (optional)", "CERTPUSH_FORTIGATE_CLEANUP (optional, needs the token)", "CERTPUSH_FORTIGATE_INSECURE (optional)",
	"CERTPUSH_FORTIGATE_SSH_USER (optional: import over SSH; then the token is optional)", "CERTPUSH_FORTIGATE_SSH_HOST (optional, default the URL's host, port 22)",
	"CERTPUSH_FORTIGATE_SSH_KEY_FILE or CERTPUSH_FORTIGATE_SSH_PASSWORD (with SSH_USER)", "CERTPUSH_FORTIGATE_SSH_KNOWN_HOSTS (optional, default ~/.ssh/known_hosts)"}

// ConfigFromEnv reads the CERTPUSH_FORTIGATE_* variables.
func ConfigFromEnv() (Config, error) {
	r := envcfg.New("fortigate", "FORTIGATE")
	sshUser := r.Str("SSH_USER", false)
	c := Config{
		BaseURL:    r.Str("URL", true),
		Token:      r.Str("TOKEN", sshUser == ""),
		NamePrefix: r.Default("NAME_PREFIX", "certpush"),
		AdminGUI:   r.Bool("ADMIN_GUI", true),
		SSLVPN:     r.Bool("SSLVPN", false),
		Cleanup:    r.Bool("CLEANUP", false),
		Insecure:   r.Bool("INSECURE", false),
		SSH: sshx.Config{
			User:       sshUser,
			Host:       r.Str("SSH_HOST", false),
			KeyFile:    r.Str("SSH_KEY_FILE", false),
			Password:   r.Str("SSH_PASSWORD", false),
			KnownHosts: r.Str("SSH_KNOWN_HOSTS", false),
		},
	}
	if err := r.Err(); err != nil {
		return c, err
	}
	if sshUser != "" && c.SSH.KeyFile == "" && c.SSH.Password == "" {
		return c, errors.New("fortigate: CERTPUSH_FORTIGATE_SSH_USER needs CERTPUSH_FORTIGATE_SSH_KEY_FILE or CERTPUSH_FORTIGATE_SSH_PASSWORD")
	}
	return c, nil
}

// Device is a FortiGate.
type Device struct {
	cfg    Config
	base   *url.URL
	client *http.Client
}

var _ certpush.Uploader = (*Device)(nil)

// New returns a FortiGate device.
func New(cfg Config) (*Device, error) {
	u, err := httpx.ParseBase("fortigate", cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	if cfg.NamePrefix == "" {
		cfg.NamePrefix = "certpush"
	}
	// The prefix goes into FortiOS CLI commands and REST paths: keep it to
	// letters, digits, - and _, and short enough that the longest name made
	// from it fits FortiOS's 35-character certificate names (see maxPrefix).
	if !prefixOK.MatchString(cfg.NamePrefix) {
		return nil, fmt.Errorf("fortigate: name prefix %q may hold only letters, digits, - and _ (at most %d characters)", cfg.NamePrefix, maxPrefix)
	}
	if cfg.now == nil {
		cfg.now = time.Now
	}
	if cfg.settle <= 0 {
		cfg.settle = time.Minute
	}
	if cfg.SSH.User != "" {
		if cfg.SSH.Host == "" {
			cfg.SSH.Host = u.Hostname()
		}
		if cfg.SSH.KeyFile == "" && cfg.SSH.Password == "" {
			return nil, errors.New("fortigate: SSH needs a key file or a password")
		}
	} else if cfg.Token == "" {
		return nil, errors.New("fortigate: an API token is required unless SSH is set")
	}
	if cfg.Cleanup && cfg.Token == "" {
		return nil, errors.New("fortigate: cleanup uses the REST API and needs the API token")
	}
	client := cfg.HTTPClient
	if client == nil {
		client = httpx.Client(cfg.Insecure)
	} else {
		// A caller's own client gets the same rule on redirects.
		client = httpx.SameHostRedirects(client)
	}
	return &Device{cfg: cfg, base: u, client: client}, nil
}

// Name implements certpush.Device.
func (d *Device) Name() string { return "fortigate" }

// Address implements certpush.Device.
func (d *Device) Address() string { return httpx.HostPort(d.base, "443") }

// maxPrefix keeps <prefix>-<YYYYMMDD-HHMMSS> (httpx.Stamp, 15 characters)
// and <prefix>-ca-<8 hex> within FortiOS's 35-character certificate names.
const maxPrefix = 19

var prefixOK = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,18}$`)

// errCAExists is FortiOS error -328: the certificate is already there, in
// the CA store or among the local ones
// (https://community.fortinet.com/t5/FortiGate/Troubleshooting-Tip-Fixing-the-error-Certificate-file-is/ta-p/196187).
const errCAExists = -328

func apiStep(path string) string {
	switch path {
	case "/api/v2/monitor/vpn-certificate/local/import":
		return "fortigate: local certificate import"
	case "/api/v2/monitor/vpn-certificate/ca/import":
		return "fortigate: CA certificate import"
	case "/api/v2/cmdb/vpn.ssl/settings":
		return "fortigate: SSL VPN binding"
	case "/api/v2/cmdb/system/global":
		return "fortigate: admin GUI binding"
	default:
		return "fortigate: certificate store request"
	}
}

func (d *Device) api(ctx context.Context, method, path string, body any, out any) error {
	mutating := method != http.MethodGet
	if err := ctx.Err(); err != nil {
		return err
	}
	var rd io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return errors.New("fortigate: cannot encode request")
		}
		rd = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, d.base.String()+path, rd)
	if err != nil {
		return errors.New("fortigate: cannot build request")
	}
	req.Header.Set("Authorization", "Bearer "+d.cfg.Token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := d.client
	if mutating {
		req.GetBody = nil
		changes := *client
		changes.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		client = &changes
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		if mutating && !preDispatch(err) {
			return unknownMutation(apiStep(path)+" outcome not confirmed", errors.Join(safeCause(err), ctx.Err()))
		}
		return safeCause(err)
	}
	defer resp.Body.Close()
	hs := &httpx.StatusError{Code: resp.StatusCode}
	const limit = 8 << 20
	data, readErr := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	var raw map[string]json.RawMessage
	valid := readErr == nil && len(data) <= limit && (resp.ContentLength <= 0 || int64(len(data)) == resp.ContentLength) && uniqueFortiObject(data) && json.Unmarshal(data, &raw) == nil
	if valid {
		status, code, hasCode, embedded, receiptOK := decodeFortiStatus(raw)
		if receiptOK && status == "error" {
			return fortiRefusal{code: code, hasCode: hasCode, embedded: embedded, cause: hs}
		}
		if receiptOK && resp.StatusCode >= 200 && resp.StatusCode < 300 && (!mutating && status == "" || status == "success") {
			if out == nil {
				return nil
			}
			if json.Unmarshal(data, out) == nil {
				return nil
			}
		}
	}
	if resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusRequestTimeout && resp.StatusCode != http.StatusTooManyRequests {
		return hs
	}
	cause := errors.Join(hs, safeCause(readErr), ctx.Err())
	if mutating {
		return unknownMutation(apiStep(path)+" receipt not confirmed", cause)
	}
	return devmsg.Upload("fortigate: read response not confirmed", cause)
}

// caExists requires a positive parsed device refusal and exact code, never
// a substring of an opaque reply. Only the CA import call uses this check.
func caExists(err error) bool {
	var refusal fortiRefusal
	var status *httpx.StatusError
	return errors.As(err, &refusal) && refusal.hasCode && refusal.code == errCAExists && errors.As(err, &status) && (status.Code == http.StatusOK || status.Code == http.StatusInternalServerError) && (refusal.embedded == 0 || refusal.embedded == http.StatusInternalServerError)
}

// importCAs imports each intermediate as a CA certificate so FortiOS sends
// it with the server certificate.
func (d *Device) importCAs(ctx context.Context, chain []byte) error {
	rest := chain
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return nil
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		body := map[string]string{
			"import_method": "file",
			"scope":         "global",
			"file_content":  base64.StdEncoding.EncodeToString(pem.EncodeToMemory(b)),
		}
		if err := d.api(ctx, http.MethodPost, "/api/v2/monitor/vpn-certificate/ca/import", body, nil); err != nil && !caExists(err) {
			return devmsg.Upload("fortigate: import CA certificate", err)
		}
	}
}

// Install imports the certificate under a new name and switches to it.
func (d *Device) Install(ctx context.Context, cert certpush.Certificate) error {
	if len(cert.KeyPEM) == 0 {
		return fmt.Errorf("fortigate: a private key is required")
	}
	name := d.cfg.NamePrefix + "-" + httpx.Stamp(d.cfg.now())
	if len(name) > 35 {
		return fmt.Errorf("fortigate: certificate name %q is longer than 35 characters; shorten the prefix", name)
	}
	if d.cfg.SSH.User != "" {
		name, err := d.installSSH(ctx, cert, name)
		if err != nil {
			return devmsg.Upload("fortigate: install over SSH", err)
		}
		if d.cfg.Cleanup {
			return d.cleanup(ctx, name)
		}
		return nil
	}
	body := map[string]string{
		"type":             "regular",
		"certname":         name,
		"file_content":     base64.StdEncoding.EncodeToString(cert.FullChain()),
		"key_file_content": base64.StdEncoding.EncodeToString(cert.KeyPEM),
		"scope":            "global",
	}
	if err := d.api(ctx, http.MethodPost, "/api/v2/monitor/vpn-certificate/local/import", body, nil); err != nil {
		return devmsg.Upload("fortigate: import "+name, err)
	}
	if _, chain := certpush.SplitLeaf(cert.FullChain()); len(chain) > 0 {
		if err := d.importCAs(ctx, chain); err != nil {
			return fmt.Errorf("fortigate: imported %s but could not import its intermediate CA certificates: %w", name, err)
		}
	}
	// SSL VPN before the admin interface: changing that one can restart the
	// web server that takes these calls.
	if d.cfg.SSLVPN {
		if err := d.api(ctx, http.MethodPut, "/api/v2/cmdb/vpn.ssl/settings", map[string]string{"servercert": name}, nil); err != nil {
			return fmt.Errorf("fortigate: imported %s but could not set it for SSL VPN: %w", name, err)
		}
	}
	if d.cfg.AdminGUI {
		if err := d.api(ctx, http.MethodPut, "/api/v2/cmdb/system/global", map[string]string{"admin-server-cert": name}, nil); err != nil {
			err = devmsg.Upload("fortigate: imported "+name+" but could not set it for the admin GUI", err)
			// The setting replaces the certificate of the web server that is
			// answering, so its answer can get lost.
			if ctx.Err() == nil && adminGUIBindingUnconfirmed(err) {
				err = served.Within(ctx, d.cfg.settle, d.base, cert.FullChain(), err)
			}
			if err != nil {
				if d.cfg.SSLVPN && !errors.Is(err, certpush.ErrOutcomeUnknown) {
					return partialBinding("fortigate: imported "+name+" but could not set it for the admin GUI", err)
				}
				return err
			}
		}
	}
	if d.cfg.Cleanup {
		return d.cleanup(ctx, name)
	}
	return nil
}

// A restart-related drop or local request timeout is not a binding receipt.
func adminGUIBindingUnconfirmed(err error) bool {
	if !errors.Is(err, certpush.ErrOutcomeUnknown) || preDispatch(err) {
		return false
	}
	var status *httpx.StatusError
	var trust *tls.CertificateVerificationError
	if errors.As(err, &status) || errors.As(err, &trust) || errors.Is(err, context.Canceled) {
		return false
	}
	var ne net.Error
	return httpx.ConnectionDropped(err) || errors.Is(err, context.DeadlineExceeded) ||
		(errors.As(err, &ne) && ne.Timeout())
}

// webServerAway reports whether err is a connection that was refused or cut,
// not an answer.
func webServerAway(err error) bool {
	var op *net.OpError
	return errors.As(err, &op) || httpx.ConnectionDropped(err)
}

// managedStamp recognizes the reserved prefix plus the canonical UTC
// timestamp used by Install. Similar names are never eligible for cleanup.
func (d *Device) managedStamp(name string) (time.Time, bool) {
	stamp, ok := strings.CutPrefix(name, d.cfg.NamePrefix+"-")
	if !ok {
		return time.Time{}, false
	}
	issued, err := time.Parse("20060102-150405", stamp)
	return issued, err == nil && httpx.Stamp(issued) == stamp
}

func (d *Device) cleanup(ctx context.Context, keep string) error {
	current, ok := d.managedStamp(keep)
	if !ok {
		return nil // without a known current generation, do not delete
	}
	var out struct {
		Results []struct {
			Name string `json:"name"`
		} `json:"results"`
	}
	// The web server may still be coming back with the new certificate. The
	// deadline covers every call, the first one too, and the pauses.
	wait, cancel := context.WithTimeout(ctx, d.cfg.settle)
	defer cancel()
	list := func() error {
		return d.api(wait, http.MethodGet, "/api/v2/cmdb/vpn.certificate/local", nil, &out)
	}
	err := list()
	for away := err; away != nil && webServerAway(away) && wait.Err() == nil; {
		select {
		case <-wait.Done():
		case <-time.After(d.cfg.settle / 60):
			away = list()
			// A call cut off by the deadline says less than the failure before it.
			if away == nil || wait.Err() == nil {
				err = away
			}
		}
	}
	if err != nil {
		return devmsg.CleanupIncomplete("fortigate: list certificates for cleanup", safeCause(err))
	}
	if out.Results == nil {
		return devmsg.CleanupIncomplete("fortigate: cleanup inventory missing", nil)
	}
	for _, c := range out.Results {
		if issued, managed := d.managedStamp(c.Name); managed && issued.Before(current) {
			// Deleting fails while something still uses the certificate; that's fine.
			if err := d.api(ctx, http.MethodDelete, "/api/v2/cmdb/vpn.certificate/local/"+url.PathEscape(c.Name), nil, nil); err != nil {
				var refusal fortiRefusal
				var status *httpx.StatusError
				if !errors.Is(err, certpush.ErrOutcomeUnknown) && (errors.As(err, &refusal) ||
					(errors.As(err, &status) && status.Code >= 400 && status.Code < 500 && status.Code != http.StatusRequestTimeout && status.Code != http.StatusTooManyRequests)) {
					continue // device refused optional deletion (e.g. still in use)
				}
				return devmsg.CleanupIncomplete("fortigate: cleanup deletion not confirmed; inspect the certificate store before retrying", safeCause(err))
			}
		}
	}
	return nil
}
