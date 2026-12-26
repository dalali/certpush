// Package datapower installs a certificate in an existing dedicated IBM
// DataPower web-management TLS server profile. The REST management service
// must use a separate profile. Old certificate sets are retained for rollback.
//
// The last step saves the default domain. DataPower saves a domain's whole
// running configuration, so every pending change in it is saved with
// certpush's, whoever made it. Run certpush in a maintenance window of its
// own, with no other changes pending; CERTPUSH_DATAPOWER_ALLOW_SAVE_DEFAULT
// says that you accept that.
//
// Don't change the profile, or run certpush for it a second time, while a run
// is under way: make such changes before it or after it. certpush reads the
// profile again before it switches or restores the credentials, and leaves
// one alone that somebody else changed. But reading and writing are separate
// calls, not one conditional update, so a change that falls between the two
// is overwritten.
package datapower

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/envcfg"
)

const (
	configBase = "/mgmt/config/default/"
	guiPath    = configBase + "WebGUI/WebGUI-Settings"
	restPath   = configBase + "RestMgmtInterface/RestMgmt-Settings"
	filePath   = "/mgmt/filestore/default/cert"
	savePath   = "/mgmt/actionqueue/default"
)

// Profile names accepted here are also safe unescaped path components.
var objectName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$`)

type Config struct {
	BaseURL, Username, Password, CAFile, Profile, VerifyAddr string
	// AllowSaveDefault explicitly authorizes persisting the entire default
	// domain's running configuration; DataPower does not save a single object.
	AllowSaveDefault bool
}

var EnvVars = []string{
	"CERTPUSH_DATAPOWER_URL", "CERTPUSH_DATAPOWER_USERNAME", "CERTPUSH_DATAPOWER_PASSWORD",
	"CERTPUSH_DATAPOWER_CA_FILE (optional)", "CERTPUSH_DATAPOWER_PROFILE", "CERTPUSH_DATAPOWER_VERIFY_ADDR",
	"CERTPUSH_DATAPOWER_ALLOW_SAVE_DEFAULT (required; persists the default domain's configuration)",
}

func ConfigFromEnv() (Config, error) {
	r := envcfg.New("datapower", "DATAPOWER")
	return Config{BaseURL: r.Str("URL", true), Username: r.Str("USERNAME", true), Password: r.Str("PASSWORD", true),
		CAFile: r.Str("CA_FILE", false), Profile: r.Str("PROFILE", true), VerifyAddr: r.Str("VERIFY_ADDR", true),
		AllowSaveDefault: r.Bool("ALLOW_SAVE_DEFAULT", false)}, r.Err()
}

type Device struct {
	cfg           Config
	origin        string
	client        *http.Client
	verifyTimeout time.Duration
	verify        func(ctx context.Context, addr, serverName string, certPEM []byte) error
	mu            sync.Mutex
}

var _ certpush.Uploader = (*Device)(nil)

func portOK(p string) bool { n, e := strconv.ParseUint(p, 10, 16); return e == nil && n != 0 }

func New(c Config) (*Device, error) {
	u, e := url.Parse(c.BaseURL)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" ||
		(u.Path != "" && u.Path != "/") || u.RawPath != "" || u.ForceQuery || u.RawQuery != "" || strings.Contains(c.BaseURL, "#") {
		return nil, errors.New("datapower: a bare HTTPS API origin is required")
	}
	port := u.Port()
	if port == "" {
		port = "5554"
	}
	if !portOK(port) {
		return nil, errors.New("datapower: invalid API port")
	}
	host, p, e := net.SplitHostPort(c.VerifyAddr)
	if e != nil || host == "" || !portOK(p) || strings.ContainsAny(host, " /?#\t\r\n") {
		return nil, errors.New("datapower: the web listener must be a host:port")
	}
	if !objectName.MatchString(c.Profile) {
		return nil, errors.New("datapower: specify a dedicated web-management TLS server profile")
	}
	if strings.TrimSpace(c.Username) == "" || strings.Contains(c.Username, ":") || c.Password == "" {
		return nil, errors.New("datapower: valid Basic authentication credentials are required")
	}
	if !c.AllowSaveDefault {
		return nil, errors.New("datapower: set CERTPUSH_DATAPOWER_ALLOW_SAVE_DEFAULT only if certpush may save all running changes in the default domain")
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if c.CAFile != "" {
		b, e := os.ReadFile(c.CAFile)
		if e != nil {
			return nil, errors.New("datapower: cannot read API CA file")
		}
		p, e := x509.SystemCertPool()
		if e != nil || !p.AppendCertsFromPEM(b) {
			return nil, errors.New("datapower: cannot load API CA file")
		}
		tc.RootCAs = p
	}
	return &Device{cfg: c, origin: "https://" + net.JoinHostPort(u.Hostname(), port), verifyTimeout: 45 * time.Second, verify: certpush.Verify,
		client: &http.Client{Transport: &http.Transport{TLSClientConfig: tc}, Timeout: 45 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (*Device) Name() string      { return "datapower" }
func (d *Device) Address() string { return d.cfg.VerifyAddr }

type payload map[string]any
type reply map[string]json.RawMessage

// call's errors are certpush's own words only: never what the device wrote.
func (d *Device) call(ctx context.Context, method, path, op string, in any) (reply, error) {
	var body io.Reader
	if in != nil {
		b, e := json.Marshal(in)
		if e != nil {
			return nil, devmsg.Own("datapower: cannot encode API request")
		}
		body = bytes.NewReader(b)
	}
	req, e := http.NewRequestWithContext(ctx, method, d.origin+path, body)
	if e != nil {
		return nil, devmsg.Own("datapower: cannot build API request")
	}
	req.SetBasicAuth(d.cfg.Username, d.cfg.Password)
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, e := d.client.Do(req)
	if e != nil {
		return nil, devmsg.Own(fmt.Sprintf("datapower: %s response unavailable; check HTTPS connectivity and trust", op))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return nil, statusError{op, resp.StatusCode}
	}
	const limit = 4 << 20 // a listing of the certificate storage can be long
	b, e := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	var r reply
	if e != nil || len(b) > limit || json.Unmarshal(b, &r) != nil || r == nil {
		return nil, devmsg.Own(fmt.Sprintf("datapower: %s returned invalid JSON", op))
	}
	for _, k := range []string{"error", "errors", "error-code", "error-message"} {
		if raw, ok := r[k]; ok && string(raw) != "null" {
			return nil, devmsg.Own(fmt.Sprintf("datapower: %s reported an API error", op))
		}
	}
	return r, nil
}

// statusError is an answer that isn't a success, in certpush's own words.
type statusError struct {
	op   string
	code int
}

func (e statusError) Error() string {
	return fmt.Sprintf("datapower: %s returned HTTP %d", e.op, e.code)
}
func (e statusError) SafeError() string { return e.Error() }

func text(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var ref struct {
		Value string `json:"value"`
	}
	_ = json.Unmarshal(raw, &ref)
	return ref.Value
}

func component(raw json.RawMessage) reply { var r reply; _ = json.Unmarshal(raw, &r); return r }

// IBM's WebGUI and REST management procedures describe separate TLS profiles:
// https://www.ibm.com/support/pages/steps-update-custom-certificate-used-datapower-webgui-web-management-service-ova-or-standalonephysical-datapower
// https://www.ibm.com/docs/en/datapower-gateway/10.6.x?topic=interface-managing-rest-management
func (d *Device) checkBindings(ctx context.Context) error {
	gui, e := d.call(ctx, http.MethodGet, guiPath, "read web management binding", nil)
	if e != nil {
		return e
	}
	g := component(gui["WebGUI"])
	if text(g["SSLServerConfigType"]) != "server" || text(g["SSLServer"]) != d.cfg.Profile {
		return errors.New("datapower: selected profile is not the web management service's dedicated TLS server profile")
	}
	api, e := d.call(ctx, http.MethodGet, restPath, "read REST management binding", nil)
	if e != nil {
		return e
	}
	a := component(api["RestMgmtInterface"])
	kind := text(a["SSLConfigType"])
	if kind == "" {
		kind = text(a["SSLServerConfigType"])
	}
	if a == nil || kind != "server" || text(a["SSLServer"]) == d.cfg.Profile {
		return errors.New("datapower: use a separate non-SNI TLS profile for REST management; refusing to change its certificate")
	}
	return nil
}

func parseChain(full []byte) ([][]byte, []*x509.Certificate, error) {
	var out [][]byte
	var parsed []*x509.Certificate
	if len(full) > 1<<20 {
		return nil, nil, errors.New("datapower: certificate bundle is too large")
	}
	for b := bytes.TrimSpace(full); len(b) != 0; b = bytes.TrimSpace(b) {
		if !bytes.HasPrefix(b, []byte("-----BEGIN CERTIFICATE-----")) || len(out) == 11 {
			return nil, nil, errors.New("datapower: expected a PEM leaf with at most ten intermediates")
		}
		block, rest := pem.Decode(b)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) > 0 {
			return nil, nil, errors.New("datapower: invalid certificate PEM")
		}
		c, e := x509.ParseCertificate(block.Bytes)
		if e != nil || (len(out) == 0 && c.IsCA) || (len(out) > 0 && (!c.IsCA || parsed[len(parsed)-1].CheckSignatureFrom(c) != nil)) {
			return nil, nil, errors.New("datapower: expected leaf and valid issuers in leaf-first order")
		}
		out = append(out, pem.EncodeToMemory(block))
		parsed = append(parsed, c)
		b = rest
	}
	if len(out) == 0 {
		return nil, nil, errors.New("datapower: missing leaf")
	}
	return out, parsed, nil
}

// PUT activates only the Idcred property on the existing profile. The
// previous key/cert objects and all unrelated TLS settings are left intact.
func (d *Device) Install(ctx context.Context, c certpush.Certificate) (retErr error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	chain := c.FullChain()
	parts, parsed, e := parseChain(chain)
	if e != nil {
		return e
	}
	if len(c.KeyPEM) > 1<<20 {
		return errors.New("datapower: private key is too large")
	}
	if _, e = tls.X509KeyPair(chain, c.KeyPEM); e != nil {
		return errors.New("datapower: a matching PEM certificate and private key are required")
	}
	host, _, _ := net.SplitHostPort(d.cfg.VerifyAddr)
	sni := host
	if parsed[0].VerifyHostname(host) != nil {
		if net.ParseIP(host) == nil || len(parsed[0].DNSNames) == 0 {
			return errors.New("datapower: leaf does not name the web management listener")
		}
		sni = parsed[0].DNSNames[0]
	}
	if e = d.checkBindings(ctx); e != nil {
		return e
	}
	prop := configBase + "SSLServerProfile/" + d.cfg.Profile + "/Idcred"
	original, e := d.call(ctx, http.MethodGet, prop, "read profile credentials", nil)
	if e != nil {
		return e
	}
	old := text(original["Idcred"])
	if old == "" {
		return errors.New("datapower: selected server profile lacks existing identification credentials")
	}
	var rnd [8]byte
	if _, e = rand.Read(rnd[:]); e != nil {
		return errors.New("datapower: cannot name staged credentials")
	}
	name := "cp-" + hex.EncodeToString(rnd[:])
	var staged []string
	safeToRemove := true
	defer func() {
		if retErr == nil || !safeToRemove || len(staged) == 0 {
			return
		}
		cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
		defer stop()
		if !d.removeStaged(cleanup, staged) {
			retErr = fmt.Errorf("%w; cleanup of this run's staged resources was not confirmed", retErr)
		}
	}()
	if e = d.stage(ctx, "CryptoKey", name+"-key", c.KeyPEM, &staged); e != nil {
		return devmsg.Upload("datapower: stage key", e)
	}
	if e = d.stage(ctx, "CryptoCertificate", name+"-leaf", parts[0], &staged); e != nil {
		return e
	}
	cas := make([]payload, 0, len(parts)-1)
	for i := 1; i < len(parts); i++ {
		// A self-signed root need not be sent by the server.
		if i == len(parts)-1 && parsed[i].CheckSignatureFrom(parsed[i]) == nil && bytes.Equal(parsed[i].RawIssuer, parsed[i].RawSubject) {
			break
		}
		alias := name + "-ca" + strconv.Itoa(i)
		if e = d.stage(ctx, "CryptoCertificate", alias, parts[i], &staged); e != nil {
			return e
		}
		cas = append(cas, payload{"value": alias})
	}
	// IBM describes the private key, leaf and trust-chain relationships:
	// https://www.ibm.com/docs/en/datapower-gateway/10.6.0?topic=connections-creating-identification-credentials
	if e = d.create(ctx, "CryptoIdentCred", name, payload{"name": name, "mAdminState": "enabled", "Key": name + "-key", "Certificate": name + "-leaf", "CA": cas}, &staged); e != nil {
		return e
	}
	current, e := d.call(ctx, http.MethodGet, prop, "recheck profile credentials", nil)
	if e != nil {
		return e
	}
	if text(current["Idcred"]) != old {
		return errors.New("datapower: profile changed while staging credentials; refused to replace it")
	}
	// Property PUT removes embedded links, preserving the reference form read.
	// https://www.ibm.com/support/pages/part-2-configuration-management
	reference := func(name string) any {
		if bytes.HasPrefix(bytes.TrimSpace(current["Idcred"]), []byte("{")) {
			return payload{"value": name}
		}
		return name
	}
	// A switch with an uncertain outcome may still reference these objects.
	safeToRemove = false
	if _, e = d.call(ctx, http.MethodPut, prop, "switch profile credentials", payload{"Idcred": reference(name)}); e != nil {
		return fmt.Errorf("datapower: activation not confirmed; inspect the served certificate before retrying: %w", e)
	}
	active, e := d.call(ctx, http.MethodGet, prop, "confirm profile credentials", nil)
	if e != nil || text(active["Idcred"]) != name {
		return errors.New("datapower: active profile credentials not confirmed; configuration not saved")
	}
	wait, cancel := context.WithTimeout(ctx, d.verifyTimeout)
	defer cancel()
	if e = d.verify(wait, d.Address(), sni, parts[0]); e != nil {
		// Put the previous credentials back, also when ctx has ended.
		back, stop := context.WithTimeout(context.WithoutCancel(ctx), 45*time.Second)
		defer stop()
		// Only this run's own change is taken back, not one that somebody
		// made since.
		now, e := d.call(back, http.MethodGet, prop, "read profile credentials before restoring", nil)
		if e != nil {
			return errors.New("datapower: new web certificate not verified, and the running profile could not be read, so it was left alone; configuration not saved, inspect the running profile before retrying")
		}
		if text(now["Idcred"]) != name {
			return errors.New("datapower: new web certificate not verified; somebody else changed the running profile meanwhile, so it was left alone, and certpush saved nothing")
		}
		_, e = d.call(back, http.MethodPut, prop, "restore profile credentials", payload{"Idcred": reference(old)})
		if e == nil {
			active, e = d.call(back, http.MethodGet, prop, "confirm restored credentials", nil)
		}
		if e != nil || text(active["Idcred"]) != old {
			return errors.New("datapower: new web certificate not verified and the previous credentials could not be restored; configuration not saved, inspect the running profile before retrying")
		}
		safeToRemove = true
		return errors.New("datapower: new web certificate not verified; configuration not saved, and the previous credentials are back in the running profile")
	}
	// SaveConfig applies to the whole default domain, not only this profile.
	// https://www.ibm.com/docs/en/datapower-gateway/10.6.0?topic=interface-samples-that-use-rest-management
	r, e := d.call(ctx, http.MethodPost, savePath, "save default domain", payload{"SaveConfig": "0"})
	if e != nil {
		return fmt.Errorf("datapower: certificate served, but persistence not confirmed: %w", e)
	}
	if text(r["SaveConfig"]) != "Operation completed." {
		return errors.New("datapower: certificate served, but SaveConfig did not confirm completion")
	}
	return nil
}

// IBM's public pages word the same success in more than one way and put it in
// more than one place: under the new file's name in one, under a general field
// in the other. What they agree on is that a failure is answered with an
// error. So certpush takes an answer without one as "done", whatever its
// words, and then looks for what it made, by name, before anything uses it.
// https://www.ibm.com/support/pages/part-3-file-and-directory-management
// https://www.ibm.com/docs/en/datapower-gateway/10.6.0?topic=interface-samples-that-use-rest-management

func (d *Device) stage(ctx context.Context, kind, name string, b []byte, staged *[]string) error {
	path := name + ".pem"
	// IBM recommends POST to avoid overwriting an existing file:
	// https://www.ibm.com/support/pages/part-3-file-and-directory-management
	if _, e := d.call(ctx, http.MethodPost, filePath, "stage PEM in private certificate storage", payload{"file": payload{"name": path, "content": b}}); e != nil {
		return e
	}
	*staged = append(*staged, filePath+"/"+path)
	there, e := d.stored(ctx, path)
	if e != nil {
		return e
	}
	if !there {
		return devmsg.Own("datapower: private file creation not confirmed")
	}
	return d.create(ctx, kind, name, payload{"name": name, "mAdminState": "enabled", "Filename": "cert:///" + path}, staged)
}

// stored says whether the certificate storage lists the file. IBM shows one
// file as an object; several are read as a list of them.
func (d *Device) stored(ctx context.Context, name string) (bool, error) {
	r, e := d.call(ctx, http.MethodGet, filePath, "list private certificate storage", nil)
	if e != nil {
		return false, e
	}
	unreadable := devmsg.Own("datapower: the listing of the private certificate storage is not readable")
	location := component(component(r["filestore"])["location"])
	if location == nil {
		return false, unreadable
	}
	raw, some := location["file"]
	if !some {
		return false, nil // no files
	}
	var files []reply
	if json.Unmarshal(raw, &files) != nil {
		files = []reply{component(raw)}
	}
	if files == nil {
		return false, unreadable
	}
	found := false
	for _, f := range files {
		switch text(f["name"]) {
		case "":
			return false, unreadable
		case name:
			found = true
		}
	}
	return found, nil
}

// IBM REST configuration management, object creation, reading and deletion:
// https://www.ibm.com/support/pages/part-2-configuration-management
func (d *Device) create(ctx context.Context, kind, name string, values payload, staged *[]string) error {
	if _, e := d.call(ctx, http.MethodPost, configBase+kind, "create staged crypto object", payload{kind: values}); e != nil {
		return e
	}
	path := configBase + kind + "/" + name
	*staged = append(*staged, path)
	r, e := d.call(ctx, http.MethodGet, path, "read staged crypto object", nil)
	if e != nil {
		return e
	}
	o := component(r[kind])
	for _, k := range []string{"name", "Filename", "Key", "Certificate"} {
		if want, ok := values[k]; ok && text(o[k]) != want {
			return devmsg.Own("datapower: crypto object creation not confirmed")
		}
	}
	return nil
}

// removeStaged deletes only this run's own creations, in reverse dependency
// order. It stops at the first one that isn't gone afterwards, so that
// nothing is removed that something else may still use.
func (d *Device) removeStaged(ctx context.Context, staged []string) bool {
	for i := len(staged) - 1; i >= 0; i-- {
		if _, err := d.call(ctx, http.MethodDelete, staged[i], "remove unused staged resource", nil); err != nil {
			return false
		}
		if !d.gone(ctx, staged[i]) {
			return false
		}
	}
	return true
}

// gone reports whether a staged file is no longer listed, or a staged object
// can no longer be found. Any other answer counts as "still there".
func (d *Device) gone(ctx context.Context, path string) bool {
	if name, ok := strings.CutPrefix(path, filePath+"/"); ok {
		there, err := d.stored(ctx, name)
		return err == nil && !there
	}
	_, err := d.call(ctx, http.MethodGet, path, "look for removed crypto object", nil)
	var s statusError
	return errors.As(err, &s) && s.code == http.StatusNotFound
}
