// Package netscaler installs a certificate on a NetScaler ADC (formerly
// Citrix ADC) through the NITRO REST API: it uploads the certificate bundle
// and key to /nsconfig/ssl, updates (or on the first run creates) a
// certificate-key pair, and saves the configuration.
//
// Virtual servers bound to the certificate-key pair serve the new
// certificate as soon as it is updated.
//
// NITRO's update action takes no "bundle" option, so intermediates in the
// certificate file are not re-read on update. certpush therefore uploads
// only the server certificate, adds each intermediate as its own CA
// certificate-key pair (named certpush-ic-<fingerprint>), and links the
// chain, relinking when the issuer changes (Let's Encrypt rotates its
// intermediates).
//
// Each run uploads its files under new names (<certkey>-<time stamp>.crt and
// .key). Once the configuration with the new pair is saved, certpush removes
// its own older files of that pair from /nsconfig/ssl (only names in exactly
// that pattern, and none that a certificate-key pair still uses); after a
// refused update it removes the files it just uploaded. When the answer to
// the update is lost, the pair is read again first, and files it names are
// kept. Without Save the old files stay, since the saved configuration
// still names them.
package netscaler

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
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
)

// Config holds the settings for one appliance.
type Config struct {
	// BaseURL is the management address (NSIP), for example https://adc01.example.com.
	BaseURL  string
	Username string
	Password string
	// CertKey is the certificate-key pair name. Default "certpush".
	CertKey string
	// VerifyAddr is the virtual server address (host:port) that serves the
	// certificate, for 'verify'. Defaults to the management address.
	VerifyAddr string
	// Save saves the running configuration afterwards. ConfigFromEnv defaults
	// it to true; callers of New must set it, since false leaves the change
	// unsaved and lost on reboot.
	Save       bool
	Insecure   bool
	HTTPClient *http.Client
	now        func() time.Time
}

// EnvVars lists the settings for 'certpush devices'.
var EnvVars = []string{"CERTPUSH_NETSCALER_URL", "CERTPUSH_NETSCALER_USERNAME", "CERTPUSH_NETSCALER_PASSWORD",
	"CERTPUSH_NETSCALER_CERTKEY (optional, default certpush)", "CERTPUSH_NETSCALER_VERIFY_ADDR (optional, vserver host:port)",
	"CERTPUSH_NETSCALER_SAVE (optional, default true)", "CERTPUSH_NETSCALER_INSECURE (optional)"}

// ConfigFromEnv reads the CERTPUSH_NETSCALER_* variables.
func ConfigFromEnv() (Config, error) {
	r := envcfg.New("netscaler", "NETSCALER")
	c := Config{
		BaseURL:    r.Str("URL", true),
		Username:   r.Str("USERNAME", true),
		Password:   r.Str("PASSWORD", true),
		CertKey:    r.Default("CERTKEY", "certpush"),
		VerifyAddr: r.Str("VERIFY_ADDR", false),
		Save:       r.Bool("SAVE", true),
		Insecure:   r.Bool("INSECURE", false),
	}
	return c, r.Err()
}

// Device is a NetScaler ADC.
type Device struct {
	cfg    Config
	base   *url.URL
	client *http.Client
}

var _ certpush.Uploader = (*Device)(nil)

// New returns a NetScaler device.
func New(cfg Config) (*Device, error) {
	u, err := httpx.ParseBase("netscaler", cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	if err := httpx.RequireHTTPS("netscaler", u); err != nil {
		return nil, err
	}
	if cfg.CertKey == "" {
		cfg.CertKey = "certpush"
	}
	if cfg.now == nil {
		cfg.now = time.Now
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
func (d *Device) Name() string { return "netscaler" }

// Address implements certpush.Device.
func (d *Device) Address() string {
	if d.cfg.VerifyAddr != "" {
		if _, _, err := net.SplitHostPort(d.cfg.VerifyAddr); err == nil {
			return d.cfg.VerifyAddr
		}
		return net.JoinHostPort(d.cfg.VerifyAddr, "443")
	}
	return httpx.HostPort(d.base, "443")
}

func (d *Device) api(ctx context.Context, method, path string, body any) error {
	return d.call(ctx, method, path, body, nil)
}

func (d *Device) call(ctx context.Context, method, path string, body, out any) error {
	h := map[string]string{"X-NITRO-USER": d.cfg.Username, "X-NITRO-PASS": d.cfg.Password}
	return httpx.JSON(ctx, d.client, method, d.base.String()+"/nitro/v1/config"+path, h, body, out)
}

type certKey struct {
	CertKey  string `json:"certkey"`
	Cert     string `json:"cert"`
	Key      string `json:"key"`
	LinkName string `json:"linkcertkeyname"`
}

// getCertKey returns the certificate-key pair, or nil when it doesn't exist
// (NITRO answers 404, or 599 with errorcode 1540 or 258, "No such resource").
func (d *Device) getCertKey(ctx context.Context, name string) (*certKey, error) {
	var out struct {
		SSLCertKey []certKey `json:"sslcertkey"`
	}
	if err := d.call(ctx, http.MethodGet, "/sslcertkey/"+url.PathEscape(name), nil, &out); err != nil {
		var se *httpx.StatusError
		if errors.As(err, &se) && (se.Code == http.StatusNotFound || se.Code == 599 && isMissing(nitroErrorCode(se.Body))) {
			return nil, nil
		}
		return nil, err
	}
	if len(out.SSLCertKey) == 0 {
		return &certKey{CertKey: name}, nil
	}
	return &out.SSLCertKey[0], nil
}

// isMissing reports whether a NITRO error code means the object isn't there:
// 1540 (no such certificate-key pair) or 258 (no such resource).
func isMissing(code int) bool { return code == 1540 || code == 258 }

// nitroErrorCode reads errorcode from a NITRO error answer, or 0. NITRO
// answers 599 for many errors; only isMissing's codes mean "does not exist".
func nitroErrorCode(body string) int {
	var e struct {
		ErrorCode int `json:"errorcode"`
	}
	if json.Unmarshal([]byte(body), &e) != nil {
		return 0
	}
	return e.ErrorCode
}

// link makes from's issuer certificate-key pair to, unlinking an older one.
func (d *Device) link(ctx context.Context, from, to string) error {
	ck, err := d.getCertKey(ctx, from)
	if err != nil {
		return fmt.Errorf("look up %s: %w", from, err)
	}
	if ck != nil && ck.LinkName == to {
		return nil
	}
	if ck != nil && ck.LinkName != "" {
		if err := d.api(ctx, http.MethodPost, "/sslcertkey?action=unlink", map[string]any{"sslcertkey": map[string]string{"certkey": from}}); err != nil {
			return fmt.Errorf("unlink %s from %s: %w", from, ck.LinkName, err)
		}
	}
	if err := d.api(ctx, http.MethodPost, "/sslcertkey?action=link", map[string]any{"sslcertkey": map[string]string{
		"certkey": from, "linkcertkeyname": to}}); err != nil {
		return fmt.Errorf("link %s to %s: %w", from, to, err)
	}
	return nil
}

// linkChain adds each intermediate as a CA certificate-key pair (once) and
// links server -> intermediate 1 -> intermediate 2 ...
func (d *Device) linkChain(ctx context.Context, chain []byte, stamp string) error {
	prev := d.cfg.CertKey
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
		sum := sha256.Sum256(b.Bytes)
		name := "certpush-ic-" + hex.EncodeToString(sum[:6])
		ck, err := d.getCertKey(ctx, name)
		if err != nil {
			return fmt.Errorf("look up %s: %w", name, err)
		}
		if ck == nil {
			file := name + "-" + stamp + ".crt"
			if err := d.upload(ctx, file, pem.EncodeToMemory(b)); err != nil {
				return fmt.Errorf("upload %s: %w", file, err)
			}
			if err := d.api(ctx, http.MethodPost, "/sslcertkey", map[string]any{"sslcertkey": map[string]string{
				"certkey": name, "cert": file}}); err != nil {
				return fmt.Errorf("add %s: %w", name, err)
			}
		}
		if err := d.link(ctx, prev, name); err != nil {
			return err
		}
		prev = name
	}
}

func (d *Device) upload(ctx context.Context, name string, data []byte) error {
	return d.api(ctx, http.MethodPost, "/systemfile", map[string]any{"systemfile": map[string]string{
		"filename":     name,
		"filelocation": "/nsconfig/ssl",
		"filecontent":  base64.StdEncoding.EncodeToString(data),
		"fileencoding": "BASE64",
	}})
}

// sslDir is where NetScaler keeps certificate and key files.
const sslDir = "/nsconfig/ssl"

// remove deletes a file certpush uploaded to sslDir.
func (d *Device) remove(ctx context.Context, name string) error {
	return d.api(ctx, http.MethodDelete, "/systemfile/"+url.PathEscape(name)+"?args=filelocation:"+url.QueryEscape(sslDir), nil)
}

// removeNew deletes the files of a run whose pair was not updated, and adds
// a note to err when that fails, since one of them is the private key.
func (d *Device) removeNew(ctx context.Context, err error, files ...string) error {
	var left []string
	for _, f := range files {
		if d.remove(ctx, f) != nil {
			left = append(left, f)
		}
	}
	if len(left) > 0 {
		return fmt.Errorf("%w (removing %s from %s was not confirmed)", err, strings.Join(left, ", "), sslDir)
	}
	return err
}

// refused reports whether err is NetScaler turning a request down: an HTTP
// status with a NITRO error code in the answer. Anything else (a lost
// connection, a timeout, a status without a NITRO answer) leaves open
// whether the request took effect.
func refused(err error) bool {
	var receipt pairReceipt
	return errors.As(err, &receipt) && receipt.code != 0
}

// afterFailedChange handles a failed update or create of the pair, whose
// files are crt and key. After a refusal the new files are removed. When
// the outcome is unknown, the pair is read again: if it doesn't name the
// new files they are removed; if it does, or it can't be read, they stay,
// since the pair may already use them, and the error says the outcome is
// unconfirmed.
func (d *Device) afterFailedChange(ctx context.Context, op string, err error, crt, key string) error {
	wrapped := pairDiagnostic(op, safePairCause(err))
	if refused(err) {
		return pairDefiniteError{pairCallerStop(ctx, d.removeNew(ctx, wrapped, crt, key))}
	}
	// Remove the new files only on a definite answer: the pair is not
	// there (getCertKey's nil), or its record names both of its files and
	// neither is a new one. An answer without the record, or a record
	// without its cert and key fields (NITRO's sslcertkey reference), says
	// nothing about them, so they stay.
	ck, gerr := d.readPairOutcome(ctx, d.cfg.CertKey)
	if gerr == nil && (ck == nil || ck.Cert != "" && ck.Key != "" && !names(ck, crt) && !names(ck, key)) {
		result := pairCallerStop(ctx, d.removeNew(ctx, wrapped, crt, key))
		if pairPreDispatch(err) {
			return result
		}
		return pairDefiniteError{result}
	}
	if gerr == nil && (ck.Cert == "" || ck.Key == "") {
		return pairUnconfirmed(ctx, wrapped, nil, fmt.Sprintf("reading %s again didn't say which files it uses, so %s and %s stay in %s",
			d.cfg.CertKey, crt, key, sslDir))
	}
	if gerr == nil {
		if strings.TrimPrefix(ck.Cert, sslDir+"/") == crt && strings.TrimPrefix(ck.Key, sslDir+"/") == key {
			return pairUnconfirmed(ctx, wrapped, nil, fmt.Sprintf("%s now names %s and %s, which stay in %s; run certpush again to finish the chain and save",
				d.cfg.CertKey, crt, key, sslDir))
		}
		return pairUnconfirmed(ctx, wrapped, nil, fmt.Sprintf("%s references at least one new file, but readback did not confirm the new certificate and key as a pair; %s and %s stay in %s; inspect the pair before retrying",
			d.cfg.CertKey, crt, key, sslDir))
	}
	return pairUnconfirmed(ctx, wrapped, gerr, fmt.Sprintf("%s could not be read again, so %s and %s stay in %s", d.cfg.CertKey, crt, key, sslDir))
}

// names reports whether the pair uses file, given with or without sslDir.
func names(ck *certKey, file string) bool {
	return strings.TrimPrefix(ck.Cert, sslDir+"/") == file || strings.TrimPrefix(ck.Key, sslDir+"/") == file
}

// removeOld deletes certpush's own older files of the pair: names made of
// the pair's name and a time stamp in the format of httpx.Stamp, other than
// the just-saved files, and not used by any certificate-key pair. Best effort: a file that
// stays is only clutter.
func (d *Device) removeOld(ctx context.Context, currentCert, currentKey string) {
	own := regexp.MustCompile(`^` + regexp.QuoteMeta(d.cfg.CertKey) + `-[0-9]{8}-[0-9]{6}\.(crt|key)$`)
	var files struct {
		SystemFile []struct {
			FileName string `json:"filename"`
		} `json:"systemfile"`
	}
	if d.call(ctx, http.MethodGet, "/systemfile?args=filelocation:"+url.QueryEscape(sslDir), nil, &files) != nil {
		return
	}
	var pairs struct {
		ErrorCode  int `json:"errorcode"`
		SSLCertKey []struct {
			Name string  `json:"certkey"`
			Cert string  `json:"cert"`
			Key  *string `json:"key"`
		} `json:"sslcertkey"`
	}
	if d.call(ctx, http.MethodGet, "/sslcertkey", nil, &pairs) != nil || pairs.ErrorCode != 0 {
		return
	}
	// Require the documented certificate references and exact saved pair.
	// A non-current row may omit the optional key field. Its certificate
	// reference is still usable, but there is no proof that it doesn't
	// reference a key under a different name, so keep older key files.
	// https://developer-docs.netscaler.com/us/en/adc-nitro-api/13-1/api-reference/configuration/sslcertkey.html
	used := map[string]bool{}
	seen := map[string]bool{}
	foundCurrent, unknownKey := false, false
	for _, p := range pairs.SSLCertKey {
		if p.Name == "" || p.Cert == "" || seen[p.Name] {
			return
		}
		seen[p.Name] = true
		crt := strings.TrimPrefix(p.Cert, sslDir+"/")
		used[crt] = true
		if p.Key == nil {
			unknownKey = true
			continue
		}
		key := strings.TrimPrefix(*p.Key, sslDir+"/")
		used[key] = true
		if p.Name == d.cfg.CertKey {
			foundCurrent = crt == currentCert && key == currentKey
		}
	}
	if !foundCurrent {
		return
	}
	keptKeys := false
	for _, f := range files.SystemFile {
		if !own.MatchString(f.FileName) || used[f.FileName] {
			continue
		}
		if unknownKey && strings.HasSuffix(f.FileName, ".key") {
			keptKeys = true
			continue
		}
		_ = d.remove(ctx, f.FileName)
	}
	if keptKeys {
		slog.WarnContext(ctx, "netscaler: old key files kept because the certificate inventory omitted key references")
	}
}

// Install uploads the files, points the certificate-key pair at them and
// links the intermediates.
func (d *Device) Install(ctx context.Context, cert certpush.Certificate) error {
	if len(cert.KeyPEM) == 0 {
		return fmt.Errorf("netscaler: a private key is required")
	}
	leaf, chain := certpush.SplitLeaf(cert.FullChain())
	stamp := httpx.Stamp(d.cfg.now())
	crt, key := d.cfg.CertKey+"-"+stamp+".crt", d.cfg.CertKey+"-"+stamp+".key"
	if err := d.upload(ctx, crt, leaf); err != nil {
		return devmsg.Upload("netscaler: upload "+crt, err)
	}
	if err := d.upload(ctx, key, cert.KeyPEM); err != nil {
		return d.removeNew(ctx, devmsg.Upload("netscaler: upload "+key, err), crt, key)
	}
	existing, err := d.getCertKey(ctx, d.cfg.CertKey)
	if err != nil {
		return d.removeNew(ctx, fmt.Errorf("netscaler: look up %s: %w", d.cfg.CertKey, err), crt, key)
	}
	if existing != nil {
		err := d.changePair(ctx, "/sslcertkey?action=update", map[string]any{"sslcertkey": map[string]any{
			"certkey": d.cfg.CertKey, "cert": crt, "key": key, "nodomaincheck": true,
		}})
		if err != nil {
			return d.afterFailedChange(ctx, "netscaler: update "+d.cfg.CertKey, err, crt, key)
		}
	} else {
		err := d.changePair(ctx, "/sslcertkey", map[string]any{"sslcertkey": map[string]any{
			"certkey": d.cfg.CertKey, "cert": crt, "key": key,
		}})
		if err != nil {
			return d.afterFailedChange(ctx, "netscaler: create "+d.cfg.CertKey, err, crt, key)
		}
	}
	if err := d.linkChain(ctx, chain, stamp); err != nil {
		return fmt.Errorf("netscaler: %s is updated but its chain is not: %w", d.cfg.CertKey, err)
	}
	if d.cfg.Save {
		if err := d.api(ctx, http.MethodPost, "/nsconfig?action=save", map[string]any{"nsconfig": map[string]any{}}); err != nil {
			return fmt.Errorf("netscaler: save configuration: %w", err)
		}
		// The saved configuration names the new files now.
		d.removeOld(ctx, crt, key)
	}
	return nil
}
