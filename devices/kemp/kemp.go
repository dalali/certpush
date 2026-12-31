// Package kemp installs a certificate on a Progress Kemp LoadMaster through
// its RESTful API. The private key and the leaf certificate go up together
// with POST /access/addcert?cert=NAME&replace=1, which replaces the named
// certificate in place, so every virtual service that uses it picks up the
// new one. Its intermediates go up first, with /access/addintermediate; the
// LoadMaster builds the chain it serves from the ones it has.
//
// A name that the LoadMaster doesn't have yet has nothing to replace. So
// certpush asks for the list of certificates first, and when the name isn't
// in it, sends the one upload without replace=1: the guide's own form, which
// adds a certificate.
//
// Intermediates can't be replaced on a LoadMaster, so each gets a name made
// from its own fingerprint: a renewal by the same intermediate finds it
// already there, and one by another intermediate adds it beside the old one.
// When the LoadMaster doesn't take one, certpush reads back what it has
// under that name, and goes on only when that is the same certificate.
//
// Progress's RESTful API guide documents addcert with the certificate file as
// the request body, and Progress's own article on uploads has replace=1 for a
// certificate that is there already. Its configuration guide says which names
// intermediates can have: letters only, at most 32. addintermediate,
// readintermediate, with the certificate it answers, and listcert, with the
// names it answers, follow Keyfactor's Kemp orchestrator (Apache 2.0), which
// uses them against LoadMasters, and which looks for the name in that list
// before it replaces a certificate.
// https://docs.progress.com/bundle/loadmaster-technical-note-restful-api-programmer-guide-ltsf/page/Add-a-Certificate.html
// https://community.progress.com/s/article/How-to-upload-a-SSL-certificate-by-API
// https://docs.progress.com/bundle/loadmaster-configuration-guide-web-user-interface-wui-ga/page/Intermediate-Certificates.html
// https://github.com/Keyfactor/kemp-orchestrator
package kemp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/net/html/charset"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/envcfg"
	"github.com/dalali/certpush/internal/httpx"
)

// Config holds the settings for one LoadMaster.
type Config struct {
	// BaseURL is the management address, for example https://lm.example.com
	// (the web user interface's address).
	BaseURL string
	// APIKey is a LoadMaster API key; or set Username and Password for
	// basic authentication (the user needs the certificate management
	// permission).
	APIKey   string
	Username string
	Password string
	// CertName is the certificate's name on the LoadMaster, as virtual
	// services refer to it.
	CertName string
	// HTTPSAddr is a virtual service that uses the certificate, as
	// host:port, for verification.
	HTTPSAddr  string
	Insecure   bool
	HTTPClient *http.Client
}

// EnvVars lists the settings for 'certpush devices'.
var EnvVars = []string{"CERTPUSH_KEMP_URL", "CERTPUSH_KEMP_API_KEY (or CERTPUSH_KEMP_USERNAME and CERTPUSH_KEMP_PASSWORD)",
	"CERTPUSH_KEMP_CERT_NAME", "CERTPUSH_KEMP_HTTPS_ADDR (a virtual service that uses it, host:port)", "CERTPUSH_KEMP_INSECURE (optional)"}

// ConfigFromEnv reads the CERTPUSH_KEMP_* variables.
func ConfigFromEnv() (Config, error) {
	r := envcfg.New("kemp", "KEMP")
	c := Config{
		BaseURL:   r.Str("URL", true),
		APIKey:    r.Str("API_KEY", false),
		Username:  r.Str("USERNAME", false),
		Password:  r.Str("PASSWORD", false),
		CertName:  r.Str("CERT_NAME", true),
		HTTPSAddr: r.Str("HTTPS_ADDR", true),
		Insecure:  r.Bool("INSECURE", false),
	}
	return c, r.Err()
}

// Device is a Kemp LoadMaster.
type Device struct {
	cfg    Config
	base   *url.URL
	client *http.Client
}

var _ certpush.Uploader = (*Device)(nil)

var certName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// New returns a LoadMaster device.
func New(cfg Config) (*Device, error) {
	u, err := httpx.ParseBase("kemp", cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	if cfg.APIKey == "" && (cfg.Username == "" || cfg.Password == "") {
		return nil, fmt.Errorf("kemp: set an API key, or a username and password")
	}
	if !certName.MatchString(cfg.CertName) {
		return nil, fmt.Errorf("kemp: certificate name %q must be letters, digits, dots, dashes or underscores", cfg.CertName)
	}
	if cfg.HTTPSAddr == "" {
		return nil, fmt.Errorf("kemp: set the address of a virtual service that uses the certificate, for verification")
	}
	c := cfg.HTTPClient
	if c == nil {
		c = httpx.Client(cfg.Insecure)
	} else {
		c = httpx.SameHostRedirects(c)
	}
	return &Device{cfg: cfg, base: u, client: c}, nil
}

// Name implements certpush.Device.
func (d *Device) Name() string { return "kemp" }

// Address implements certpush.Device.
func (d *Device) Address() string { return d.cfg.HTTPSAddr }

type result struct {
	XMLName xml.Name  `xml:"Response"`
	Stat    string    `xml:"stat,attr"`
	Code    string    `xml:"code,attr"`
	Error   string    `xml:"Error"`
	Success *struct{} `xml:"Success"`
}

func (r result) ok() bool {
	return r.Stat == "200" && r.Code == "ok" && r.Error == "" && r.Success != nil
}

// readAnswer decodes what a read-only command answered into v. It reports
// false for anything but a complete answer that says it succeeded.
func readAnswer(data []byte, v any) bool {
	var r result
	return decodeResult(data, &r) && r.ok() && decodeResult(data, v)
}

// The documented XML upload receipt has a Response envelope, an explicit
// success status, and a Success element. The guide's XML declaration uses
// ISO-8859-1, which the standard decoder needs a reader to decode.
// https://docs.progress.com/bundle/loadmaster-technical-note-restful-api-programmer-guide-ltsf/page/Add-a-Certificate.html
func decodeResult(data []byte, r any) bool {
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.CharsetReader = charset.NewReaderLabel
	if dec.Decode(r) != nil {
		return false
	}
	for {
		token, err := dec.Token()
		if err == io.EOF {
			return true
		}
		if err != nil {
			return false
		}
		switch v := token.(type) {
		case xml.CharData:
			if len(bytes.TrimSpace(v)) != 0 {
				return false
			}
		case xml.Comment:
		default:
			return false
		}
	}
}

func (d *Device) post(ctx context.Context, cmd string, q url.Values, body []byte) error {
	_, err := d.call(ctx, http.MethodPost, cmd, q, body)
	return err
}

func (d *Device) call(ctx context.Context, method, cmd string, q url.Values, body []byte) ([]byte, error) {
	if d.cfg.APIKey != "" {
		q.Set("apikey", d.cfg.APIKey)
	}
	req, err := http.NewRequestWithContext(ctx, method, d.base.String()+"/access/"+cmd+"?"+q.Encode(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if d.cfg.APIKey == "" {
		req.SetBasicAuth(d.cfg.Username, d.cfg.Password)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/octet-stream")
	}
	data, err := httpx.Do(d.client, req)
	var r result
	parsed := decodeResult(data, &r)
	if parsed && (r.Error != "" || r.Code == "fail") {
		own := cmd + ": the LoadMaster refused it"
		var se *httpx.StatusError
		if errors.As(err, &se) {
			own = fmt.Sprintf("%s: HTTP %d", cmd, se.Code)
		}
		said := devmsg.Said(own, d.redactText(strings.TrimSpace(r.Error)))
		if se == nil || refusedCommand(se.Code) {
			return nil, refusal{said}
		}
		return nil, said
	}
	if err != nil {
		if se, ok := err.(*httpx.StatusError); ok && se.Code == http.StatusUnauthorized {
			return nil, devmsg.Own(cmd + ": HTTP 401: the LoadMaster refused the login or API key")
		}
		return nil, fmt.Errorf("%s: %w", cmd, redactedError{msg: d.redactText(err.Error()), err: err})
	}
	if method == http.MethodPost && (!parsed || !r.ok()) {
		return nil, devmsg.Wrap("kemp: "+cmd+": the reply did not confirm the change; verify the certificate before retrying", certpush.ErrOutcomeUnknown)
	}
	return data, nil
}

// refusal marks a complete answer in which the LoadMaster itself said no to
// the command. A refused login, a lost answer or a server error isn't one.
type refusal struct{ error }

func (r refusal) Unwrap() error { return r.error }

// refusedCommand reports whether an HTTP status means that the command was
// refused, as opposed to the login, or to a server that didn't get to it.
func refusedCommand(code int) bool {
	switch code {
	case http.StatusBadRequest, http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusUnprocessableEntity:
		return true
	}
	return false
}

// redactedError shows a redacted message but still wraps the original
// error, so callers can recognise a cancelled context and other typed errors.
type redactedError struct {
	msg string
	err error
}

func (e redactedError) Error() string { return e.msg }
func (e redactedError) Unwrap() error { return e.err }

// redactText keeps the API key and password out of error messages, as sent
// and as they appear URL-encoded in a request URL.
func (d *Device) redactText(s string) string {
	for _, secret := range []string{d.cfg.APIKey, d.cfg.Password} {
		if secret == "" {
			continue
		}
		s = strings.ReplaceAll(s, secret, "REDACTED")
		s = strings.ReplaceAll(s, url.QueryEscape(secret), "REDACTED")
	}
	return s
}

// Install implements certpush.Uploader.
func (d *Device) Install(ctx context.Context, cert certpush.Certificate) error {
	if len(cert.KeyPEM) == 0 {
		return fmt.Errorf("kemp: a private key is required")
	}
	leaf, chain := certpush.SplitLeaf(cert.FullChain())
	// The intermediates first: they change nothing by themselves, and the
	// new certificate is served with its chain from its first moment.
	for _, ca := range splitPEM(chain) {
		name := intermediateName(ca)
		if err := d.post(ctx, "addintermediate", url.Values{"cert": {name}}, ca); err != nil {
			// One that is already there can't be added again. The words of the
			// refusal don't settle that; the certificate itself does.
			if back := d.hasIntermediate(ctx, name, ca); back != nil {
				return fmt.Errorf("kemp: intermediate %s: %w (%s); the virtual service's certificate is unchanged", name, err, back)
			}
		}
	}
	var b bytes.Buffer
	b.Write(bytes.TrimRight(cert.KeyPEM, "\n"))
	b.WriteByte('\n')
	b.Write(leaf)
	q := url.Values{"cert": {d.cfg.CertName}, "replace": {"1"}}
	isNew, err := d.isNew(ctx)
	if err != nil {
		return fmt.Errorf("kemp: look for certificate %s: %w; nothing was replaced", d.cfg.CertName, err)
	}
	if isNew {
		// The documented form for a certificate that isn't there yet.
		q.Del("replace")
	}
	if err := d.post(ctx, "addcert", q, b.Bytes()); err != nil {
		return devmsg.Upload("kemp: addcert", err)
	}
	return nil
}

// isNew reports whether the LoadMaster's list of certificates is without
// CertName. It says so only for a complete list that certpush understands.
// A LoadMaster that refuses this command, or lists something in another form,
// gets the replacement as asked. An answer that isn't the LoadMaster's XML
// (cut short, or the page behind a redirect) is an error, like a lost one.
func (d *Device) isNew(ctx context.Context) (bool, error) {
	data, err := d.call(ctx, http.MethodGet, "listcert", url.Values{}, nil)
	var no refusal
	var se *httpx.StatusError
	if errors.As(err, &no) || (errors.As(err, &se) && refusedCommand(se.Code)) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var r struct {
		Data *struct {
			Items []struct {
				XMLName xml.Name
				Name    string `xml:"name"`
			} `xml:",any"`
		} `xml:"Success>Data"`
	}
	if !decodeResult(data, new(result)) {
		return false, errors.New("listcert: the answer is incomplete or not XML")
	}
	if !readAnswer(data, &r) || r.Data == nil {
		return false, nil
	}
	for _, c := range r.Data.Items {
		name := strings.TrimSpace(c.Name)
		if c.XMLName.Local != "cert" || name == "" || name == d.cfg.CertName {
			return false, nil
		}
	}
	return true, nil
}

// hasIntermediate returns nil when the LoadMaster has this very certificate
// under name.
func (d *Device) hasIntermediate(ctx context.Context, name string, caPEM []byte) error {
	data, err := d.call(ctx, http.MethodGet, "readintermediate", url.Values{"cert": {name}}, nil)
	if err != nil {
		return fmt.Errorf("and it can't be read back: %w", err)
	}
	var r struct {
		Cert string `xml:"Success>Data>certificate"`
	}
	want, _ := pem.Decode(caPEM)
	if !readAnswer(data, &r) || r.Cert == "" || want == nil {
		return errors.New("and the LoadMaster's answer to reading it back holds no certificate")
	}
	// With or without its PEM lines.
	var got []byte
	if b, _ := pem.Decode([]byte(strings.TrimSpace(r.Cert))); b != nil {
		got = b.Bytes
	} else {
		got, _ = base64.StdEncoding.DecodeString(strings.Join(strings.Fields(r.Cert), ""))
	}
	if !bytes.Equal(got, want.Bytes) {
		return errors.New("and the LoadMaster has another certificate under that name")
	}
	return nil
}

// intermediateName is "certpushica" and 20 letters of the certificate's
// SHA-256, a to p for each half byte.
func intermediateName(caPEM []byte) string {
	if b, _ := pem.Decode(caPEM); b != nil {
		caPEM = b.Bytes
	}
	name := []byte("certpushica")
	sum := sha256.Sum256(caPEM)
	for _, c := range sum[:10] {
		name = append(name, 'a'+c>>4, 'a'+c&15)
	}
	return string(name)
}

func splitPEM(chain []byte) [][]byte {
	var out [][]byte
	for {
		i := bytes.Index(chain, []byte("-----BEGIN CERTIFICATE-----"))
		if i < 0 {
			return out
		}
		chain = chain[i:]
		end := bytes.Index(chain, []byte("-----END CERTIFICATE-----"))
		if end < 0 {
			return out
		}
		end += len("-----END CERTIFICATE-----")
		out = append(out, append(append([]byte{}, chain[:end]...), '\n'))
		chain = chain[end:]
	}
}
