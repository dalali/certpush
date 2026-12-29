// Package fritzbox installs a certificate on an AVM FRITZ!Box through its
// web interface, the way Internet > Permit Access > FRITZ!Box Services >
// Import does it: certpush signs in for a session ID with the challenge and
// response login that AVM documents ("Session-IDs in FRITZ!OS", PBKDF2 on
// FRITZ!OS 7.24 and newer, MD5 on older), sends one PEM file holding the
// private key and the certificate chain to /cgi-bin/firmwarecfg, and signs
// out again.
//
// AVM's knowledge base says the FRITZ!Box accepts RSA keys only, not
// elliptic-curve ones, so use an RSA key type for this device.
package fritzbox

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/md5"
	"crypto/pbkdf2"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/envcfg"
	"github.com/dalali/certpush/internal/httpx"
)

// Config holds the settings for one FRITZ!Box.
type Config struct {
	// BaseURL is the web interface, for example https://fritz.box or
	// https://192.168.178.1.
	BaseURL string
	// Username is the FRITZ!Box user; leave it empty for a box that signs
	// in with the password alone. The user needs the "FRITZ!Box settings"
	// right.
	Username string
	Password string
	// HTTPSAddr is where the box serves HTTPS, for verification; default
	// the BaseURL host on port 443.
	HTTPSAddr  string
	Insecure   bool
	HTTPClient *http.Client
}

// EnvVars lists the settings for 'certpush devices'.
var EnvVars = []string{"CERTPUSH_FRITZBOX_URL", "CERTPUSH_FRITZBOX_USERNAME (optional on boxes that use the password alone)",
	"CERTPUSH_FRITZBOX_PASSWORD", "CERTPUSH_FRITZBOX_HTTPS_ADDR (optional)", "CERTPUSH_FRITZBOX_INSECURE (optional)"}

// ConfigFromEnv reads the CERTPUSH_FRITZBOX_* variables.
func ConfigFromEnv() (Config, error) {
	r := envcfg.New("fritzbox", "FRITZBOX")
	c := Config{
		BaseURL:   r.Str("URL", true),
		Username:  r.Str("USERNAME", false),
		Password:  r.Str("PASSWORD", true),
		HTTPSAddr: r.Str("HTTPS_ADDR", false),
		Insecure:  r.Bool("INSECURE", false),
	}
	return c, r.Err()
}

// Device is a FRITZ!Box.
type Device struct {
	cfg    Config
	base   *url.URL
	client *http.Client
}

var _ certpush.Uploader = (*Device)(nil)

// New returns a FRITZ!Box device.
func New(cfg Config) (*Device, error) {
	u, err := httpx.ParseBase("fritzbox", cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	if err := httpx.RequireHTTPS("fritzbox", u); err != nil {
		return nil, err
	}
	if cfg.Password == "" {
		return nil, fmt.Errorf("fritzbox: a password is required")
	}
	c := cfg.HTTPClient
	if c == nil {
		c = httpx.Client(cfg.Insecure)
	} else {
		c = httpx.SameHostRedirects(c)
	}
	return &Device{cfg: cfg, base: u, client: c}, nil
}

// RequiresRSAKey implements certpush.UploadKeyPolicy.
func (d *Device) RequiresRSAKey() bool { return true }

// Name implements certpush.Device.
func (d *Device) Name() string { return "fritzbox" }

// Address implements certpush.Device.
func (d *Device) Address() string {
	if d.cfg.HTTPSAddr != "" {
		return d.cfg.HTTPSAddr
	}
	// The BaseURL host on port 443, as documented above; JoinHostPort keeps
	// an IPv6 address in brackets.
	return net.JoinHostPort(d.base.Hostname(), "443")
}

const noSession = "0000000000000000"

type sessionInfo struct {
	SID       string `xml:"SID"`
	Challenge string `xml:"Challenge"`
	BlockTime int    `xml:"BlockTime"`
}

func (d *Device) sessionInfo(ctx context.Context, form url.Values) (*sessionInfo, error) {
	endpoint := d.base.String() + "/login_sid.lua?version=2"
	var req *http.Request
	var err error
	if form == nil {
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	} else {
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
		if req != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	}
	if err != nil {
		return nil, err
	}
	data, err := httpx.Do(d.client, req)
	if err != nil {
		return nil, err
	}
	var s sessionInfo
	if err := xml.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("unexpected answer from login_sid.lua: %w", err)
	}
	return &s, nil
}

// response computes the login response to a challenge, as AVM's
// "Session-IDs in FRITZ!OS" note describes: for "2$iter1$salt1$iter2$salt2",
// PBKDF2-HMAC-SHA256 of the password with salt1, then of that hash with
// salt2, answered as "salt2$hex"; for any other challenge, MD5 over the
// UTF-16LE text "challenge-password" (characters above U+00FF as "."),
// answered as "challenge-hex".
func response(challenge, password string) (string, error) {
	if strings.HasPrefix(challenge, "2$") {
		p := strings.Split(challenge, "$")
		if len(p) != 5 {
			return "", fmt.Errorf("unexpected challenge %q", challenge)
		}
		iter1, err1 := strconv.Atoi(p[1])
		salt1, err2 := hex.DecodeString(p[2])
		iter2, err3 := strconv.Atoi(p[3])
		salt2, err4 := hex.DecodeString(p[4])
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil || iter1 < 1 || iter2 < 1 {
			return "", fmt.Errorf("unexpected challenge %q", challenge)
		}
		static, err := pbkdf2.Key(sha256.New, password, salt1, iter1, 32)
		if err != nil {
			return "", err
		}
		dynamic, err := pbkdf2.Key(sha256.New, string(static), salt2, iter2, 32)
		if err != nil {
			return "", err
		}
		return p[4] + "$" + hex.EncodeToString(dynamic), nil
	}
	var b strings.Builder
	b.WriteString(challenge)
	b.WriteByte('-')
	for _, r := range password {
		if r > 0xff {
			r = '.'
		}
		b.WriteRune(r)
	}
	units := utf16.Encode([]rune(b.String()))
	buf := make([]byte, 0, 2*len(units))
	for _, u := range units {
		buf = append(buf, byte(u), byte(u>>8))
	}
	sum := md5.Sum(buf)
	return challenge + "-" + hex.EncodeToString(sum[:]), nil
}

func (d *Device) login(ctx context.Context) (string, error) {
	s, err := d.sessionInfo(ctx, nil)
	if err != nil {
		return "", fmt.Errorf("fritzbox: read login challenge: %w", err)
	}
	resp, err := response(s.Challenge, d.cfg.Password)
	if err != nil {
		return "", fmt.Errorf("fritzbox: %w", err)
	}
	s, err = d.sessionInfo(ctx, url.Values{"username": {d.cfg.Username}, "response": {resp}})
	if err != nil {
		return "", fmt.Errorf("fritzbox: sign in: %w", err)
	}
	if s.SID == "" || s.SID == noSession {
		if s.BlockTime > 0 {
			return "", fmt.Errorf("fritzbox: sign in failed; the box blocks new tries for %d seconds", s.BlockTime)
		}
		return "", fmt.Errorf("fritzbox: sign in failed: wrong user name or password, or the user lacks the FRITZ!Box settings right")
	}
	return s.SID, nil
}

func (d *Device) logout(sid string) {
	// Cleanup has its own bounded lifetime, even when the caller canceled
	// the upload or supplied a client without a timeout.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _ = d.sessionInfo(ctx, url.Values{"logout": {"1"}, "sid": {sid}})
}

// rsaOnly reports an error when the key isn't RSA, which the box refuses.
func rsaOnly(keyPEM []byte) error {
	b, _ := pem.Decode(keyPEM)
	if b == nil {
		return fmt.Errorf("fritzbox: the private key is not PEM")
	}
	switch b.Type {
	case "RSA PRIVATE KEY":
		return nil
	case "EC PRIVATE KEY":
		return fmt.Errorf("fritzbox: the FRITZ!Box takes RSA keys only; renew with an RSA key type (for example rsa2048)")
	}
	k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err != nil {
		return nil // let the box judge a key certpush can't read
	}
	switch k.(type) {
	case *rsa.PrivateKey:
		return nil
	case *ecdsa.PrivateKey, ed25519.PrivateKey:
		return fmt.Errorf("fritzbox: the FRITZ!Box takes RSA keys only; renew with an RSA key type (for example rsa2048)")
	}
	return nil
}

// Install implements certpush.Uploader.
func (d *Device) Install(ctx context.Context, cert certpush.Certificate) error {
	if len(cert.KeyPEM) == 0 {
		return fmt.Errorf("fritzbox: a private key is required")
	}
	if err := rsaOnly(cert.KeyPEM); err != nil {
		return err
	}
	sid, err := d.login(ctx)
	if err != nil {
		return err
	}
	defer d.logout(sid)

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	_ = mw.WriteField("sid", sid)
	h := textproto.MIMEHeader{}
	h.Set("Content-Disposition", `form-data; name="BoxCertImportFile"; filename="BoxCert.pem"`)
	h.Set("Content-Type", "application/x-x509-ca-cert")
	fw, err := mw.CreatePart(h)
	if err != nil {
		return err
	}
	// The key first, then the certificate chain, in one PEM file.
	key := bytes.TrimRight(cert.KeyPEM, "\n")
	_, _ = fw.Write(key)
	_, _ = fw.Write([]byte("\n"))
	_, _ = fw.Write(cert.FullChain())
	if err := mw.Close(); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.base.String()+"/cgi-bin/firmwarecfg", &body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	if err := ctx.Err(); err != nil {
		return err
	}
	// A redirect must not replay the certificate and private key upload.
	client := *d.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	unconfirmed := func(err error) error {
		return fmt.Errorf("%w: %w", devmsg.Upload("fritzbox: import was not confirmed; check which certificate is served before retrying", err), certpush.ErrOutcomeUnknown)
	}
	resp, err := client.Do(req)
	if err != nil {
		// A management restart can drop the reply, but doesn't prove the
		// certificate was installed.
		return unconfirmed(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		status := &httpx.StatusError{Code: resp.StatusCode}
		if resp.StatusCode >= 500 {
			return unconfirmed(status)
		}
		return devmsg.Upload("fritzbox: import", status)
	}
	const replyLimit = 8 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, replyLimit+1))
	if err != nil {
		return unconfirmed(err)
	}
	if len(data) > replyLimit {
		return unconfirmed(fmt.Errorf("response exceeded size limit"))
	}
	return importResult(data)
}

// importResult reads the page firmwarecfg answers with. The box answers
// 200 either way; a refusal carries an ErrorMsg element. Anything else is
// taken as accepted, and certpush's check of the served certificate
// confirms it.
func importResult(data []byte) error {
	text := string(data)
	if i := strings.Index(text, "ErrorMsg"); i >= 0 {
		return fmt.Errorf("fritzbox: the box refused the certificate (its message is kept out of this error)")
	}
	return nil
}
