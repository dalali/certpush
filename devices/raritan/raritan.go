// Package raritan installs a server certificate on Xerus-based PDUs.
package raritan

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/envcfg"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/served"
)

type Config struct {
	BaseURL  string
	Username string
	Password string
	// CAFile replaces system trust. After moving to a publicly trusted
	// certificate, remove it or use a bundle that trusts the new chain.
	CAFile string
}

var EnvVars = []string{"CERTPUSH_RARITAN_URL", "CERTPUSH_RARITAN_USERNAME", "CERTPUSH_RARITAN_PASSWORD", "CERTPUSH_RARITAN_CA_FILE (optional; replaces system trust)"}

func ConfigFromEnv() (Config, error) {
	r := envcfg.New("raritan", "RARITAN")
	c := Config{BaseURL: r.Str("URL", true), Username: r.Str("USERNAME", true), Password: r.Str("PASSWORD", true), CAFile: r.Str("CA_FILE", false)}
	return c, r.Err()
}

type Device struct {
	base, addr, user, password string
	http                       *http.Client
	settle                     time.Duration
	mu                         sync.Mutex
}

var _ certpush.Uploader = (*Device)(nil)

func New(c Config) (*Device, error) {
	u, e := url.Parse(c.BaseURL)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("raritan: an HTTPS device origin without URL credentials is required")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	if n, e := strconv.Atoi(port); e != nil || n < 1 || n > 65535 {
		return nil, errors.New("raritan: invalid HTTPS port")
	}
	if c.Username == "" || strings.Contains(c.Username, ":") || c.Password == "" {
		return nil, errors.New("raritan: username and password are required")
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	if c.CAFile != "" {
		b, e := os.ReadFile(c.CAFile)
		if e != nil {
			return nil, errors.New("raritan: cannot read trusted CA file")
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(b) {
			return nil, errors.New("raritan: invalid trusted CA file")
		}
		tr.TLSClientConfig.RootCAs = roots
	}
	h := &http.Client{Transport: tr, Timeout: 45 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &Device{base: "https://" + u.Host, addr: net.JoinHostPort(u.Hostname(), port), user: c.Username, password: c.Password, http: h, settle: 15 * time.Second}, nil
}
func (d *Device) Name() string    { return "raritan" }
func (d *Device) Address() string { return d.addr }

// The vendor's Python binding describes Basic authentication and the staged
// certificate flow: https://help.servertech.com/json-rpc/4.3.14/md_python-json-rpc.html
func (d *Device) request(ctx context.Context, method, path, typ, step string, body io.Reader) ([]byte, error) {
	req, e := http.NewRequestWithContext(ctx, method, d.base+path, body)
	if e != nil {
		return nil, devmsg.Own(fmt.Sprintf("raritan: could not construct %s request", step))
	}
	req.SetBasicAuth(d.user, d.password)
	if typ != "" {
		req.Header.Set("Content-Type", typ)
	}
	resp, e := d.http.Do(req)
	if e != nil {
		// The cause stays in the error, so that a lost answer or a timeout
		// isn't taken for a refusal by the device.
		return nil, devmsg.Upload(fmt.Sprintf("raritan: %s HTTPS request failed", step), e)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, devmsg.Wrap("raritan: "+step, &httpx.StatusError{Code: resp.StatusCode})
	}
	const max = 1 << 20
	b, e := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if e != nil {
		return nil, devmsg.Upload(fmt.Sprintf("raritan: could not read %s response", step), e)
	}
	if len(b) > max {
		return nil, devmsg.Own(fmt.Sprintf("raritan: could not read %s response", step))
	}
	return b, nil
}

// The CGI endpoint names, query tag and multipart parameter names are
// interoperability identifiers. The vendor's public binding guide documents
// the upload, pending-certificate verification, activation, and numeric
// outcomes. It does not document the HTTP response envelope, so the
// checker accepts only a clear numeric status or leaves the outcome open.
// https://help.servertech.com/json-rpc/4.3.14/md_python-json-rpc.html#certificate-upload-and-installation
const uploadPath = "/cgi-bin/server_ssl_cert_upload.cgi"
const pendingPath = "/cgi-bin/server_ssl_cert_download.cgi?tag=new_cert"

func (d *Device) stage(ctx context.Context, chain, key []byte) error {
	var data bytes.Buffer
	mp := multipart.NewWriter(&data)
	for _, file := range []struct {
		field, name string
		data        []byte
	}{
		{"cert_file", "certificate.crt", chain}, {"key_file", "private.key", key},
	} {
		w, e := mp.CreateFormFile(file.field, file.name)
		if e != nil {
			return devmsg.Own("raritan: could not encode upload")
		}
		if _, e = w.Write(file.data); e != nil {
			return devmsg.Own("raritan: could not encode upload")
		}
	}
	if e := mp.Close(); e != nil {
		return devmsg.Own("raritan: could not finish upload payload")
	}
	b, e := d.request(ctx, http.MethodPost, uploadPath, mp.FormDataContentType(), "certificate upload", &data)
	if e != nil {
		return e
	}
	switch strings.TrimSpace(string(b)) {
	case "0":
		return nil
	case "1":
		return devmsg.Own("raritan: the device did not accept the uploaded pair")
	case "2":
		return devmsg.Own("raritan: a pending certificate or CSR already exists; left untouched")
	case "3":
		return devmsg.Own("raritan: device rejected the private key")
	case "4":
		return devmsg.Own("raritan: device rejected the certificate")
	case "5":
		return devmsg.Own("raritan: device rejected the certificate and key as a pair")
	default:
		return errUploadUnconfirmed
	}
}

// installPendingKeyPair and its return value are documented in the IDL:
// https://help.servertech.com/json-rpc/4.3.13/interfacecert_1_1ServerSSLCert.html
func (d *Device) activate(ctx context.Context) error {
	req := strings.NewReader(`{"id":1,"method":"installPendingKeyPair","params":{}}`)
	b, e := d.request(ctx, http.MethodPost, "/server_ssl_cert", "application/json; charset=UTF-8", "certificate activation", req)
	if e != nil {
		var status *httpx.StatusError
		if errors.As(e, &status) && status.Code < 500 {
			return e
		}
		return fmt.Errorf("%w: %w", errActivationUnconfirmed, e)
	}
	var rsp struct {
		ID    int `json:"id"`
		Error *struct {
			Code int `json:"code"`
		} `json:"error"`
		Result struct {
			Ret *int `json:"_ret_"`
		} `json:"result"`
	}
	if json.Unmarshal(b, &rsp) != nil || rsp.ID != 1 {
		return fmt.Errorf("%w: invalid activation response", errActivationUnconfirmed)
	}
	if rsp.Error != nil {
		return fmt.Errorf("raritan: activation RPC error %d", rsp.Error.Code)
	}
	if rsp.Result.Ret == nil {
		return fmt.Errorf("%w: missing activation result", errActivationUnconfirmed)
	}
	if n := *rsp.Result.Ret; n != 0 {
		return fmt.Errorf("raritan: device rejected activation (code %d)", n)
	}
	return nil
}

var (
	errUploadUnconfirmed     = errors.New("raritan: the upload outcome is unconfirmed; check the served certificate and pending slot before retrying")
	errActivationUnconfirmed = fmt.Errorf("raritan: activation outcome unknown; check the pending slot before retrying: %w", certpush.ErrOutcomeUnknown)
)

// Install never clears or replaces another pending certificate. The API has
// one pending slot and does not provide an atomic compare-and-activate API;
// do not run other certificate managers on this device concurrently.
func (d *Device) Install(ctx context.Context, c certpush.Certificate) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	chain := c.FullChain()
	pair, e := tls.X509KeyPair(chain, c.KeyPEM)
	if e != nil {
		return errors.New("raritan: a PEM certificate and matching private key are required")
	}
	if e = d.stage(ctx, chain, c.KeyPEM); e != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(e, errUploadUnconfirmed) {
			// An unknown upload response does not authorize activating or
			// clearing the pending slot. Inspect only the served leaf.
			return d.checkServed(ctx, c.CertPEM, e)
		}
		return devmsg.Upload("raritan: certificate upload", e)
	}
	b, e := d.request(ctx, http.MethodGet, pendingPath, "", "pending certificate readback", nil)
	if e != nil {
		return e
	}
	leaf, e := certpush.LeafFromPEM(b)
	if e != nil || !bytes.Equal(leaf.Raw, pair.Certificate[0]) {
		return errors.New("raritan: staged certificate did not match requested leaf; left pending and did not activate")
	}
	if e = d.activate(ctx); e != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		failed := fmt.Errorf("%w; inspect the pending entry in the device's TLS certificate settings before activating or clearing it", e)
		if errors.Is(e, errActivationUnconfirmed) {
			return d.checkServed(ctx, c.CertPEM, failed)
		}
		return failed
	}
	return nil
}

func (d *Device) checkServed(ctx context.Context, leaf []byte, outcome error) error {
	base := &url.URL{Scheme: "https", Host: d.addr}
	err := served.Within(ctx, d.settle, base, leaf, outcome)
	if err != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}
