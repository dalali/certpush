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
)

type Config struct {
	BaseURL  string
	Username string
	Password string
	CAFile   string
}

var EnvVars = []string{"CERTPUSH_RARITAN_URL", "CERTPUSH_RARITAN_USERNAME", "CERTPUSH_RARITAN_PASSWORD", "CERTPUSH_RARITAN_CA_FILE (optional)"}

func ConfigFromEnv() (Config, error) {
	r := envcfg.New("raritan", "RARITAN")
	c := Config{BaseURL: r.Str("URL", true), Username: r.Str("USERNAME", true), Password: r.Str("PASSWORD", true), CAFile: r.Str("CA_FILE", false)}
	return c, r.Err()
}

type Device struct {
	base, addr, user, password string
	http                       *http.Client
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
	return &Device{base: "https://" + u.Host, addr: net.JoinHostPort(u.Hostname(), port), user: c.Username, password: c.Password, http: h}, nil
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
		return nil, devmsg.Own(fmt.Sprintf("raritan: %s HTTPS request failed", step))
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, devmsg.Own(fmt.Sprintf("raritan: %s returned HTTP %d", step, resp.StatusCode))
	}
	const max = 1 << 20
	b, e := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if e != nil || len(b) > max {
		return nil, devmsg.Own(fmt.Sprintf("raritan: could not read %s response", step))
	}
	return b, nil
}

// The two CGI paths below are the only details taken from Raritan's JSON-RPC
// SDK: its Python binding's cert module uses them for the staged upload and
// download. Raritan publishes that binding as open source under BSD-3-Clause
// (PyPI package "raritan", by the Raritan OSS Team, release 4.4.1.53217 of
// Oct 2026; https://pypi.org/project/raritan/). No code from it is copied
// here; the upload form below is written in our own words.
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
	s, ok := strings.CutPrefix(strings.TrimSpace(string(b)), "return_code=")
	code, e := strconv.Atoi(s)
	if !ok || e != nil {
		return devmsg.Own("raritan: certificate upload: invalid status")
	}
	switch code {
	case 0:
		return nil
	case 2:
		return devmsg.Own("raritan: a pending certificate or CSR already exists; left untouched")
	case 3:
		return devmsg.Own("raritan: device rejected the private key")
	case 4:
		return devmsg.Own("raritan: device rejected the certificate")
	case 5:
		return devmsg.Own("raritan: device rejected the certificate and key as a pair")
	default:
		return devmsg.Own(fmt.Sprintf("raritan: certificate upload failed (code %d)", code))
	}
}

// installPendingKeyPair and its return value are documented in the IDL:
// https://help.servertech.com/json-rpc/4.3.13/interfacecert_1_1ServerSSLCert.html
func (d *Device) activate(ctx context.Context) error {
	req := strings.NewReader(`{"id":1,"method":"installPendingKeyPair","params":{}}`)
	b, e := d.request(ctx, http.MethodPost, "/server_ssl_cert", "application/json; charset=UTF-8", "certificate activation", req)
	if e != nil {
		return fmt.Errorf("%w; activation outcome unknown, check the served certificate and pending slot before retrying", e)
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
		return errors.New("raritan: invalid activation response; verify device state before retrying")
	}
	if rsp.Error != nil {
		return fmt.Errorf("raritan: activation RPC error %d", rsp.Error.Code)
	}
	if rsp.Result.Ret == nil {
		return errors.New("raritan: missing activation result; verify device state before retrying")
	}
	if n := *rsp.Result.Ret; n != 0 {
		return fmt.Errorf("raritan: device rejected activation (code %d)", n)
	}
	return nil
}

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
	return d.activate(ctx)
}
