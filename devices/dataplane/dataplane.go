// Package dataplane installs a PEM bundle in HAProxy Data Plane API v3
// certificate storage. The HAProxy TLS listener must already be configured
// to use the selected file or its storage directory.
package dataplane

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
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/envcfg"
)

const (
	versionPath = "/v3/services/haproxy/configuration/version"
	storagePath = "/v3/services/haproxy/storage/ssl_certificates"
	maxBundle   = 1 << 20
)

var filename = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,122}\.pem$`)

type Config struct {
	BaseURL, Username, Password, CAFile string
	// CertName is the explicitly selected .pem file in API certificate storage.
	// VerifyAddr is the separate HAProxy TLS listener, not the API endpoint.
	CertName, VerifyAddr string
}

var EnvVars = []string{
	"CERTPUSH_DATAPLANE_URL", "CERTPUSH_DATAPLANE_USERNAME", "CERTPUSH_DATAPLANE_PASSWORD",
	"CERTPUSH_DATAPLANE_CA_FILE (optional)", "CERTPUSH_DATAPLANE_CERT_NAME", "CERTPUSH_DATAPLANE_VERIFY_ADDR",
}

func ConfigFromEnv() (Config, error) {
	r := envcfg.New("dataplane", "DATAPLANE")
	return Config{BaseURL: r.Str("URL", true), Username: r.Str("USERNAME", true), Password: r.Str("PASSWORD", true),
		CAFile: r.Str("CA_FILE", false), CertName: r.Str("CERT_NAME", true), VerifyAddr: r.Str("VERIFY_ADDR", true)}, r.Err()
}

type Device struct {
	origin, username, password, certName, addr string
	client                                     *http.Client
}

var _ certpush.Uploader = (*Device)(nil)

func validPort(s string) bool {
	n, err := strconv.ParseUint(s, 10, 16)
	return err == nil && n != 0
}

func New(c Config) (*Device, error) {
	u, err := url.Parse(c.BaseURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" ||
		(u.Path != "" && u.Path != "/") || u.RawPath != "" || u.ForceQuery || u.RawQuery != "" || strings.Contains(c.BaseURL, "#") {
		return nil, errors.New("dataplane: a bare HTTPS API origin is required")
	}
	port := u.Port()
	if port == "" {
		port = "6443"
	}
	if !validPort(port) {
		return nil, errors.New("dataplane: invalid HTTPS API port")
	}
	if !filename.MatchString(c.CertName) {
		return nil, errors.New("dataplane: certificate name must be a simple .pem filename")
	}
	host, verifyPort, err := net.SplitHostPort(c.VerifyAddr)
	if err != nil || host == "" || strings.ContainsAny(host, " /?#\t\r\n") || !validPort(verifyPort) {
		return nil, errors.New("dataplane: TLS listener must be a host:port")
	}
	if strings.TrimSpace(c.Username) == "" || strings.Contains(c.Username, ":") || c.Password == "" {
		return nil, errors.New("dataplane: valid Basic authentication credentials are required")
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if c.CAFile != "" {
		ca, err := os.ReadFile(c.CAFile)
		if err != nil {
			return nil, errors.New("dataplane: could not read CA file")
		}
		pool, err := x509.SystemCertPool()
		if err != nil || !pool.AppendCertsFromPEM(ca) {
			return nil, errors.New("dataplane: could not load CA file into the trust store")
		}
		tc.RootCAs = pool
	}
	// The documented HTTPS listener defaults to 6443 in the vendor example:
	// https://www.haproxy.com/documentation/haproxy-data-plane-api/installation/install-on-haproxy/
	return &Device{origin: "https://" + net.JoinHostPort(u.Hostname(), port), username: c.Username,
		password: c.Password, certName: c.CertName, addr: c.VerifyAddr,
		client: &http.Client{Transport: &http.Transport{TLSClientConfig: tc}, Timeout: 45 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (*Device) Name() string      { return "dataplane" }
func (d *Device) Address() string { return d.addr }

func (d *Device) call(ctx context.Context, method, path, contentType string, body io.Reader) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, d.origin+path, body)
	if err != nil {
		return nil, errors.New("dataplane: could not build API request")
	}
	req.SetBasicAuth(d.username, d.password)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("dataplane: %s response unavailable; check HTTPS connectivity and trust", method)
	}
	return resp, nil
}

// Install uses the API v3 certificate-storage endpoints documented at
// https://www.haproxy.com/documentation/haproxy-data-plane-api/tutorials/certificates/.
// Ask for a synchronous reload; verify the served certificate separately.
// An unsuccessful reply does not prove that the storage write rolled back.
func (d *Device) Install(ctx context.Context, cert certpush.Certificate) error {
	chain := cert.FullChain()
	if len(chain) > maxBundle || len(cert.KeyPEM) > maxBundle-len(chain) {
		return errors.New("dataplane: PEM bundle is too large")
	}
	if _, err := tls.X509KeyPair(chain, cert.KeyPEM); err != nil {
		return errors.New("dataplane: a matching PEM certificate and private key are required")
	}
	full := append(bytes.Clone(chain), '\n')
	full = append(full, cert.KeyPEM...)
	item := storagePath + "/" + d.certName
	resp, err := d.call(ctx, http.MethodGet, item, "", nil)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNotFound {
		return fmt.Errorf("dataplane: certificate lookup returned HTTP %d", resp.StatusCode)
	}
	create := resp.StatusCode == http.StatusNotFound
	resp, err = d.call(ctx, http.MethodGet, versionPath, "", nil)
	if err != nil {
		return err
	}
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 129))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("dataplane: configuration version returned HTTP %d", resp.StatusCode)
	}
	var version *uint64
	if readErr != nil || len(raw) > 128 || json.Unmarshal(raw, &version) != nil || version == nil {
		return errors.New("dataplane: invalid configuration version response")
	}
	q := "?force_reload=true&version=" + strconv.FormatUint(*version, 10)
	method, path, media, want := http.MethodPut, item, "text/plain", http.StatusOK
	var body io.Reader = bytes.NewReader(full)
	if create {
		method, path, want = http.MethodPost, storagePath, http.StatusCreated
		var form bytes.Buffer
		mp := multipart.NewWriter(&form)
		part, err := mp.CreateFormFile("file_upload", d.certName)
		if err == nil {
			_, err = part.Write(full)
		}
		if err != nil || mp.Close() != nil {
			return errors.New("dataplane: could not encode certificate upload")
		}
		media, body = mp.FormDataContentType(), &form
	}
	const checkState = "the stored certificate may have changed; check storage and the live listener before retrying or restarting HAProxy"
	resp, err = d.call(ctx, method, path+q, media, body)
	if err != nil {
		return devmsg.Upload("dataplane: write and reload outcome unknown; "+checkState, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != want {
		return fmt.Errorf("dataplane: certificate write and reload not confirmed (HTTP %d); %s", resp.StatusCode, checkState)
	}
	return nil
}
