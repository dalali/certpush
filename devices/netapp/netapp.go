// Package netapp installs a server certificate on NetApp ONTAP 9.8 and later
// through the ONTAP REST API and makes the cluster management web services
// (System Manager and the REST API on the cluster and node management LIFs),
// or one data SVM's web services, use it.
//
// Every run installs the certificate under a new name, <prefix>-<timestamp>,
// switches the web services to it, checks that ONTAP reports the new
// certificate as the one in use, and only then (with Cleanup) deletes older
// server certificates with the same prefix in the same scope. A certificate
// that is already installed (same DER bytes) is reused instead of installed
// twice, so a rerun with the same certificate is safe.
//
// Supported versions: ONTAP 9.8 and later. ONTAP 9.10 and later switch the
// certificate with PATCH /api/cluster/web (or /api/svm/svms/{uuid}/web);
// 9.8 and 9.9 use the older certificate field on PATCH /api/cluster (or
// /api/svm/svms/{uuid}). ONTAP 9.6 and 9.7 are refused because their REST
// API can't look certificates up by name.
//
// ONTAP restarts its web services after the switch, so the HTTPS connection
// can drop for a few seconds; the provider waits for the job and re-reads the
// setting until it shows the new certificate.
//
// The user needs a role that may install certificates and also change the web
// services (the command "security ssl modify"). One that may only do the
// first, like a data SVM's own vsadmin, is refused at the switch (HTTP 403);
// the certificate installed for it is then removed again. After any other
// failure it stays, because ONTAP may have made the switch or still make it.
//
// NetApp's guide has the chain run from the certificate of the CA that issued
// the server certificate up to the root, and ONTAP is reported to refuse one
// that stops at an intermediate:
// https://docs.netapp.com/us-en/ontap/authentication/install-server-certificate-cluster-svm-ssl-server-task.html
// https://github.com/endavis/infrafoundry/issues/1720
// ACME CAs leave the root out, so certpush adds it: from RootFile, or from
// the roots that this machine trusts.
//
// Documentation used:
//   - Install: POST /api/security/certificates
//     https://docs.netapp.com/us-en/ontap-restapi/ontap/post-security-certificates.html
//   - Overview, list and delete:
//     https://docs.netapp.com/us-en/ontap-restapi-9181/security_certificates_endpoint_overview.html
//   - Cluster web services (9.10+): PATCH /api/cluster/web
//     https://docs.netapp.com/us-en/ontap-restapi-9181/patch-cluster-web.html
//     https://docs.netapp.com/us-en/ontap-restapi/pdfs/sidebar/View_and_update_cluster_web_configurations.pdf
//   - Cluster certificate field (9.8/9.9, deprecated later): PATCH /api/cluster
//     https://docs.netapp.com/us-en/ontap-restapi-991/patch-cluster.html
//     https://docs.netapp.com/us-en/ontap-restapi/patch-cluster.html
//   - SVM web services (9.10+): PATCH /api/svm/svms/{svm.uuid}/web
//     https://docs.netapp.com/us-en/ontap-restapi/patch-svm-svms-web.html
//   - CLI to REST mapping of "security ssl modify":
//     https://docs.netapp.com/us-en/ontap-restmap/security-ssl.html
//   - Jobs: https://docs.netapp.com/us-en/ontap-restapi/pdfs/sidebar/View_and_manage_cluster_jobs.pdf
//
// Cross-checked against the netapp.ontap Ansible collection
// (github.com/ansible-collections/netapp.ontap, plugins/modules/
// na_ontap_security_certificates.py, na_ontap_cluster.py, na_ontap_svm.py).
package netapp

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/envcfg"
	"github.com/dalali/certpush/internal/httpx"
)

// Config holds the settings for one ONTAP cluster.
type Config struct {
	// BaseURL is the cluster management address, for example
	// https://cluster1.example.com.
	BaseURL  string
	Username string
	Password string
	// SVM names a data SVM whose web services get the certificate. Empty
	// means the cluster (admin SVM) management web services.
	SVM string
	// VerifyAddr is the host or host:port where the new certificate is
	// served, when that isn't BaseURL's: a data SVM's own management or data
	// LIF. Required with SVM.
	VerifyAddr string
	// NamePrefix names installed certificates. Default "certpush".
	NamePrefix string
	// Cleanup deletes older certificates with the same prefix in the same
	// scope once the new one is in use. Default true.
	Cleanup bool
	// JobTimeout bounds the wait for the web services switch and for each
	// job ONTAP starts (a cleanup delete included). Default 3m.
	JobTimeout time.Duration
	// RootFile is a PEM file with the CA's root certificate. Only needed for
	// a CA that this machine doesn't trust, such as a private one. It is
	// read at each install.
	RootFile   string
	Insecure   bool
	HTTPClient *http.Client
	now        func() time.Time
	pollEvery  time.Duration
	roots      *x509.CertPool // the machine's own when nil
}

// EnvVars lists the settings for 'certpush devices'.
var EnvVars = []string{"CERTPUSH_NETAPP_URL", "CERTPUSH_NETAPP_USERNAME", "CERTPUSH_NETAPP_PASSWORD",
	"CERTPUSH_NETAPP_SVM (optional, default: cluster management)", "CERTPUSH_NETAPP_VERIFY_ADDR (required with SVM: that SVM's own address, host or host:port)", "CERTPUSH_NETAPP_NAME_PREFIX (optional, default certpush)",
	"CERTPUSH_NETAPP_CLEANUP (optional, default true)", "CERTPUSH_NETAPP_JOB_TIMEOUT (optional, default 3m)",
	"CERTPUSH_NETAPP_ROOT_FILE (optional: PEM file with the CA's root certificate, for a CA that this machine doesn't trust)",
	"CERTPUSH_NETAPP_INSECURE (optional)"}

// ConfigFromEnv reads the CERTPUSH_NETAPP_* variables.
func ConfigFromEnv() (Config, error) {
	r := envcfg.New("netapp", "NETAPP")
	c := Config{
		BaseURL:    r.Str("URL", true),
		Username:   r.Str("USERNAME", true),
		Password:   r.Str("PASSWORD", true),
		SVM:        r.Str("SVM", false),
		VerifyAddr: r.Str("VERIFY_ADDR", false),
		NamePrefix: r.Default("NAME_PREFIX", "certpush"),
		Cleanup:    r.Bool("CLEANUP", true),
		JobTimeout: r.Duration("JOB_TIMEOUT", 3*time.Minute),
		RootFile:   r.Str("ROOT_FILE", false),
		Insecure:   r.Bool("INSECURE", false),
	}
	return c, r.Err()
}

// Device is an ONTAP cluster.
type Device struct {
	cfg    Config
	base   *url.URL
	client *http.Client
}

var _ certpush.Uploader = (*Device)(nil)

// New returns an ONTAP device.
func New(cfg Config) (*Device, error) {
	u, err := httpx.ParseBase("netapp", cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	if cfg.Username == "" || cfg.Password == "" {
		return nil, errors.New("netapp: username and password are required")
	}
	if cfg.NamePrefix == "" {
		cfg.NamePrefix = "certpush"
	}
	// A data SVM serves its certificate on its own address. Without it,
	// certpush would look at the cluster's after changing the SVM's, and
	// report a good install as failed: refuse before anything is changed.
	if cfg.SVM != "" && cfg.VerifyAddr == "" {
		return nil, errors.New("netapp: with an SVM, set CERTPUSH_NETAPP_VERIFY_ADDR to the address where that SVM serves its web services (host or host:port)")
	}
	if cfg.VerifyAddr != "" {
		if cfg.VerifyAddr, err = hostPort(cfg.VerifyAddr); err != nil {
			return nil, err
		}
	}
	if cfg.JobTimeout <= 0 {
		cfg.JobTimeout = 3 * time.Minute
	}
	if cfg.pollEvery <= 0 {
		cfg.pollEvery = 3 * time.Second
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

// hostPort checks a host or host:port and fills in port 443.
func hostPort(s string) (string, error) {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		host, port = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]"), "443"
	}
	n, perr := strconv.ParseUint(port, 10, 16)
	if host == "" || strings.ContainsAny(host, "/[]@ ") || (strings.Contains(host, ":") && net.ParseIP(host) == nil) || perr != nil || n == 0 {
		return "", fmt.Errorf("netapp: verify address %q is not a host or host:port", s)
	}
	return net.JoinHostPort(host, port), nil
}

// Name implements certpush.Device.
func (d *Device) Name() string { return "netapp" }

// Address implements certpush.Device.
func (d *Device) Address() string {
	if d.cfg.VerifyAddr != "" {
		return d.cfg.VerifyAddr
	}
	return httpx.HostPort(d.base, "443")
}

// ontapError is ONTAP's error body: {"error":{"message":..,"code":"..","target":".."}}.
type ontapError struct {
	Error struct {
		Message string `json:"message"`
		Code    string `json:"code"`
		Target  string `json:"target"`
	} `json:"error"`
}

// notAuthorized is ONTAP's own answer that this user may not run the command:
// HTTP 403 with ONTAP error 6, "not authorized for that command"
// (https://kb.netapp.com/on-prem/ontap/DM/System_Manager/SM-KBs/REST_API_POST_api_storage_quota_fails_not_authorized_for_that_command).
// The command didn't run, unlike after other errors, which can come from a
// proxy or from a request that got further.
type notAuthorized struct{ err error }

func (e *notAuthorized) Error() string { return e.err.Error() }
func (e *notAuthorized) Unwrap() error { return e.err }

func describe(err error) error {
	var se *httpx.StatusError
	if errors.As(err, &se) {
		var oe ontapError
		if json.Unmarshal([]byte(se.Body), &oe) == nil && oe.Error.Message != "" {
			own := ", ONTAP refused the request"
			// ONTAP's error codes are numbers; anything else stays with the
			// device's words, which upload errors leave out.
			if n, err := strconv.Atoi(oe.Error.Code); err == nil && n >= 0 {
				own = fmt.Sprintf(", ONTAP error %d", n)
			}
			// Keep the HTTP status in the error's tree, without the body:
			// callers tell a refusal or a deleted job by it.
			var cause error = &httpx.StatusError{Code: se.Code}
			if se.Code == http.StatusForbidden && oe.Error.Code == "6" {
				cause = &notAuthorized{cause}
			}
			return devmsg.WithSaid(cause, own, oe.Error.Message)
		}
	}
	return err
}

func (d *Device) api(ctx context.Context, method, path string, query url.Values, body, out any) error {
	u := d.base.String() + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	h := map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(d.cfg.Username+":"+d.cfg.Password))}
	return describe(httpx.JSON(ctx, d.client, method, u, h, body, out))
}

type jobLink struct {
	UUID  string `json:"uuid"`
	Links struct {
		Self struct {
			Href string `json:"href"`
		} `json:"self"`
	} `json:"_links"`
}

type asyncAnswer struct {
	Job *jobLink `json:"job"`
}

type ref struct {
	Name string `json:"name,omitempty"`
	UUID string `json:"uuid,omitempty"`
}

type certRecord struct {
	UUID              string `json:"uuid"`
	Name              string `json:"name"`
	Type              string `json:"type"`
	Scope             string `json:"scope"`
	PublicCertificate string `json:"public_certificate"`
}

type certList struct {
	Records    []certRecord `json:"records"`
	NumRecords int          `json:"num_records"`
}

// version reads the ONTAP version from GET /api/cluster?fields=version.
func (d *Device) version(ctx context.Context) (major, minor int, err error) {
	var out struct {
		Version struct {
			Full       string `json:"full"`
			Generation int    `json:"generation"`
			Major      int    `json:"major"`
			Minor      int    `json:"minor"`
		} `json:"version"`
	}
	if err := d.api(ctx, http.MethodGet, "/api/cluster", url.Values{"fields": {"version"}}, nil, &out); err != nil {
		return 0, 0, fmt.Errorf("read cluster version: %w", err)
	}
	if out.Version.Generation != 9 {
		return 0, 0, fmt.Errorf("unsupported ONTAP version %q", out.Version.Full)
	}
	return out.Version.Major, out.Version.Minor, nil
}

func (d *Device) svmUUID(ctx context.Context) (string, error) {
	var out struct {
		Records []ref `json:"records"`
	}
	q := url.Values{"name": {d.cfg.SVM}, "fields": {"uuid,name"}}
	if err := d.api(ctx, http.MethodGet, "/api/svm/svms", q, nil, &out); err != nil {
		return "", fmt.Errorf("look up SVM %q: %w", d.cfg.SVM, err)
	}
	if len(out.Records) != 1 || out.Records[0].UUID == "" {
		return "", fmt.Errorf("SVM %q not found", d.cfg.SVM)
	}
	return out.Records[0].UUID, nil
}

// scopeQuery limits certificate queries to the scope certpush manages.
func (d *Device) scopeQuery(q url.Values) url.Values {
	q.Set("type", "server")
	if d.cfg.SVM == "" {
		q.Set("scope", "cluster")
	} else {
		q.Set("svm.name", d.cfg.SVM)
	}
	return q
}

func (d *Device) listCerts(ctx context.Context, q url.Values) ([]certRecord, error) {
	var out certList
	if err := d.api(ctx, http.MethodGet, "/api/security/certificates", d.scopeQuery(q), nil, &out); err != nil {
		return nil, err
	}
	return out.Records, nil
}

func derOf(pemData []byte) []byte {
	b, _ := pem.Decode(pemData)
	if b == nil {
		return nil
	}
	return b.Bytes
}

func splitCerts(data []byte) []string {
	var out []string
	rest := data
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return out
		}
		if b.Type == "CERTIFICATE" {
			out = append(out, string(pem.EncodeToMemory(b)))
		}
	}
}

func commonName(leafPEM []byte) (string, error) {
	der := derOf(leafPEM)
	if der == nil {
		return "", errors.New("the certificate is not PEM")
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return "", err
	}
	if c.Subject.CommonName != "" {
		return c.Subject.CommonName, nil
	}
	if len(c.DNSNames) > 0 {
		return c.DNSNames[0], nil
	}
	return "", errors.New("the certificate has neither a common name nor a DNS name")
}

// pkcs8PEM returns the private key as an unencrypted PKCS #8 PEM block
// ("-----BEGIN PRIVATE KEY-----"), the form the POST
// /api/security/certificates example shows. PKCS #1 RSA and SEC 1 EC keys,
// which lego writes, are converted; encrypted keys are refused.
func pkcs8PEM(keyPEM []byte) (string, error) {
	b, _ := pem.Decode(keyPEM)
	if b == nil {
		return "", errors.New("the private key is not PEM")
	}
	var key any
	var err error
	switch b.Type {
	case "PRIVATE KEY":
		if _, err := x509.ParsePKCS8PrivateKey(b.Bytes); err != nil {
			return "", fmt.Errorf("parse private key: %w", err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: b.Bytes})), nil
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(b.Bytes)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(b.Bytes)
	default:
		return "", fmt.Errorf("unsupported private key PEM type %q (encrypted keys are not supported)", b.Type)
	}
	if err != nil {
		return "", fmt.Errorf("parse private key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), nil
}

// withRoot adds the CA's root to a chain of intermediates that stops short of
// it, and says whether the chain is whole now. Without intermediates there is
// nothing to complete.
func (d *Device) withRoot(chain []string) (_ []string, whole bool, err error) {
	var file []*x509.Certificate
	if d.cfg.RootFile != "" {
		data, err := os.ReadFile(d.cfg.RootFile)
		if err != nil {
			return nil, false, fmt.Errorf("read the root file: %w", err)
		}
		for _, p := range splitCerts(data) {
			if c, err := x509.ParseCertificate(derOf([]byte(p))); err == nil {
				file = append(file, c)
			}
		}
		if len(file) == 0 {
			return nil, false, errors.New("the root file has no readable PEM certificate")
		}
	}
	if len(chain) == 0 {
		return chain, true, nil
	}
	last, err := x509.ParseCertificate(derOf([]byte(chain[len(chain)-1])))
	if err != nil {
		return nil, false, fmt.Errorf("parse the chain's last certificate: %w", err)
	}
	add := func(cs ...*x509.Certificate) []string {
		out := slices.Clone(chain)
		for _, c := range cs {
			out = append(out, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})))
		}
		return out
	}
	if selfSigned(last) {
		return chain, true, nil
	}
	for _, c := range file {
		// The name too: two roots can share one key.
		if selfSigned(c) && bytes.Equal(c.RawSubject, last.RawIssuer) && last.CheckSignatureFrom(c) == nil {
			return add(c), true, nil
		}
	}
	paths, err := last.Verify(x509.VerifyOptions{Roots: d.cfg.roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	if err != nil {
		return chain, false, nil // ONTAP decides, and its refusal says what to do.
	}
	for _, p := range paths {
		if selfSigned(p[len(p)-1]) {
			return add(p[1:]...), true, nil
		}
	}
	return chain, false, nil
}

func selfSigned(c *x509.Certificate) bool {
	return bytes.Equal(c.RawSubject, c.RawIssuer) && c.CheckSignatureFrom(c) == nil
}

// Install installs the certificate, switches the web services to it and
// removes older certpush certificates.
func (d *Device) Install(ctx context.Context, cert certpush.Certificate) error {
	if len(cert.KeyPEM) == 0 {
		return errors.New("netapp: a private key is required")
	}
	certs := splitCerts(cert.FullChain())
	if len(certs) == 0 {
		return errors.New("netapp: no PEM certificate found")
	}
	leaf, chain := certs[0], certs[1:]
	chain, whole, err := d.withRoot(chain)
	if err != nil {
		return fmt.Errorf("netapp: %w", err)
	}
	keyPEM, err := pkcs8PEM(cert.KeyPEM)
	if err != nil {
		return fmt.Errorf("netapp: %w", err)
	}
	cn, err := commonName([]byte(leaf))
	if err != nil {
		return fmt.Errorf("netapp: %w", err)
	}
	major, _, err := d.version(ctx)
	if err != nil {
		return fmt.Errorf("netapp: %w", err)
	}
	if major < 8 {
		return fmt.Errorf("netapp: ONTAP 9.%d is not supported; 9.8 or later is required", major)
	}
	var svmUUID string
	if d.cfg.SVM != "" {
		if svmUUID, err = d.svmUUID(ctx); err != nil {
			return fmt.Errorf("netapp: %w", err)
		}
	}

	// Reuse a certificate that is already installed (rerun with the same
	// certificate), since ONTAP refuses to install a duplicate.
	existing, err := d.listCerts(ctx, url.Values{"fields": {"uuid,name,public_certificate"}})
	if err != nil {
		return fmt.Errorf("netapp: list certificates: %w", err)
	}
	leafDER := derOf([]byte(leaf))
	var certUUID, certName string
	ours := false // installed by this run
	for _, r := range existing {
		if der := derOf([]byte(r.PublicCertificate)); der != nil && string(der) == string(leafDER) {
			certUUID, certName = r.UUID, r.Name
			break
		}
	}
	if certUUID == "" {
		certName = d.cfg.NamePrefix + "-" + httpx.Stamp(d.cfg.now())
		if certUUID, err = d.install(ctx, certName, cn, leaf, chain, keyPEM); err != nil {
			var se *httpx.StatusError
			if !whole && errors.As(err, &se) && se.Code == http.StatusBadRequest {
				return fmt.Errorf("netapp: install %s: %w: the chain that was sent stops before the CA's root certificate, which this machine doesn't have; if ONTAP refused it for that, set CERTPUSH_NETAPP_ROOT_FILE to a PEM file with the root", certName, err)
			}
			return fmt.Errorf("netapp: install %s: %w", certName, err)
		}
		ours = true
	}

	if refused, err := d.switchTo(ctx, major, svmUUID, certUUID); err != nil {
		if refused && ours && d.cfg.Cleanup && d.takeBack(ctx, major, svmUUID, certUUID, certName) {
			return fmt.Errorf("netapp: could not switch the web services to %s, which is removed again: %w", certName, err)
		}
		return fmt.Errorf("netapp: installed %s but could not switch the web services to it: %w", certName, err)
	}
	if d.cfg.Cleanup {
		d.cleanup(ctx, certUUID, certName)
	}
	return nil
}

func (d *Device) install(ctx context.Context, name, cn, leaf string, chain []string, key string) (string, error) {
	body := map[string]any{
		"type":               "server",
		"name":               name,
		"common_name":        cn,
		"public_certificate": leaf,
		"private_key":        key,
	}
	if len(chain) > 0 {
		body["intermediate_certificates"] = chain
	}
	if d.cfg.SVM != "" {
		body["svm"] = ref{Name: d.cfg.SVM}
	}
	var out certList
	if err := d.api(ctx, http.MethodPost, "/api/security/certificates", url.Values{"return_records": {"true"}}, body, &out); err != nil {
		return "", devmsg.Upload("install certificate", err)
	}
	if len(out.Records) > 0 && out.Records[0].UUID != "" {
		return out.Records[0].UUID, nil
	}
	recs, err := d.listCerts(ctx, url.Values{"name": {name}, "fields": {"uuid,name"}})
	if err != nil {
		return "", fmt.Errorf("installed but could not read its UUID: %w", err)
	}
	if len(recs) != 1 || recs[0].UUID == "" {
		return "", errors.New("installed but ONTAP does not list it")
	}
	return recs[0].UUID, nil
}

// webPaths returns where the certificate is set and read for this version
// and scope.
func (d *Device) webPaths(major int, svmUUID string) (patch, get string) {
	switch {
	case d.cfg.SVM == "" && major >= 10:
		return "/api/cluster/web", "/api/cluster/web"
	case d.cfg.SVM == "":
		return "/api/cluster", "/api/cluster"
	case major >= 10:
		p := "/api/svm/svms/" + url.PathEscape(svmUUID) + "/web"
		return p, p
	default:
		p := "/api/svm/svms/" + url.PathEscape(svmUUID)
		return p, p
	}
}

func (d *Device) currentCert(ctx context.Context, path string) (string, error) {
	var out struct {
		Certificate ref `json:"certificate"`
	}
	if err := d.api(ctx, http.MethodGet, path, url.Values{"fields": {"certificate"}}, nil, &out); err != nil {
		return "", err
	}
	return out.Certificate.UUID, nil
}

// takeBack removes the certificate that this run installed after ONTAP said
// that this user may not switch to it, and reports whether it is gone.
// Without that, each try of such a user would leave one more. It removes
// nothing unless ONTAP shows that another certificate is in use, because
// ONTAP doesn't necessarily protect the one in use (see cleanup). An accepted
// delete, or a job that can't be read, isn't proof: only a list without the
// certificate is.
func (d *Device) takeBack(ctx context.Context, major int, svmUUID, certUUID, certName string) bool {
	ctx, cancel := context.WithTimeout(ctx, d.cfg.JobTimeout)
	defer cancel()
	_, getPath := d.webPaths(major, svmUUID)
	if cur, err := d.currentCert(ctx, getPath); err != nil || cur == "" || cur == certUUID {
		return false
	}
	if err := d.remove(ctx, certUUID); err != nil {
		return false
	}
	for {
		recs, complete := d.completeCertList(ctx, certName)
		if !complete {
			return false
		}
		if !slices.ContainsFunc(recs, func(r certRecord) bool { return r.UUID == certUUID }) {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(d.cfg.pollEvery):
		}
	}
}

// completeCertList is stricter than listing candidates for cleanup: only a
// complete, well-formed answer can show that a particular certificate is gone.
// ONTAP can return a continuation link even if the first page omits a match.
// https://docs.netapp.com/us-en/ontap-restapi/get-security-certificates.html
func (d *Device) completeCertList(ctx context.Context, name string) ([]certRecord, bool) {
	var page struct {
		Records    []certRecord      `json:"records"`
		NumRecords *int              `json:"num_records"`
		Errors     []json.RawMessage `json:"errors"`
		Links      struct {
			Next *struct {
				Href string `json:"href"`
			} `json:"next"`
		} `json:"_links"`
	}
	q := d.scopeQuery(url.Values{"name": {name}, "fields": {"uuid,name"}})
	err := d.api(ctx, http.MethodGet, "/api/security/certificates", q, nil, &page)
	if err != nil || page.Records == nil || page.NumRecords == nil ||
		*page.NumRecords != len(page.Records) || page.Links.Next != nil || len(page.Errors) != 0 {
		return nil, false
	}
	for _, r := range page.Records {
		if r.UUID == "" || r.Name != name {
			return nil, false
		}
	}
	return page.Records, true
}

// remove asks ONTAP to delete one certificate and waits for the job, if there
// is one. A job that this user can't read counts as finished (see waitJob).
func (d *Device) remove(ctx context.Context, certUUID string) error {
	var out asyncAnswer
	if err := d.api(ctx, http.MethodDelete, "/api/security/certificates/"+url.PathEscape(certUUID), nil, nil, &out); err != nil {
		return err
	}
	if out.Job != nil && out.Job.UUID != "" {
		return d.waitJob(ctx, out.Job)
	}
	return nil
}

// switchTo makes the web services use the certificate and waits until ONTAP
// reports it. refused says that ONTAP answered the switch itself with "not
// authorized", so that it didn't happen and won't.
func (d *Device) switchTo(ctx context.Context, major int, svmUUID, certUUID string) (refused bool, err error) {
	patchPath, getPath := d.webPaths(major, svmUUID)
	if cur, err := d.currentCert(ctx, getPath); err == nil && cur == certUUID {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(ctx, d.cfg.JobTimeout)
	defer cancel()
	var out asyncAnswer
	err = d.api(ctx, http.MethodPatch, patchPath, nil, map[string]any{"certificate": ref{UUID: certUUID}}, &out)
	var no *notAuthorized
	if errors.As(err, &no) {
		return true, err
	}
	var se *httpx.StatusError
	if err != nil && (errors.As(err, &se) || ctx.Err() != nil) {
		return false, err
	}
	// err != nil here is a dropped connection: ONTAP restarts its web
	// services after the change, so fall through and check the result.
	if err == nil && out.Job != nil && out.Job.UUID != "" {
		if err := d.waitJob(ctx, out.Job); err != nil {
			return false, err
		}
	}
	var lastErr error
	for {
		cur, err := d.currentCert(ctx, getPath)
		if err == nil && cur == certUUID {
			return false, nil
		}
		if err == nil {
			lastErr = devmsg.Said("ONTAP still reports another certificate in use", cur)
		} else {
			lastErr = err
		}
		select {
		case <-ctx.Done():
			// With ctx's error: ONTAP may still make the change, so this
			// isn't a refusal.
			return false, fmt.Errorf("stopped waiting for the new certificate to be in use: %w: %w", ctx.Err(), lastErr)
		case <-time.After(d.cfg.pollEvery):
		}
	}
}

// waitJob polls GET /api/cluster/jobs/{uuid} for up to JobTimeout.
// Connection errors are retried because the web services restart while the
// job runs.
func (d *Device) waitJob(ctx context.Context, job *jobLink) error {
	ctx, cancel := context.WithTimeout(ctx, d.cfg.JobTimeout)
	defer cancel()
	path := "/api/cluster/jobs/" + url.PathEscape(job.UUID)
	for {
		var st struct {
			State   string `json:"state"`
			Message string `json:"message"`
			Code    int    `json:"code"`
		}
		err := d.api(ctx, http.MethodGet, path, url.Values{"fields": {"state,message,code"}}, nil, &st)
		var se *httpx.StatusError
		switch {
		case err == nil && st.State == "failure":
			return devmsg.Said(fmt.Sprintf("job failed (code %d)", st.Code), fmt.Sprintf("job %s: %s", job.UUID, st.Message))
		case err == nil && st.State == "success":
			return nil
		case errors.As(err, &se) && se.Code == http.StatusNotFound:
			// Finished jobs are deleted after a while; the setting is checked next.
			return nil
		case errors.As(err, &se) && (se.Code == http.StatusForbidden || se.Code == http.StatusUnauthorized):
			// A role that may change the web services but not read jobs: the
			// job can't be watched, so the setting, checked next, decides.
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("job %s not finished after %s: %w", job.UUID, d.cfg.JobTimeout, ctx.Err())
		case <-time.After(d.cfg.pollEvery):
		}
	}
}

// cleanup deletes older certificates with the certpush prefix in the same
// scope. It runs only after the new certificate is confirmed in use and
// never deletes the certificate in use by the web services. ONTAP does not
// necessarily refuse to delete a certificate another service uses (a NetApp
// community thread reports that deleting the active certificate stopped
// SSL), so only names with the certpush prefix are touched; don't point
// other services at certpush certificates, or turn Cleanup off. Delete
// failures are ignored because the new certificate is already in use.
// Certificates whose name sorts after the one now in use (a later run, for
// example from another certpush host) are kept.
func (d *Device) cleanup(ctx context.Context, keep, keepName string) {
	recs, err := d.listCerts(ctx, url.Values{"name": {d.cfg.NamePrefix + "-*"}, "fields": {"uuid,name"}})
	if err != nil {
		return
	}
	for _, r := range recs {
		if r.UUID == "" || r.UUID == keep || !strings.HasPrefix(r.Name, d.cfg.NamePrefix+"-") {
			continue
		}
		if keepName != "" && r.Name >= keepName {
			continue
		}
		_ = d.remove(ctx, r.UUID)
	}
}
