// Package ciscoftd installs the management web server certificate of a
// Cisco Secure Firewall Threat Defense (FTD) that is managed locally by
// Firepower Device Manager (FDM), through the FDM REST API:
//
//	POST /api/fdm/{v}/fdm/token                         (password grant)
//	GET  /api/fdm/{v}/operational/pendingchanges        (refuse to deploy other people's edits)
//	POST /api/fdm/{v}/object/internalcertificates       (certType UPLOAD, cert + privateKey PEM)
//	POST /api/fdm/{v}/object/externalcacertificates     (each intermediate and the root, for trustChain)
//	GET  /api/fdm/{v}/devicesettings/default/webuicertificates
//	PUT  /api/fdm/{v}/devicesettings/default/webuicertificates/{objId}
//	POST /api/fdm/{v}/operational/deploy, then GET .../deploy/{objId} until endTime != -1
//
// FDM stages every change until it is deployed, so nothing serves the new
// certificate until the deployment reports DEPLOYED. The certificate object
// is named after the certificate (prefix, expiry, end of the serial), so a
// rerun reuses it. Earlier certpush certificate objects are deleted after
// the deployment, which needs a second deployment. An object goes only when
// it is shown to hold the certificate its name comes from: by FDM, or, where
// FDM shows none, by the web server that used it until this run. The others
// stay, to be deleted by hand.
//
// FDM needs the whole trust chain of the certificate, the root included,
// which ACME CAs leave out. certpush adds the root: from RootFile, or from
// the certificates that this machine trusts.
//
// Not covered: an FTD managed by the Firewall Management Center (FMC or
// cloud-delivered FMC); FDM's REST API is disabled there. The RA VPN
// (AnyConnect) server certificate is not changed.
//
// Supported: FDM 6.5 and later (the webuicertificates resource; "latest" in
// the URL needs 6.4+). Use the active unit of an HA pair: FDM refuses these
// calls on the standby unit.
//
// Sources:
//   - FTD REST API reference, addInternalCertificate (certType UPLOAD;
//     the key must not be encrypted):
//     https://developer.cisco.com/docs/ftd-api-reference/latest/addinternalcertificate
//   - FTD REST API reference, editWebUICertificate (PUT
//     /devicesettings/default/webuicertificates/{objId}, trustChain of
//     ExternalCACertificate):
//     https://developer.cisco.com/docs/ftd-api-reference/latest/editwebuicertificate
//   - FTD REST API reference, addDeployment (POST /operational/deploy):
//     https://developer.cisco.com/docs/ftd-api-reference/latest/adddeployment
//   - Cisco FTD Ansible collection (token path /api/fdm/{v}/fdm/token, the
//     password grant, the deployment sample that polls getDeployment until
//     endTime != -1 and requires state DEPLOYED, and the API spec with
//     DeploymentState QUEUED/DEPLOYING/DEPLOYED/DEPLOY_FAILED/DEPLOY_TIMEOUT):
//     github.com/CiscoDevNet/FTDAnsible httpapi_plugins/ftd.py,
//     samples/ftd_configuration/deployment.yml (open source, GPL-3.0; read
//     for the call order and state names only, no code or spec text copied)
//   - Device Manager configuration guide, "Configuring the Management Web
//     Server Certificate" (every intermediate and root certificate has to be
//     in the trust chain; FDM names one that is missing or not needed):
//     https://www.cisco.com/c/en/us/td/docs/security/firepower/760/fdm/fptd-fdm-config-guide-760/fptd-fdm-system.html
//   - Certificate installation and renewal on FTD managed by FDM (deploy is
//     required; PKCS #12 import not supported; key must be unencrypted):
//     https://www.cisco.com/c/en/us/support/docs/security-vpn/public-key-infrastructure-pki/215850-certificate-installation-and-renewal-on.html
package ciscoftd

import (
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/ciscocli"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/envcfg"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/rootca"
	"github.com/dalali/certpush/internal/served"
)

// Config holds the settings for one FTD.
type Config struct {
	// BaseURL is the FDM address, for example https://ftd01.example.com.
	BaseURL  string
	Username string
	Password string
	// APIVersion is the path element after /api/fdm/. Default "latest".
	APIVersion string
	// NamePrefix names the certificate objects. Default "certpush".
	NamePrefix string
	// AllowPending deploys even when other changes are waiting to be
	// deployed. By default certpush refuses, because FDM deploys every
	// pending change at once.
	AllowPending bool
	// KeepOld skips deleting earlier certpush certificate objects.
	KeepOld bool
	// DeployTimeout bounds each deployment. Default 15 minutes.
	DeployTimeout time.Duration
	// RootFile is a PEM file with the CA's root certificate. Only needed for
	// a CA that this machine doesn't trust, such as a private one. It is
	// read at each install.
	RootFile   string
	Insecure   bool
	HTTPClient *http.Client
	// roots replaces the certificates this machine trusts, for tests.
	roots     *x509.CertPool
	pollEvery time.Duration
	readBack  time.Duration // bounds reading the setting back
}

// EnvVars lists the settings for 'certpush devices'.
var EnvVars = []string{"CERTPUSH_CISCOFTD_URL", "CERTPUSH_CISCOFTD_USERNAME", "CERTPUSH_CISCOFTD_PASSWORD",
	"CERTPUSH_CISCOFTD_API_VERSION (optional, default latest)", "CERTPUSH_CISCOFTD_NAME_PREFIX (optional, default certpush)",
	"CERTPUSH_CISCOFTD_ALLOW_PENDING (optional)", "CERTPUSH_CISCOFTD_KEEP_OLD (optional)",
	"CERTPUSH_CISCOFTD_DEPLOY_TIMEOUT (optional, default 15m)",
	"CERTPUSH_CISCOFTD_ROOT_FILE (optional: PEM file with the CA's root certificate, for a CA that this machine doesn't trust)",
	"CERTPUSH_CISCOFTD_INSECURE (optional)"}

// ConfigFromEnv reads the CERTPUSH_CISCOFTD_* variables.
func ConfigFromEnv() (Config, error) {
	r := envcfg.New("ciscoftd", "CISCOFTD")
	c := Config{
		BaseURL:       r.Str("URL", true),
		Username:      r.Str("USERNAME", true),
		Password:      r.Str("PASSWORD", true),
		APIVersion:    r.Default("API_VERSION", "latest"),
		NamePrefix:    r.Default("NAME_PREFIX", "certpush"),
		AllowPending:  r.Bool("ALLOW_PENDING", false),
		KeepOld:       r.Bool("KEEP_OLD", false),
		DeployTimeout: r.Duration("DEPLOY_TIMEOUT", 15*time.Minute),
		RootFile:      r.Str("ROOT_FILE", false),
		Insecure:      r.Bool("INSECURE", false),
	}
	return c, r.Err()
}

// Device is one FTD managed by FDM.
type Device struct {
	cfg    Config
	base   *url.URL
	client *http.Client
	// changes is client without redirects: it sends everything but reads,
	// so that no change goes out twice.
	changes      *http.Client
	confirmHTTPS func(context.Context, []byte) error
	servedLeaf   func(context.Context) (*x509.Certificate, error)
}

var _ certpush.Uploader = (*Device)(nil)

// New returns an FDM-managed FTD.
func New(cfg Config) (*Device, error) {
	base, err := httpx.ParseBase("ciscoftd", cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	if cfg.Username == "" || cfg.Password == "" {
		return nil, fmt.Errorf("ciscoftd: username and password are required")
	}
	if cfg.APIVersion == "" {
		cfg.APIVersion = "latest"
	}
	if strings.ContainsAny(cfg.APIVersion, "/?#") {
		return nil, fmt.Errorf("ciscoftd: bad API version %q", cfg.APIVersion)
	}
	if cfg.NamePrefix == "" {
		cfg.NamePrefix = "certpush"
	}
	if !ciscocli.NameRE.MatchString(cfg.NamePrefix) {
		return nil, fmt.Errorf("ciscoftd: name prefix must start with a letter and hold only letters, digits, - and _ (32 at most)")
	}
	if cfg.DeployTimeout <= 0 {
		cfg.DeployTimeout = 15 * time.Minute
	}
	if cfg.pollEvery <= 0 {
		cfg.pollEvery = 5 * time.Second
	}
	if cfg.readBack <= 0 {
		cfg.readBack = 2 * time.Minute
	}
	client := cfg.HTTPClient
	if client == nil {
		client = httpx.Client(cfg.Insecure)
	} else {
		client = httpx.SameHostRedirects(client)
	}
	changes := *client
	changes.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	d := &Device{cfg: cfg, base: base, client: client, changes: &changes}
	d.confirmHTTPS = d.waitForHTTPS
	d.servedLeaf = func(ctx context.Context) (*x509.Certificate, error) {
		return certpush.Served(ctx, d.Address(), base.Hostname())
	}
	return d, nil
}

// Name implements certpush.Device.
func (d *Device) Name() string { return "ciscoftd" }

// Address implements certpush.Device.
func (d *Device) Address() string { return httpx.HostPort(d.base, "443") }

type ref struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Name    string `json:"name,omitempty"`
	Version string `json:"version,omitempty"`
}

type certObject struct {
	ID       string `json:"id,omitempty"`
	Version  string `json:"version,omitempty"`
	Name     string `json:"name"`
	CertType string `json:"certType,omitempty"`
	Cert     string `json:"cert,omitempty"`
	Key      string `json:"privateKey,omitempty"`
	Type     string `json:"type"`
}

type webUICert struct {
	ID          string `json:"id"`
	Version     string `json:"version"`
	Name        string `json:"name,omitempty"`
	Certificate *ref   `json:"certificate"`
	TrustChain  []ref  `json:"trustChain,omitempty"`
	Type        string `json:"type"`
}

type deployment struct {
	ID      string `json:"id"`
	State   string `json:"state"`
	EndTime int64  `json:"endTime"`
	// The deployment's messages (statusMessage, cliErrorMessage) are not
	// read: they can quote the device's configuration.
}

type diff struct {
	EntityID   string `json:"entityId"`
	EntityType string `json:"entityType"`
	EntityName string `json:"entityName"`
}

type session struct {
	d     *Device
	token string
}

func (d *Device) api(p string) string {
	return d.base.String() + "/api/fdm/" + d.cfg.APIVersion + p
}

func (s *session) call(ctx context.Context, method, p string, body, out any) error {
	client := s.d.changes
	if method == http.MethodGet {
		client = s.d.client
	}
	err := httpx.JSON(ctx, client, method, s.d.api(p), map[string]string{"Authorization": "Bearer " + s.token}, body, out)
	if err != nil {
		return fmt.Errorf("ciscoftd: %s %s: %w", method, p, err)
	}
	return nil
}

// list reads every item of a list resource, page by page.
func list[T any](ctx context.Context, s *session, p string) ([]T, error) {
	var all []T
	for offset := 0; ; {
		var page struct {
			Items  []T `json:"items"`
			Paging struct {
				Count int `json:"count"`
			} `json:"paging"`
		}
		if err := s.call(ctx, http.MethodGet, fmt.Sprintf("%s?offset=%d&limit=100", p, offset), nil, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Items...)
		offset += len(page.Items)
		if len(page.Items) == 0 || offset >= page.Paging.Count {
			return all, nil
		}
	}
}

func (d *Device) login(ctx context.Context) (*session, error) {
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	body := map[string]string{"grant_type": "password", "username": d.cfg.Username, "password": d.cfg.Password}
	if err := httpx.JSON(ctx, d.client, http.MethodPost, d.api("/fdm/token"), nil, body, &tok); err != nil {
		return nil, fmt.Errorf("ciscoftd: log in: %w", err)
	}
	if tok.AccessToken == "" {
		return nil, fmt.Errorf("ciscoftd: log in: no access_token in the answer")
	}
	return &session{d: d, token: tok.AccessToken}, nil
}

func (s *session) logout() {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	body := map[string]string{"grant_type": "revoke_token", "access_token": s.token, "token_to_revoke": s.token}
	_ = httpx.JSON(ctx, s.d.client, http.MethodPost, s.d.api("/fdm/token"), nil, body, nil)
}

// maxCopies is how many objects one certificate may have in FDM.
const maxCopies = 9

// Install uploads the certificate, points the management web server at it,
// deploys, then deletes earlier certpush certificate objects.
func (d *Device) Install(ctx context.Context, cert certpush.Certificate) error {
	b, err := ciscocli.Prepare(cert)
	if err != nil {
		return fmt.Errorf("ciscoftd: %w", err)
	}
	// FDM wants every issuer of the web server certificate, the root too.
	root, whole, err := rootca.Complete(append([]*x509.Certificate{b.Leaf}, b.Chain...), d.cfg.RootFile, d.cfg.roots)
	if err != nil {
		return fmt.Errorf("ciscoftd: %w", err)
	}
	b.Chain = append(slices.Clip(b.Chain), root...)
	name := ciscocli.TrustpointName(d.cfg.NamePrefix, b.Leaf)
	s, err := d.login(ctx)
	if err != nil {
		return err
	}
	defer s.logout()

	if err := d.checkPending(ctx, s); err != nil {
		return err
	}

	internal, err := list[certObject](ctx, s, "/object/internalcertificates")
	if err != nil {
		return err
	}
	webs, err := list[webUICert](ctx, s, "/devicesettings/default/webuicertificates")
	if err != nil {
		return err
	}
	if len(webs) != 1 {
		return fmt.Errorf("ciscoftd: expected one web UI certificate setting, got %d", len(webs))
	}
	var old string // the object in use now, if it is shown to be certpush's
	if c := webs[0].Certificate; !d.cfg.KeepOld && c != nil && c.Name != name {
		old = d.replaced(ctx, s, *c)
	}
	var leafRef *ref
	// unproven is set when FDM shows no certificate for an object of this
	// name that the web UI already uses: then only a run that changes
	// nothing may go on, since nothing shows the new chain is its leaf's.
	unproven := false
	// The name holds only the date and the end of the serial number, so
	// another certificate can have it too. FDM's InternalCertificate model
	// has the certificate in "cert": from the list, or else from the object
	// itself (getInternalCertificate). It has to be this one. When neither
	// shows a certificate and the web UI doesn't use the object, the name
	// alone doesn't make it this one, for example after a run that was
	// interrupted: the certificate goes in again as <name>-2, and the other
	// stays, since nothing shows that it is certpush's.
	first := name
	for n := 2; leafRef == nil; n++ {
		i := slices.IndexFunc(internal, func(o certObject) bool { return o.Name == name })
		if i < 0 {
			break
		}
		o := internal[i]
		got, err := certpush.LeafFromPEM([]byte(o.Cert))
		if err != nil {
			var one certObject
			if err := s.call(ctx, http.MethodGet, "/object/internalcertificates/"+url.PathEscape(o.ID), nil, &one); err != nil {
				return err
			}
			got, err = certpush.LeafFromPEM([]byte(one.Cert))
		}
		used := webs[0].Certificate != nil && webs[0].Certificate.ID == o.ID
		switch {
		case err == nil && !got.Equal(b.Leaf):
			return fmt.Errorf("ciscoftd: the certificate object %s holds another certificate; set another name prefix, nothing changed", name)
		case err != nil && !used && n > maxCopies:
			return fmt.Errorf("ciscoftd: FDM doesn't show the certificates of the objects %s to %s, so certpush can't tell they are this one; delete them in FDM or set another name prefix, nothing changed", first, name)
		case err != nil && !used:
			name = fmt.Sprintf("%s-%d", first, n)
			continue
		}
		unproven = err != nil
		leafRef = &ref{ID: o.ID, Type: "internalcertificate", Name: o.Name, Version: o.Version}
	}
	if leafRef == nil {
		var created certObject
		keyPEM, err := traditionalKeyPEM(b.PKCS8)
		if err != nil {
			return fmt.Errorf("ciscoftd: %w", err)
		}
		obj := certObject{Name: name, CertType: "UPLOAD", Type: "internalcertificate",
			Cert: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b.Leaf.Raw})),
			Key:  keyPEM}
		if err := s.call(ctx, http.MethodPost, "/object/internalcertificates", obj, &created); err != nil {
			return devmsg.Upload("ciscoftd: create certificate object", err)
		}
		if created.ID == "" {
			return fmt.Errorf("ciscoftd: the new certificate object has no id")
		}
		leafRef = &ref{ID: created.ID, Type: "internalcertificate", Name: created.Name, Version: created.Version}
	}

	// The issuers go into the trust chain as ExternalCACertificate objects.
	var chain []ref
	if len(b.Chain) > 0 {
		cas, err := list[certObject](ctx, s, "/object/externalcacertificates")
		if err != nil {
			return err
		}
		for _, c := range b.Chain {
			sum := sha256.Sum256(c.Raw)
			caName := d.cfg.NamePrefix + "-ca-" + strings.ToUpper(hex.EncodeToString(sum[:6]))
			var r *ref
			for _, o := range cas {
				if o.Name == caName {
					r = &ref{ID: o.ID, Type: "externalcacertificate", Name: o.Name, Version: o.Version}
				}
			}
			if r == nil && unproven {
				return fmt.Errorf("ciscoftd: FDM doesn't show the certificate of object %s, so certpush won't change its trust chain; set another name prefix, nothing changed", name)
			}
			if r == nil {
				var created certObject
				obj := certObject{Name: caName, Type: "externalcacertificate",
					Cert: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))}
				if err := s.call(ctx, http.MethodPost, "/object/externalcacertificates", obj, &created); err != nil {
					return err
				}
				r = &ref{ID: created.ID, Type: "externalcacertificate", Name: created.Name, Version: created.Version}
			}
			chain = append(chain, ref{ID: r.ID, Type: r.Type, Name: r.Name})
		}
	}

	// readSetting confirms the leaf and the issuer references together.
	readSetting := func(ctx context.Context) error {
		webs, err := list[webUICert](ctx, s, "/devicesettings/default/webuicertificates")
		if err != nil {
			return err
		}
		if len(webs) != 1 || webs[0].Certificate == nil || webs[0].Certificate.ID != leafRef.ID {
			return fmt.Errorf("the web UI certificate setting does not name %s", name)
		}
		if !sameChain(webs[0].TrustChain, chain) {
			return errors.New("the web UI trust chain does not match")
		}
		return nil
	}

	web := webs[0]
	if unproven && !sameChain(web.TrustChain, chain) {
		return fmt.Errorf("ciscoftd: FDM doesn't show the certificate of object %s, so certpush won't change its trust chain; set another name prefix, nothing changed", name)
	}
	if web.Certificate == nil || web.Certificate.ID != leafRef.ID || !sameChain(web.TrustChain, chain) {
		web.Certificate = &ref{ID: leafRef.ID, Type: "internalcertificate", Name: leafRef.Name}
		web.TrustChain = chain
		web.Type = "webuicertificate"
		if err := s.call(ctx, http.MethodPut, "/devicesettings/default/webuicertificates/"+url.PathEscape(web.ID), web, nil); err != nil {
			// The setting belongs to the web server that answers this call.
			// When its answer is lost it may have taken the setting, so read
			// it back and don't send it again.
			if !answerLost(err) {
				if status := new(httpx.StatusError); !whole && errors.As(err, &status) {
					return fmt.Errorf("%w: the chain that was sent stops before the CA's root certificate, which this machine doesn't have; if FDM refused it for that, set CERTPUSH_CISCOFTD_ROOT_FILE to a PEM file with the root", err)
				}
				return err
			}
			if ctx.Err() != nil {
				return fmt.Errorf("%w: the web UI setting may be staged in FDM, not deployed: %w", err, errors.Join(certpush.ErrOutcomeUnknown, ctx.Err()))
			}
			if rerr := d.readBack(ctx, readSetting); rerr != nil {
				return fmt.Errorf("%w; and the web UI setting could not be confirmed: %w: %w", err, certpush.ErrOutcomeUnknown, rerr)
			}
		}
	}

	var pending []diff
	if err := d.readBack(ctx, func(ctx context.Context) (err error) {
		pending, err = list[diff](ctx, s, "/operational/pendingchanges")
		return err
	}); err != nil {
		return fmt.Errorf("%w; the new setting may be staged in FDM, not deployed: %w", err, certpush.ErrOutcomeUnknown)
	}
	if len(pending) > 0 {
		// Someone may have staged changes in FDM while certpush ran; a
		// deployment would push them too.
		if others := d.foreign(pending); len(others) > 0 {
			return fmt.Errorf("ciscoftd: %d change(s) not made by certpush were staged while certpush ran (%s); certpush's own changes are staged but not deployed: review and deploy them in FDM",
				len(others), strings.Join(others, ", "))
		}
		if err := d.deploy(ctx, s); err != nil {
			return err
		}
	}
	// Read the leaf and the issuer references back together. A worker can
	// briefly return the old setting while FDM restarts; a successful HTTP
	// response does not confirm the new configuration.
	reading, cancel := context.WithTimeout(ctx, d.cfg.readBack)
	defer cancel()
	if err := d.whileRestarting(reading, readSetting); err != nil {
		return fmt.Errorf("ciscoftd: could not confirm the web UI setting: %w: %w", certpush.ErrOutcomeUnknown, err)
	}
	if !d.cfg.KeepOld {
		d.cleanup(reading, s, name, old, cert.CertPEM, readSetting)
	}
	return nil
}

// answerLost reports whether a change may have reached FDM although err came
// back instead of its answer. A server error or a redirect says nothing about
// what happened before it. Not so when FDM answered with a refusal (4xx), or
// when there was no connection to send the change over.
func answerLost(err error) bool {
	var status *httpx.StatusError
	if errors.As(err, &status) {
		return status.Code < 400 || status.Code >= 500
	}
	var untrusted *tls.CertificateVerificationError
	var op *net.OpError
	return !errors.As(err, &untrusted) && !(errors.As(err, &op) && op.Op == "dial")
}

// checkPending refuses to start when someone else's changes wait to be
// deployed: a deployment would push them too. Pending changes to certpush's
// own objects and to the web UI certificate (an earlier certpush run that
// stopped before its deployment) are allowed.
func (d *Device) checkPending(ctx context.Context, s *session) error {
	if d.cfg.AllowPending {
		return nil
	}
	pending, err := list[diff](ctx, s, "/operational/pendingchanges")
	if err != nil {
		return err
	}
	if others := d.foreign(pending); len(others) > 0 {
		return fmt.Errorf("ciscoftd: %d change(s) not made by certpush are waiting to be deployed (%s); deploy or discard them in FDM first, or set allow pending",
			len(others), strings.Join(others, ", "))
	}
	return nil
}

// foreign lists the pending changes certpush did not make: anything but its
// own objects and the web UI certificate setting. With AllowPending none
// count.
func (d *Device) foreign(pending []diff) []string {
	if d.cfg.AllowPending {
		return nil
	}
	var others []string
	for _, p := range pending {
		if strings.HasPrefix(p.EntityName, d.cfg.NamePrefix+"-") || strings.EqualFold(p.EntityType, "webuicertificate") {
			continue
		}
		others = append(others, fmt.Sprintf("%s %q", p.EntityType, p.EntityName))
	}
	return others
}

// traditionalKeyPEM writes the key the way Cisco's FDM document shows it,
// "-----BEGIN RSA PRIVATE KEY-----" (and "EC PRIVATE KEY" for ECDSA),
// unencrypted.
func traditionalKeyPEM(pkcs8 []byte) (string, error) {
	k, err := x509.ParsePKCS8PrivateKey(pkcs8)
	if err != nil {
		return "", err
	}
	switch k := k.(type) {
	case *rsa.PrivateKey:
		return string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})), nil
	case *ecdsa.PrivateKey:
		der, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			return "", err
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})), nil
	}
	return "", fmt.Errorf("unsupported private key type %T", k)
}

var errDeploy = errors.New("deployment failed")

// deployFailure is the error for a deployment that ended in state. Only a
// fixed label for the state goes in: the device's own text about the
// deployment can quote its configuration, so it is left out. The
// deployment's ID points to it in the device's own history.
func deployFailure(state, id string) error {
	label := "ended in an unknown state"
	switch state {
	case "DEPLOY_FAILED":
		label = "failed (DEPLOY_FAILED)"
	case "DEPLOY_TIMEOUT":
		label = "timed out (DEPLOY_TIMEOUT)"
	}
	ref := "the last deployment"
	if plainID(id) {
		ref = "deployment " + id
	}
	return fmt.Errorf("ciscoftd: %w: the deployment %s; see %s in the device's deployment history for the device's own message", errDeploy, label, ref)
}

// plainID reports whether id is a short token of letters, digits and dashes,
// as a deployment's ID is, so it can go into an error as it is.
func plainID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, r := range id {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
			return false
		}
	}
	return true
}

func (d *Device) deploy(ctx context.Context, s *session) error {
	var job deployment
	if err := s.call(ctx, http.MethodPost, "/operational/deploy", map[string]any{}, &job); err != nil {
		return err
	}
	if job.ID == "" {
		return fmt.Errorf("ciscoftd: the deployment has no id")
	}
	// The timeout covers the reads and the pauses, not only the rounds: a
	// read that hangs is cut off at the deadline too.
	waiting, cancel := context.WithTimeout(ctx, d.cfg.DeployTimeout)
	defer cancel()
	state := "unfinished"
	late := func() error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("ciscoftd: deployment %s still %s after %s: %w", job.ID, state, d.cfg.DeployTimeout, certpush.ErrOutcomeUnknown)
	}
	for {
		var st deployment
		if err := d.whileRestarting(waiting, func(ctx context.Context) error {
			return s.call(ctx, http.MethodGet, "/operational/deploy/"+url.PathEscape(job.ID), nil, &st)
		}); err != nil {
			if waiting.Err() != nil {
				return fmt.Errorf("%w: %w", late(), err)
			}
			return err
		}
		if st.EndTime != -1 && st.EndTime != 0 || st.State == "DEPLOYED" || st.State == "DEPLOY_FAILED" || st.State == "DEPLOY_TIMEOUT" {
			if st.State != "DEPLOYED" {
				return deployFailure(st.State, job.ID)
			}
			return nil
		}
		if st.State != "" {
			state = st.State
		}
		select {
		case <-waiting.Done():
			return late()
		case <-time.After(d.cfg.pollEvery):
		}
	}
}

// readBack repeats a read for at most the read-back time while the web
// server that answers it restarts.
func (d *Device) readBack(ctx context.Context, read func(context.Context) error) error {
	reading, cancel := context.WithTimeout(ctx, d.cfg.readBack)
	defer cancel()
	return d.whileRestarting(reading, read)
}

// whileRestarting repeats a read while FDM can't be reached, until ctx ends:
// the deployment changes the certificate of the web server that answers
// these calls, so it can be away for a while. The caller can also ask to
// retry a stale read-back. A non-gateway HTTP error ends the wait, as does a
// new certificate this client doesn't trust: waiting won't change that.
// When ctx ends, the error also holds the last failure before that, which
// says more than the cut-off read.
func (d *Device) whileRestarting(ctx context.Context, read func(context.Context) error) error {
	var last error
	for {
		err := read(ctx)
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			if last != nil {
				return fmt.Errorf("%w; before that: %w", err, last)
			}
			return err
		}
		var untrusted *tls.CertificateVerificationError
		if errors.As(err, &untrusted) {
			return fmt.Errorf("%w (the certificate may be deployed already; trust its CA where certpush runs)", err)
		}
		var st *httpx.StatusError
		if errors.As(err, &st) && st.Code != http.StatusBadGateway && st.Code != http.StatusServiceUnavailable && st.Code != http.StatusGatewayTimeout {
			return err
		}
		last = err
		select {
		case <-ctx.Done():
			return fmt.Errorf("%w: %w", ctx.Err(), last)
		case <-time.After(d.cfg.pollEvery):
		}
	}
}

// cleanupWait is a best-effort budget, within the remaining read-back
// deadline. A fresh TLS connection confirms that the FDM web server is
// presenting the new leaf independently of its API's configuration view.
const cleanupWait = 15 * time.Second

func (d *Device) waitForHTTPS(ctx context.Context, leaf []byte) error {
	check, cancel := context.WithTimeout(ctx, cleanupWait)
	defer cancel()
	return served.Within(check, cleanupWait, d.base, leaf, errors.New("ciscoftd: deployed certificate has not been confirmed over HTTPS"))
}

// ownName reports whether certpush gives leaf the object name name: as it is,
// or with the number of a further copy at its end.
func (d *Device) ownName(name string, leaf *x509.Certificate) bool {
	rest, ok := strings.CutPrefix(name, ciscocli.TrustpointName(d.cfg.NamePrefix, leaf))
	if !ok || rest == "" {
		return ok
	}
	n, err := strconv.Atoi(strings.TrimPrefix(rest, "-"))
	return err == nil && n >= 2 && n <= maxCopies && rest == fmt.Sprintf("-%d", n)
}

// replaced returns the ID of the object in use before the change when the web
// server serves a certificate that gives it its name. FDM can hide what an
// object holds, so this is the one moment that shows it. With changes waiting
// to be deployed the setting may not be the one that is served.
func (d *Device) replaced(ctx context.Context, s *session, used ref) string {
	if !strings.HasPrefix(used.Name, d.cfg.NamePrefix+"-") {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, cleanupWait)
	defer cancel()
	if waiting, err := list[diff](ctx, s, "/operational/pendingchanges"); err != nil || len(waiting) > 0 {
		return ""
	}
	if leaf, err := d.servedLeaf(ctx); err != nil || !d.ownName(used.Name, leaf) {
		return ""
	}
	return used.ID
}

// cleanup deletes older certpush certificate objects only after confirming
// HTTPS. FDM refuses to delete objects still in use. Skip cleanup while
// someone else's edits wait to deploy, and check again before deploying.
// The name prefix alone doesn't make an object certpush's: it goes only when
// FDM shows the certificate its name comes from, or when it is old, the one
// this run saw in use with that certificate. Any other stays, in this run and
// in every later one.
func (d *Device) cleanup(reading context.Context, s *session, current, old string, leaf []byte, readSetting func(context.Context) error) {
	internal, err := list[certObject](reading, s, "/object/internalcertificates")
	if err != nil {
		return
	}
	var candidates []certObject
	for _, o := range internal {
		if o.Name == current || !strings.HasPrefix(o.Name, d.cfg.NamePrefix+"-") || strings.HasPrefix(o.Name, d.cfg.NamePrefix+"-ca-") {
			continue
		}
		if o.ID != old {
			held, err := certpush.LeafFromPEM([]byte(o.Cert))
			if err != nil {
				var one certObject
				if s.call(reading, http.MethodGet, "/object/internalcertificates/"+url.PathEscape(o.ID), nil, &one) != nil {
					continue
				}
				held, err = certpush.LeafFromPEM([]byte(one.Cert))
			}
			if err != nil || !d.ownName(o.Name, held) {
				continue
			}
		}
		candidates = append(candidates, o)
	}
	if len(candidates) == 0 || d.confirmHTTPS(reading, leaf) != nil {
		return
	}
	// The setting can change while we wait for the web server to settle.
	if err := readSetting(reading); err != nil {
		return
	}
	pending, err := list[diff](reading, s, "/operational/pendingchanges")
	if err != nil || len(d.foreign(pending)) > 0 {
		return
	}
	deleted := false
	for _, o := range candidates {
		if reading.Err() != nil {
			return
		}
		if err := s.call(reading, http.MethodDelete, "/object/internalcertificates/"+url.PathEscape(o.ID), nil, nil); err == nil {
			deleted = true
		}
	}
	if !deleted || reading.Err() != nil {
		return
	}
	// Deploy the deletions only when nothing else is staged: a deployment
	// pushes every pending change. Otherwise they wait for the next deploy.
	// The same is true if the remaining read-back budget expires.
	pending, err = list[diff](reading, s, "/operational/pendingchanges")
	if err != nil || len(d.foreign(pending)) > 0 || reading.Err() != nil {
		return
	}
	_ = d.deploy(reading, s)
}

// The FDM WebUICertificate trustChain field does not require a specific order.
func sameChain(a, b []ref) bool {
	if len(a) != len(b) {
		return false
	}
	count := make(map[string]int, len(a))
	for _, r := range a {
		count[r.ID]++
	}
	for _, r := range b {
		if count[r.ID] == 0 {
			return false
		}
		count[r.ID]--
	}
	return true
}
