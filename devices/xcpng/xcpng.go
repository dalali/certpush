// Package xcpng installs the external HTTPS server certificate of one
// XCP-ng 8.2+ or Citrix Hypervisor 8.2+ host through the XAPI pool coordinator.
package xcpng

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/envcfg"
	"github.com/dalali/certpush/internal/httpx"
)

// Config supplies the coordinator connection and explicitly identifies one
// host. Set VerifyAddr to the member's HTTPS listener if it is not the coordinator.
type Config struct {
	BaseURL, Username, Password, HostUUID, VerifyAddr string
	Insecure                                          bool // Skip validation of the coordinator's HTTPS certificate.
	HTTPClient                                        *http.Client
}

// EnvVars lists the settings for 'certpush devices'.
var EnvVars = []string{"CERTPUSH_XCPNG_URL", "CERTPUSH_XCPNG_USERNAME", "CERTPUSH_XCPNG_PASSWORD",
	"CERTPUSH_XCPNG_HOST_UUID", "CERTPUSH_XCPNG_VERIFY_ADDR (required for a pool member)",
	"CERTPUSH_XCPNG_INSECURE (optional)"}

// ConfigFromEnv reads the CERTPUSH_XCPNG_* variables.
func ConfigFromEnv() (Config, error) {
	r := envcfg.New("xcpng", "XCPNG")
	cfg := Config{BaseURL: r.Str("URL", true), Username: r.Str("USERNAME", true), Password: r.Str("PASSWORD", true),
		HostUUID: r.Str("HOST_UUID", true), VerifyAddr: r.Str("VERIFY_ADDR", false), Insecure: r.Bool("INSECURE", false)}
	return cfg, r.Err()
}

// Device installs a management TLS certificate on one selected XAPI host.
type Device struct {
	cfg               Config
	endpoint, address string
	client            *http.Client
	confirmTimeout    time.Duration // budget for confirming an uncertain install
}

var _ certpush.Uploader = (*Device)(nil)

// New creates a provider for the given HTTPS coordinator and host UUID.
func New(cfg Config) (*Device, error) {
	u, err := url.Parse(cfg.BaseURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, errors.New("xcpng: expected an HTTPS XAPI base URL without credentials, path, query, or fragment")
	}
	if cfg.HostUUID == "" || cfg.Username == "" || cfg.Password == "" {
		return nil, errors.New("xcpng: host UUID, username and password are required")
	}
	addr := cfg.VerifyAddr
	if addr == "" {
		addr = httpx.HostPort(u, "443")
	}
	host, port, splitErr := net.SplitHostPort(addr)
	n, portErr := strconv.Atoi(port)
	if splitErr != nil || host == "" || strings.ContainsAny(host, " /\r\n\t") || portErr != nil || n < 1 || n > 65535 {
		return nil, errors.New("xcpng: verification address must be a host:port")
	}
	c := cfg.HTTPClient
	if c == nil {
		c = httpx.Client(cfg.Insecure)
	}
	client := *c
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	u.Path = "/jsonrpc"
	return &Device{cfg: cfg, endpoint: u.String(), address: addr, client: &client, confirmTimeout: 30 * time.Second}, nil
}

// RequiresRSAKey implements certpush.UploadKeyPolicy.
func (d *Device) RequiresRSAKey() bool { return true }

// Name implements certpush.Device.
func (d *Device) Name() string { return "xcpng" }

// Address implements certpush.Device.
func (d *Device) Address() string { return d.address }

type request struct {
	JSONRPC string   `json:"jsonrpc"`
	ID      int      `json:"id"`
	Method  string   `json:"method"`
	Params  []string `json:"params"`
}

type reply struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      int             `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   json.RawMessage `json:"error"`
}

var errConnectionDropped = devmsg.Own("connection closed before XAPI replied")

// xapiError is an error reply from XAPI; name is its error name when it is
// a plain one.
type xapiError struct {
	method, name string
	retryable    bool // only the strict install error parser can authorize the existing retry
}

func (e *xapiError) Error() string {
	if e.name != "" {
		return fmt.Sprintf("xcpng: %s: XAPI rejected the request: %s", e.method, e.name)
	}
	return fmt.Sprintf("xcpng: %s: XAPI rejected the request", e.method)
}

// SafeError is Error: the name is one of knownXAPIErrors, never free text.
func (e *xapiError) SafeError() string { return e.Error() }

// notValidYetWait is how long Install waits before its one retry when XAPI
// says a certificate issued moments ago isn't valid yet: a CA that doesn't
// backdate (Pebble, some private CAs) and a host clock a second behind make
// XAPI refuse it (seen on XCP-ng 8.3 in CI).
var notValidYetWait = 10 * time.Second

// brandNew says a certificate was issued in the last 5 minutes, allowing
// this machine's clock to be up to a minute behind the CA's. A certificate
// dated further ahead means a wrong clock somewhere, which waiting won't fix.
func brandNew(notBefore time.Time) bool {
	age := time.Since(notBefore)
	return age > -time.Minute && age < 5*time.Minute
}

// knownXAPIErrors are the XAPI error names certpush shows. XAPI's message
// comes from the device, so only these exact names are repeated (the
// error's text is made here); any other name gets a generic error, since
// an uppercase string can still be a credential or an identifier.
var knownXAPIErrors = map[string]bool{
	"SESSION_AUTHENTICATION_FAILED": true, "SESSION_INVALID": true, "HOST_IS_SLAVE": true,
	"PERMISSION_DENIED": true, "RBAC_PERMISSION_DENIED": true, "UUID_INVALID": true, "HANDLE_INVALID": true,
	"MESSAGE_METHOD_UNKNOWN": true, "MESSAGE_PARAMETER_COUNT_MISMATCH": true, "HOST_OFFLINE": true,
	"INTERNAL_ERROR": true, "SERVER_CERTIFICATE_INVALID": true, "SERVER_CERTIFICATE_KEY_INVALID": true,
	"SERVER_CERTIFICATE_KEY_MISMATCH": true, "SERVER_CERTIFICATE_KEY_ALGORITHM_NOT_SUPPORTED": true,
	"SERVER_CERTIFICATE_KEY_RSA_LENGTH_NOT_SUPPORTED": true, "SERVER_CERTIFICATE_KEY_RSA_MULTI_NOT_SUPPORTED": true,
	"SERVER_CERTIFICATE_SIGNATURE_NOT_SUPPORTED": true, "SERVER_CERTIFICATE_NOT_VALID_YET": true,
	"SERVER_CERTIFICATE_EXPIRED": true, "SERVER_CERTIFICATE_CHAIN_INVALID": true,
}

// The wire format and endpoint are used by Xen Orchestra:
// https://github.com/vatesfr/xen-orchestra/blob/master/packages/xen-api/transports/json-rpc.mjs
func (d *Device) call(ctx context.Context, method string, out *string, args ...string) error {
	var res reply
	req := request{JSONRPC: "2.0", ID: 1, Method: method, Params: args}
	if err := httpx.JSON(ctx, d.client, http.MethodPost, d.endpoint, nil, req, &res); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if httpx.ConnectionDropped(err) {
			return errConnectionDropped
		}
		var status *httpx.StatusError
		if errors.As(err, &status) {
			return devmsg.Own(fmt.Sprintf("xcpng: %s: HTTP %d", method, status.Code))
		}
		return devmsg.Own(fmt.Sprintf("xcpng: %s: invalid response or HTTPS request failed", method))
	}
	if res.JSONRPC != "2.0" || res.ID != req.ID {
		return devmsg.Own(fmt.Sprintf("xcpng: %s: invalid JSON-RPC reply", method))
	}
	if len(res.Error) != 0 && string(res.Error) != "null" {
		// XAPI puts its error name (for example SESSION_AUTHENTICATION_FAILED
		// or HOST_IS_SLAVE) in message and its parameters, which can hold the
		// user name or the session, in data: only a plain name is shown.
		var e struct {
			Message string `json:"message"`
		}
		if json.Unmarshal(res.Error, &e) == nil && knownXAPIErrors[e.Message] {
			return &xapiError{method: method, name: e.Message}
		}
		return &xapiError{method: method}
	}
	if len(res.Result) == 0 || (out != nil && (json.Unmarshal(res.Result, out) != nil || *out == "" || *out == "OpaqueRef:NULL")) {
		return devmsg.Own(fmt.Sprintf("xcpng: %s: missing or invalid result", method))
	}
	return nil
}

// Install replaces the selected host's external HTTPS certificate. It does
// not change the separate identities used by XCP-ng 8.3 for peer verification.
func (d *Device) Install(ctx context.Context, c certpush.Certificate) error {
	// https://xapi-project.github.io/new-docs/xen-api/classes/host/index.html
	// install_server_certificate requires distinct leaf and chain PEM and an
	// unencrypted PKCS#8 private key (Citrix Hypervisor 8.2 / XCP-ng 8.2+).
	chain := c.FullChain()
	pair, err := tls.X509KeyPair(chain, c.KeyPEM)
	if err != nil {
		return errors.New("xcpng: a valid TLS certificate and matching private key are required")
	}
	// XCP-ng 8.3 refused an ECDSA certificate in CI with
	// SERVER_CERTIFICATE_KEY_ALGORITHM_NOT_SUPPORTED: refuse it here,
	// before logging in.
	if _, ok := pair.PrivateKey.(*rsa.PrivateKey); !ok {
		return errors.New("xcpng: XAPI takes RSA keys only; issue the certificate with an RSA key type (for example rsa2048)")
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		return errors.New("xcpng: cannot convert the private key to PKCS#8")
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]})
	var intermediates bytes.Buffer
	for _, cert := range pair.Certificate[1:] {
		if _, err := x509.ParseCertificate(cert); err != nil {
			return errors.New("xcpng: invalid certificate chain")
		}
		_ = pem.Encode(&intermediates, &pem.Block{Type: "CERTIFICATE", Bytes: cert})
	}
	var session string
	// https://xapi-project.github.io/new-docs/xen-api/classes/session/index.html
	if err := d.call(ctx, "session.login_with_password", &session, d.cfg.Username, d.cfg.Password, "1.0", "certpush"); err != nil {
		return err
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		// Best effort: after rotation the server may be temporarily unreachable
		// or the coordinator may already have discarded the session.
		_ = d.call(cleanup, "session.logout", nil, session)
	}()
	var host string
	if err := d.call(ctx, "host.get_by_uuid", &host, session, d.cfg.HostUUID); err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return errors.New("xcpng: invalid leaf certificate")
	}
	install := func() (error, bool) {
		return d.installCertificate(ctx, session, host, string(leafPEM), string(keyPEM), intermediates.String())
	}
	err, probe := install()
	var xe *xapiError
	if errors.As(err, &xe) && xe.retryable && brandNew(leaf.NotBefore) {
		// XAPI refused it before changing anything, so a retry is safe.
		select {
		case <-ctx.Done():
			// No second write was attempted; the first explicit refusal
			// remains definite despite the caller stopping the wait.
			return err
		case <-time.After(notValidYetWait):
		}
		retryErr, retryProbe := install()
		// The only bare context markers from installCertificate are its
		// pre-dispatch check. If the retry never started, keep the refusal
		// instead of reporting the already-refused write as uncertain.
		if retryErr == context.Canceled || retryErr == context.DeadlineExceeded {
			return err
		}
		err, probe = retryErr, retryProbe
	}
	if !errors.Is(err, certpush.ErrOutcomeUnknown) {
		return err
	}
	if marker := ctx.Err(); marker != nil {
		if !errors.Is(err, marker) {
			err = errors.Join(err, marker)
		}
		return err
	}
	if !probe || errors.Is(err, context.Canceled) {
		return err
	}
	// Xen Orchestra observes a reset during rotation. Never assume it means
	// success, and do not replay a mutation of uncertain outcome.
	name := leaf.Subject.CommonName
	if len(leaf.DNSNames) > 0 {
		name = leaf.DNSNames[0]
	}
	verify, cancel := context.WithTimeout(ctx, d.confirmTimeout)
	defer cancel()
	// Verify may report a match when its deadline cuts a short settling
	// window off. That is insufficient to reconcile an uncertain write.
	if verified := certpush.Verify(verify, d.address, name, leafPEM); verified != nil || verify.Err() != nil || ctx.Err() != nil {
		// Keep the original uncertain mutation and safe causes. The
		// verification error can contain the target address/device data.
		if marker := ctx.Err(); marker != nil && !errors.Is(err, marker) {
			err = errors.Join(err, marker)
		} else if verify.Err() != nil && !errors.Is(err, verify.Err()) {
			err = errors.Join(err, verify.Err())
		}
		return devmsg.Wrap("xcpng: target certificate verification did not confirm the install", err)
	}
	return nil
}
