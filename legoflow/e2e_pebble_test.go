//go:build e2e

// End-to-end test against Pebble, Let's Encrypt's ACME test server, with
// pebble-challtestsrv as the DNS server for real DNS-01 challenges. It runs
// the whole of Run: account registration, orders, DNS-01, issuance, ARI
// (renewal info and the replaces field), installs and verification by TLS
// handshake.
//
//	go install github.com/letsencrypt/pebble/v2/cmd/pebble@v2.10.3
//	go install github.com/letsencrypt/pebble/v2/cmd/pebble-challtestsrv@v2.10.3
//	PEBBLE_DIR=$(go env GOMODCACHE)/github.com/letsencrypt/pebble/v2@v2.10.3 \
//	  go test -tags e2e -run Pebble -v ./legoflow
//
// With CERTPUSH_E2E_SSH=1 it also installs on a real SSH host with the
// "ssh" provider, configured by the usual CERTPUSH_SSH_* variables (CI uses
// OpenSSH and nginx on the runner).
package legoflow

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/devices"
	"github.com/dalali/certpush/internal/testcert"
	"github.com/go-acme/lego/v4/certcrypto"
)

const (
	pebbleDir   = "https://localhost:14000/dir"
	pebbleMgmt  = "https://localhost:15000"
	challDNS    = "127.0.0.1:8053"
	challManage = "http://127.0.0.1:8055"
)

type pebbleEnv struct {
	roots   *x509.CertPool
	rootPEM []byte
	// interPEM is Pebble's intermediate. A device that serves the leaf
	// alone can only be verified by a client that already has it.
	interPEM []byte
	mgmt     *http.Client
	script   string
}

func startPebble(t *testing.T) *pebbleEnv {
	t.Helper()
	dir := os.Getenv("PEBBLE_DIR")
	pebble, err1 := exec.LookPath("pebble")
	chall, err2 := exec.LookPath("pebble-challtestsrv")
	if dir == "" || err1 != nil || err2 != nil {
		if os.Getenv("CERTPUSH_E2E_REQUIRE") != "" {
			ciFail(t, "setup", "configuration", nil)
		}
		t.Skip("pebble, pebble-challtestsrv or PEBBLE_DIR missing")
	}
	tmp := t.TempDir()
	cfg := map[string]any{"pebble": map[string]any{
		"listenAddress":                  "127.0.0.1:14000",
		"managementListenAddress":        "127.0.0.1:15000",
		"certificate":                    filepath.Join(dir, "test/certs/localhost/cert.pem"),
		"privateKey":                     filepath.Join(dir, "test/certs/localhost/key.pem"),
		"httpPort":                       5002,
		"tlsPort":                        5001,
		"ocspResponderURL":               "",
		"externalAccountBindingRequired": false,
		"retryAfter":                     map[string]int{"authz": 1, "order": 1},
		"keyAlgorithm":                   "ecdsa",
		"profiles":                       map[string]any{"default": map[string]any{"description": "default", "validityPeriod": 7776000}},
	}}
	cfgPath := filepath.Join(tmp, "pebble.json")
	data, _ := json.Marshal(cfg)
	if err := os.WriteFile(cfgPath, data, 0o600); err != nil {
		ciFail(t, "setup", "configuration", err)
	}
	run := func(name string, env []string, args ...string) {
		cmd := exec.Command(name, args...)
		cmd.Env = append(os.Environ(), env...)
		log, err := os.OpenFile(filepath.Join(tmp, filepath.Base(name)+".log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			ciFail(t, "setup", "configuration", err)
		}
		cmd.Stdout, cmd.Stderr = log, log
		if err := cmd.Start(); err != nil {
			_ = log.Close()
			ciFail(t, "setup", "configuration", err)
		}
		t.Cleanup(func() {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
			_ = log.Close()
		})
	}
	run(chall, nil, "-dnsserver", challDNS, "-management", "127.0.0.1:8055",
		"-http01", "", "-https01", "", "-tlsalpn01", "", "-doh", "")
	run(pebble, []string{"PEBBLE_VA_NOSLEEP=1", "PEBBLE_WFE_NONCEREJECT=0"}, "-config", cfgPath, "-dnsserver", challDNS)

	caPEM, err := os.ReadFile(filepath.Join(dir, "test/certs/pebble.minica.pem"))
	if err != nil {
		ciFail(t, "setup", "configuration", err)
	}
	minica := x509.NewCertPool()
	minica.AppendCertsFromPEM(caPEM)
	t.Setenv("LEGO_CA_CERTIFICATES", filepath.Join(dir, "test/certs/pebble.minica.pem"))
	t.Setenv("NO_PROXY", "localhost,127.0.0.1")
	t.Setenv("no_proxy", "localhost,127.0.0.1")
	mgmt := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{RootCAs: minica}}}

	// Wait for both, then fetch Pebble's (random) root: certificates it
	// issues chain to it, so it stands in for the system trust store.
	var rootPEM []byte
	deadline := time.Now().Add(20 * time.Second)
	for {
		resp, err := mgmt.Get(pebbleMgmt + "/roots/0")
		if err == nil {
			rootPEM, _ = io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode == 200 {
				break
			}
		}
		if time.Now().After(deadline) {
			ciFail(t, "readiness", "lifecycle", context.DeadlineExceeded)
		}
		time.Sleep(200 * time.Millisecond)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rootPEM) {
		ciFail(t, "readiness", "certificate", nil)
	}
	var interPEM []byte
	if resp, err := mgmt.Get(pebbleMgmt + "/intermediates/0"); err == nil {
		interPEM, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			interPEM = nil
		}
	}
	if len(interPEM) == 0 {
		ciFail(t, "readiness", "certificate", nil)
	}

	script := filepath.Join(tmp, "dns.sh")
	body := `#!/bin/sh
case "$1" in
present) exec curl -sf --noproxy '*' -X POST -d "{\"host\":\"$2\",\"value\":\"$3\"}" ` + challManage + `/set-txt ;;
cleanup) exec curl -sf --noproxy '*' -X POST -d "{\"host\":\"$2\"}" ` + challManage + `/clear-txt ;;
esac
`
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		ciFail(t, "setup", "configuration", err)
	}
	t.Setenv("EXEC_PATH", script)
	t.Setenv("EXEC_PROPAGATION_TIMEOUT", "30")
	t.Setenv("EXEC_POLLING_INTERVAL", "1")
	return &pebbleEnv{roots: roots, rootPEM: rootPEM, interPEM: interPEM, mgmt: mgmt, script: script}
}

// setRenewalInfo makes Pebble answer ARI for certPEM with a window that has
// already started, the way a CA asks for an early renewal.
func (p *pebbleEnv) openWindow(t *testing.T, certPEM []byte) {
	t.Helper()
	now := time.Now().UTC()
	ari := fmt.Sprintf(`{"suggestedWindow":{"start":%q,"end":%q}}`, now.Add(-2*time.Hour).Format(time.RFC3339), now.Add(-time.Hour).Format(time.RFC3339))
	body, _ := json.Marshal(map[string]string{"Certificate": string(certPEM), "ARIResponse": ari})
	resp, err := p.mgmt.Post(pebbleMgmt+"/set-renewal-info/", "application/json", strings.NewReader(string(body)))
	if err != nil {
		ciFail(t, "renewal", "issuance", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		ciFail(t, "renewal", "issuance", nil)
	}
}

// tlsDevice is a real TLS server on 127.0.0.1 that serves whatever was
// installed last, by upload (cert + key) or from its own CSR.
type tlsDevice struct {
	mu      sync.Mutex
	cert    *tls.Certificate
	csrKey  crypto.Signer
	addr    string
	csrMode bool
}

func newTLSDevice(t *testing.T, csrMode bool, name string) *tlsDevice {
	t.Helper()
	certPEM, keyPEM := testcert.SelfSigned(name) // a factory certificate with the right name
	c, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	d := &tlsDevice{cert: &c, csrMode: csrMode}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		d.mu.Lock()
		defer d.mu.Unlock()
		return d.cert, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	d.addr = ln.Addr().String()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _ = conn.(*tls.Conn).Handshake(); conn.Close() }()
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return d
}

func (d *tlsDevice) Name() string    { return "e2e" }
func (d *tlsDevice) Address() string { return d.addr }

func (d *tlsDevice) serve(certPEM []byte, key crypto.PrivateKey) error {
	var chain [][]byte
	rest := certPEM
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		chain = append(chain, b.Bytes)
	}
	if len(chain) == 0 {
		return fmt.Errorf("no certificate")
	}
	d.mu.Lock()
	d.cert = &tls.Certificate{Certificate: chain, PrivateKey: key}
	d.mu.Unlock()
	return nil
}

type e2eUploader struct{ *tlsDevice }

func (d e2eUploader) Install(_ context.Context, c certpush.Certificate) error {
	pair, err := tls.X509KeyPair(c.FullChain(), c.KeyPEM)
	if err != nil {
		return err
	}
	return d.serve(c.FullChain(), pair.PrivateKey)
}

type e2eCSR struct{ *tlsDevice }

func (d e2eCSR) GenerateCSR(_ context.Context, req certpush.CSRRequest) ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	d.csrKey = key
	d.mu.Unlock()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: req.CommonName}, DNSNames: req.AlternativeNames}, key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

func (d e2eCSR) ImportSigned(_ context.Context, c certpush.Certificate) error {
	d.mu.Lock()
	key := d.csrKey
	d.mu.Unlock()
	return d.serve(c.FullChain(), key)
}

// e2eVerifyTimeout is how long a device gets to serve a new certificate.
var e2eVerifyTimeout = 30 * time.Second

func pebbleOptions(dir string, domains ...string) Options {
	return Options{
		Email: "e2e@example.com", Domains: domains, DNSProvider: "exec", CADirURL: pebbleDir,
		DNSResolvers: []string{challDNS}, DNSSkipAuthoritativeCheck: true,
		AcceptTOS: true, StateDir: dir, Verify: true, VerifyTimeout: e2eVerifyTimeout,
	}
}

// lifecycle runs the same checks on any device: first issue over a factory
// certificate, no change when not due (renewal info from Pebble), renewal
// with "replaces" when the CA opens the window, and --force.
func lifecycle(t *testing.T, p *pebbleEnv, dev certpush.Device, domains ...string) {
	lifecycleChecking(t, p, dev, nil, domains...)
}

// lifecycleChecking returns the options so later checks can use the same
// ACME account and renewal state.
func lifecycleChecking(t *testing.T, p *pebbleEnv, dev certpush.Device, check func(string, certpush.Certificate), domains ...string) Options {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	o := pebbleOptions(dir, domains...)

	res, err := Run(ctx, dev, o)
	if err != nil || !res.Renewed {
		ciFail(t, "first-install", "lifecycle", err)
	}
	first, err := certpush.LeafFromPEM(res.Certificate.CertPEM)
	if err != nil {
		ciFail(t, "first-install", "certificate", err)
	}
	if err := first.VerifyHostname(domains[0]); err != nil {
		ciFail(t, "first-install", "certificate", err)
	}
	if check != nil {
		check("first issue", res.Certificate)
	}
	firstCert := res.Certificate
	t.Log("first install passed")

	res, err = Run(ctx, dev, o)
	if err != nil || res.Renewed || !strings.Contains(res.Reason, "the CA suggests") {
		ciFail(t, "recheck", "lifecycle", err)
	}
	if check != nil {
		check("not due", firstCert)
	}
	t.Log("not-due check passed")

	p.openWindow(t, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: first.Raw}))
	res, err = Run(ctx, dev, o)
	if err != nil || !res.Renewed || !strings.Contains(res.Reason, "renewal info says to renew") {
		ciFail(t, "renewal", "lifecycle", err)
	}
	second, err := certpush.LeafFromPEM(res.Certificate.CertPEM)
	if err != nil || second.SerialNumber.Cmp(first.SerialNumber) == 0 {
		ciFail(t, "renewal", "certificate", nil)
	}
	if check != nil {
		check("ARI renewal", res.Certificate)
	}
	t.Log("ARI renewal passed")

	o.Force = true
	res, err = Run(ctx, dev, o)
	if err != nil || !res.Renewed {
		ciFail(t, "renewal", "lifecycle", err)
	}
	if check != nil {
		check("forced renewal", res.Certificate)
	}
	return o
}

func TestPebbleUploadDevice(t *testing.T) {
	p := startPebble(t)
	setTrust(t, p.roots)
	dev := e2eUploader{newTLSDevice(t, false, "up.certpush.test")}
	lifecycleChecking(t, p, dev, issuedChainCheck(t, dev, "up.certpush.test"), "up.certpush.test", "up2.certpush.test")
}

func TestPebbleCSRDevice(t *testing.T) {
	p := startPebble(t)
	setTrust(t, p.roots)
	dev := e2eCSR{newTLSDevice(t, true, "bmc.certpush.test")}
	lifecycle(t, p, dev, "bmc.certpush.test")
}

func TestPebbleKeyTypes(t *testing.T) {
	p := startPebble(t)
	setTrust(t, p.roots)
	for name, kt := range KeyTypes {
		t.Run(name, func(t *testing.T) {
			dev := e2eUploader{newTLSDevice(t, false, "kt.certpush.test")}
			o := pebbleOptions(t.TempDir(), "kt-"+name+".certpush.test")
			o.KeyType = kt
			res, err := Run(context.Background(), dev, o)
			if err != nil || !res.Renewed {
				t.Fatalf("renewed=%v reason=%q: %v", res.Renewed, res.Reason, err)
			}
		})
	}
}

// TestPebbleEnvDevice runs the whole life on a real device or real
// software, chosen by CERTPUSH_E2E_DEVICE (a provider name such as ssh,
// cockpit, openwrt, proxmox or redfish) and configured by that provider's
// usual CERTPUSH_* variables. CERTPUSH_E2E_DOMAIN names the certificate.
// CI runs it against OpenSSH + nginx, Cockpit, OpenWrt, Proxmox VE and an
// OpenBMC Redfish server.
func TestPebbleEnvDevice(t *testing.T) {
	name := strings.TrimSpace(os.Getenv("CERTPUSH_E2E_DEVICE"))
	if name == "" {
		// The generic Pebble suite requires its test CA without requiring
		// a separately configured device. Real-device jobs can opt in to
		// both preconditions.
		if os.Getenv("CERTPUSH_E2E_REQUIRE_DEVICE") != "" {
			ciFail(t, "setup", "configuration", nil)
		}
		t.Skip("CERTPUSH_E2E_DEVICE not set")
	}
	domain := os.Getenv("CERTPUSH_E2E_DOMAIN")
	if domain == "" {
		domain = name + ".certpush.test"
	}
	p := startPebble(t)
	setTrust(t, p.roots)
	// Pebble makes a new root each time. A provider that must send it to the
	// device (netapp) finds it in this file, named by its own setting too.
	if f := os.Getenv("CERTPUSH_E2E_ROOT_FILE"); f != "" {
		if err := os.WriteFile(f, p.rootPEM, 0o600); err != nil {
			ciFail(t, "setup", "configuration", err)
		}
	}
	dev, err := devices.NewFromEnv(name)
	if err != nil {
		ciFail(t, "setup", "configuration", err)
	}
	// Software that a set-up script started on this machine opts in: nothing
	// elsewhere may get the test certificates.
	if os.Getenv("CERTPUSH_E2E_LOOPBACK") != "" {
		ssh := os.Getenv("CERTPUSH_SSH_HOST")
		if name == "traefik" {
			ssh = net.JoinHostPort(os.Getenv("CERTPUSH_TRAEFIK_HOST"), os.Getenv("CERTPUSH_TRAEFIK_PORT"))
		}
		if !isLoopbackFixtureAddress(ssh) || !isLoopbackFixtureAddress(dev.Address()) {
			ciFail(t, "setup", "configuration", nil)
		}
	}
	if v := os.Getenv("CERTPUSH_E2E_VERIFY_TIMEOUT"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			ciFail(t, "setup", "configuration", err)
		}
		e2eVerifyTimeout = d
	}
	// Exact-chain fixtures opt in; other providers retain their existing
	// chain-length expectations (some legitimately serve only the leaf).
	exactChain := os.Getenv("CERTPUSH_E2E_EXACT_CHAIN") != ""
	if exactChain {
		lifecycleChecking(t, p, dev, issuedChainCheck(t, dev, domain), domain)
	} else {
		lifecycle(t, p, dev, domain)
	}
	checkChain(t, dev, domain)

	// The lifecycle uses the default RSA key; install an ECDSA one too
	// (devices that make their own CSR choose their key themselves).
	if _, ok := dev.(certpush.Uploader); ok {
		o := pebbleOptions(t.TempDir(), domain)
		o.KeyType = certcrypto.EC256
		o.Force = true
		rsaOnly := os.Getenv("CERTPUSH_E2E_RSA_ONLY") != ""
		var previous *x509.Certificate
		if rsaOnly {
			ctx, cancel := context.WithTimeout(context.Background(), e2eVerifyTimeout)
			var err error
			previous, err = certpush.Served(ctx, dev.Address(), domain)
			cancel()
			if err != nil {
				ciFail(t, "verification", "certificate", err)
			}
		}
		res, err := Run(context.Background(), dev, o)
		if rsaOnly {
			// The device takes RSA keys only: certpush must refuse the
			// ECDSA certificate before it changes anything.
			if err == nil || !strings.Contains(err.Error(), "RSA keys only") {
				ciFail(t, "ecdsa-install", "lifecycle", err)
			}
			t.Log("ECDSA run refused as expected")
			ctx, cancel := context.WithTimeout(context.Background(), e2eVerifyTimeout)
			current, err := certpush.Served(ctx, dev.Address(), domain)
			cancel()
			if err != nil || !current.Equal(previous) {
				ciFail(t, "verification", "certificate", err)
			}
			checkChain(t, dev, domain)
			return
		}
		if err != nil || !res.Renewed {
			ciFail(t, "ecdsa-install", "lifecycle", err)
		}
		leaf, err := certpush.LeafFromPEM(res.Certificate.CertPEM)
		if err != nil {
			ciFail(t, "verification", "certificate", err)
		}
		if _, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok {
			ciFail(t, "ecdsa-install", "certificate", nil)
		}
		// Observe the listener again after ECDSA rotation; a correct issued
		// key (or even a correct served leaf) does not prove the chain is intact.
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		chain, err := certpush.ServedChain(ctx, dev.Address(), domain)
		cancel()
		if err != nil {
			ciFail(t, "verification", "certificate", err)
		}
		if err := validateRotatedChain(chain, res.Certificate, os.Getenv("CERTPUSH_E2E_CHAIN") != "", exactChain); err != nil {
			ciFail(t, "verification", "certificate", err)
		}
		t.Logf("ECDSA run passed; served chain: %d certificates", len(chain))
	}
}

// validateRotatedChain applies the generic chain requirement and checks the
// expected leaf; fixtures that must serve the issued bundle compare every
// certificate in order instead of merely counting intermediates.
func validateRotatedChain(got []*x509.Certificate, issued certpush.Certificate, requireIntermediate, exact bool) error {
	if exact {
		return matchIssuedChain(got, issued.FullChain())
	}
	leaf, err := certpush.LeafFromPEM(issued.CertPEM)
	if err != nil {
		return fmt.Errorf("invalid issued leaf: %w", err)
	}
	if len(got) == 0 || !got[0].Equal(leaf) {
		return fmt.Errorf("served leaf differs from the issued leaf")
	}
	if requireIntermediate && len(got) < 2 {
		return fmt.Errorf("the device serves the leaf without its intermediate")
	}
	return nil
}

// checkChain fails when CERTPUSH_E2E_CHAIN is set and the device serves the
// leaf without its intermediate: clients that don't fetch missing
// intermediates would then refuse it.
func checkChain(t *testing.T, dev certpush.Device, domain string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	chain, err := certpush.ServedChain(ctx, dev.Address(), domain)
	if err != nil {
		ciFail(t, "verification", "certificate", err)
	}
	t.Logf("served chain: %d certificates", len(chain))
	if os.Getenv("CERTPUSH_E2E_CHAIN") != "" && len(chain) < 2 {
		ciFail(t, "verification", "certificate", nil)
	}
}

func setTrust(t *testing.T, roots *x509.CertPool) {
	old := trustRoots
	trustRoots = roots
	t.Cleanup(func() { trustRoots = old })
}
