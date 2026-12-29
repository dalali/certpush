// Command certpush installs TLS certificates onto devices that can't run an
// ACME client: BMCs, hypervisors, NAS boxes, firewalls, load balancers, UPS
// cards and anything reachable over SSH.
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/go-acme/lego/v4/lego"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/devices"
	"github.com/dalali/certpush/legoflow"
)

// version is set by a release build.
var version = "dev"

// versionString is version or, in a build without one ("go install"), the
// module version or commit that Go recorded.
func versionString(info *debug.BuildInfo, ok bool) string {
	if version != "dev" || !ok {
		return version
	}
	if v := info.Main.Version; v != "" && v != "(devel)" {
		return v
	}
	for _, s := range info.Settings {
		if s.Key == "vcs.revision" && s.Value != "" {
			return version + " (commit " + s.Value + ")"
		}
	}
	return version
}

const usage = `certpush: install TLS certificates on devices that can't run ACME themselves.

Usage:
  certpush devices                         list device types and their settings
  certpush run     --device D --domains a.example.com --email you@example.com --dns cloudflare --accept-tos
                                           renew with lego (DNS-01) and install, only when due;
                                           run it twice a day (--force renews anyway)
  certpush install --device D --cert fullchain.pem --key key.pem
                                           install an existing certificate (upload devices)
  certpush install --device D --from-lego-env
                                           same, as a lego --deploy-hook (v5) or --renew-hook (v4)
  certpush csr     --device D --cn bmc01.example.com [--san a,b] [--out bmc01.csr]
                                           ask a CSR device for a signing request
  certpush import  --device D --cert signed.pem
                                           import a certificate signed from that CSR
  certpush verify  --addr host:443 --cert cert.pem [--timeout 2m]
                                           check which certificate a host serves
  certpush version

Device settings come from CERTPUSH_<DEVICE>_* environment variables; DNS
provider credentials use lego's usual variables (for example CF_DNS_API_TOKEN).
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stopOnSignal(cancel)

	var err error
	switch os.Args[1] {
	case "devices":
		listDevices()
	case "run":
		err = cmdRun(ctx, os.Args[2:])
	case "install":
		err = cmdInstall(ctx, os.Args[2:])
	case "csr":
		err = cmdCSR(ctx, os.Args[2:])
	case "import":
		err = cmdImport(ctx, os.Args[2:])
	case "verify":
		err = cmdVerify(ctx, os.Args[2:])
	case "version", "--version":
		fmt.Println("certpush", versionString(debug.ReadBuildInfo()))
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "certpush:", strings.TrimPrefix(err.Error(), "certpush: "))
		var u usageError
		if errors.As(err, &u) {
			os.Exit(2)
		}
		os.Exit(1)
	}
}

// stopOnSignal cancels the run at the first Ctrl-C or SIGTERM, so certpush
// stops at the next step that can stop. A second one ends certpush at
// once, also while lego waits. Nothing is printed unless a signal came.
func stopOnSignal(cancel context.CancelFunc) {
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sig
		signal.Reset(os.Interrupt, syscall.SIGTERM)
		fmt.Fprintln(os.Stderr, "certpush: stopping after the current step; press Ctrl-C again to quit now")
		cancel()
	}()
}

// usageError is a mistake in the command line: certpush exits with 2.
type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

// parseFlags parses args and refuses words left over after the flags: Go's
// flag parser stops at the first word that isn't a flag, so everything after
// it (a space after a comma in --domains, or "--verify false") would be
// dropped without a word. Durations must be more than zero.
func parseFlags(fs *flag.FlagSet, args []string, durations ...*time.Duration) error {
	_ = fs.Parse(args)
	if fs.NArg() > 0 {
		return usageError{fmt.Sprintf("%s: unexpected %q: flags take one word each (no space after a comma; write --verify=false, not --verify false)", fs.Name(), fs.Arg(0))}
	}
	for _, d := range durations {
		if *d <= 0 {
			return usageError{fmt.Sprintf("%s: a timeout must be more than 0 (to skip the check, use --verify=false)", fs.Name())}
		}
	}
	return nil
}

func listDevices() {
	for _, d := range devices.List() {
		fmt.Printf("%-11s %-7s %s [%s]\n", d.Name, d.Kind, d.Summary, d.Status)
		for _, e := range d.EnvVars {
			fmt.Printf("            %s\n", e)
		}
	}
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func cmdRun(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	device := fs.String("device", "", "device type (see 'certpush devices')")
	domains := fs.String("domains", "", "comma-separated names; the first is the common name")
	email := fs.String("email", "", "ACME account email")
	dnsName := fs.String("dns", "", "lego DNS provider name, for example cloudflare")
	resolvers := fs.String("dns-resolvers", "", "comma-separated DNS servers (host:port) to check the challenge record with, like lego's --dns.resolvers")
	skipANS := fs.Bool("dns-skip-authoritative-check", false, "don't require every authoritative name server to have the record, like lego's --dns.propagation-disable-ans")
	propWait := fs.Duration("dns-propagation-wait", 0, "once lego's propagation check sees the challenge record, wait this long before asking the CA to validate (for example 60s for DNS hosts whose servers are slow to agree; unlike lego's --dns.propagation-wait, it waits once, not before every check)")
	acceptTOS := fs.Bool("accept-tos", false, "you accept the CA's terms of service")
	server := fs.String("server", lego.LEDirectoryProduction, "ACME directory URL")
	staging := fs.Bool("staging", false, "use Let's Encrypt staging (for testing)")
	stateDir := fs.String("state-dir", "", "where the ACME account key and the last installed certificate are kept (default ~/.certpush)")
	force := fs.Bool("force", false, "get a new certificate even if the current one isn't due")
	keyType := fs.String("key-type", "rsa2048", "key type for upload devices: rsa2048, rsa3072, rsa4096, ec256, ec384")
	verify := fs.Bool("verify", true, "check that the device serves the new certificate")
	timeout := fs.Duration("verify-timeout", 3*time.Minute, "how long to wait for the device to serve it")
	if err := parseFlags(fs, args, timeout); err != nil {
		return err
	}

	kt, err := legoflow.ParseKeyType(*keyType)
	if err != nil {
		return err
	}
	dev, err := devices.NewFromEnv(*device)
	if err != nil {
		return err
	}
	ca := *server
	if *staging {
		ca = lego.LEDirectoryStaging
	}
	warnInsecureManagementTLS(os.Stderr, *device)
	res, err := runFlow(ctx, dev, legoflow.Options{
		Email: *email, Domains: splitList(*domains), DNSProvider: *dnsName, CADirURL: ca,
		DNSResolvers: splitList(*resolvers), DNSSkipAuthoritativeCheck: *skipANS, DNSPropagationWait: *propWait,
		AcceptTOS: *acceptTOS, StateDir: *stateDir, KeyType: kt,
		Force: *force, Verify: *verify, VerifyTimeout: *timeout,
	})
	if err != nil && !res.Renewed {
		// Nothing was installed; the error says why. Don't print "no change".
		return err
	}
	reportRun(os.Stdout, dev, res)
	return err
}

// runFlow is legoflow.Run; tests check the options the flags give it.
var runFlow = legoflow.Run

// reportRun prints what a run did. It runs even when the run failed after
// installing, so the device's follow-up note (for example "select the new
// certificate in the GUI") shows exactly when verification fails.
func reportRun(w io.Writer, dev certpush.Device, res legoflow.Result) {
	if !res.Renewed {
		if res.Reason != "" {
			fmt.Fprintf(w, "%s: no change, %s\n", dev.Address(), res.Reason)
		}
		return
	}
	fmt.Fprintf(w, "renewed: %s\n", res.Reason)
	if n, ok := dev.(interface{ Note() string }); ok && n.Note() != "" {
		fmt.Fprintln(w, n.Note())
	}
	for _, n := range res.Notes {
		fmt.Fprintln(w, n)
	}
	if leaf, err := certpush.LeafFromPEM(res.Certificate.CertPEM); err == nil {
		fmt.Fprintf(w, "installed certificate for %s on %s, valid until %s\n", strings.Join(leaf.DNSNames, ", "), dev.Address(), leaf.NotAfter.Format(time.RFC3339))
	}
}

func readFile(path, what string) ([]byte, error) {
	if path == "" {
		return nil, fmt.Errorf("--%s is required", what)
	}
	return os.ReadFile(path)
}

// legoHookPaths returns the certificate and key paths lego hands its hooks:
// lego v5 names them LEGO_HOOK_CERT_PATH and LEGO_HOOK_CERT_KEY_PATH, v4
// LEGO_CERT_PATH and LEGO_CERT_KEY_PATH. The v5 names win when both are set.
func legoHookPaths(getenv func(string) string) (cert, key string) {
	// Both paths come from the same lego version's variables.
	if c := getenv("LEGO_HOOK_CERT_PATH"); c != "" {
		return c, getenv("LEGO_HOOK_CERT_KEY_PATH")
	}
	return getenv("LEGO_CERT_PATH"), getenv("LEGO_CERT_KEY_PATH")
}

// traditionalKey turns a PKCS #8 private key ("PRIVATE KEY", which lego v5
// writes) into the form certpush run sends and devices are tested with:
// PKCS #1 for RSA, SEC 1 for EC. Other keys are returned as they are.
func traditionalKey(keyPEM []byte) ([]byte, error) {
	b, _ := pem.Decode(keyPEM)
	if b == nil || b.Type != "PRIVATE KEY" {
		return keyPEM, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err != nil {
		return nil, errors.New("--key: the PKCS #8 private key can't be read")
	}
	switch k := k.(type) {
	case *rsa.PrivateKey:
		return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}), nil
	case *ecdsa.PrivateKey:
		der, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			return nil, errors.New("--key: the EC private key can't be converted")
		}
		return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), nil
	}
	return keyPEM, nil
}

func cmdInstall(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("install", flag.ExitOnError)
	device := fs.String("device", "", "device type")
	certPath := fs.String("cert", "", "certificate or full chain (PEM)")
	keyPath := fs.String("key", "", "private key (PEM)")
	chainPath := fs.String("chain", "", "intermediates (PEM), if not already in --cert")
	fromLego := fs.Bool("from-lego-env", false, "read paths from a lego hook's environment: LEGO_HOOK_CERT_PATH and LEGO_HOOK_CERT_KEY_PATH (lego v5), or LEGO_CERT_PATH and LEGO_CERT_KEY_PATH (lego v4)")
	verify := fs.Bool("verify", true, "check that the device serves the new certificate")
	timeout := fs.Duration("verify-timeout", 3*time.Minute, "how long to wait for the device to serve it")
	if err := parseFlags(fs, args, timeout); err != nil {
		return err
	}

	if *fromLego {
		*certPath, *keyPath = legoHookPaths(os.Getenv)
	}
	dev, err := devices.NewFromEnv(*device)
	if err != nil {
		return err
	}
	up, ok := dev.(certpush.Uploader)
	if !ok {
		return fmt.Errorf("%s keeps its own key: use 'certpush csr' and 'certpush import', or 'certpush run'", dev.Name())
	}
	var cert certpush.Certificate
	if cert.CertPEM, err = readFile(*certPath, "cert"); err != nil {
		return err
	}
	if cert.KeyPEM, err = readFile(*keyPath, "key"); err != nil {
		return err
	}
	if cert.KeyPEM, err = traditionalKey(cert.KeyPEM); err != nil {
		return err
	}
	chainGiven := false
	fs.Visit(func(f *flag.Flag) { chainGiven = chainGiven || f.Name == "chain" })
	if chainGiven {
		if *chainPath == "" {
			return errors.New("--chain requires a file path")
		}
		if cert.ChainPEM, err = os.ReadFile(*chainPath); err != nil {
			return err
		}
		if len(cert.ChainPEM) == 0 {
			return errors.New("--chain holds no certificate")
		}
	}
	if err := checkPair(&cert); err != nil {
		return err
	}
	warnInsecureManagementTLS(os.Stderr, *device)
	if err := up.Install(ctx, cert); err != nil {
		return err
	}
	return maybeVerify(ctx, *verify, *timeout, dev, cert.CertPEM)
}

// checkPair keeps only certificate blocks in the certificate and chain (a
// combined file can hold the private key too, which must not go into a file
// that isn't private), and refuses a key that doesn't belong to the
// certificate, before the device is touched.
func checkPair(c *certpush.Certificate) error {
	certPEM, certs, err := parsedCertificatePEM(c.CertPEM, "--cert")
	if err != nil {
		return err
	}
	var chainPEM []byte
	if len(c.ChainPEM) != 0 {
		var extras []*x509.Certificate
		chainPEM, extras, err = parsedCertificatePEM(c.ChainPEM, "--chain")
		if err != nil {
			return err
		}
		certs = append(certs, extras...)
	}
	leaf, _ := certpush.SplitLeaf(certPEM)
	if _, err := tls.X509KeyPair(leaf, c.KeyPEM); err != nil {
		return errors.New("--key doesn't belong to the first certificate in --cert (the device's own certificate must come first, then the intermediates), or isn't a private key")
	}
	if err := validateCertificateLinks(certs); err != nil {
		return err
	}
	c.CertPEM, c.ChainPEM = certPEM, chainPEM
	return nil
}

// validateCertificateLinks checks the supplied leaf-to-issuer order without
// consulting system trust or requiring a self-signed root to be present.
func validateCertificateLinks(certs []*x509.Certificate) error {
	for i := 1; i < len(certs); i++ {
		child, issuer := certs[i-1], certs[i]
		if !bytes.Equal(child.RawIssuer, issuer.RawSubject) || child.CheckSignatureFrom(issuer) != nil {
			return fmt.Errorf("certificate %d is not issued by certificate %d; supply the leaf first, then its issuers", i, i+1)
		}
	}
	return nil
}

func onlyCertificates(data []byte) []byte {
	var out []byte
	for {
		var b *pem.Block
		b, data = pem.Decode(data)
		if b == nil {
			return out
		}
		if b.Type == "CERTIFICATE" {
			out = append(out, pem.EncodeToMemory(b)...)
		}
	}
}

func cmdCSR(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("csr", flag.ExitOnError)
	device := fs.String("device", "", "device type")
	cn := fs.String("cn", "", "common name")
	san := fs.String("san", "", "comma-separated alternative names (the common name is added)")
	out := fs.String("out", "", "write the CSR here instead of stdout")
	org := fs.String("org", "", "organization (optional)")
	country := fs.String("country", "", "two-letter country code (optional)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}

	if strings.TrimSpace(*cn) == "" {
		return usageError{"csr: --cn requires a non-blank common name"}
	}

	dev, err := devices.NewFromEnv(*device)
	if err != nil {
		return err
	}
	cd, ok := dev.(certpush.CSRDevice)
	if !ok {
		return fmt.Errorf("%s takes an uploaded key; use 'certpush install'", dev.Name())
	}
	names := append([]string{*cn}, splitList(*san)...)
	warnInsecureManagementTLS(os.Stderr, *device)
	csr, err := cd.GenerateCSR(ctx, certpush.CSRRequest{CommonName: *cn, AlternativeNames: names, Organization: *org, Country: *country})
	if err != nil {
		return err
	}
	if *out == "" {
		_, err = os.Stdout.Write(csr)
		return err
	}
	if err := os.WriteFile(*out, csr, 0o644); err != nil {
		return err
	}
	fmt.Printf("wrote the signing request to %s; have a CA sign it, then run: certpush import --device %s --cert <the signed certificate>\n", *out, *device)
	return nil
}

func cmdImport(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("import", flag.ExitOnError)
	device := fs.String("device", "", "device type")
	certPath := fs.String("cert", "", "certificate signed from the device's CSR, with chain (PEM)")
	verify := fs.Bool("verify", true, "check that the device serves the new certificate")
	timeout := fs.Duration("verify-timeout", 3*time.Minute, "how long to wait for the device to serve it")
	if err := parseFlags(fs, args, timeout); err != nil {
		return err
	}

	dev, err := devices.NewFromEnv(*device)
	if err != nil {
		return err
	}
	cd, ok := dev.(certpush.CSRDevice)
	if !ok {
		return fmt.Errorf("%s takes an uploaded key; use 'certpush install'", dev.Name())
	}
	pemData, err := readFile(*certPath, "cert")
	if err != nil {
		return err
	}
	pemData, err = signedCertificatePEM(pemData)
	if err != nil {
		return err
	}
	warnInsecureManagementTLS(os.Stderr, *device)
	if err := cd.ImportSigned(ctx, certpush.Certificate{CertPEM: pemData}); err != nil {
		return err
	}
	return maybeVerify(ctx, *verify, *timeout, dev, pemData)
}

// signedCertificatePEM filters combined files and validates the supplied
// certificate links before a CSR provider can change the device.
func signedCertificatePEM(data []byte) ([]byte, error) {
	filtered, certs, err := parsedCertificatePEM(data, "--cert")
	if err != nil {
		return nil, err
	}
	if err := validateCertificateLinks(certs); err != nil {
		return nil, err
	}
	return filtered, nil
}

func parsedCertificatePEM(data []byte, label string) ([]byte, []*x509.Certificate, error) {
	// pem.Decode can silently skip malformed armor. Count declared
	// certificate blocks too so an invalid intermediate cannot disappear.
	declared := 0
	for line := range bytes.SplitSeq(data, []byte("\n")) {
		if bytes.Equal(bytes.TrimSpace(line), []byte("-----BEGIN CERTIFICATE-----")) {
			declared++
		}
	}
	filtered := onlyCertificates(data)
	var certs []*x509.Certificate
	for rest := filtered; len(rest) != 0; {
		position := len(certs) + 1
		block, tail := pem.Decode(rest)
		if block == nil {
			return nil, nil, fmt.Errorf("%s certificate %d is not valid PEM", label, position)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("%s certificate %d is not valid X.509", label, position)
		}
		certs = append(certs, cert)
		rest = tail
	}
	if declared != len(certs) {
		return nil, nil, fmt.Errorf("%s contains a malformed PEM certificate block", label)
	}
	if len(certs) == 0 {
		return nil, nil, fmt.Errorf("%s holds no certificate", label)
	}
	return filtered, certs, nil
}

// printNote shows a provider's follow-up instruction, if it has one.
func printNote(dev certpush.Device) {
	if n, ok := dev.(interface{ Note() string }); ok && n.Note() != "" {
		fmt.Println(n.Note())
	}
}

func maybeVerify(ctx context.Context, on bool, timeout time.Duration, dev certpush.Device, certPEM []byte) error {
	printNote(dev)
	if !on {
		fmt.Println("installed; verification skipped")
		return nil
	}
	leaf, err := certpush.LeafFromPEM(certPEM)
	if err != nil {
		return err
	}
	name := leaf.Subject.CommonName
	if len(leaf.DNSNames) > 0 {
		name = leaf.DNSNames[0]
	}
	vctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := certpush.Verify(vctx, dev.Address(), name, certPEM); err != nil {
		return fmt.Errorf("installed, but verification failed: %w", err)
	}
	fmt.Printf("installed and verified: %s serves the new certificate (valid until %s)\n", dev.Address(), leaf.NotAfter.Format(time.RFC3339))
	return nil
}

// hostOf returns the host part of host:port, IPv6 literals included.
func hostOf(addr string) string {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return strings.Trim(addr, "[]")
}

func cmdVerify(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	addr := fs.String("addr", "", "host:port")
	certPath := fs.String("cert", "", "expected certificate (PEM); omit to just print what is served")
	serverName := fs.String("server-name", "", "SNI name (default: host from --addr)")
	timeout := fs.Duration("timeout", 30*time.Second, "how long to keep trying")
	if err := parseFlags(fs, args, timeout); err != nil {
		return err
	}
	if *addr == "" {
		return errors.New("--addr is required")
	}
	if *serverName == "" {
		*serverName = hostOf(*addr)
	}
	vctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	if *certPath == "" {
		c, err := certpush.Served(vctx, *addr, *serverName)
		if err != nil {
			return err
		}
		if c.Subject.CommonName != "" {
			fmt.Println("subject:", c.Subject.CommonName)
		}
		fmt.Printf("names: %s\nissuer: %s\nexpires: %s\nsha256: %s\n",
			strings.Join(c.DNSNames, ", "), c.Issuer.CommonName, c.NotAfter.Format(time.RFC3339), certpush.Fingerprint(c))
		return nil
	}
	pemData, err := os.ReadFile(*certPath)
	if err != nil {
		return err
	}
	if err := certpush.Verify(vctx, *addr, *serverName, pemData); err != nil {
		return err
	}
	fmt.Println("ok:", *addr, "serves the expected certificate")
	return nil
}
