// Package apcnmc renews the web certificate of an APC (Schneider Electric)
// Network Management Card 3 (AP9640, AP9641, AP9643 and UPS models with an
// embedded NMC3) over SSH.
//
// It follows the NMC3 command-line flow Schneider Electric describes: the
// card makes the key and a CSR ("ssl csr"), the CA signs it, the signed
// certificate is copied back with SCP and installed ("ssl cert -i"), and the
// card reboots so the web server serves it. Rebooting the card doesn't
// affect the UPS output.
//
// The "ssl" command needs recent NMC3 firmware: if the card answers
// "Command Not Found", update it. NMC2 cards (AP9630, AP9631, AP9635) only
// take Schneider's .p15 format and aren't covered by this provider.
package apcnmc

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/envcfg"
	"github.com/dalali/certpush/internal/sshx"
)

// Config holds the settings for one card.
type Config struct {
	SSH sshx.Config
	// CSRFile and CertFile are the file names used on the card.
	// Defaults "certpush.csr" and "certpush.crt".
	CSRFile  string
	CertFile string
	// Reboot reboots the card after the import so the new certificate is
	// served. Default true.
	Reboot bool
	// HTTPSAddr is where the card serves HTTPS; default host:443.
	HTTPSAddr string
	// Prompt is the CLI prompt. Default "apc>".
	Prompt  string
	Timeout time.Duration
}

// EnvVars lists the settings for 'certpush devices'.
var EnvVars = []string{"CERTPUSH_APC_HOST", "CERTPUSH_APC_USER", "CERTPUSH_APC_PASSWORD or CERTPUSH_APC_KEY_FILE",
	"CERTPUSH_APC_KNOWN_HOSTS (optional)", "CERTPUSH_APC_INSECURE_HOST_KEY (optional)",
	"CERTPUSH_APC_REBOOT (optional, default true)", "CERTPUSH_APC_HTTPS_ADDR (optional)"}

// ConfigFromEnv reads the CERTPUSH_APC_* variables.
func ConfigFromEnv() (Config, error) {
	r := envcfg.New("apc", "APC")
	c := Config{
		SSH: sshx.Config{
			Host: r.Str("HOST", true), User: r.Str("USER", true),
			Password: r.Str("PASSWORD", false), KeyFile: r.Str("KEY_FILE", false),
			KnownHosts: r.Str("KNOWN_HOSTS", false), InsecureHostKey: r.Bool("INSECURE_HOST_KEY", false),
		},
		Reboot:    r.Bool("REBOOT", true),
		HTTPSAddr: r.Str("HTTPS_ADDR", false),
	}
	if err := r.Err(); err != nil {
		return c, err
	}
	if c.SSH.Password == "" && c.SSH.KeyFile == "" {
		return c, fmt.Errorf("apc: missing settings: CERTPUSH_APC_PASSWORD or CERTPUSH_APC_KEY_FILE")
	}
	return c, nil
}

// Device is an NMC3 card.
type Device struct{ cfg Config }

var _ certpush.CSRDevice = (*Device)(nil)

// New returns an NMC3 device.
func New(cfg Config) (*Device, error) {
	if cfg.SSH.Host == "" || cfg.SSH.User == "" {
		return nil, fmt.Errorf("apc: host and user are required")
	}
	if cfg.CSRFile == "" {
		cfg.CSRFile = "certpush.csr"
	}
	if cfg.CertFile == "" {
		cfg.CertFile = "certpush.crt"
	}
	if cfg.Prompt == "" {
		cfg.Prompt = "apc>"
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 2 * time.Minute
	}
	return &Device{cfg: cfg}, nil
}

// Name implements certpush.Device.
func (d *Device) Name() string { return "apc" }

// Address implements certpush.Device.
func (d *Device) Address() string {
	if d.cfg.HTTPSAddr != "" {
		return d.cfg.HTTPSAddr
	}
	return net.JoinHostPort(d.cfg.SSH.Hostname(), "443")
}

// checkCLI turns an NMC CLI answer into an error unless it reports E000.
func checkCLI(cmd, out string) error {
	if strings.Contains(out, "E000") {
		return nil
	}
	if strings.Contains(strings.ToLower(out), "command not found") {
		return fmt.Errorf("apc: %q: the card's firmware has no ssl command; update the NMC3 firmware", cmd)
	}
	return fmt.Errorf("apc: %q failed: %s", cmd, strings.TrimSpace(out))
}

// GenerateCSR has the card make a key and CSR and copies the CSR back.
func (d *Device) GenerateCSR(ctx context.Context, req certpush.CSRRequest) ([]byte, error) {
	if req.CommonName == "" {
		return nil, fmt.Errorf("apc: a common name is required")
	}
	client, err := sshx.Dial(ctx, d.cfg.SSH)
	if err != nil {
		return nil, fmt.Errorf("apc: %w", err)
	}
	defer client.Close()
	sh, err := sshx.OpenShell(client, d.cfg.Prompt, d.cfg.Timeout)
	if err != nil {
		return nil, fmt.Errorf("apc: %w", err)
	}
	defer sh.Close()
	args := []string{"ssl", "csr", "-CN", req.CommonName}
	if req.Country != "" {
		args = append(args, "-C", req.Country)
	}
	if req.Organization != "" {
		args = append(args, "-O", quoteArg(req.Organization))
	}
	seen := map[string]bool{}
	for _, n := range append([]string{req.CommonName}, req.AlternativeNames...) {
		if n != "" && !seen[n] {
			seen[n] = true
			args = append(args, "-san", n)
		}
	}
	args = append(args, d.cfg.CSRFile)
	cmd := strings.Join(args, " ")
	out, err := sh.Command(cmd, d.cfg.Timeout)
	if err != nil {
		return nil, fmt.Errorf("apc: %q: %w", cmd, err)
	}
	if err := checkCLI(cmd, out); err != nil {
		return nil, err
	}
	csr, err := sshx.SCPDownload(client, d.cfg.CSRFile)
	if err != nil {
		return nil, fmt.Errorf("apc: copy CSR from the card: %w", err)
	}
	if !strings.Contains(string(csr), "CERTIFICATE REQUEST") {
		return nil, fmt.Errorf("apc: %s on the card is not a PEM CSR", d.cfg.CSRFile)
	}
	return csr, nil
}

// ImportSigned copies the signed certificate to the card, installs it and
// reboots the card.
func (d *Device) ImportSigned(ctx context.Context, cert certpush.Certificate) error {
	client, err := sshx.Dial(ctx, d.cfg.SSH)
	if err != nil {
		return fmt.Errorf("apc: %w", err)
	}
	defer client.Close()
	if err := sshx.SCPUpload(client, d.cfg.CertFile, cert.FullChain(), 0o644); err != nil {
		return fmt.Errorf("apc: copy certificate to the card: %w", err)
	}
	sh, err := sshx.OpenShell(client, d.cfg.Prompt, d.cfg.Timeout)
	if err != nil {
		return fmt.Errorf("apc: %w", err)
	}
	defer sh.Close()
	cmd := "ssl cert -i " + d.cfg.CertFile
	out, err := sh.Command(cmd, d.cfg.Timeout)
	if err != nil {
		return fmt.Errorf("apc: %q: %w", cmd, err)
	}
	if err := checkCLI(cmd, out); err != nil {
		return err
	}
	if !d.cfg.Reboot {
		return nil
	}
	if err := sh.Send("reboot"); err != nil {
		return fmt.Errorf("apc: reboot: %w", err)
	}
	if _, err := sh.Expect("YES", 30*time.Second); err != nil {
		return fmt.Errorf("apc: reboot: no confirmation prompt: %w", err)
	}
	// The card drops the session as it restarts.
	_ = sh.Send("YES")
	time.Sleep(2 * time.Second)
	return nil
}

func quoteArg(s string) string {
	if strings.ContainsAny(s, " \t") {
		return `"` + strings.ReplaceAll(s, `"`, "") + `"`
	}
	return s
}
