// Package apcnmc renews the web certificate of an APC (Schneider Electric)
// Network Management Card 3 (AP9640, AP9641, AP9643 and UPS models with an
// embedded NMC3) over SSH.
//
// It uses the NMC3 command-line steps from Schneider Electric's NMC3 CLI
// Guide (990-91149): "ssl csr -CN ..." has the card make a CSR with its
// current key and save it in its ssl folder, the CA signs it, the signed
// certificate is copied into that folder with SCP and installed with
// "ssl cert -i", and "reboot -Y" restarts the card's management interface
// so the web server picks it up. The UPS keeps powering its load meanwhile.
//
// Like the open-source apc-p15-tool, which installs certificates on NMC3
// cards over SSH, every step uses its own SSH connection and the SCP
// transfers don't wait for an exit status.
//
// The "ssl" command needs recent NMC3 firmware: if the card answers
// "Command Not Found", update it. NMC2 cards (AP9630, AP9631, AP9635) only
// take Schneider's .p15 format and aren't covered by this provider.
package apcnmc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/envcfg"
	"github.com/dalali/certpush/internal/sshx"
)

// Config holds the settings for one card.
type Config struct {
	SSH sshx.Config
	// CSRFile and CertFile are the file names used on the card. A bare name
	// is in the card's ssl directory. Defaults "certpush.csr" and
	// "certpush.crt".
	CSRFile  string
	CertFile string
	// Reboot reboots the card after the import so the new certificate is
	// served. ConfigFromEnv sets it to true unless CERTPUSH_APC_REBOOT says
	// otherwise; New does not change it, so library callers must set it.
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

var codeRE = regexp.MustCompile(`E\d{3}`)

// checkCLI turns an NMC CLI answer into an error unless it reports success.
// The CLI guide numbers its answers: E000, E001 and E002 mean the command
// worked (E002: it takes effect after a reboot); E1xx and E2xx are errors.
func checkCLI(cmd, out string) error {
	switch codeRE.FindString(out) {
	case "E000", "E001", "E002":
		return nil
	case "E101":
		return devmsg.Own(fmt.Sprintf("apc: %q: the card's firmware has no ssl command; update the NMC3 firmware", cmd))
	}
	if strings.Contains(strings.ToLower(out), "command not found") {
		return devmsg.Own(fmt.Sprintf("apc: %q: the card's firmware has no ssl command; update the NMC3 firmware", cmd))
	}
	if code := codeRE.FindString(out); code != "" {
		// A response code from the CLI guide: E followed by three digits.
		return devmsg.Said(fmt.Sprintf("apc: %q failed (%s)", cmd, code), out)
	}
	return devmsg.Said(fmt.Sprintf("apc: %q failed", cmd), out)
}

// onCard returns the path of a card file: bare names are in the ssl directory.
func onCard(name string) string {
	if strings.Contains(name, "/") {
		return name
	}
	return "/ssl/" + name
}

// run sends one CLI command on its own SSH connection.
func (d *Device) run(ctx context.Context, cmd string) (string, error) {
	client, err := sshx.Dial(ctx, d.cfg.SSH)
	if err != nil {
		return "", fmt.Errorf("apc: %w", err)
	}
	defer client.Close()
	sh, err := sshx.OpenShell(client, d.cfg.Prompt, d.cfg.Timeout)
	if err != nil {
		return "", fmt.Errorf("apc: %w", err)
	}
	defer sh.Close()
	out, err := sh.Command(cmd, d.cfg.Timeout)
	if err != nil {
		return out, fmt.Errorf("apc: %q: %w", cmd, err)
	}
	return out, checkCLI(cmd, out)
}

// GenerateCSR has the card make a CSR with its key and copies the CSR back.
func (d *Device) GenerateCSR(ctx context.Context, req certpush.CSRRequest) ([]byte, error) {
	if req.CommonName == "" {
		return nil, fmt.Errorf("apc: a common name is required")
	}
	// The values go on one CLI line: a line break would end the command
	// early, so values with control characters are refused, and each value
	// with a space is quoted.
	for _, v := range append([]string{req.CommonName, req.Organization, req.OrgUnit, req.Country}, req.AlternativeNames...) {
		if strings.IndexFunc(v, unicode.IsControl) >= 0 {
			return nil, fmt.Errorf("apc: a CSR value holds a control character")
		}
	}
	args := []string{"ssl", "csr", "-CN", quoteArg(req.CommonName)}
	if req.Organization != "" {
		args = append(args, "-O", quoteArg(req.Organization))
	}
	if req.OrgUnit != "" {
		args = append(args, "-OU", quoteArg(req.OrgUnit))
	}
	if req.Country != "" {
		args = append(args, "-C", quoteArg(req.Country))
	}
	seen := map[string]bool{}
	for _, n := range append([]string{req.CommonName}, req.AlternativeNames...) {
		if n != "" && !seen[n] {
			seen[n] = true
			args = append(args, "-san", quoteArg(n))
		}
	}
	args = append(args, d.cfg.CSRFile)
	if _, err := d.run(ctx, strings.Join(args, " ")); err != nil {
		return nil, err
	}
	client, err := sshx.Dial(ctx, d.cfg.SSH)
	if err != nil {
		return nil, fmt.Errorf("apc: %w", err)
	}
	defer client.Close()
	path := onCard(d.cfg.CSRFile)
	csr, err := scpGet(client, path, d.cfg.Timeout)
	if err != nil && !strings.Contains(d.cfg.CSRFile, "/") {
		// Not in the ssl directory: try where the name points.
		if c2, err2 := scpGet(client, d.cfg.CSRFile, d.cfg.Timeout); err2 == nil {
			csr, err = c2, nil
		}
	}
	if err != nil {
		return nil, fmt.Errorf("apc: copy CSR %s from the card: %w", path, err)
	}
	if !strings.Contains(string(csr), "CERTIFICATE REQUEST") {
		return nil, fmt.Errorf("apc: %s on the card is not a PEM CSR", path)
	}
	return csr, nil
}

// ImportSigned copies the signed certificate to the card, installs it and
// restarts the card's management interface.
func (d *Device) ImportSigned(ctx context.Context, cert certpush.Certificate) error {
	path := onCard(d.cfg.CertFile)
	client, err := sshx.Dial(ctx, d.cfg.SSH)
	if err != nil {
		return fmt.Errorf("apc: %w", err)
	}
	err = scpPut(client, path, cert.FullChain(), d.cfg.Timeout)
	client.Close()
	if err != nil {
		return devmsg.Upload("apc: copy certificate to the card", err)
	}
	if _, err := d.run(ctx, "ssl cert -i "+path); err != nil {
		return devmsg.Upload("apc: import certificate", err)
	}
	if !d.cfg.Reboot {
		return nil
	}
	return d.reboot(ctx)
}

// reboot restarts the card's management interface. "reboot -Y" skips the
// confirmation (as apc-p15-tool sends it); firmware without -Y gets the
// interactive "reboot" and "YES".
func (d *Device) reboot(ctx context.Context) error {
	client, err := sshx.Dial(ctx, d.cfg.SSH)
	if err != nil {
		return fmt.Errorf("apc: reboot: %w", err)
	}
	defer client.Close()
	sh, err := sshx.OpenShell(client, d.cfg.Prompt, d.cfg.Timeout)
	if err != nil {
		return fmt.Errorf("apc: reboot: %w", err)
	}
	defer sh.Close()
	out, err := sh.Command("reboot -Y", rebootWait)
	if err != nil {
		// The card drops the session as it restarts; anything else, such as
		// no answer in time, doesn't show that it restarted.
		if sessionDropped(err) {
			return nil
		}
		return fmt.Errorf("apc: reboot: no sign that the card restarted: %w", err)
	}
	switch codeRE.FindString(out) {
	case "", "E000", "E001", "E002":
		return nil
	case "E102", "E103":
	default:
		return devmsg.Said("apc: reboot", out)
	}
	if err := sh.Send("reboot"); err != nil {
		return fmt.Errorf("apc: reboot: %w", err)
	}
	if _, err := sh.Expect("YES", rebootWait); err != nil {
		return fmt.Errorf("apc: reboot: no confirmation prompt: %w", err)
	}
	_ = sh.Send("YES")
	time.Sleep(2 * time.Second)
	return nil
}

// rebootWait is how long a reboot command may take to answer.
var rebootWait = 30 * time.Second

// sessionDropped reports whether err means the card closed the connection.
func sessionDropped(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) ||
		errors.Is(err, syscall.ECONNRESET)
}

func quoteArg(s string) string {
	if strings.ContainsAny(s, " \t") {
		return `"` + strings.ReplaceAll(s, `"`, "") + `"`
	}
	return s
}
