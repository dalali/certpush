//go:build e2e

package devices

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/devices/sshdev"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/sshx"
)

// TestHardDevice runs the harder cases on the device CERTPUSH_E2E_DEVICE
// names, with the settings TestRealDevice has and these:
//
//	CERTPUSH_E2E_PARTS        parts to run, with commas between them (devtest.Hard)
//	CERTPUSH_E2E_REFUSES      certificate cases the device refuses, one per line
//	CERTPUSH_E2E_RESTART_CMD  a local command that restarts the device or its web server
//	CERTPUSH_E2E_COUNT_CMD    a local command that prints how many certificates
//	                          or files of certpush are on the device
//	CERTPUSH_E2E_BUDGET       time for the whole script, such as 10m
//	CERTPUSH_E2E_CUTS, _CANCELS, _RENEWALS  how many of each
//	CERTPUSH_E2E_STICKY_KEYS  the software keeps an ECDSA certificate until a restart
//	CERTPUSH_E2E_RELAY_PORT   the port to break connections on; default any
//	CERTPUSH_E2E_QUIET        how long a certificate must stay served, such as 3s
//
// The output of the two commands is never shown.
func TestHardDevice(t *testing.T) {
	name := os.Getenv("CERTPUSH_E2E_DEVICE")
	if name == "" || os.Getenv("CERTPUSH_E2E_REPLACE_CERTIFICATES") != "yes" {
		t.Skip("needs CERTPUSH_E2E_DEVICE and CERTPUSH_E2E_REPLACE_CERTIFICATES=yes")
	}
	duration := func(k string) time.Duration {
		v := os.Getenv(k)
		if v == "" {
			return 0
		}
		d, err := time.ParseDuration(v)
		if err != nil {
			t.Fatalf("%s is not a duration", k)
		}
		return d
	}
	number := func(k string) int {
		v := os.Getenv(k)
		if v == "" {
			return 0
		}
		n, err := strconv.Atoi(v)
		if err != nil {
			t.Fatalf("%s is not a number", k)
		}
		return n
	}
	h := &devtest.Hard{
		Real: devtest.Real{
			Build:    func() (certpush.Device, error) { return NewFromEnv(name) },
			Domain:   os.Getenv("CERTPUSH_E2E_DOMAIN"),
			RSAOnly:  os.Getenv("CERTPUSH_E2E_RSA_ONLY") != "",
			LeafOnly: os.Getenv("CERTPUSH_E2E_LEAF_ONLY") != "",
			Wait:     duration("CERTPUSH_E2E_VERIFY_TIMEOUT"),
			Quiet:    duration("CERTPUSH_E2E_QUIET"),
		},
		Budget:   duration("CERTPUSH_E2E_BUDGET"),
		Cuts:     number("CERTPUSH_E2E_CUTS"),
		Cancels:  number("CERTPUSH_E2E_CANCELS"),
		Renewals: number("CERTPUSH_E2E_RENEWALS"),

		StickyKeys: os.Getenv("CERTPUSH_E2E_STICKY_KEYS") != "",
		RelayPort:  os.Getenv("CERTPUSH_E2E_RELAY_PORT"),
	}
	if v := os.Getenv("CERTPUSH_E2E_PARTS"); v != "" {
		h.Parts = strings.Split(v, ",")
	}
	for l := range strings.Lines(os.Getenv("CERTPUSH_E2E_REFUSES")) {
		if l = strings.TrimSpace(l); l != "" {
			h.Refuses = append(h.Refuses, l)
		}
	}
	if p := os.Getenv("CERTPUSH_E2E_ERRORS"); p != "" {
		f, err := newPrivateFile(p)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		h.Errors = f
	}
	if c := os.Getenv("CERTPUSH_E2E_RESTART_CMD"); c != "" {
		h.Restart = func(ctx context.Context) error {
			_, err := local(ctx, c, h.Errors)
			return err
		}
	}
	if c := os.Getenv("CERTPUSH_E2E_COUNT_CMD"); c != "" {
		h.Count = func(ctx context.Context) (int, error) {
			out, err := local(ctx, c, h.Errors)
			if err != nil {
				return 0, err
			}
			n, err := strconv.Atoi(strings.TrimSpace(out))
			if err != nil {
				return 0, errors.New("the count command printed no number")
			}
			return n, nil
		}
	}
	var err error
	if h.Settings, err = devtest.WrongSettings(os.Environ(), t.TempDir()); err != nil {
		t.Fatal("making the wrong settings failed")
	}
	if d, err := NewFromEnv(name); err != nil {
		t.Fatal("the device's settings are refused")
	} else if _, ok := d.(*sshdev.Device); ok {
		h.Recover = func(ctx context.Context) error { return recoverSSH(ctx, name, h.Domain) }
		h.Settings = append([]devtest.Setting{{
			Name: "reload command that fails", Env: map[string]string{sshdev.EnvReloadCmd: "exit 7"}, Restart: true,
		}}, h.Settings...)
	}
	results := h.Run(t)

	fmt.Printf("\n%s: results\n", name)
	for _, r := range results {
		fmt.Printf("  %-46s %s\n", r.Case, r.Outcome)
	}
}

// local runs a command of the test's own. Its output can be the device's,
// so it only goes to the file for errors.
func local(ctx context.Context, cmd string, errs io.Writer) (string, error) {
	c := exec.CommandContext(ctx, "bash", "-c", cmd)
	var out, stderr bytes.Buffer
	c.Stdout, c.Stderr = &out, &stderr
	err := c.Run()
	if err != nil && errs != nil {
		fmt.Fprintf(errs, "local command: %v: %s\n", err, stderr.String())
	}
	return out.String(), err
}

// recoverSSH does what certpush asks for after an install over SSH whose end
// it couldn't see: put the kept copies back, and then clear the lock. The
// test knows that nothing is running any more.
func recoverSSH(ctx context.Context, name, domain string) error {
	build := func() (sshdev.Config, error) { return sshdev.PresetConfigFromEnv(name) }
	if name == "ssh" {
		build = sshdev.ConfigFromEnv
	}
	c, err := build()
	if err != nil {
		return err
	}
	sc := sshx.Config{Host: c.Host, User: c.User, KeyFile: c.KeyFile, Password: c.Password,
		KnownHosts: c.KnownHosts, InsecureHostKey: c.InsecureHostKey}
	cc, err := sc.ClientConfig()
	if err != nil {
		return err
	}
	client, err := sshx.DialContext(ctx, sc.Addr(), cc)
	if err != nil {
		return err
	}
	defer client.Close()
	cmd := ""
	for _, p := range []string{c.CertPath, c.KeyPath, c.CombinedPath, c.ChainPath} {
		if p == "" {
			continue
		}
		p = strings.ReplaceAll(p, "{domain}", domain)
		cmd += fmt.Sprintf("if [ -s '%[1]s.certpush-old' ]; then cat '%[1]s.certpush-old' > '%[1]s' || exit 1; fi; rm -f '%[1]s.certpush-old'; ", p)
	}
	s, err := client.NewSession()
	if err != nil {
		return err
	}
	defer s.Close()
	return s.Run(cmd + "rm -rf /tmp/.certpush-ssh-install")
}
