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
	"path/filepath"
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
//	CERTPUSH_E2E_STOPS        the ones that certpush itself stops before it changes anything
//	CERTPUSH_E2E_STOP_REASON  words that its message then has
//	CERTPUSH_E2E_RESTART_CMD  a local command that restarts the web server and fails if it can't
//	CERTPUSH_E2E_REBOOT_CMD   instead of that, a local command that reboots the device. It
//	                          can lose its own connection, so its exit status says
//	                          nothing: the web server must be seen to go away
//	CERTPUSH_E2E_REST         a pause after a reboot, for a device that takes no
//	                          installs at first, such as 2m
//	CERTPUSH_E2E_COUNT_CMD    a local command that prints how many certificates
//	                          or files of certpush are on the device
//	CERTPUSH_E2E_KEPT_CMD     a local command that prints a line for each thing that
//	                          certpush must leave on the device, such as a certificate
//	CERTPUSH_E2E_BUDGET       time for the whole script, such as 10m
//	CERTPUSH_E2E_CUTS, _CANCELS, _RENEWALS  how many of each
//	CERTPUSH_E2E_STICKY_KEYS  the software keeps an ECDSA certificate until a restart
//	CERTPUSH_E2E_TRUST        the setting that names the file of root certificates, for a
//	                          provider that checks the certificate it replaces
//	CERTPUSH_E2E_RELAY_PORT   the port to break connections on; default any
//	CERTPUSH_E2E_QUIET        how long a certificate must stay served, such as 3s
//	CERTPUSH_E2E_LOOK         the time between two looks at it, such as 5s
//
// The output of the commands is never shown.
func TestHardDevice(t *testing.T) {
	name := os.Getenv("CERTPUSH_E2E_DEVICE")
	if name == "" || os.Getenv("CERTPUSH_E2E_REPLACE_CERTIFICATES") != "yes" || os.Getenv("CERTPUSH_E2E_DISPOSABLE") != "yes" {
		t.Skip("needs CERTPUSH_E2E_DEVICE, and CERTPUSH_E2E_REPLACE_CERTIFICATES and CERTPUSH_E2E_DISPOSABLE set to yes")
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
			Look:     duration("CERTPUSH_E2E_LOOK"),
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
	lines := func(s string) (list []string) {
		for l := range strings.Lines(s) {
			if l = strings.TrimSpace(l); l != "" {
				list = append(list, l)
			}
		}
		return list
	}
	h.Refuses, h.Stops = lines(os.Getenv("CERTPUSH_E2E_REFUSES")), lines(os.Getenv("CERTPUSH_E2E_STOPS"))
	h.StopReason = os.Getenv("CERTPUSH_E2E_STOP_REASON")
	if p := os.Getenv("CERTPUSH_E2E_ERRORS"); p != "" {
		f, err := newPrivateFile(p)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		h.Errors = f
	}
	if k := os.Getenv("CERTPUSH_E2E_TRUST"); k != "" {
		ca, err := os.ReadFile(os.Getenv(k))
		if err != nil {
			t.Fatalf("%s names no setting with a file of root certificates", "CERTPUSH_E2E_TRUST")
		}
		file := filepath.Join(t.TempDir(), "roots.pem")
		if err := os.WriteFile(file, ca, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv(k, file)
		h.Trust = func(roots []byte) error { return os.WriteFile(file, append(bytes.Clone(ca), roots...), 0o600) }
	}
	if c := os.Getenv("CERTPUSH_E2E_RESTART_CMD"); c != "" {
		h.Restart = func(ctx context.Context) error {
			_, err := local(ctx, c, h.Errors)
			return err
		}
	} else if c := os.Getenv("CERTPUSH_E2E_REBOOT_CMD"); c != "" {
		rest := duration("CERTPUSH_E2E_REST")
		h.Restart = func(ctx context.Context) error {
			if err := reboot(ctx, h.Real, c); err != nil {
				return err
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(rest):
				return nil
			}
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
	if c := os.Getenv("CERTPUSH_E2E_KEPT_CMD"); c != "" {
		h.Kept = func(ctx context.Context) ([]string, error) {
			out, err := local(ctx, c, h.Errors)
			return lines(out), err
		}
	}
	var err error
	if h.Settings, err = devtest.WrongSettings(os.Environ(), t.TempDir()); err != nil {
		t.Fatal("making the wrong settings failed")
	}
	if d, err := NewFromEnv(name); err != nil {
		t.Fatal("the device's settings are refused")
	} else if _, ok := d.(*sshdev.Device); ok {
		// Only what this test itself left may be cleared later.
		if out, err := sshScript(context.Background(), name, h.Domain, leftovers); err != nil || out != "" {
			t.Fatal("the host has a lock or recovery copies of an earlier install, or can't be asked, so nothing was changed")
		}
		h.Recover = func(ctx context.Context) error { return recoverSSH(ctx, name, h.Domain) }
		h.Settings = append([]devtest.Setting{{
			Name: "reload command that fails", Env: map[string]string{sshdev.EnvReloadCmd: "exit 7"}, Restart: true,
		}}, h.Settings...)
	}
	results := h.Run(t)

	fmt.Printf("\n%s: results\n", name)
	for _, r := range results {
		fmt.Printf("  %-46s %s\n", r.Case, strings.TrimSuffix(strings.ToUpper(string(r.State))+": "+r.Outcome, ": "))
	}
	fmt.Printf("%s: %s\n", name, devtest.Totals(results))
}

// reboot runs cmd and waits until the web server is gone, as proof that the
// device went down: it must have answered just before, and then five tries
// in a row must fail. The script waits for its return.
func reboot(ctx context.Context, r devtest.Real, cmd string) error {
	d, err := r.Build()
	if err != nil {
		return err
	}
	answers := func(ctx context.Context) bool {
		try, stop := context.WithTimeout(ctx, 3*time.Second)
		defer stop()
		_, err := certpush.Served(try, d.Address(), r.Domain)
		return err == nil
	}
	// It can still be busy with the restart that a broken run asked for.
	for tries := 0; !answers(ctx); tries++ {
		if tries == 30 || ctx.Err() != nil {
			return errors.New("the web server didn't answer before the reboot")
		}
		time.Sleep(time.Second)
	}
	_, _ = local(ctx, cmd, r.Errors)
	down, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if devtest.WentDown(down, answers) {
		return nil
	}
	return errors.New("the device never went down")
}

// local runs a command of the test's own. Its output can be the device's,
// so it only goes to the file for errors.
func local(ctx context.Context, cmd string, errs io.Writer) (string, error) {
	c := exec.CommandContext(ctx, "bash", "-o", "pipefail", "-c", cmd)
	var out, stderr bytes.Buffer
	c.Stdout, c.Stderr = &out, &stderr
	err := c.Run()
	if err != nil && errs != nil {
		fmt.Fprintf(errs, "local command: %v: %s\n", err, stderr.String())
	}
	return out.String(), err
}

// The scripts for the SSH host. $1 is certpush's lock, and the other
// arguments are the files of the certificate.
const (
	// leftovers prints what an install left behind.
	leftovers = `lock=$1; shift
if [ -e "$lock" ] || [ -L "$lock" ]; then echo lock; fi
for f; do if [ -e "$f.certpush-old" ]; then echo copy; fi; done`

	// running prints a line for each process of an install: every command
	// certpush sends has the lock's path, a recovery copy or the reload
	// command ($RELOAD) in it.
	running = `lock=$1; [ -r /proc/1/cmdline ] || exit 1 # others' processes are hidden
for p in /proc/[0-9]*; do
  c=$(tr '\0' ' ' 2>/dev/null <"$p/cmdline") || { [ ! -d "$p" ] || echo "$p"; continue; }
  case "$c" in *"$lock"* | *.certpush-old*) echo "$p" ;; esac
  if [ -n "$RELOAD" ]; then case "$c" in *"$RELOAD"*) echo "$p" ;; esac; fi
done`

	// putBack restores the kept copies and then clears the lock.
	putBack = `lock=$1; shift
for f; do
  if [ -s "$f.certpush-old" ]; then cat "$f.certpush-old" >"$f" || exit 1; fi
done
for f; do rm -f "$f.certpush-old" || exit 1; done
rm -rf "$lock"`
)

// recoverSSH does what certpush asks for after an install over SSH whose end
// it couldn't see: make sure that nothing of it is running any more, put the
// kept copies back, and then clear the lock. The test found neither when it
// began and is the only user of the host, so they are its own.
func recoverSSH(ctx context.Context, name, domain string) error {
	quiet := 0
	for deadline := time.Now().Add(time.Minute); quiet < 3; {
		out, err := sshScript(ctx, name, domain, running)
		if err != nil {
			return err
		}
		if quiet++; out != "" {
			quiet = 0
		}
		if time.Now().After(deadline) {
			return errors.New("a command of the last install is still running, so nothing was cleared")
		}
		time.Sleep(time.Second)
	}
	_, err := sshScript(ctx, name, domain, putBack)
	return err
}

// sshScript runs one of the scripts above. It goes to the shell's input, so
// the shell's own command line has none of the words running looks for.
func sshScript(ctx context.Context, name, domain, script string) (string, error) {
	build := func() (sshdev.Config, error) { return sshdev.PresetConfigFromEnv(name) }
	if name == "ssh" {
		build = sshdev.ConfigFromEnv
	}
	c, err := build()
	if err != nil {
		return "", err
	}
	sc := sshx.Config{Host: c.Host, User: c.User, KeyFile: c.KeyFile, Password: c.Password,
		KnownHosts: c.KnownHosts, InsecureHostKey: c.InsecureHostKey}
	cc, err := sc.ClientConfig()
	if err != nil {
		return "", err
	}
	client, err := sshx.DialContext(ctx, sc.Addr(), cc)
	if err != nil {
		return "", err
	}
	defer client.Close()
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
	args := []string{"/tmp/.certpush-ssh-install"}
	for _, p := range []string{c.CertPath, c.KeyPath, c.CombinedPath, c.ChainPath} {
		if p != "" {
			args = append(args, strings.ReplaceAll(p, "{domain}", domain))
		}
	}
	in := "RELOAD=" + quote(c.ReloadCmd) + "\nset --"
	for _, a := range args {
		in += " " + quote(a)
	}
	s, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer s.Close()
	s.Stdin = strings.NewReader(in + "\n" + script + "\n")
	out, err := s.Output("sh -s")
	return strings.TrimSpace(string(out)), err
}
