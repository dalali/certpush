package sshdev

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
	"github.com/dalali/certpush/internal/testcert"
	"golang.org/x/crypto/ssh"
)

func TestNewRefusesSettings(t *testing.T) {
	ok := Config{Host: "host.example.com", User: "root", CertPath: "/etc/web/cert.pem", KeyPath: "/etc/web/key.pem"}
	for name, c := range map[string]struct {
		change func(*Config)
		want   string
	}{
		"negative timeout":   {func(c *Config) { c.OperationTimeout = -time.Second }, "cannot be negative"},
		"no host":            {func(c *Config) { c.Host = "" }, "host and user are required"},
		"no user":            {func(c *Config) { c.User = "" }, "host and user are required"},
		"no paths":           {func(c *Config) { c.CertPath, c.KeyPath = "", "" }, "or a combined path"},
		"no key path":        {func(c *Config) { c.KeyPath, c.CombinedPath = "", "/etc/web/all.pem" }, "set both cert path and key path"},
		"a folder":           {func(c *Config) { c.KeyPath = "/" }, "must be file paths"},
		"certpush's own":     {func(c *Config) { c.KeyPath = installLockDir + "/key.pem" }, "install lock directory"},
		"above the login's":  {func(c *Config) { c.CertPath, c.KeyPath = "../cert.pem", "key.pem" }, "must stay inside"},
		"absolute and not":   {func(c *Config) { c.KeyPath = "key.pem" }, "all absolute or all relative"},
		"preset with a NUL":  {func(c *Config) { c.Preset, c.ReloadCmd = "grafana", "a\x00b" }, "NUL byte"},
		"preset, no command": {func(c *Config) { c.Preset = "grafana" }, EnvReloadCmd},
	} {
		cfg := ok
		c.change(&cfg)
		if d, err := New(cfg); err == nil || d != nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: want an error with %q, got %v", name, c.want, err)
		}
	}
	d, err := New(ok)
	if err != nil {
		t.Fatal(err)
	}
	if d.Name() != "ssh" || d.Address() != "host.example.com:443" || d.RequiresRSAKey() {
		t.Errorf("%s at %s, RSA only %t", d.Name(), d.Address(), d.RequiresRSAKey())
	}
}

func TestSettingsFromEnv(t *testing.T) {
	set := func(t *testing.T, kv map[string]string) {
		for _, k := range []string{EnvHost, EnvUser, EnvKeyFile, EnvPassword, EnvKnownHosts, EnvInsecureHostKey, EnvCertPath, EnvKeyPath,
			EnvReloadCmd, EnvHTTPSAddr, EnvOperationTimeout, EnvCombinedPath, EnvChainPath} {
			t.Setenv(k, kv[k])
		}
	}
	for _, tt := range []struct {
		preset string
		env    map[string]string
		want   string
	}{
		{"toaster", nil, `unknown preset "toaster"`},
		{"unifi", map[string]string{EnvOperationTimeout: "soon"}, "positive duration"},
		{"unifi", map[string]string{EnvInsecureHostKey: "maybe"}, EnvInsecureHostKey},
		{"unifi", nil, EnvHost},
		{"pihole", map[string]string{EnvHTTPSAddr: "pi.example.com:https"}, "is not a port number"},
		// With a combined file only the login is missing, not the two paths.
		{"", map[string]string{EnvCombinedPath: "/etc/web/all.pem"}, "missing settings: " + EnvHost + ", " + EnvUser + ", " + EnvKeyFile},
		{"", map[string]string{EnvOperationTimeout: "-1s"}, "positive duration"},
	} {
		t.Run(tt.preset+" "+tt.want, func(t *testing.T) {
			set(t, tt.env)
			_, err := ConfigFromEnv()
			if tt.preset != "" {
				_, err = PresetConfigFromEnv(tt.preset)
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("want an error with %q, got %v", tt.want, err)
			}
			if err != nil && tt.env[EnvCombinedPath] != "" && strings.Contains(err.Error(), EnvCertPath) {
				t.Errorf("asks for a path it doesn't need: %v", err)
			}
		})
	}
}

// What the docs say about a preset names every file it writes and what it
// runs.
func TestDescribe(t *testing.T) {
	for _, name := range PresetNames() {
		p := Presets[name]
		got := p.Describe()
		if p.OperatorTLS {
			if !strings.Contains(got, "explicit SSH user") {
				t.Errorf("%s: %s", name, got)
			}
			continue
		}
		for _, s := range []string{p.CertPath, p.KeyPath, p.CombinedPath, p.ChainPath, p.ReloadCmd} {
			if !strings.Contains(got, s) {
				t.Errorf("%s: %q isn't in its description", name, s)
			}
		}
	}
}

func TestOperatorCertificateFile(t *testing.T) {
	good := devtest.Issue(true)
	for name, c := range map[string]certpush.Certificate{
		"text before":  {CertPEM: append([]byte("subject\n"), good.CertPEM...), KeyPEM: good.KeyPEM},
		"not base64":   {CertPEM: []byte("-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n"), KeyPEM: good.KeyPEM},
		"another key":  {CertPEM: good.CertPEM, KeyPEM: devtest.Issue(true).KeyPEM},
		"key in front": {CertPEM: append(bytes.Clone(good.KeyPEM), good.CertPEM...), KeyPEM: good.KeyPEM},
	} {
		if err := validateOperatorCertificate("grafana", c); err == nil || strings.Contains(err.Error(), "PRIVATE KEY-----") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := validateOperatorCertificate("grafana", good); err != nil {
		t.Error(err)
	}
}

func TestCheckLogin(t *testing.T) {
	for _, h := range mockedHosts {
		t.Run(h.name, func(t *testing.T) {
			e := devtest.Start(t, h.name, fakedev.Options{})
			d := buildPreset(h.name)(t).(*Device)
			if err := d.CheckLogin(t.Context()); err != nil {
				t.Error(err)
			}
			if d.RequiresRSAKey() != h.rsaOnly {
				t.Errorf("RSA only: %t", d.RequiresRSAKey())
			}
			if err := e.SetFaults("login"); err != nil {
				t.Fatal(err)
			}
			for name, err := range map[string]error{
				"login":            d.CheckLogin(t.Context()),
				"before the order": d.CheckBeforeOrder(t.Context(), []string{devtest.Domain}),
			} {
				if err == nil || !strings.Contains(err.Error(), "ssh: connect") {
					t.Errorf("%s: a refused login gives %v", name, err)
				}
			}
		})
	}
}

// Before it orders a certificate, certpush looks for what an earlier run
// left at every path that the certificate could go to.
func TestCheckBeforeOrder(t *testing.T) {
	h := startShellHost(t)
	device := func(cert, key, combined string) *Device {
		d, err := New(Config{Host: h.srv.Addr, User: "admin", Password: "pw", InsecureHostKey: true,
			CertPath: cert, KeyPath: key, CombinedPath: combined, ReloadCmd: "true"})
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	byName := device(h.path("{domain}.crt"), h.path("{domain}.key"), "")
	names := []string{"192.0.2.10", "*.example.com", "www.example.com", "mail.example.com"}
	if err := byName.CheckBeforeOrder(t.Context(), names); err != nil {
		t.Errorf("nothing is left, but: %v", err)
	}
	if err := byName.CheckBeforeOrder(t.Context(), names[:2]); err == nil || !strings.Contains(err.Error(), "can name the certificate files") {
		t.Errorf("no usable name: %v", err)
	}
	// The name can make two of the paths the same one.
	twice := device(h.path("www.example.com.pem"), h.path("{domain}.pem"), "")
	if err := twice.CheckBeforeOrder(t.Context(), names[2:3]); err == nil || !strings.Contains(err.Error(), "must be distinct") {
		t.Errorf("one file for two things: %v", err)
	}
	h.write(t, "mail.example.com.key"+oldSuffix, "an earlier key")
	if err := byName.CheckBeforeOrder(t.Context(), names); err == nil || !strings.Contains(err.Error(), "recovery copies already present") {
		t.Errorf("a copy for the second name isn't noticed: %v", err)
	}
	if got := h.read(t, "mail.example.com.key"+oldSuffix); got != "an earlier key" {
		t.Errorf("the check changed the copy: %q", got)
	}
	if err := byName.CheckBeforeOrder(t.Context(), names[2:3]); err != nil {
		t.Errorf("the copy is another name's: %v", err)
	}
	// A host name that can't be read.
	n := 0
	h.drop = func(int) (bool, bool) { n++; return false, n == 2 } // the lock is looked at first
	if err := device("", "", h.path("{hostname}.pem")).CheckBeforeOrder(t.Context(), names); err == nil || !strings.Contains(err.Error(), "read host name") {
		t.Errorf("the answer with the host name was lost: %v", err)
	}
}

func TestInstallRefusesBeforeConnecting(t *testing.T) {
	d, err := New(Config{Host: "127.0.0.1:1", User: "root", Password: "pw", InsecureHostKey: true, RSAOnly: true, Preset: "gitlab",
		CertPath: "/etc/{domain}.crt", KeyPath: "/etc/{domain}.key"})
	if err != nil {
		t.Fatal(err)
	}
	good := devtest.Issue(true)
	noName, _, noNameKey := testcert.Make(testcert.Shape{Names: []string{"www.example.com"}, OnlyCN: true})
	for name, c := range map[string]struct {
		cert certpush.Certificate
		want string
	}{
		"no key":           {certpush.Certificate{CertPEM: good.CertPEM}, "private key is required"},
		"no certificate":   {certpush.Certificate{CertPEM: []byte("x"), KeyPEM: good.KeyPEM}, "gitlab: "},
		"ECDSA key":        {devtest.Issue(false), "RSA keys only"},
		"no name for path": {certpush.Certificate{CertPEM: noName, KeyPEM: noNameKey}, "no DNS name"},
	} {
		err := d.Install(t.Context(), c.cert)
		if err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), "connect") {
			t.Errorf("%s: want an error with %q, got %v", name, c.want, err)
		}
	}
}

// slowConn is a timeout that isn't the context's own.
type slowConn struct{}

func (slowConn) Error() string   { return "private text" }
func (slowConn) Timeout() bool   { return true }
func (slowConn) Temporary() bool { return true }

func TestSSHCauses(t *testing.T) {
	if sshCause(nil) != nil {
		t.Error("a cause for no error")
	}
	signal := &ssh.ExitError{Waitmsg: ssh.Waitmsg{}}
	for name, c := range map[string]struct {
		err   error
		check func(error) bool
	}{
		"timeout": {fmt.Errorf("private text: %w", errors.Join(io.EOF, slowConn{})), func(err error) bool {
			var n net.Error
			return errors.As(err, &n) && n.Timeout() && !n.Temporary() && errors.Is(err, io.EOF) //nolint:staticcheck // what the type says
		}},
		"deadline":   {fmt.Errorf("private text: %w", context.DeadlineExceeded), func(err error) bool { return errors.Is(err, context.DeadlineExceeded) }},
		"no reply":   {fmt.Errorf("private text: %w", &ssh.ExitMissingError{}), func(err error) bool { var e *ssh.ExitMissingError; return errors.As(err, &e) }},
		"short":      {fmt.Errorf("private text: %w", io.ErrShortWrite), func(err error) bool { return errors.Is(err, io.ErrShortWrite) }},
		"exit":       {signal, func(err error) bool { var s safeExitStatus; return errors.As(err, &s) && s.ExitStatus() == 0 }},
		"other":      {errors.New("private text"), func(err error) bool { return err != nil }},
		"no timeout": {errors.Join(errors.New("private text"), nil), func(err error) bool { var n net.Error; return !errors.As(err, &n) }},
	} {
		got := sshCause(c.err)
		if got == nil || !c.check(got) {
			t.Errorf("%s: %v", name, got)
		} else if strings.Contains(got.Error()+devmsg.Safe(got), "private text") {
			t.Errorf("%s: keeps the original's text", name)
		}
	}
	if got := (sshNote{note: "look at the lock"}).Error(); got != "look at the lock" {
		t.Errorf("a note alone: %q", got)
	}
}
