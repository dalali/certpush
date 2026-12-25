package mikrotik

import (
	"context"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/sshx"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
)

const (
	leafPEM  = "-----BEGIN CERTIFICATE-----\nL\n-----END CERTIFICATE-----\n"
	interPEM = "-----BEGIN CERTIFICATE-----\nI\n-----END CERTIFICATE-----\n"
	stamp    = "certpush-20270210-000000"
)

// router is a fake RouterOS console: it prints the import summary the
// RouterOS manual shows, and remembers which certificate each service uses.
func router(srv *sshxtest.Server, override func(cmd string) (string, bool)) {
	svc := map[string]string{}
	srv.OnExec = func(cmd, _ string) (string, uint32) {
		if override != nil {
			if out, ok := override(cmd); ok {
				return out, 0
			}
		}
		switch {
		case strings.HasPrefix(cmd, "/certificate import") && strings.Contains(cmd, ".key"):
			return "     certificates-imported: 0\n     private-keys-imported: 1\n            files-imported: 1\n       decryption-failures: 0\n  keys-with-no-certificate: 0\n", 0
		case strings.HasPrefix(cmd, "/certificate import"):
			return "     certificates-imported: 1\n     private-keys-imported: 0\n            files-imported: 1\n       decryption-failures: 0\n  keys-with-no-certificate: 0\n", 0
		case strings.Contains(cmd, "/file remove $id"):
			return stagingClean + "\n", 0
		case strings.HasPrefix(cmd, "/ip service set "):
			f := strings.Fields(cmd)
			svc[f[3]] = strings.TrimPrefix(f[4], "certificate=")
		case strings.HasPrefix(cmd, ":put [/certificate get") && strings.HasSuffix(cmd, "private-key]"):
			return "true\n", 0
		case strings.HasPrefix(cmd, ":put [/ip service get"):
			for name, c := range svc {
				if strings.Contains(cmd, `"`+name+`"`) {
					return c + "\n", 0
				}
			}
			return "none\n", 0
		}
		return "", 0
	}
}

func newDev(t *testing.T, srv *sshxtest.Server, apiSSL bool) *Device {
	t.Helper()
	d, err := New(Config{SSH: sshx.Config{Host: srv.Addr, User: "admin", Password: "pw", InsecureHostKey: true}, APISSL: apiSSL,
		now: func() time.Time { return time.Date(2027, 2, 10, 0, 0, 0, 0, time.UTC) }})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func importStage(cmd string) string {
	arg, ok := strings.CutPrefix(cmd, "/certificate import file-name=")
	if !ok {
		return ""
	}
	file, _, _ := strings.Cut(arg, " ")
	return strings.TrimSuffix(file, ".crt")
}

func testStage(t *testing.T, srv *sshxtest.Server) string {
	t.Helper()
	e := srv.Execs()
	if len(e) == 0 {
		t.Fatal("missing staged certificate import")
	}
	stage := importStage(e[0].Cmd)
	if !strings.HasPrefix(stage, stamp+"-") {
		t.Fatal("missing per-operation staging name")
	}
	return stage
}

func TestInstall(t *testing.T) {
	srv := sshxtest.Start(t)
	router(srv, nil)
	d := newDev(t, srv, true)
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: []byte(leafPEM + interPEM), KeyPEM: []byte("K\n")}); err != nil {
		t.Fatal(err)
	}
	stage := testStage(t, srv)
	if b, _ := srv.File(stage + ".key"); string(b) != "K\n" {
		t.Fatalf("key upload %q", b)
	}
	// The leaf is alone in the named file; the intermediates go in a second file.
	if b, _ := srv.File(stage + ".crt"); string(b) != leafPEM {
		t.Fatalf("leaf upload %q", b)
	}
	if b, _ := srv.File(stage + "-chain.crt"); string(b) != interPEM {
		t.Fatalf("chain upload %q", b)
	}
	var cmds []string
	for _, e := range srv.Execs() {
		cmds = append(cmds, e.Cmd)
	}
	want := []string{
		`/certificate import file-name=` + stage + `.crt passphrase="" name=` + stamp,
		`/certificate import file-name=` + stage + `.key passphrase=""`,
		`/certificate import file-name=` + stage + `-chain.crt passphrase=""`,
		`:put [/certificate get [find where name="` + stamp + `"] private-key]`,
		`/ip service set www-ssl certificate=` + stamp,
		`:put [/ip service get [find where name="www-ssl"] certificate]`,
		`/ip service set api-ssl certificate=` + stamp,
		`:put [/ip service get [find where name="api-ssl"] certificate]`,
		cleanupCmd("certpush", stamp),
		stagingCleanupCmd([]string{stage + ".crt", stage + ".key", stage + "-chain.crt"}),
	}
	if strings.Join(cmds, "\n") != strings.Join(want, "\n") {
		t.Fatalf("commands:\n%s", strings.Join(cmds, "\n"))
	}
}

func TestInstallLeafOnly(t *testing.T) {
	srv := sshxtest.Start(t)
	router(srv, nil)
	d := newDev(t, srv, false)
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: []byte(leafPEM), KeyPEM: []byte("K\n")}); err != nil {
		t.Fatal(err)
	}
	if _, ok := srv.File(testStage(t, srv) + "-chain.crt"); ok {
		t.Fatal("chain file uploaded for a leaf without intermediates")
	}
	for _, e := range srv.Execs() {
		if strings.Contains(e.Cmd, "api-ssl") || strings.Contains(e.Cmd, "-chain") {
			t.Fatalf("unexpected command %q", e.Cmd)
		}
	}
}

func TestFailures(t *testing.T) {
	old := keyWait
	keyWait = time.Second
	t.Cleanup(func() { keyWait = old })
	cases := map[string]func(cmd string) (string, bool){
		"console failure": func(cmd string) (string, bool) {
			return "failure: fake: file missing\n", strings.Contains(cmd, "import")
		},
		// RouterOS skips a certificate it already holds.
		"nothing imported": func(cmd string) (string, bool) {
			return "certificates-imported: 0\nprivate-keys-imported: 0\nfiles-imported: 1\n", strings.Contains(cmd, ".crt passphrase=\"\" name=")
		},
		"key does not match": func(cmd string) (string, bool) {
			return "certificates-imported: 0\nprivate-keys-imported: 0\nfiles-imported: 1\ndecryption-failures: 0\nkeys-with-no-certificate: 1\n", strings.Contains(cmd, ".key")
		},
		"bad value": func(cmd string) (string, bool) {
			return "input does not match any value (fake: unknown certificate)\n", strings.HasPrefix(cmd, "/ip service set")
		},
		"service not switched": func(cmd string) (string, bool) {
			return "old-cert\n", strings.HasPrefix(cmd, ":put [/ip service")
		},
		"key never attached": func(cmd string) (string, bool) {
			return "false\n", strings.HasSuffix(cmd, "private-key]")
		},
	}
	for name, override := range cases {
		t.Run(name, func(t *testing.T) {
			srv := sshxtest.Start(t)
			router(srv, override)
			d := newDev(t, srv, false)
			if err := d.Install(context.Background(), certpush.Certificate{CertPEM: []byte(leafPEM), KeyPEM: []byte("K\n")}); err == nil {
				t.Fatal("expected failure")
			}
			for _, e := range srv.Execs() {
				if strings.Contains(e.Cmd, "/certificate remove") {
					t.Fatal("old certificates removed after a failed install")
				}
			}
		})
	}
}

func TestNamePrefix(t *testing.T) {
	for _, p := range []string{"a.b", "x y", "a$b", `a"b`, "a^b"} {
		if _, err := New(Config{SSH: sshx.Config{Host: "r", User: "u"}, NamePrefix: p}); err == nil {
			t.Errorf("prefix %q accepted", p)
		}
	}
	if _, err := New(Config{SSH: sshx.Config{Host: "r", User: "u"}, NamePrefix: "le_web-1"}); err != nil {
		t.Error(err)
	}
}

// The cleanup must only touch leaves this provider named, never another
// certificate that happens to start with the prefix, and must skip any
// certificate an /ip service still uses.
func TestCleanupCmd(t *testing.T) {
	cmd := cleanupCmd("certpush", stamp)
	m := regexp.MustCompile(`name~"([^"]*)"`).FindStringSubmatch(cmd)
	if m == nil {
		t.Fatalf("no pattern in %q", cmd)
	}
	if !strings.HasSuffix(m[1], `\$`) {
		t.Fatalf("end anchor must be escaped for RouterOS: %s", m[1])
	}
	re := regexp.MustCompile(strings.ReplaceAll(m[1], `\$`, "$"))
	for _, name := range []string{"certpush-20260101-120000", stamp} {
		if !re.MatchString(name) {
			t.Errorf("%s not matched by %s", name, m[1])
		}
	}
	for _, name := range []string{"certpush-manual", "certpush-lab-20260101-120000", "xcertpush-20260101-120000",
		"certpush-20260101-120000-old", "certpush-2026010-120000", "Certpush-20260101-120000"} {
		if re.MatchString(name) {
			t.Errorf("%s matched by %s", name, m[1])
		}
	}
	for _, want := range []string{`name!="` + stamp + `"`, "private-key", `/ip service find where certificate=$n`,
		`:if ([:len [/ip service find where certificate=$n]] = 0) do={/certificate remove $c}`} {
		if !strings.Contains(cmd, want) {
			t.Errorf("cleanup %q lacks %q", cmd, want)
		}
	}
}
