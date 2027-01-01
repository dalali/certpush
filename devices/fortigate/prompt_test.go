package fortigate

import (
	"bufio"
	"context"
	"errors"
	"io"
	"maps"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/sshx"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
	"github.com/dalali/certpush/internal/testcert"
)

func TestShownAs(t *testing.T) {
	for _, c := range []struct {
		shown, name string
		want        bool
	}{
		{"local", "local", true},
		{"firewall-of-the-b~", "firewall-of-the-big-site", true},
		{"firewall-of-the~ite", "firewall-of-the-big-site", true},
		{"firewall-of-the~ite", "firewall-of-the-big-house", false},
		{"other~ite", "firewall-of-the-big-site", false},
		{"~", "anything", false},
		{"ab~bc", "abc", false}, // nothing was left out
		{"local", "loc", false},
		{"", "local", false},
	} {
		if got := shownAs(c.shown, c.name); got != c.want {
			t.Errorf("shownAs(%q, %q) = %v", c.shown, c.name, got)
		}
	}
}

func TestSameHost(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"FGT01", "FGT01", true}, {"FGT01", "FGT02", false},
		{"firewall-of~ite", "firewall-of-the-big-site", true},
		{"firewall-of-the~ite", "firewall~site", true},
		{"firewall-of-the~ite", "other~site", false},
		{"firewall-of-the~ite", "firewall~use", false},
	} {
		if sameHost(c.a, c.b) != c.want || sameHost(c.b, c.a) != c.want {
			t.Errorf("sameHost(%q, %q) isn't %v", c.a, c.b, c.want)
		}
	}
}

// An install works at every documented shape of the prompt: "$" for a
// limited administrator, long names shortened with "~".
func TestSSHPromptShapes(t *testing.T) {
	long := strings.Repeat("x", maxPrefix)
	for name, f := range map[string]*fakeFortiCLI{
		"limited administrator": {sign: "$"},
		"long host name":        {host: "firewall-of-the-big-site-in-the-north", cut: 20},
		"long prefix":           {cut: 20},
	} {
		t.Run(name, func(t *testing.T) {
			d, f := startFakeForti(t, f)
			d.cfg.NamePrefix = long
			if err := d.Install(context.Background(), chainCert(t)); err != nil {
				t.Fatal(err)
			}
			if len(f.local) != 1 || f.local[f.adminCert] == nil {
				t.Fatalf("admin GUI uses %q of %d certificates", f.adminCert, len(f.local))
			}
		})
	}
}

// A refused value is reported as a refusal, with its code, wherever
// "abort" ends, and nothing is switched.
func TestSSHRefusalWhereverAbortEnds(t *testing.T) {
	for _, toTop := range []bool{false, true} {
		d, f := startFakeForti(t, &fakeFortiCLI{refuseCert: true, abortToTop: toTop})
		err := d.Install(context.Background(), chainCert(t))
		if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "return code -61") {
			t.Fatalf("to the top %v: %v", toTop, err)
		}
		ends := 0
		for _, l := range f.trace {
			if strings.HasSuffix(l, ":end") {
				ends++
			}
		}
		if want := map[bool]int{false: 1, true: 0}[toTop]; ends != want || f.adminCert != "" {
			t.Fatalf("to the top %v: %d times end, admin %q", toTop, ends, f.adminCert)
		}
	}
}

// A CA that is there already is fine, wherever "abort" ends.
func TestSSHKnownCAWhereverAbortEnds(t *testing.T) {
	for _, toTop := range []bool{false, true} {
		cert := chainCert(t)
		d, f := startFakeForti(t, &fakeFortiCLI{abortToTop: toTop})
		f.ca["Fortinet_CA_existing"] = strings.TrimSpace(string(cert.ChainPEM))
		if err := d.Install(context.Background(), cert); err != nil || f.adminCert == "" {
			t.Fatalf("to the top %v: %v, admin %q", toTop, err, f.adminCert)
		}
	}
}

// A run that stopped after the import left the certificate in the store.
// The next run with it finds that entry and switches to it.
func TestSSHRetryUsesTheStoredCertificate(t *testing.T) {
	for name, f := range map[string]*fakeFortiCLI{"plain": {}, "abort to the top": {abortToTop: true}, "pager": {pager: true}} {
		t.Run(name, func(t *testing.T) {
			d, f := startFakeForti(t, f)
			other, otherKey := testcert.SelfSigned("other.example.test")
			f.local["Factory"] = map[string]string{"certificate": strings.TrimSpace(string(other)), "private-key": string(otherKey)}
			cert := chainCert(t)
			f.faultLabel, f.faultKind = "ca:edit", "drop before"
			if err := d.Install(context.Background(), cert); err == nil {
				t.Fatal("the cut run worked")
			}
			if len(f.local) != 2 || f.adminCert != "" {
				t.Fatalf("%d certificates, admin %q", len(f.local), f.adminCert)
			}
			f.faultLabel = ""
			first := d.cfg.now()
			d.cfg.now = func() time.Time { return first.Add(time.Hour) }
			if err := d.Install(context.Background(), cert); err != nil {
				t.Fatal(err)
			}
			if f.adminCert != "certpush-20270102-030405" || len(f.local) != 2 {
				t.Fatalf("admin %q, %d certificates", f.adminCert, len(f.local))
			}
		})
	}
}

// legacyKey gives the listing keys with the headers of RFC 1421.
func legacyKey(dek string) func(string) string {
	return func(s string) string {
		s = strings.ReplaceAll(s, "-----BEGIN ENCRYPTED PRIVATE KEY-----\r\n", "-----BEGIN RSA PRIVATE KEY-----\r\nProc-Type: 4,ENCRYPTED\r\n"+dek+"\r\n")
		s = strings.ReplaceAll(s, "MB8wEwYJKoZIhvcNAQUNMAYEBHNhbHQECG1hZGUgdXAh", "bWFkZSB1cCBieXRlcyAxNg==") // 16 bytes
		return strings.ReplaceAll(s, "-----END ENCRYPTED PRIVATE KEY-----", "-----END RSA PRIVATE KEY-----")
	}
}

// The stored certificate is found in the whole listing only: one entry with it
// and a key, or an error.
func TestSSHStoredCertificateInTheListing(t *testing.T) {
	cert := chainCert(t)
	other, otherKey := testcert.SelfSigned("other.example.test")
	entry := func(b []byte) map[string]string {
		return map[string]string{"certificate": strings.TrimSpace(string(b))}
	}
	here := map[string]map[string]string{"a": entry(other), "here": entry(cert.CertPEM), "z": entry(other)}
	change := func(f func(string) string) *fakeFortiCLI { return &fakeFortiCLI{listing: f} }
	for name, c := range map[string]struct {
		local map[string]map[string]string
		fake  *fakeFortiCLI
		want  string
	}{
		"among others":    {here, &fakeFortiCLI{}, "here"},
		"limited account": {here, &fakeFortiCLI{sign: "$"}, "here"},
		"in pages":        {here, &fakeFortiCLI{pager: true}, "here"},
		"not there":       {map[string]map[string]string{"a": entry(other)}, &fakeFortiCLI{refuseAt: "local:next -"}, ""},
		"twice":           {map[string]map[string]string{"here": entry(cert.CertPEM), "twin": entry(cert.CertPEM)}, &fakeFortiCLI{}, ""},
		"name to quote":   {map[string]map[string]string{"a name": entry(cert.CertPEM)}, &fakeFortiCLI{}, ""},
		"no key":          {here, change(func(s string) string { return strings.ReplaceAll(s, "set private-key", "set other") }), ""},
		"key without bytes": {here, change(func(s string) string {
			return strings.ReplaceAll(s, "MB8wEwYJKoZIhvcNAQUNMAYEBHNhbHQECG1hZGUgdXAh", "")
		}), ""},
		"key of no form": {here, change(func(s string) string {
			return strings.ReplaceAll(s, "MB8wEwYJKoZIhvcNAQUNMAYEBHNhbHQECG1hZGUgdXAh", "bm90IGEga2V5")
		}), ""},
		"no password cipher": {here, change(func(s string) string {
			return strings.ReplaceAll(s, "MB8wEwYJKoZIhvcNAQUNMAYEBHNhbHQECG1hZGUgdXAh", "MB8wEwYJYIZIAWUDBAIBMAYEBHNhbHQECG1hZGUgdXAh")
		}), ""},
		"cipher without its values": {here, change(func(s string) string {
			return strings.ReplaceAll(s, "MB8wEwYJKoZIhvcNAQUNMAYEBHNhbHQECG1hZGUgdXAh", "MBcwCwYJKoZIhvcNAQUNBAhtYWRlIHVwIQ==")
		}), ""},
		"another sequence": {here, change(func(s string) string {
			return strings.ReplaceAll(s, "MB8wEwYJKoZIhvcNAQUNMAYEBHNhbHQECG1hZGUgdXAh", "MAUEA2tleQ==")
		}), ""},
		"old form":         {here, change(legacyKey("DEK-Info: AES-256-CBC,00112233445566778899AABBCCDDEEFF\r\n")), "here"},
		"old form cut off": {here, change(legacyKey("")), ""},
		"plain key of another": {here, change(func(s string) string {
			return strings.ReplaceAll(s, "-----BEGIN ENCRYPTED PRIVATE KEY-----\r\nMB8wEwYJKoZIhvcNAQUNMAYEBHNhbHQECG1hZGUgdXAh\r\n-----END ENCRYPTED PRIVATE KEY-----", strings.ReplaceAll(strings.TrimSpace(string(otherKey)), "\n", "\r\n"))
		}), ""},
		"plain key": {here, change(func(s string) string {
			return strings.ReplaceAll(s, "-----BEGIN ENCRYPTED PRIVATE KEY-----\r\nMB8wEwYJKoZIhvcNAQUNMAYEBHNhbHQECG1hZGUgdXAh\r\n-----END ENCRYPTED PRIVATE KEY-----", strings.ReplaceAll(strings.TrimSpace(string(cert.KeyPEM)), "\n", "\r\n"))
		}), "here"},
		"cut off":     {here, change(func(s string) string { return strings.TrimSuffix(s, "end") }), ""},
		"odd unset":   {here, change(func(s string) string { return strings.ReplaceAll(s, "unset comments", "unset a b") }), ""},
		"field twice": {here, change(func(s string) string { return strings.ReplaceAll(s, "unset comments", "unset state") }), ""},
	} {
		t.Run(name, func(t *testing.T) {
			local := maps.Clone(c.local)
			c.fake.local = local
			d, f := startFakeForti(t, c.fake)
			err := d.Install(context.Background(), cert)
			if f.adminCert != c.want || (err == nil) != (c.want != "") || len(f.local) != len(c.local) {
				t.Fatalf("admin %q, err %v", f.adminCert, err)
			}
			if err != nil && (errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "-328") || len(f.ca) != 0) {
				t.Fatalf("%d CAs, err %v", len(f.ca), err)
			}
		})
	}
}

// When the entry can't be found, the error says what to do and holds
// nothing of the listing.
func TestSSHStoredCertificateNotFound(t *testing.T) {
	d, f := startFakeForti(t, &fakeFortiCLI{})
	cert := chainCert(t)
	f.local[`has a space`] = map[string]string{"certificate": strings.TrimSpace(string(cert.CertPEM))}
	err := d.Install(context.Background(), cert)
	if err == nil || !strings.Contains(err.Error(), "exactly one entry with it") || !strings.Contains(err.Error(), "-328") {
		t.Fatalf("err %v", err)
	}
	if strings.Contains(err.Error(), "PRIVATE KEY") || strings.Contains(err.Error(), "ENC ") || f.adminCert != "" {
		t.Fatalf("admin %q, err %v", f.adminCert, err)
	}
}

func TestSSHWindowsLineEnds(t *testing.T) {
	d, f := startFakeForti(t, &fakeFortiCLI{})
	cert := chainCert(t)
	crlf := func(b []byte) []byte { return []byte(strings.ReplaceAll(string(b), "\n", "\r\n")) }
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: crlf(cert.CertPEM), ChainPEM: crlf(cert.ChainPEM), KeyPEM: crlf(cert.KeyPEM)}); err != nil {
		t.Fatal(err)
	}
	if got := f.local[f.adminCert]["private-key"]; got != strings.TrimSpace(string(cert.KeyPEM)) {
		t.Fatal("another key was stored")
	}
}

func TestSSHBannerToAccept(t *testing.T) {
	d, f := startFakeForti(t, &fakeFortiCLI{banner: "fake: rules of the house\r\n(Press 'a' to accept):"})
	err := d.Install(context.Background(), chainCert(t))
	if err == nil || !strings.Contains(err.Error(), "post-login-banner") || errors.Is(err, certpush.ErrOutcomeUnknown) {
		t.Fatalf("err %v", err)
	}
	if len(f.trace) != 0 {
		t.Fatalf("sent %v", f.trace)
	}
}

// A failed login says why in certpush's words, and repeats no password.
func TestSSHLoginReasons(t *testing.T) {
	srv := sshxtest.Start(t)
	known := t.TempDir() + "/known_hosts"
	if err := os.WriteFile(known, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		ssh  sshx.Config
		want string
	}{
		{"wrong password", sshx.Config{Password: "fixture-wrong", InsecureHostKey: true}, "SSH login refused"},
		{"unknown host key", sshx.Config{Password: "pw", KnownHosts: known}, "isn't in known_hosts"},
	} {
		t.Run(c.name, func(t *testing.T) {
			c.ssh.Host, c.ssh.User = srv.Addr, "admin"
			d, err := New(Config{BaseURL: "https://fw01.example.test", SSH: c.ssh})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(context.Background(), chainCert(t))
			if err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), "fixture-wrong") {
				t.Fatalf("err %v", err)
			}
		})
	}
}

// With a key login and no password, the question for the administrator's
// password can't be answered. The outcome stays open, and the error names
// the setting through the whole install.
func TestSSHPasswordQuestionWithoutPassword(t *testing.T) {
	for _, stmt := range []string{`set admin-server-cert "x"`, "end"} {
		cli := &fortiCLI{host: "FGT01", mode: "global", w: io.Discard,
			r: bufio.NewReader(strings.NewReader("x\r\n" + adminPasswordPrompt))}
		err := devmsg.Upload("fortigate: install over SSH", cli.do(context.Background(), stmt, "a step", "global"))
		if !errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "CERTPUSH_FORTIGATE_SSH_PASSWORD") {
			t.Errorf("%s: %v", stmt, err)
		}
	}
}

// certpush switches to a stored entry only when the whole listing reads as
// expected and exactly one entry holds the certificate and a key.
func TestStoredEntry(t *testing.T) {
	leaf, _ := testcert.SelfSigned("fw01.example.test")
	other, _ := testcert.SelfSigned("other.example.test")
	pemOf := func(b []byte) string { return strings.ReplaceAll(strings.TrimSpace(string(b)), "\n", "\r\n") }
	key := "        set private-key \"-----BEGIN ENCRYPTED PRIVATE KEY-----\r\nMB8wEwYJKoZIhvcNAQUNMAYEBHNhbHQECG1hZGUgdXAh\r\n-----END ENCRYPTED PRIVATE KEY-----\"\r\n"
	crt := func(b []byte) string { return "        set certificate \"" + pemOf(b) + "\"\r\n" }
	entry := func(name, body string) string { return "    edit \"" + name + "\"\r\n" + body + "    next\r\n" }
	table := func(entries ...string) string {
		return "show vpn certificate local\r\nconfig vpn certificate local\r\n" + strings.Join(entries, "") + "end\r\n"
	}
	good, old := entry("mine", "        set password ENC YWJj\r\n"+key+crt(leaf)), entry("old", key+crt(other))
	for name, c := range map[string]struct{ listing, want string }{
		"one entry":                  {table(good), "mine"},
		"among others":               {table(old, good, entry("csr only", key+"        set certificate \"\"\r\n"), entry("another", key+"        unset certificate\r\n")), "mine"},
		"entry without the field":    {table(old, good, entry("csr only", key)), ""},
		"certificate of no form":     {table(old, good, entry("odd", key+"        set certificate \"-----BEGIN CERTIFICATE-----\r\nbm90IG9uZQ==\r\n-----END CERTIFICATE-----\"\r\n")), ""},
		"entry that can't be read":   {table(old, good, entry("odd", key+"        set certificate \"made up\"\r\n")), ""},
		"comment of two lines":       {table(entry("mine", "        set comments \"a\r\nb\"\r\n"+key+crt(leaf))), "mine"},
		"not there":                  {table(old), ""},
		"empty":                      {"", ""},
		"certificate without a key":  {table(entry("mine", crt(leaf))), ""},
		"another block as the key":   {table(entry("mine", strings.ReplaceAll(key, "ENCRYPTED PRIVATE KEY", "CERTIFICATE")+crt(leaf))), ""},
		"stored twice":               {table(good, entry("again", key+crt(leaf))), ""},
		"two certificates in one":    {table(entry("mine", key+crt(leaf)+crt(other))), ""},
		"the same field twice":       {table(entry("mine", key+crt(leaf)+crt(leaf))), ""},
		"two keys":                   {table(entry("mine", key+key+crt(leaf))), ""},
		"more after the certificate": {table(entry("mine", key+"        set certificate \""+pemOf(leaf)+"\r\n"+pemOf(other)+"\"\r\n")), ""},
		"entry without its end":      {"config vpn certificate local\r\n    edit \"mine\"\r\n" + key + crt(leaf) + "end\r\n", ""},
		"entry inside an entry":      {table("    edit \"a\"\r\n" + good), ""},
		"table without its end":      {strings.TrimSuffix(table(good), "end\r\n"), ""},
		"cut inside the last value":  {strings.TrimSuffix(table(good, old), "-----\"\r\n    next\r\nend\r\n"), ""},
		"something after the end":    {table(good) + "config vpn certificate ca\r\nend\r\n", ""},
		"a line of another kind":     {table(good, "    surprise\r\n"), ""},
		"another table":              {strings.ReplaceAll(table(good), "certificate local", "certificate remote"), ""},
		"a name twice, one other":    {table(entry("mine", key+crt(other)), good), ""},
		"a name twice, other after":  {table(good, entry("mine", key+crt(other))), ""},
		"a name twice, one empty":    {table(good, entry("mine", "")), ""},
		"another type of PEM":        {table(strings.ReplaceAll(good, " CERTIFICATE-----", " TRUSTED CERTIFICATE-----")), ""},
		"text before the PEM":        {table(strings.Replace(good, `certificate "`, `certificate "note`+"\r\n", 1)), ""},
		"text before the key":        {table(strings.Replace(good, `private-key "`, `private-key "note`+"\r\n", 1)), ""},
		"a name to quote":            {table(strings.ReplaceAll(good, `"mine"`, `"a name"`)), ""},
	} {
		if got := storedEntry(c.listing, leaf); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

// An entry that isn't proven is not used: nothing is switched or deleted.
func TestSSHDoubtfulStoredEntryIsNotUsed(t *testing.T) {
	for name, change := range map[string]func(string) string{
		"cut off": func(s string) string { return strings.TrimSuffix(s, "end") },
		"no key":  func(s string) string { return strings.ReplaceAll(s, "set private-key", "set other") },
		"two of it": func(s string) string {
			return strings.TrimSuffix(s, "end") + strings.ReplaceAll(strings.TrimPrefix(s, "config vpn certificate local\r\n"), "here", "twin")
		},
	} {
		t.Run(name, func(t *testing.T) {
			cert := chainCert(t)
			d, f := startFakeForti(t, &fakeFortiCLI{listing: change, local: map[string]map[string]string{"here": {"certificate": strings.TrimSpace(string(cert.CertPEM))}}})
			f.adminCert = "before"
			err := d.Install(context.Background(), cert)
			if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "exactly one entry") {
				t.Fatalf("err %v", err)
			}
			if f.adminCert != "before" || len(f.local) != 1 || len(f.ca) != 0 {
				t.Fatalf("changed: admin %q, %d local, %d CAs", f.adminCert, len(f.local), len(f.ca))
			}
		})
	}
}

// "Duplicate" leads to the stored entry only at the certificate itself or on
// saving it. Anywhere else it ends the run, with nothing sent after the way
// out of the entry.
func TestSSHDuplicateElsewhereEndsTheRun(t *testing.T) {
	for at, recovers := range map[string]bool{
		"top:config vpn": false, "local:edit": false, "local:set private-key": false, "local:end -": false,
		"local:set certificate": true, "local:next -": true,
	} {
		t.Run(at, func(t *testing.T) {
			if table, rest, _ := strings.Cut(at, ":"); table == "top" {
				at = ":" + rest
			}
			if at == "local:edit" {
				at += ` "certpush-20270102-030405"`
			}
			cert := chainCert(t)
			d, f := startFakeForti(t, &fakeFortiCLI{refuseAt: at, local: map[string]map[string]string{"here": {"certificate": strings.TrimSpace(string(cert.CertPEM))}}})
			if at == "local:end -" {
				f.local = map[string]map[string]string{}
			}
			err := d.Install(context.Background(), cert)
			if recovers {
				if err != nil || f.adminCert != "here" {
					t.Fatalf("%v, admin %q", err, f.adminCert)
				}
				return
			}
			if err == nil || f.adminCert != "" || len(f.ca) != 0 {
				t.Fatalf("err %v, admin %q, %d CAs", err, f.adminCert, len(f.ca))
			}
			for _, l := range f.trace {
				if strings.HasPrefix(l, "top:show") || strings.Contains(l, "global") || strings.HasPrefix(l, "ca:") {
					t.Fatalf("went on after the refusal: %v", f.trace)
				}
			}
		})
	}
}
