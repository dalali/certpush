package fortigate

import (
	"bufio"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/sshx"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
	"github.com/dalali/certpush/internal/testcert"
)

// fakeFortiCLI answers in the shapes Fortinet's public docs show, not from
// recorded device output: it echoes every line and shows later lines of a
// quoted value after "> " (Fortinet's "Upload certificate using PEM format"
// tip, https://community.fortinet.com/fortigate-3/technical-tip-upload-certificate-using-pem-format-98883),
// says when a new entry is added (Fortinet's "edit 0" tip,
// https://community.fortinet.com/t5/FortiGate/Technical-Tip-Using-the-quot-edit-0-quot-option-during-FortiGate/ta-p/190761)
// and ends a refused command with "Return code -N", the only part certpush
// parses (FortiOS administration guide, CLI error codes,
// https://docs.fortinet.com/document/fortigate/7.6.7/administration-guide/257686/cli-error-codes).
// Its other lines are its own wording, and which code goes with which
// refusal is its own choice.
type fakeFortiCLI struct {
	mu                    sync.Mutex
	local                 map[string]map[string]string
	ca                    map[string]string
	adminCert             string
	sslCert               string
	refuseCert            bool // "set certificate" fails with -61
	failCASet             bool // "set ca" fails with -328, whatever it is
	askPassword           string
	faultLabel, faultKind string
	cancel                context.CancelFunc
	trace                 []string
	// What the docs above ssh.go's promptLine, abortRefusedEdit and
	// storedAs leave open or describe.
	host       string              // FGT01 when empty
	sign       string              // of the prompt, "#" when empty
	cut        int                 // names longer than this are shown shortened, with "~"
	abortToTop bool                // "abort" leaves the table too
	pager      bool                // the listing stops once for a key
	banner     string              // shown instead of the first prompt
	listing    func(string) string // changes what "show" prints
	refuseAt   string              // the statement, as "table:cmd field", that fails with -328
	caAtSet    int                 // the code with which "set ca" refuses a CA that is there, instead of "next"
	full       bool                // no room for another entry
	noRight    string              // the "config" that this administrator can't use
}

func (f *fakeFortiCLI) shown(name string) string {
	if f.cut == 0 || len(name) <= f.cut {
		return name
	}
	return name[:f.cut-4] + "~" + name[len(name)-3:]
}

// list has the shape of the export tip that storedAs names, with made-up
// keys.
func (f *fakeFortiCLI) list(rw io.ReadWriter, r *bufio.Reader) string {
	var b strings.Builder
	b.WriteString("config vpn certificate local\r\n")
	for _, name := range slices.Sorted(maps.Keys(f.local)) {
		cert := strings.ReplaceAll(f.local[name]["certificate"], "\n", "\r\n")
		fmt.Fprintf(&b, "    edit \"%s\"\r\n        set password ENC bm90IGEgcGFzc3dvcmQ=\r\n", name)
		b.WriteString("        set private-key \"-----BEGIN ENCRYPTED PRIVATE KEY-----\r\nMB8wEwYJKoZIhvcNAQUNMAYEBHNhbHQECG1hZGUgdXAh\r\n-----END ENCRYPTED PRIVATE KEY-----\"\r\n")
		if f.pager {
			_, _ = io.WriteString(rw, b.String()+"--More--")
			b.Reset()
			if c, _ := r.ReadByte(); c != ' ' {
				return ""
			}
			b.WriteString("\r        \r")
		}
		b.WriteString("        set state \"\"\r\n        unset comments\r\n")
		fmt.Fprintf(&b, "        set certificate \"%s\"\r\n", cert)
		b.WriteString("    next\r\n")
	}
	return b.String() + "end"
}

func (f *fakeFortiCLI) serve(rw io.ReadWriter) {
	w := func(s string) { _, _ = io.WriteString(rw, s) }
	r := bufio.NewReader(rw)
	var path []string // config table, then the entry
	var entry map[string]string
	prompt := func() {
		sign := cmp.Or(f.sign, "#") + " "
		host := f.shown(cmp.Or(f.host, "FGT01"))
		if len(path) == 0 {
			w(host + " " + sign)
			return
		}
		w(host + " (" + f.shown(path[len(path)-1]) + ") " + sign)
	}
	if f.banner != "" {
		w(f.banner)
		_, _ = r.ReadByte()
		return
	}
	prompt()
	var stmt strings.Builder
	inQuote := false
	for {
		b, err := r.ReadByte()
		if err != nil {
			return
		}
		if b == '"' {
			inQuote = !inQuote
		}
		if b != '\r' {
			stmt.WriteByte(b)
			if b == '\n' {
				w("\r\n> ")
			} else {
				w(string(b))
			}
			continue
		}
		if inQuote {
			continue
		}
		line := strings.TrimSpace(stmt.String())
		stmt.Reset()
		w("\r\r\n")
		table := "top"
		if len(path) > 0 {
			table = path[0]
		}
		cmd, arg, _ := strings.Cut(line, " ")
		label := table + ":" + cmd
		if cmd == "config" {
			label += " " + arg
		}
		if cmd == "set" {
			field, _, _ := strings.Cut(arg, " ")
			label += " " + field
		}
		f.mu.Lock()
		f.trace = append(f.trace, label)
		fault := f.faultLabel == label
		kind := f.faultKind
		cancel := f.cancel
		f.mu.Unlock()
		if fault && kind == "drop before" {
			return
		}
		out := f.do(line, &path, &entry, rw, r)
		if fault {
			switch kind {
			case "drop after":
				return
			case "cancel":
				if cancel != nil {
					cancel()
				}
				return
			case "wrong mode":
				w("\r\nFGT01 (unrelated) # ")
				continue
			case "wrong host":
				w("\r\nOtherHost # ")
				continue
			}
		}
		if out == "\x00exit" {
			return
		}
		if out != "" {
			w(out + "\r\n")
		}
		w("\r\n")
		prompt()
	}
}

func unquote(s string) string { return strings.Trim(s, `"`) }

func (f *fakeFortiCLI) do(line string, path *[]string, entry *map[string]string, rw io.ReadWriter, r *bufio.Reader) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	cmd, arg, _ := strings.Cut(line, " ")
	fail := func(code int) string {
		return fmt.Sprintf("fake: refused %s\r\nReturn code %d", cmd, code)
	}
	table := ""
	if len(*path) > 0 {
		table = (*path)[0]
	}
	if f.refuseAt != "" && f.refuseAt == table+":"+cmd+" "+strings.Fields(arg + " -")[0] {
		return fail(-328)
	}
	switch {
	case cmd == "exit":
		return "\x00exit"
	case line == "show full-configuration vpn certificate ca":
		var b strings.Builder
		for _, name := range slices.Sorted(maps.Keys(f.ca)) {
			fmt.Fprintf(&b, "    edit \"%s\"\r\n        set ca \"%s\"\r\n    next\r\n", name, strings.ReplaceAll(f.ca[name], "\n", "\r\n"))
		}
		return "config vpn certificate ca\r\n" + b.String() + "end"
	case line == "show full-configuration vpn certificate local":
		if out := f.list(rw, r); f.listing != nil {
			return f.listing(out)
		} else {
			return out
		}
	case f.noRight != "" && (arg == f.noRight || line == f.noRight):
		return "Unknown action 0"
	case cmd == "config":
		names := map[string]string{"vpn certificate local": "local", "vpn certificate ca": "ca", "system global": "global", "vpn ssl settings": "settings"}
		n, ok := names[arg]
		if !ok {
			return fail(-61)
		}
		*path = []string{n}
		*entry = map[string]string{}
	case cmd == "edit":
		if f.full {
			return "Return code -4 (fake: no room)"
		}
		name := unquote(arg)
		*path = append((*path)[:1], name)
		*entry = map[string]string{"name": name}
		return "fake: added " + name
	case cmd == "set":
		k, v, _ := strings.Cut(arg, " ")
		v = unquote(v)
		if k == "certificate" && f.refuseCert {
			return fail(-61)
		}
		if k == "ca" && f.failCASet {
			return fail(-328)
		}
		if k == "ca" && f.caAtSet != 0 && slices.Contains(slices.Collect(maps.Values(f.ca)), v) {
			return fail(f.caAtSet)
		}
		if k == "admin-server-cert" && f.askPassword != "" {
			_, _ = io.WriteString(rw, "Please enter current administrator password:")
			got, _ := r.ReadString('\r')
			if strings.TrimSuffix(got, "\r") != f.askPassword {
				return fail(-37)
			}
		}
		switch table {
		case "global":
			if k == "admin-server-cert" {
				if _, ok := f.local[v]; !ok {
					// A missing referenced entry is refused (Fortinet's troubleshooting
					// tip, https://community.fortinet.com/fortigate-3/troubleshooting-tip-error-entry-not-found-in-datasource-when-adding-an-address-object-via-cli-203598);
					// the descriptive line is the fake's own wording.
					return "fake: referenced entry missing\r\n" + fail(-651)
				}
				f.adminCert = v
			}
		case "settings":
			if k == "servercert" {
				f.sslCert = v
			}
		default:
			(*entry)[k] = v
		}
	case cmd == "next":
		e := *entry
		switch table {
		case "local":
			if e["private-key"] == "" || e["certificate"] == "" {
				// The PEM tip above shows a refused key; the descriptive line is
				// the fake's own wording, only the return code is parsed.
				return "fake: private key refused\r\n" + fail(-651)
			}
			for _, have := range f.local {
				if have["certificate"] == e["certificate"] {
					return fail(-328)
				}
			}
			f.local[e["name"]] = e
		case "ca":
			for _, have := range f.ca {
				if have == e["ca"] {
					return fail(-328)
				}
			}
			f.ca[e["name"]] = e["ca"]
		}
		*path = (*path)[:1]
	case cmd == "abort":
		if *path = (*path)[:1]; f.abortToTop {
			*path = nil
		}
	case cmd == "end":
		*path = nil
	default:
		return fail(-61)
	}
	return ""
}

func startFakeForti(t *testing.T, f *fakeFortiCLI) (*Device, *fakeFortiCLI) {
	t.Helper()
	if f.local == nil {
		f.local = map[string]map[string]string{}
	}
	f.ca = map[string]string{}
	srv := sshxtest.Start(t)
	srv.Shell = f.serve
	d, err := New(Config{
		BaseURL:  "https://fw01.example.test",
		AdminGUI: true,
		SSH:      sshx.Config{Host: srv.Addr, User: "admin", Password: "pw", InsecureHostKey: true},
		now:      func() time.Time { return time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC) },
	})
	if err != nil {
		t.Fatal(err)
	}
	return d, f
}

func chainCert(t *testing.T) certpush.Certificate {
	t.Helper()
	leaf, key := testcert.SelfSigned("fw01.example.test")
	inter, _ := testcert.SelfSigned("Fake Intermediate")
	return certpush.Certificate{CertPEM: leaf, ChainPEM: inter, KeyPEM: key}
}

func TestSSHInstallImportsAndSwitches(t *testing.T) {
	d, f := startFakeForti(t, &fakeFortiCLI{})
	cert := chainCert(t)
	if err := d.Install(context.Background(), cert); err != nil {
		t.Fatal(err)
	}
	if len(f.local) != 1 {
		t.Fatalf("local certificates: %v", f.local)
	}
	var name string
	for n, e := range f.local {
		name = n
		if e["certificate"] != strings.TrimSpace(string(cert.CertPEM)) || e["private-key"] != strings.TrimSpace(string(cert.KeyPEM)) {
			t.Fatalf("entry %s holds the wrong certificate or key", n)
		}
	}
	if !strings.HasPrefix(name, "certpush-") || f.adminCert != name {
		t.Fatalf("name %q, admin-server-cert %q", name, f.adminCert)
	}
	b, _ := pem.Decode(cert.ChainPEM)
	sum := sha256.Sum256(b.Bytes)
	if got := f.ca["certpush-ca-"+hex.EncodeToString(sum[:4])]; got != strings.TrimSpace(string(cert.ChainPEM)) {
		t.Fatalf("CA certificates: %v", f.ca)
	}
	if f.sslCert != "" {
		t.Fatal("SSL VPN changed without SSLVPN")
	}
}

func TestSSHInstallSSLVPN(t *testing.T) {
	d, f := startFakeForti(t, &fakeFortiCLI{})
	d.cfg.SSLVPN = true
	if err := d.Install(context.Background(), chainCert(t)); err != nil {
		t.Fatal(err)
	}
	if f.sslCert == "" || f.sslCert != f.adminCert {
		t.Fatalf("servercert %q, admin %q", f.sslCert, f.adminCert)
	}
}

// A refused certificate leaves the admin GUI alone, and the error has the
// return code but none of FortiOS's text, which echoes the private key.
func TestSSHRefusedCertificate(t *testing.T) {
	d, f := startFakeForti(t, &fakeFortiCLI{refuseCert: true, local: map[string]map[string]string{"old": {}}})
	f.adminCert = "old"
	cert := chainCert(t)
	err := d.Install(context.Background(), cert)
	if err == nil || !strings.Contains(err.Error(), "return code -61") {
		t.Fatalf("err %v", err)
	}
	if strings.Contains(err.Error(), "PRIVATE KEY") || strings.Contains(err.Error(), "fake:") {
		t.Fatalf("error passes on FortiOS's text: %v", err)
	}
	if f.adminCert != "old" || len(f.local) != 1 {
		t.Fatalf("changed: admin %q, local %v", f.adminCert, f.local)
	}
}

// A CA that FortiOS already has under another name is fine and stays as it
// was, whether saving the entry or its value is refused, and whichever way
// out of the entry "abort" takes.
func TestSSHCAAlreadyThere(t *testing.T) {
	for name, fake := range map[string]*fakeFortiCLI{
		"on saving": {}, "at the value": {caAtSet: -328}, "with another code": {caAtSet: -61}, "abort to the top": {caAtSet: -61, abortToTop: true},
	} {
		t.Run(name, func(t *testing.T) {
			cert := chainCert(t)
			d, f := startFakeForti(t, fake)
			f.ca["Fortinet_CA_existing"] = strings.TrimSpace(string(cert.ChainPEM))
			if err := d.Install(context.Background(), cert); err != nil {
				t.Fatal(err)
			}
			if len(f.ca) != 1 || f.ca["Fortinet_CA_existing"] == "" {
				t.Fatalf("CA store changed: %v", f.ca)
			}
			if f.adminCert == "" {
				t.Fatal("admin GUI not switched")
			}
		})
	}
}

// A refused CA that isn't there is an error, whatever its code, and the admin
// GUI keeps its certificate.
func TestSSHCAListedTwiceStops(t *testing.T) {
	cert := chainCert(t)
	d, f := startFakeForti(t, &fakeFortiCLI{caAtSet: -61})
	f.ca["one"], f.ca["two"] = strings.TrimSpace(string(cert.ChainPEM)), strings.TrimSpace(string(cert.ChainPEM))
	if err := d.Install(context.Background(), cert); err == nil || f.adminCert != "" {
		t.Fatalf("admin %q, err %v", f.adminCert, err)
	}
}

func TestSSHCAErrorElsewhereStops(t *testing.T) {
	d, f := startFakeForti(t, &fakeFortiCLI{failCASet: true, local: map[string]map[string]string{"old": {}}})
	f.adminCert = "old"
	if err := d.Install(context.Background(), chainCert(t)); err == nil || !strings.Contains(err.Error(), "-328") {
		t.Fatalf("err %v", err)
	}
	if f.adminCert != "old" {
		t.Fatalf("admin GUI changed to %q", f.adminCert)
	}
}

// A plain refusal is reported as one: nothing of it is left, and the admin
// GUI keeps its certificate.
func TestSSHPlainRefusals(t *testing.T) {
	for name, c := range map[string]struct {
		fake *fakeFortiCLI
		want string
	}{
		"no room":              {&fakeFortiCLI{full: true}, "return code -4"},
		"no right to import":   {&fakeFortiCLI{sign: "$", noRight: "vpn certificate local"}, "cli-config"},
		"no right to settings": {&fakeFortiCLI{sign: "$", noRight: "system global"}, "cli-config"},
	} {
		t.Run(name, func(t *testing.T) {
			d, f := startFakeForti(t, c.fake)
			f.adminCert = "before"
			err := d.Install(context.Background(), chainCert(t))
			if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err %v", err)
			}
			if f.adminCert != "before" {
				t.Fatalf("admin %q", f.adminCert)
			}
		})
	}
}

// A command that FortiOS doesn't know is a refusal only for "config" at the
// top. Anywhere else the outcome stays open, and nothing is sent after it.
func TestSSHUnknownActionElsewhereStaysOpen(t *testing.T) {
	for _, stmt := range []string{"next", "end"} {
		t.Run(stmt, func(t *testing.T) {
			d, f := startFakeForti(t, &fakeFortiCLI{noRight: stmt})
			err := d.Install(context.Background(), chainCert(t))
			if !errors.Is(err, certpush.ErrOutcomeUnknown) || f.adminCert != "" {
				t.Fatalf("admin %q, err %v", f.adminCert, err)
			}
			if last := f.trace[len(f.trace)-1]; last != "local:"+stmt {
				t.Fatalf("went on: %v", f.trace)
			}
		})
	}
}

// Only an answer that is a refusal and nothing else is taken as one.
func TestRefusalEvidence(t *testing.T) {
	for name, c := range map[string]struct {
		stmt, mode, answer string
		definite           bool
	}{
		"a code":                       {"next", "x", "made up\r\nCommand fail. Return code -61", true},
		"the code on its own line":     {"next", "x", "Command fail.\r\nReturn code -61", true},
		"two codes":                    {"next", "x", "Return code -61\r\nReturn code -4", false},
		"two codes in one line":        {"next", "x", "Return code -61 Return code -4", false},
		"a code of another form too":   {"next", "x", "Return code -61\r\nReturn code zero", false},
		"no code":                      {"next", "x", "Command fail.", false},
		"code 0":                       {"next", "x", "Command fail. Return code 0", false},
		"a code and an unknown action": {"next", "x", "Return code -61\r\nUnknown action 0", false},
		"an unknown action inside":     {"next", "x", "Unknown action 0", false},
		"an unknown action":            {"config made up", "", "Unknown action 0", true},
		"one of another form":          {"config made up", "", "Unknown action zero", false},
		"one inside other words":       {"next", "x", "made up unknown action 0", false},
		"one of another form, a code":  {"next", "x", "Unknown action: 0\r\nReturn code -61", false},
		"one with another space":       {"next", "x", "Unknown  action 0", false},
		"a code with another space":    {"next", "x", "Return  code -61", false},
		"a parse error and a code":     {"next", "x", "made up parse error\r\nCommand fail. Return code 1", true},
		"a parse error alone":          {"next", "x", "made up parse error", false},
		"with other words":             {"config made up", "", "Unknown action 0\r\nmade up", false},
		"with a code":                  {"config made up", "", "Unknown action 0\r\nReturn code -61", false},
	} {
		t.Run(name, func(t *testing.T) {
			prompt := "FGT01 # "
			if c.mode != "" {
				prompt = "FGT01 (" + c.mode + ") # "
			}
			cli := &fortiCLI{host: "FGT01", mode: c.mode, w: io.Discard, r: bufio.NewReader(strings.NewReader(c.stmt + "\r\n" + c.answer + "\r\n\r\n" + prompt))}
			err := cli.do(context.Background(), c.stmt, "a step", "somewhere", c.mode) // the prompt alone looks like success
			if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) == c.definite {
				t.Fatalf("err %v", err)
			}
		})
	}
}

// Which lines are a refusal with a code.
func TestReturnCode(t *testing.T) {
	for line, want := range map[string]string{
		"Command fail. Return code -61": "-61", "Return code 1": "1", "Return code -4 (made up)": "-4",
		"Return code 0": "", "Return code 2": "", "Return code 10": "", "Return code -4x": "", "Return code -": "", "made up: Return code -4": "",
	} {
		got := ""
		if m := returnCode.FindStringSubmatch(line); m != nil {
			got = m[1]
		}
		if got != want {
			t.Errorf("%q: %q, want %q", line, got, want)
		}
	}
}

func TestNamePrefixChecked(t *testing.T) {
	for _, p := range []string{`a"b`, "a b", "a\rshow", "-lead", strings.Repeat("x", 20)} {
		if _, err := New(Config{BaseURL: "https://fw01.example.test", Token: "t", NamePrefix: p}); err == nil {
			t.Errorf("prefix %q accepted", p)
		}
	}
	// Refused before any SSH connection: the address is never dialled.
	if _, err := New(Config{BaseURL: "https://fw01.example.test", NamePrefix: `x"`, SSH: sshx.Config{Host: "192.0.2.1:22", User: "admin", Password: "pw"}}); err == nil {
		t.Fatal("bad prefix accepted with SSH")
	}
}

// The longest accepted prefix still makes names FortiOS takes: Install runs
// through, leaf and CA names included.
func TestSSHInstallAtMaxPrefix(t *testing.T) {
	d, f := startFakeForti(t, &fakeFortiCLI{})
	d.cfg.NamePrefix = strings.Repeat("x", maxPrefix)
	if _, err := New(Config{BaseURL: "https://fw01.example.test", Token: "t", NamePrefix: d.cfg.NamePrefix}); err != nil {
		t.Fatal(err)
	}
	if err := d.Install(context.Background(), chainCert(t)); err != nil {
		t.Fatal(err)
	}
	for n := range f.local {
		if len(n) > 35 {
			t.Fatalf("leaf name %q is %d characters", n, len(n))
		}
	}
	for n := range f.ca {
		if len(n) > 35 {
			t.Fatalf("CA name %q is %d characters", n, len(n))
		}
	}
}

func TestSSHAdministratorPasswordPrompt(t *testing.T) {
	d, f := startFakeForti(t, &fakeFortiCLI{askPassword: "pw"})
	if err := d.Install(context.Background(), chainCert(t)); err != nil {
		t.Fatal(err)
	}
	if f.adminCert == "" {
		t.Fatal("admin GUI not switched")
	}
}

func TestSSHPromptNeedsPasswordWhenKeyOnly(t *testing.T) {
	cli := &fortiCLI{r: bufio.NewReader(strings.NewReader("x\r\nPlease enter current administrator password:")), w: io.Discard}
	if _, _, err := cli.wait(true); err == nil || !strings.Contains(err.Error(), "SSH_PASSWORD") {
		t.Fatalf("err %v", err)
	}
}

func TestSSHQuotedValue(t *testing.T) {
	if _, err := quoted(`a"b`); err == nil {
		t.Fatal("quote accepted")
	}
	if _, err := quoted(`a\b`); err == nil {
		t.Fatal("backslash accepted")
	}
}

func TestSSHConfigFromEnv(t *testing.T) {
	for _, k := range []string{"URL", "TOKEN", "NAME_PREFIX", "ADMIN_GUI", "SSLVPN", "CLEANUP", "INSECURE", "SSH_USER", "SSH_HOST", "SSH_KEY_FILE", "SSH_PASSWORD", "SSH_KNOWN_HOSTS"} {
		t.Setenv("CERTPUSH_FORTIGATE_"+k, "")
	}
	t.Setenv("CERTPUSH_FORTIGATE_URL", "https://fw01.example.test:8443")
	if _, err := ConfigFromEnv(); err == nil {
		t.Fatal("want the token required without SSH")
	}
	t.Setenv("CERTPUSH_FORTIGATE_SSH_USER", "admin")
	if _, err := ConfigFromEnv(); err == nil || !strings.Contains(err.Error(), "SSH_PASSWORD") {
		t.Fatalf("want a key or password asked for, got %v", err)
	}
	t.Setenv("CERTPUSH_FORTIGATE_SSH_PASSWORD", "pw")
	c, err := ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	d, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	if d.cfg.SSH.Host != "fw01.example.test" {
		t.Fatalf("SSH host %q, want the URL's host", d.cfg.SSH.Host)
	}
	c.Cleanup = true
	if _, err := New(c); err == nil {
		t.Fatal("want cleanup refused without a token")
	}
}
