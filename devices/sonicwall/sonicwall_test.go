package sonicwall

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/pkcs12"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/testcert"
)

const okStatus = `{"status":{"success":true,"info":[{"level":"info","code":"E_OK","message":"fake: done"}]}}`

// fakeSonicOS replays the shapes in the SonicOS 7 API Reference Guide
// (sonicos-7-0-0-0-api.pdf: POST/DELETE /api/sonicos/auth, POST and DELETE
// /api/sonicos/config/pending, the {"status":{"success","info":[...]}}
// answer, the commit answer with pending_config and restart_required) and
// the import and web management calls SonicWall staff gave in the
// community threads cited in the package doc. The import error text is the
// one SonicOS returned when no PKCS#12 file was sent. Successful GETs answer
// with the data alone: the guide guarantees the status object only for POST,
// PUT, DELETE and errors, and GET /config/pending answers {} when nothing is
// pending. With v73 the import takes the shape of the community script
// "SonicOS 7.3 Certificate Import" (no password in the path; a certPasswd
// part, then a certificate.exp part) and refuses the 7.0 shape.
type fakeSonicOS struct {
	mu          sync.Mutex
	t           *testing.T
	override    []bool
	imported    map[string]string // name -> leaf PEM
	pending     string            // staged management certificate
	mgmtCert    string            // committed management certificate
	calls       []string
	importErr   bool
	readOnly    bool
	restartNeed bool
	loggedIn    bool
	// restartValue overrides restart_required in the commit answer.
	restartValue string
	// foreignPending is what GET /config/pending lists before certpush
	// changes anything; empty means {}.
	foreignPending string
	// ignoreCommit makes the commit succeed without applying anything.
	ignoreCommit bool
	// pendingErr makes GET /config/pending fail with HTTP 500.
	pendingErr bool
	v73        bool
	// importForbidden answers every import with HTTP 403 and a status
	// object, as for a user without the right; imports counts the tries.
	importForbidden bool
	imports         int
	// importFail answers the first import with this HTTP status and no
	// body, or, when -1, closes the connection without an answer.
	importFail int
	// importReply replaces the normal answer after the fake stores the certificate.
	importReply string
	// These hooks act after the fake has applied the commit.
	commitCancel  context.CancelFunc
	commitRelease <-chan struct{}
	commitDrop    bool
	commitReply   string // synthetic replacement for the commit response
	refuseRead    bool
	// chooseDrop closes the connection on the new management certificate
	// without an answer; chooseReply answers it with this instead.
	chooseDrop  bool
	chooseReply string
	// web is served while web management uses the certificate webName.
	web     *tls.Certificate
	webName string
}

// serving makes the fake serve this certificate once it is in use.
func (f *fakeSonicOS) serving(t *testing.T, leaf, key []byte) {
	t.Helper()
	c, err := tls.X509KeyPair(leaf, key)
	if err != nil {
		t.Fatal(err)
	}
	f.web, f.webName = &c, named(t, leaf)
}

// start runs a server whose own certificate changes with the fake's setting.
func (f *fakeSonicOS) start(handler http.HandlerFunc) *httptest.Server {
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.web == nil || f.mgmtCert != f.webName {
			return nil, nil
		}
		return &tls.Config{Certificates: []tls.Certificate{*f.web}}, nil
	}}
	srv.StartTLS()
	return srv
}

func (f *fakeSonicOS) handler(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Basic "+base64.StdEncoding.EncodeToString([]byte("admin:pw")) {
		w.WriteHeader(401)
		_, _ = w.Write([]byte(`{"status":{"success":false,"info":[{"level":"error","code":"E_UNAUTHORIZED","message":"fake: not signed in"}]}}`))
		return
	}
	if r.Header.Get("Accept") != "application/json" {
		w.WriteHeader(406)
		return
	}
	p := r.URL.EscapedPath()
	f.calls = append(f.calls, r.Method+" "+strings.SplitN(p, "/password/", 2)[0])
	switch {
	case r.Method == "POST" && p == "/api/sonicos/auth":
		var b map[string]bool
		_ = json.NewDecoder(r.Body).Decode(&b)
		f.override = append(f.override, b["override"])
		f.loggedIn = true
		_, _ = w.Write([]byte(okStatus))
	case r.Method == "DELETE" && p == "/api/sonicos/auth":
		f.loggedIn = false
		// SonicOS documents ending a session discards pending settings.
		f.pending = ""
		_, _ = w.Write([]byte(okStatus))
	case !f.loggedIn:
		w.WriteHeader(401)
		_, _ = w.Write([]byte(`{"status":{"success":false,"info":[{"level":"error","code":"E_UNAUTHORIZED","message":"fake: not signed in"}]}}`))
	case r.Method == "PUT" && strings.HasPrefix(p, "/api/sonicos/import/certificates/cert-key-pair/name/"):
		f.imports++
		if f.importFail != 0 && f.imports == 1 {
			if f.importFail < 0 {
				conn, _, _ := w.(http.Hijacker).Hijack()
				_ = conn.Close()
				return
			}
			w.WriteHeader(f.importFail)
			return
		}
		if f.importForbidden {
			w.WriteHeader(403)
			_, _ = w.Write([]byte(`{"status":{"success":false,"info":[{"level":"error","code":"E_FORBIDDEN","message":"fake: no right to import"}]}}`))
			return
		}
		rest := strings.TrimPrefix(p, "/api/sonicos/import/certificates/cert-key-pair/name/")
		parts := strings.SplitN(rest, "/password/", 2)
		if f.v73 {
			if len(parts) == 2 {
				_, _ = w.Write([]byte(`{"status":{"success":false,"info":[{"level":"error","code":"E_ERROR","message":"fake: not a PKCS12 file"}]}}`))
				return
			}
			mr, err := r.MultipartReader()
			if err != nil {
				w.WriteHeader(400)
				return
			}
			var names []string
			var pass string
			var data []byte
			for {
				part, err := mr.NextPart()
				if err != nil {
					break
				}
				b, _ := io.ReadAll(part)
				names = append(names, part.FormName())
				switch part.FormName() {
				case "certPasswd":
					pass = string(b)
				case "certificate.exp":
					data = b
				}
			}
			if strings.Join(names, ",") != "certPasswd,certificate.exp" {
				f.t.Errorf("7.3 parts %v, want the password first", names)
			}
			parts = []string{rest, pass}
			blocks, err := pkcs12.ToPEM(data, pass)
			if err != nil {
				f.t.Errorf("PKCS#12 does not decode with certPasswd: %v", err)
				w.WriteHeader(500)
				return
			}
			f.imported[parts[0]] = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: blocks[0].Bytes}))
			_, _ = w.Write([]byte(okStatus))
			return
		}
		if len(parts) != 2 {
			w.WriteHeader(404)
			return
		}
		file, _, err := r.FormFile("file")
		if f.importErr || err != nil {
			_, _ = w.Write([]byte(`{"status":{"success":false,"info":[{"level":"error","code":"E_ERROR","message":"fake: not a PKCS12 file"}]}}`))
			return
		}
		data, _ := io.ReadAll(file)
		blocks, err := pkcs12.ToPEM(data, parts[1])
		if err != nil {
			f.t.Errorf("PKCS#12 does not decode with the path password: %v", err)
			w.WriteHeader(500)
			return
		}
		var leaf string
		for _, b := range blocks {
			if b.Type == "CERTIFICATE" && leaf == "" {
				leaf = string(pem.EncodeToMemory(&pem.Block{Type: b.Type, Bytes: b.Bytes}))
			}
		}
		f.imported[parts[0]] = leaf
		if f.importReply != "" {
			_, _ = w.Write([]byte(f.importReply))
			return
		}
		_, _ = w.Write([]byte(okStatus))
	case r.Method == "PUT" && p == "/api/sonicos/administration/global" && f.chooseDrop:
		conn, _, _ := w.(http.Hijacker).Hijack()
		_ = conn.Close()
	case r.Method == "PUT" && p == "/api/sonicos/administration/global" && f.chooseReply != "":
		_, _ = w.Write([]byte(f.chooseReply))
	case r.Method == "PUT" && p == "/api/sonicos/administration/global":
		if f.readOnly {
			_, _ = w.Write([]byte(`{"status":{"success":false,"info":[{"level":"error","code":"E_ERROR","message":"fake: read-only mode"}]}}`))
			return
		}
		var b struct {
			Administration struct {
				WebManagement struct {
					Certificate struct {
						Name string `json:"name"`
					} `json:"certificate"`
				} `json:"web_management"`
			} `json:"administration"`
		}
		_ = json.NewDecoder(r.Body).Decode(&b)
		n := b.Administration.WebManagement.Certificate.Name
		if _, ok := f.imported[n]; !ok {
			_, _ = w.Write([]byte(`{"status":{"success":false,"info":[{"level":"error","code":"E_NOT_FOUND","message":"fake: no such certificate"}]}}`))
			return
		}
		f.pending = n
		_, _ = w.Write([]byte(okStatus))
	case r.Method == "GET" && p == "/api/sonicos/config/pending":
		if f.pendingErr {
			w.WriteHeader(500)
			return
		}
		if f.foreignPending != "" {
			_, _ = w.Write([]byte(f.foreignPending))
			return
		}
		_, _ = w.Write([]byte(`{}`))
	case r.Method == "POST" && p == "/api/sonicos/config/pending":
		if f.pending != "" && !f.ignoreCommit {
			f.mgmtCert = f.pending
			f.pending = ""
		}
		if f.commitCancel != nil {
			f.commitCancel()
			f.mu.Unlock()
			<-f.commitRelease
			f.mu.Lock()
			return
		}
		if f.commitDrop {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				f.t.Error("could not interrupt the fake commit reply")
				return
			}
			_ = conn.Close()
			return
		}
		if f.commitReply != "" {
			_, _ = w.Write([]byte(f.commitReply))
			return
		}
		restart := "NONE"
		if f.restartNeed {
			restart = "APPLIANCE"
		}
		if f.restartValue != "" {
			restart = f.restartValue
		}
		_, _ = w.Write([]byte(`{"status":{"success":true,"info":[{"level":"info","code":"E_OK","message":"fake: done"}],"pending_config":false,"restart_required":"` + restart + `"}}`))
	case r.Method == "DELETE" && p == "/api/sonicos/config/pending":
		f.pending = ""
		_, _ = w.Write([]byte(okStatus))
	case r.Method == "GET" && p == "/api/sonicos/administration/global":
		if f.refuseRead {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte(`{"administration":{"web_management":{"certificate":{"name":"` + f.mgmtCert + `"}}}}`))
	default:
		f.t.Errorf("unexpected %s %s", r.Method, p)
		w.WriteHeader(404)
	}
}

func newFake(t *testing.T, f *fakeSonicOS, cfg Config) *Device {
	t.Helper()
	f.t = t
	if f.imported == nil {
		f.imported = map[string]string{}
	}
	srv := f.start(f.handler)
	t.Cleanup(srv.Close)
	cfg.BaseURL, cfg.Username, cfg.Password, cfg.Insecure = srv.URL, "admin", "pw", true
	if cfg.logoutWait <= 0 {
		cfg.logoutWait = 100 * time.Millisecond
	}
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// named is the name certpush gives this certificate.
func named(t *testing.T, certPEM []byte) string {
	t.Helper()
	leaf, err := certpush.LeafFromPEM(certPEM)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(leaf.Raw)
	return "certpush-" + leaf.NotAfter.UTC().Format("20060102") + "-" + strings.ToUpper(hex.EncodeToString(sum[:4]))
}

func TestFirstInstallAndRenewal(t *testing.T) {
	f := &fakeSonicOS{mgmtCert: "self-signed"}
	d := newFake(t, f, Config{})
	leaf, key := testcert.SelfSigned("fw01.example.com")
	ica, _ := testcert.SelfSigned("Intermediate")
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, ChainPEM: ica, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	if name := named(t, leaf); f.mgmtCert != name || f.imported[name] != string(leaf) {
		t.Fatalf("mgmt %q imported %v", f.mgmtCert, f.imported)
	}
	want := "POST /api/sonicos/auth,GET /api/sonicos/config/pending,PUT /api/sonicos/import/certificates/cert-key-pair/name/" + named(t, leaf) + "," +
		"PUT /api/sonicos/administration/global,POST /api/sonicos/config/pending,GET /api/sonicos/administration/global,DELETE /api/sonicos/auth"
	if strings.Join(f.calls, ",") != want {
		t.Fatalf("calls %v", f.calls)
	}
	if len(f.override) != 1 || f.override[0] {
		t.Fatalf("override %v", f.override)
	}

	// Renewal: a new name, the previous certificate stays until removed by hand.
	d2 := newFake(t, f, Config{Override: true})
	leaf2, key2 := testcert.SelfSigned("fw01.example.com")
	if err := d2.Install(context.Background(), certpush.Certificate{CertPEM: leaf2, KeyPEM: key2}); err != nil {
		t.Fatal(err)
	}
	if f.mgmtCert != named(t, leaf2) || len(f.imported) != 2 || !f.override[1] {
		t.Fatalf("mgmt %q imported %d override %v", f.mgmtCert, len(f.imported), f.override)
	}
}

func TestImportErrorStopsBeforeSwitch(t *testing.T) {
	f := &fakeSonicOS{mgmtCert: "self-signed", importErr: true}
	d := newFake(t, f, Config{})
	leaf, key := testcert.SelfSigned("fw01.example.com")
	err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if err == nil || !strings.Contains(err.Error(), "SonicOS reported failure") || strings.Contains(err.Error(), "fake: not a PKCS12 file") {
		t.Fatalf("got %v", err)
	}
	if f.mgmtCert != "self-signed" || f.loggedIn {
		t.Fatalf("mgmt %q logged in %v", f.mgmtCert, f.loggedIn)
	}
	// The one follow-up reads which certificate is in use.
	want := []string{"POST /api/sonicos/auth", "GET /api/sonicos/config/pending",
		"PUT /api/sonicos/import/certificates/cert-key-pair/name/" + named(t, leaf), "GET /api/sonicos/administration/global",
		"DELETE /api/sonicos/auth"}
	if !slices.Equal(f.calls, want) {
		t.Fatalf("calls %v, want %v", f.calls, want)
	}
}

// The firewall refuses the import. It counts only when web management uses
// and serves this very certificate already. One of that name that isn't in
// use, or that isn't served, is never chosen, whatever it holds.
func TestRefusedImportChoosesNothing(t *testing.T) {
	leaf, key := testcert.SelfSigned("fw01.example.com")
	other, _ := testcert.SelfSigned("fw01.example.com")
	name := named(t, leaf)
	for _, tc := range []struct {
		label, inUse, stored string
		served, hidden, ok   bool
	}{
		{"in use and served", name, string(leaf), true, false, true},
		{"in use, another one served", name, string(other), false, false, false},
		{"there from an interrupted run", "self-signed", string(leaf), true, false, false},
		{"another one of that name", "self-signed", string(other), true, false, false},
		{"the setting can't be read", name, string(leaf), true, true, false},
	} {
		f := &fakeSonicOS{mgmtCert: tc.inUse, importErr: true, refuseRead: tc.hidden, imported: map[string]string{name: tc.stored}}
		if tc.served {
			f.serving(t, leaf, key)
		}
		err := newFake(t, f, Config{settle: 100 * time.Millisecond}).Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
		calls := strings.Join(f.calls, "\n")
		if (err == nil) != tc.ok || f.mgmtCert != tc.inUse || strings.Contains(calls, "PUT /api/sonicos/administration/global") || strings.Contains(calls, "POST /api/sonicos/config/pending") {
			t.Errorf("%s: %v, calls %v", tc.label, err, f.calls)
		}
		if err != nil && (!errors.Is(err, errReported) || !strings.Contains(err.Error(), name+" too if an interrupted run left it there")) {
			t.Errorf("%s: %v", tc.label, err)
		}
	}
}

// Only the documented code in the answer's own field means that the name
// isn't known yet. The same words in a message, a further code or a lost
// answer don't: the choice goes out once.
func TestOnlyTheCodeRepeatsTheChoice(t *testing.T) {
	leaf, key := testcert.SelfSigned("fw01.example.com")
	info := func(success, entries string) string {
		return `{"status":{"success":` + success + `,"info":[` + entries + `]}}`
	}
	const noMatch = `{"level":"error","code":"E_NO_MATCH","message":"fake"}`
	for _, tc := range []struct {
		name, reply string
		drop, again bool
	}{
		{"the code", info("false", noMatch), false, true},
		{"in a message", info("false", `{"level":"error","code":"E_ERROR","message":"fake (code E_NO_MATCH)"}`), false, false},
		{"with another code", info("false", noMatch+`,{"level":"error","code":"E_ERROR","message":"fake"}`), false, false},
		{"no result flag", `{"status":{"info":[` + noMatch + `]}}`, false, false},
		{"duplicate status", `{"status":{"success":false,"info":[` + noMatch + `]},"status":{}}`, false, false},
		{"duplicate success", `{"status":{"success":true,"success":false,"info":[` + noMatch + `]}}`, false, false},
		{"duplicate code", `{"status":{"success":false,"info":[{"code":"E_ERROR","code":"E_NO_MATCH"}]}}`, false, false},
		{"case-folded status", `{"status":{"success":false,"info":[` + noMatch + `]},"Status":{}}`, false, false},
		{"case-folded success", `{"status":{"success":true,"SUCCESS":false,"info":[` + noMatch + `]}}`, false, false},
		{"case-folded code", `{"status":{"success":false,"info":[{"code":"E_ERROR","CODE":"E_NO_MATCH"}]}}`, false, false},
		{"noncanonical status", `{"Status":{"success":false,"info":[` + noMatch + `]}}`, false, false},
		{"noncanonical success", `{"status":{"SUCCESS":false,"info":[` + noMatch + `]}}`, false, false},
		{"noncanonical code", `{"status":{"success":false,"info":[{"CODE":"E_NO_MATCH"}]}}`, false, false},
		{"lost", "", true, false},
	} {
		f := &fakeSonicOS{mgmtCert: "self-signed", chooseReply: tc.reply, chooseDrop: tc.drop}
		err := newFake(t, f, Config{settle: 200 * time.Millisecond}).Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
		calls := strings.Join(f.calls, "\n")
		if n := strings.Count(calls, "PUT /api/sonicos/administration/global"); err == nil || (n > 1) != tc.again || strings.Contains(calls, "POST /api/sonicos/config/pending") {
			t.Errorf("%s: %d choices, %v", tc.name, n, err)
		}
	}
}

func TestConfigModeHeldCancelsPending(t *testing.T) {
	f := &fakeSonicOS{mgmtCert: "self-signed", readOnly: true}
	d := newFake(t, f, Config{})
	leaf, key := testcert.SelfSigned("fw01.example.com")
	err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if err == nil || !strings.Contains(err.Error(), "SonicOS reported failure") || strings.Contains(err.Error(), "fake: read-only mode") {
		t.Fatalf("got %v", err)
	}
	if !strings.Contains(strings.Join(f.calls, ","), "DELETE /api/sonicos/config/pending") || f.mgmtCert != "self-signed" {
		t.Fatalf("calls %v mgmt %q", f.calls, f.mgmtCert)
	}
}

// Another administrator's configuration mode is only taken with Override.
func TestConfigModeIsNotTakenFromAnother(t *testing.T) {
	s := &session{d: &Device{}, auth: map[string]any{"status": map[string]any{"info": []any{
		map[string]any{"config_mode": "No", "curr_config_type": "WEB"}}}}}
	if err := s.configMode(t.Context()); err == nil || !strings.Contains(err.Error(), "CERTPUSH_SONICWALL_OVERRIDE=true") {
		t.Fatalf("got %v", err)
	}
	s.auth = map[string]any{"status": map[string]any{"info": []any{map[string]any{"config_mode": "Yes"}}}}
	if err := s.configMode(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestRestartRequiredReported(t *testing.T) {
	f := &fakeSonicOS{mgmtCert: "self-signed", restartNeed: true}
	d := newFake(t, f, Config{settle: time.Second})
	leaf, key := testcert.SelfSigned("fw01.example.com")
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err == nil || !strings.Contains(err.Error(), "restart") {
		t.Fatalf("got %v", err)
	}
}

func TestBadPrefixRejected(t *testing.T) {
	if _, err := New(Config{BaseURL: "https://fw", Username: "u", Password: "p", NamePrefix: "it's"}); err == nil {
		t.Fatal("expected error")
	}
}

func TestPKCS12RoundTrip(t *testing.T) {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	ecKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	for name, k := range map[string]any{"rsa-pkcs1": rsaKey, "ec-sec1": ecKey} {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "fw01.example.com"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
		var pub any
		var keyPEM []byte
		switch k := k.(type) {
		case *rsa.PrivateKey:
			pub = &k.PublicKey
			keyPEM = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
		case *ecdsa.PrivateKey:
			pub = &k.PublicKey
			der, _ := x509.MarshalECPrivateKey(k)
			keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, k)
		if err != nil {
			t.Fatal(err)
		}
		leaf := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		ica, _ := testcert.SelfSigned("Intermediate")
		p12, err := encodePKCS12(keyPEM, append(append([]byte{}, leaf...), ica...), "Secret-123")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		gotKey, gotCert, err := pkcs12.Decode(p12, "Secret-123")
		if err == nil {
			t.Fatalf("%s: Decode should refuse a file with two certificates", name)
		}
		_, _ = gotKey, gotCert
		blocks, err := pkcs12.ToPEM(p12, "Secret-123")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var certs, keys int
		for _, b := range blocks {
			switch b.Type {
			case "CERTIFICATE":
				certs++
			case "PRIVATE KEY": // x/crypto/pkcs12 labels PKCS#1 and SEC 1 keys this way
				keys++
				pk, err := parseKey(pem.EncodeToMemory(&pem.Block{Type: b.Type, Bytes: b.Bytes}))
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				if !samePublicKey(pub, publicKeyOf(pk)) {
					t.Fatalf("%s: key changed", name)
				}
			}
		}
		if certs != 2 || keys != 1 {
			t.Fatalf("%s: %d certs %d keys", name, certs, keys)
		}
		if _, err := pkcs12.ToPEM(p12, "wrong"); err == nil {
			t.Fatalf("%s: wrong password accepted", name)
		}
	}
}

func TestPKCS12SingleCertDecodes(t *testing.T) {
	leaf, key := testcert.SelfSigned("fw01.example.com")
	p12, err := encodePKCS12(key, leaf, "pw")
	if err != nil {
		t.Fatal(err)
	}
	k, c, err := pkcs12.Decode(p12, "pw")
	if err != nil || k == nil || c.Subject.CommonName != "fw01.example.com" {
		t.Fatalf("%v %v", err, c)
	}
}

func TestPKCS12KeyMismatch(t *testing.T) {
	leaf, _ := testcert.SelfSigned("a")
	_, other := testcert.SelfSigned("b")
	if _, err := encodePKCS12(other, leaf, "pw"); err == nil {
		t.Fatal("expected mismatch error")
	}
}

// SonicOS 7.3 takes the import as the community 7.3 script sends it.
func TestImport73Shape(t *testing.T) {
	f := &fakeSonicOS{mgmtCert: "self-signed", v73: true}
	d := newFake(t, f, Config{ImportForm: "7.3"})
	leaf, key := testcert.SelfSigned("fw01.example.com")
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	if name := named(t, leaf); f.mgmtCert != name || f.imported[name] != string(leaf) {
		t.Fatalf("mgmt %q imported %v", f.mgmtCert, f.imported)
	}
}

// A Gen7 firewall answered restart_required "FALSE" (community thread 2426);
// that is no restart.
func TestRestartRequiredFalse(t *testing.T) {
	f := &fakeSonicOS{mgmtCert: "self-signed", restartValue: "FALSE"}
	d := newFake(t, f, Config{})
	leaf, key := testcert.SelfSigned("fw01.example.com")
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
}

// The commit applies every pending change, so certpush must not start when
// something it did not make is pending.
func TestRefusesForeignPendingChanges(t *testing.T) {
	f := &fakeSonicOS{mgmtCert: "self-signed", foreignPending: `{"address_objects":[{"ipv4":{"name":"lan-host"}}],"vpn":{"shared_secret":"fake-secret-123"},"bad name!":1}`}
	d := newFake(t, f, Config{})
	leaf, key := testcert.SelfSigned("fw01.example.com")
	err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	// Only section names: the pending changes can hold others' secrets.
	if err == nil || !strings.Contains(err.Error(), "(3 section(s))") ||
		strings.Contains(err.Error(), "address_objects") || strings.Contains(err.Error(), "lan-host") || strings.Contains(err.Error(), "fake-secret-123") || strings.Contains(err.Error(), "bad name") {
		t.Fatalf("got %v", err)
	}
	// SonicOS API 6.5.4: a POST to config/pending commits staged
	// changes; DELETE cancels them. Neither is safe on foreign edits.
	const want = "POST /api/sonicos/auth,GET /api/sonicos/config/pending,DELETE /api/sonicos/auth"
	if got := strings.Join(f.calls, ","); got != want || len(f.imported) != 0 ||
		f.loggedIn || f.mgmtCert != "self-signed" {
		t.Fatalf("pending conflict should only authenticate, inspect, and logout: %s", got)
	}
}

// The read-back after the commit must work with a GET answer that has no
// status object, and catch a commit that did not apply.
func TestReadBackCatchesUnappliedCommit(t *testing.T) {
	f := &fakeSonicOS{mgmtCert: "self-signed", ignoreCommit: true}
	d := newFake(t, f, Config{})
	leaf, key := testcert.SelfSigned("fw01.example.com")
	err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if err == nil || !strings.Contains(err.Error(), "still uses a different certificate") {
		t.Fatalf("got %v", err)
	}
	const want = "POST /api/sonicos/auth,GET /api/sonicos/config/pending," +
		"PUT /api/sonicos/import/certificates/cert-key-pair/name/"
	got := strings.Join(f.calls, ",")
	const afterImport = ",PUT /api/sonicos/administration/global,POST /api/sonicos/config/pending," +
		"GET /api/sonicos/administration/global,DELETE /api/sonicos/auth"
	if !strings.HasPrefix(got, want) || !strings.HasSuffix(got, afterImport) ||
		len(f.imported) != 1 || f.loggedIn || f.mgmtCert != "self-signed" {
		t.Fatalf("unapplied commit must be detected by read-back before logout: %v", f.calls)
	}
}

// When the pending list can't be read, the run must stop: the commit would
// apply whatever someone else staged.
func TestPendingCheckErrorStops(t *testing.T) {
	f := &fakeSonicOS{mgmtCert: "self-signed", pendingErr: true}
	d := newFake(t, f, Config{})
	leaf, key := testcert.SelfSigned("fw01.example.com")
	err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if err == nil || !strings.Contains(err.Error(), "could not check for pending changes") {
		t.Fatalf("got %v", err)
	}
	if len(f.imported) != 0 || strings.Contains(strings.Join(f.calls, ","), "POST /api/sonicos/config/pending") {
		t.Fatalf("changed the firewall: %v", f.calls)
	}
}

// failPasswordPath fails every request whose path carries the PKCS#12
// password, the way a dropped connection does.
type failPasswordPath struct{ next http.RoundTripper }

func (f failPasswordPath) RoundTrip(r *http.Request) (*http.Response, error) {
	if strings.Contains(r.URL.Path, "/password/") {
		return nil, errors.New("connection reset by peer")
	}
	return f.next.RoundTrip(r)
}

// A transport error prints the request URL; the password in the 7.0 path
// must not reach the error.
func TestImportTransportErrorHidesPassword(t *testing.T) {
	const secret = "Zq7SecretPkcs12Pass"
	f := &fakeSonicOS{mgmtCert: "self-signed"}
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec // test server
	d := newFake(t, f, Config{HTTPClient: &http.Client{Transport: failPasswordPath{tr}}, password: func() string { return secret }})
	leaf, key := testcert.SelfSigned("fw01.example.com")
	err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if err == nil || !strings.Contains(err.Error(), "network error") {
		t.Fatalf("got %v", err)
	}
	assertSafeSonicTree(t, err, secret)
	if !errors.Is(err, certpush.ErrOutcomeUnknown) {
		t.Fatal("lost import response was not classified as unknown")
	}
}

// A refused right to import stops at once: the key is sent once, not again
// in the other form.
func TestImportForbiddenSendsTheKeyOnce(t *testing.T) {
	f := &fakeSonicOS{mgmtCert: "self-signed", importForbidden: true}
	d := newFake(t, f, Config{})
	leaf, key := testcert.SelfSigned("fw01.example.com")
	err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if err == nil || !strings.Contains(err.Error(), "HTTP 403") {
		t.Fatalf("got %v", err)
	}
	if f.imports != 1 {
		t.Fatalf("imports = %d, want 1", f.imports)
	}
	var se *httpx.StatusError
	if !errors.As(err, &se) || se.Code != 403 {
		t.Fatalf("the HTTP status is lost: %v", err)
	}
}

// Only the configured import form is sent: after a refusal, a lost answer
// or a server error the key isn't sent again in the other form. A refusal
// says which setting to try.
func TestImportSendsOnlyTheConfiguredForm(t *testing.T) {
	for name, tc := range map[string]struct {
		form   string
		v73    bool
		fail   int
		ok     bool
		saying string
	}{
		"7.0 on 7.0":   {"7.0", false, 0, true, ""},
		"7.3 on 7.3":   {"7.3", true, 0, true, ""},
		"7.0 on 7.3":   {"", true, 0, false, "CERTPUSH_SONICWALL_IMPORT_FORM=7.3"},
		"bad request":  {"7.0", false, 400, false, "not sent again"},
		"dropped":      {"7.0", false, -1, false, "not sent again"},
		"server error": {"7.0", false, 500, false, "not sent again"},
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeSonicOS{mgmtCert: "self-signed", importFail: tc.fail, v73: tc.v73}
			d := newFake(t, f, Config{ImportForm: tc.form})
			leaf, key := testcert.SelfSigned("fw01.example.com")
			err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			if f.imports != 1 || (err == nil) != tc.ok {
				t.Fatalf("imports %d, err %v", f.imports, err)
			}
			if !tc.ok && !strings.Contains(err.Error(), tc.saying) {
				t.Fatalf("got %v", err)
			}
		})
	}
	if _, err := New(Config{BaseURL: "https://fw", Username: "a", Password: "b", ImportForm: "8"}); err == nil {
		t.Fatal("an unknown import form was taken")
	}
}

// An unreadable or incomplete answer doesn't mean the firewall refused the
// upload. The fake has already accepted it before returning this answer.
func TestImportUnconfirmedReplyStopsBeforeSwitch(t *testing.T) {
	for name, reply := range map[string]string{
		"malformed JSON":  `{fake-unreadable-reply`,
		"missing status":  `{"message":"fake-unreadable-reply"}`,
		"null status":     `{"status":null}`,
		"missing success": `{"status":{}}`,
		"null success":    `{"status":{"success":null}}`,
		"invalid success": `{"status":{"success":"false"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeSonicOS{mgmtCert: "self-signed", importReply: reply}
			d := newFake(t, f, Config{})
			leaf, key := testcert.SelfSigned("fw01.example.com")
			err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			if !errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "can't tell whether the firewall took the certificate") ||
				strings.Contains(err.Error(), "CERTPUSH_SONICWALL_IMPORT_FORM") ||
				strings.Contains(err.Error(), "fake-unreadable-reply") {
				t.Fatalf("want a fixed, unconfirmed-upload diagnostic, got %v", err)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.imports != 1 || len(f.imported) != 1 || f.mgmtCert != "self-signed" || !f.loggedIn {
				t.Fatal("want one accepted upload, unchanged management certificate and retained session")
			}
			for _, call := range f.calls {
				if call == "PUT /api/sonicos/administration/global" || call == "POST /api/sonicos/config/pending" {
					t.Fatalf("unexpected call after an unconfirmed import: %s", call)
				}
			}
		})
	}
}

// The fake has switched to the new certificate before losing the commit
// response. Keep the cause inspectable so the renewal state doesn't turn an
// unsettled write into a definite install failure.
func TestCommitOutcomeUnknownKeepsCause(t *testing.T) {
	for _, name := range []string{"cancelled", "dropped"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			f := &fakeSonicOS{mgmtCert: "self-signed"}
			if name == "cancelled" {
				release := make(chan struct{})
				f.commitCancel, f.commitRelease = cancel, release
				defer close(release)
			} else {
				f.commitDrop, f.refuseRead = true, true
			}
			d := newFake(t, f, Config{settle: 200 * time.Millisecond})
			leaf, key := testcert.SelfSigned("fw01.example.com")
			err := d.Install(ctx, certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			if !errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "can't tell whether the commit took effect") {
				t.Fatalf("want an unconfirmed commit, got %v", err)
			}
			if name == "cancelled" && !errors.Is(err, context.Canceled) {
				t.Fatal("commit cancellation was lost")
			}
			if name == "dropped" && !httpx.ConnectionDropped(err) {
				t.Fatal("lost commit response was not preserved")
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			commits := 0
			for _, call := range f.calls {
				switch call {
				case "POST /api/sonicos/config/pending":
					commits++
				case "DELETE /api/sonicos/config/pending":
					t.Fatal("tried to cancel a commit whose outcome was unknown")
				}
			}
			if commits != 1 || f.imports != 1 || f.mgmtCert == "self-signed" {
				t.Fatal("want exactly one upload and one applied commit")
			}
		})
	}
}

// The pending commit was sent once but did not return a usable receipt.
// Confirm it with read-back, or retain the real settling deadline as an
// open outcome if the fake never adopts the new setting.
func TestUnclearCommitReadBackWithoutResend(t *testing.T) {
	for _, tc := range []struct {
		name, reply string
		applied     bool
		another     bool // the setting names it, but another one is served
	}{
		{"applied, unreadable reply", "synthetic malformed reply", true, false},
		{"applied, no result flag", `{"status":{}}`, true, false},
		{"not yet applied", "synthetic malformed reply", false, false},
		{"named, not served", "synthetic malformed reply", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeSonicOS{mgmtCert: "self-signed", ignoreCommit: !tc.applied, commitReply: tc.reply}
			settle := 200 * time.Millisecond
			if tc.applied && !tc.another {
				// Allow the successful readback to complete under race-suite load.
				settle = 2 * time.Second
			}
			d := newFake(t, f, Config{settle: settle})
			leaf, key := testcert.SelfSigned("fw01.example.com")
			if !tc.another {
				f.serving(t, leaf, key)
			}
			err := d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			if tc.applied && !tc.another {
				if err != nil {
					t.Fatalf("read-back did not confirm the commit: %v", err)
				}
			} else if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "can't tell whether the commit took effect") {
				t.Fatalf("want an unconfirmed commit after the settling deadline: %v", err)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			commits := 0
			readBack := false
			for _, call := range f.calls {
				switch call {
				case "POST /api/sonicos/config/pending":
					commits++
				case "GET /api/sonicos/administration/global":
					if commits > 0 {
						readBack = true
					}
				case "DELETE /api/sonicos/config/pending":
					t.Fatal("unconfirmed commit must not be cancelled")
				}
			}
			if !readBack || commits != 1 || f.imports != 1 {
				t.Fatalf("want read-back after exactly one import and commit; got %d imports, %d commits, read-back=%v", f.imports, commits, readBack)
			}
		})
	}
}

// SonicOS lists specific restart states in the API status documentation:
// https://www.sonicwall.com/support/knowledge-base/kA1VN0000000FGr0AM
func TestUnexpectedRestartStatusIsNotAnInstruction(t *testing.T) {
	const marker = "fake private reply"
	f := &fakeSonicOS{mgmtCert: "self-signed", restartValue: marker}
	d := newFake(t, f, Config{})
	leaf, key := testcert.SelfSigned("fw01.example.com")
	err := d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if err == nil || !strings.Contains(err.Error(), "restart requirement could not be confirmed") || strings.Contains(err.Error(), marker) {
		t.Fatalf("want a safe, unconfirmed restart status, got %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	calls := strings.Join(f.calls, "\n")
	if strings.Count(calls, "POST /api/sonicos/config/pending") != 1 || strings.Contains(calls, "DELETE /api/sonicos/config/pending") {
		t.Fatal("an unexpected status must not replay or cancel the commit")
	}
}

func TestUnexpectedManagementCertificateNameStaysPrivate(t *testing.T) {
	const marker = "fake private label"
	f := &fakeSonicOS{mgmtCert: marker, ignoreCommit: true}
	d := newFake(t, f, Config{})
	leaf, key := testcert.SelfSigned("fw01.example.com")
	err := d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if err == nil || !strings.Contains(err.Error(), "web management still uses a different certificate") || strings.Contains(err.Error(), marker) {
		t.Fatalf("want a fixed error for a mismatched name, got %v", err)
	}
}

// These optional empty values have historically meant no restart. Leave
// unsupported values distinct from both known outcomes.
func TestEmptyRestartStatusDoesNotFailCommit(t *testing.T) {
	for _, value := range []string{`""`, `"  "`, "null"} {
		t.Run(value, func(t *testing.T) {
			f := &fakeSonicOS{
				mgmtCert:    "self-signed",
				commitReply: `{"status":{"success":true,"restart_required":` + value + `}}`,
			}
			d := newFake(t, f, Config{})
			leaf, key := testcert.SelfSigned("fw01.example.com")
			if err := d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err != nil {
				t.Fatalf("empty restart status should not fail a confirmed commit: %v", err)
			}
		})
	}
}
