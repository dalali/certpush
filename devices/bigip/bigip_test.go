package bigip

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

type op struct{ method, kind, name, src string }

type fakeBIGIP struct {
	uploads        map[string]string
	objects        map[string]string // "ssl-key/certpush.key" -> sourcePath
	queued         []op
	removed        []string
	profile        map[string][]map[string]string
	saved          bool
	inUse          bool
	failValidation bool
	validations    int
	// failUpload names an upload that fails with HTTP 500.
	failUpload   string
	profilePath  string
	denyReadback bool
	noTransID    bool
	refuseQueue  bool
	// initial is the profile's certKeyChain before the install, and
	// keyTypes the keyType of the keys it uses, by full path.
	initial  []map[string]string
	keyTypes map[string]string
	// uploadNames are the upload file names as sent, with each install's
	// own suffix; the maps above use them without it (see plain).
	uploadNames []string

	// For the commit's answer and what follows it (the states are in F5's
	// user guide; UPDATING for an open transaction and a commit answered
	// COMPLETED are in the forum thread that bigip.go names):
	// drop is "applied" to apply the commit and drop the connection before
	// the answer, or "before" to drop it before anything is applied.
	drop string
	// onCommit, when set, runs as the commit comes in.
	onCommit func()
	// txStates answer the reads of the transaction's state, in turn, the
	// last one again and again; with none, a read answers 404.
	txStates []string
	// failRemove makes every unix-rm call fail with HTTP 500.
	failRemove bool
	// commitStatus, when set, is the HTTP status the commit answers with,
	// after the objects were applied, and commitBody its body.
	commitStatus int
	commitBody   string
	// failSave makes the configuration save fail.
	failSave bool
	// events lists the state reads ("state STARTED") and upload removals
	// ("rm"), in order.
	events []string
}

// runPart is the suffix each install gives its upload names.
var runPart = regexp.MustCompile(`-[0-9a-f]{8}(\.[a-z]+)\b`)

// plain is s with every upload name's per-install suffix taken out:
// certpush-0a1b2c3d.key becomes certpush.key.
func plain(s string) string { return runPart.ReplaceAllString(s, "$1") }

// fake answers like iControl REST: objects under /mgmt/tm/sys/file/ssl-key
// and ssl-cert, transactions under /mgmt/tm/transaction with the
// X-F5-REST-Coordination-Id header. When inUse is set, a key or certificate
// changed outside a transaction fails the way BIG-IP does (01070317).
func fake(t *testing.T, f *fakeBIGIP) *httptest.Server {
	f.uploads, f.objects = map[string]string{}, map[string]string{}
	profilePath := f.profilePath
	if profilePath == "" {
		profilePath = "/mgmt/tm/ltm/profile/client-ssl/~Common~www-clientssl"
	}
	if f.keyTypes == nil {
		f.keyTypes = map[string]string{"/Common/default.key": "ec-private"}
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, _ := r.BasicAuth(); u != "admin" || p != "pw" {
			w.WriteHeader(401)
			return
		}
		tx := r.Header.Get("X-F5-REST-Coordination-Id")
		switch {
		case strings.HasPrefix(r.URL.Path, "/mgmt/shared/file-transfer/uploads/"):
			b, _ := io.ReadAll(r.Body)
			f.uploadNames = append(f.uploadNames, strings.TrimPrefix(r.URL.Path, "/mgmt/shared/file-transfer/uploads/"))
			if f.failUpload != "" && strings.HasSuffix(plain(r.URL.Path), "/"+f.failUpload) {
				w.WriteHeader(500)
				return
			}
			if r.Header.Get("Content-Range") != "0-"+itoa(len(b)-1)+"/"+itoa(len(b)) || r.Header.Get("Content-Type") != "application/octet-stream" {
				w.WriteHeader(400)
				return
			}
			f.uploads[plain(strings.TrimPrefix(r.URL.Path, "/mgmt/shared/file-transfer/uploads/"))] = string(b)
		case r.Method == http.MethodPost && r.URL.Path == "/mgmt/tm/transaction":
			if f.noTransID {
				_, _ = w.Write([]byte(`{}`))
				return
			}
			_, _ = w.Write([]byte(`{"transId":1389812351,"state":"STARTED","timeoutSeconds":120}`))
			return
		case r.Method == http.MethodPatch && r.URL.Path == "/mgmt/tm/transaction/1389812351":
			var b map[string]string
			_ = json.NewDecoder(r.Body).Decode(&b)
			if tx != "" || b["state"] != "VALIDATING" {
				w.WriteHeader(400)
				return
			}
			f.validations++
			if f.onCommit != nil {
				f.onCommit()
			}
			if f.drop == "before" {
				panic(http.ErrAbortHandler)
			}
			if f.failValidation {
				// F5 CloudDocs "Build a Basic LTM Config using REST
				// Transactions": a failed batch rolls back all operations.
				_, _ = w.Write([]byte(`{"transId":1389812351,"state":"FAILED","failureReason":"01070317:3: fake: pair mismatch"}`))
				return
			}
			for _, o := range f.queued {
				f.objects[o.kind+"/"+o.name] = o.src
			}
			if f.drop == "applied" {
				panic(http.ErrAbortHandler)
			}
			if f.commitStatus != 0 {
				w.WriteHeader(f.commitStatus)
				body := f.commitBody
				if body == "" {
					body = `{"code":0,"message":"fake: answer after the work began"}`
				}
				_, _ = w.Write([]byte(body))
				return
			}
			_, _ = w.Write([]byte(`{"transId":1389812351,"state":"COMPLETED"}`))
			return
		case r.Method == http.MethodGet && r.URL.Path == "/mgmt/tm/transaction/1389812351":
			if f.denyReadback {
				f.events = append(f.events, "state 401")
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if len(f.txStates) == 0 {
				f.events = append(f.events, "state 404")
				w.WriteHeader(404)
				_, _ = w.Write([]byte(`{"code":404,"message":"fake: no such transaction"}`))
				return
			}
			st := f.txStates[0]
			if len(f.txStates) > 1 {
				f.txStates = f.txStates[1:]
			}
			f.events = append(f.events, "state "+st)
			_, _ = w.Write([]byte(`{"transId":1389812351,"state":"` + st + `"}`))
			return
		case strings.HasPrefix(r.URL.Path, "/mgmt/tm/sys/file/ssl-key") || strings.HasPrefix(r.URL.Path, "/mgmt/tm/sys/file/ssl-cert"):
			rest := strings.TrimPrefix(r.URL.Path, "/mgmt/tm/sys/file/")
			kind, name, _ := strings.Cut(rest, "/")
			keyPath := strings.ReplaceAll(name, "~", "/")
			name = strings.TrimPrefix(name, "~Common~")
			if r.Method == http.MethodGet && kind == "ssl-key" {
				if kt, ok := f.keyTypes[keyPath]; ok {
					_, _ = w.Write([]byte(`{"keyType":"` + kt + `"}`))
					return
				}
			}
			if r.Method == http.MethodGet {
				if _, ok := f.objects[kind+"/"+name]; !ok {
					w.WriteHeader(404)
					_, _ = w.Write([]byte(`{"code":404,"message":"01020036:3: fake: not found"}`))
					return
				}
				break
			}
			var b map[string]string
			_ = json.NewDecoder(r.Body).Decode(&b)
			if r.Method == http.MethodPost {
				if b["partition"] != "Common" {
					w.WriteHeader(400)
					return
				}
				name = b["name"]
			}
			if tx == "" {
				if f.inUse {
					w.WriteHeader(400)
					_, _ = w.Write([]byte(`{"code":400,"message":"01070317:3: fake: pair mismatch"}`))
					return
				}
				f.objects[kind+"/"+name] = plain(b["sourcePath"])
				break
			}
			if f.refuseQueue {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			f.queued = append(f.queued, op{r.Method, kind, name, plain(b["sourcePath"])})
		case r.Method == http.MethodGet && r.URL.Path == profilePath:
			ckc := f.initial
			if ckc == nil {
				ckc = []map[string]string{{"name": "default", "cert": "/Common/default.crt", "key": "/Common/default.key",
					"certReference": "https://localhost/mgmt/tm/sys/file/ssl-cert/~Common~default.crt"}}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"name": "www-clientssl", "certKeyChain": ckc})
			return
		case r.Method == http.MethodPatch && r.URL.Path == profilePath:
			_ = json.NewDecoder(r.Body).Decode(&f.profile)
		case r.URL.Path == "/mgmt/tm/util/unix-rm":
			var b map[string]string
			_ = json.NewDecoder(r.Body).Decode(&b)
			f.events = append(f.events, "rm")
			if f.failRemove {
				w.WriteHeader(500)
				return
			}
			f.removed = append(f.removed, plain(b["utilCmdArgs"]))
		case r.URL.Path == "/mgmt/tm/sys/config":
			if f.failSave {
				w.WriteHeader(500)
				return
			}
			f.saved = true
		default:
			w.WriteHeader(404)
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestFirstInstallCreatesObjectsProfileSave(t *testing.T) {
	f := &fakeBIGIP{}
	srv := fake(t, f)
	leaf, key := testcert.SelfSigned("www.example.com")
	inter, _ := testcert.SelfSigned("Fake Intermediate")
	d, _ := New(Config{BaseURL: srv.URL, Username: "admin", Password: "pw", Profile: "/Common/www-clientssl", Save: true, Insecure: true})
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: append(leaf, inter...), KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	if len(f.uploads) != 3 || f.uploads["certpush.key"] != string(key) || f.uploads["certpush.crt"] != string(leaf) || f.uploads["certpush-chain.crt"] != string(inter) {
		t.Fatalf("uploads %v", len(f.uploads))
	}
	var got []string
	for _, o := range f.queued {
		got = append(got, o.method+" "+o.kind+" "+o.name+" "+o.src)
	}
	want := "POST ssl-key certpush.key file:///var/config/rest/downloads/certpush.key|" +
		"POST ssl-cert certpush.crt file:///var/config/rest/downloads/certpush.crt|" +
		"POST ssl-cert certpush-chain.crt file:///var/config/rest/downloads/certpush-chain.crt"
	if strings.Join(got, "|") != want {
		t.Fatalf("queued %v", got)
	}
	ckc := f.profile["certKeyChain"][0]
	if ckc["cert"] != "/Common/certpush.crt" || ckc["key"] != "/Common/certpush.key" || ckc["chain"] != "/Common/certpush-chain.crt" || !f.saved {
		t.Fatalf("profile %v saved %v", f.profile, f.saved)
	}
	if len(f.removed) != 3 || f.removed[0] != "/var/config/rest/downloads/certpush.key" {
		t.Fatalf("removed %v", f.removed)
	}
	// The files went up under this install's own names, not the objects'.
	for _, n := range f.uploadNames {
		if !runPart.MatchString(n) || plain(n) == n {
			t.Fatalf("upload name %q has no per-install suffix", n)
		}
	}
}

func TestRenewalInUseReplacesInOneTransaction(t *testing.T) {
	f := &fakeBIGIP{}
	srv := fake(t, f)
	leaf, key := testcert.SelfSigned("www.example.com")
	chain1, _ := testcert.SelfSigned("old intermediate")
	d, err := New(Config{BaseURL: srv.URL, Username: "admin", Password: "pw", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, ChainPEM: chain1, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	// Now the cert and key are in use. A separate write would trigger
	// F5 KB K37982927 (01070317), so queue the new pair and chain together.
	f.inUse, f.queued, f.validations = true, nil, 0
	leaf2, key2 := testcert.SelfSigned("www.example.com")
	chain2, _ := testcert.SelfSigned("new intermediate")
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf2, ChainPEM: chain2, KeyPEM: key2}); err != nil {
		t.Fatal(err)
	}
	if len(f.queued) != 3 || f.validations != 1 ||
		f.queued[0].method != http.MethodPatch || f.queued[0].kind != "ssl-key" ||
		f.queued[1].method != http.MethodPatch || f.queued[1].name != "certpush.crt" ||
		f.queued[2].method != http.MethodPatch || f.queued[2].name != "certpush-chain.crt" {
		t.Fatalf("renewal queued %v with %d transaction validations", f.queued, f.validations)
	}
}

func TestFailedCertificateTransactionDoesNotChangeObjects(t *testing.T) {
	f := &fakeBIGIP{inUse: true, failValidation: true}
	srv := fake(t, f)
	f.objects["ssl-key/certpush.key"] = "existing key"
	f.objects["ssl-cert/certpush.crt"] = "existing cert"
	f.objects["ssl-cert/certpush-chain.crt"] = "existing chain"
	leaf, key := testcert.SelfSigned("www.example.com")
	chain, _ := testcert.SelfSigned("new intermediate")
	d, err := New(Config{BaseURL: srv.URL, Username: "admin", Password: "pw", Profile: "/Common/www-clientssl", Save: true, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	err = d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, ChainPEM: chain, KeyPEM: key})
	if err == nil || !strings.Contains(err.Error(), "transaction 1389812351 failed") ||
		!strings.Contains(err.Error(), "01070317") {
		t.Fatalf("failed transaction not surfaced: %v", err)
	}
	if f.validations != 1 || len(f.queued) != 3 || len(f.objects) != 3 ||
		f.objects["ssl-key/certpush.key"] != "existing key" ||
		f.objects["ssl-cert/certpush.crt"] != "existing cert" ||
		f.objects["ssl-cert/certpush-chain.crt"] != "existing chain" {
		t.Fatal("failed transaction must leave the previous key, certificate and chain intact")
	}
	if f.saved || f.profile != nil || len(f.removed) != 3 {
		t.Fatalf("failed transaction must skip profile/save and remove staging files: saved=%t profile=%t removed=%d", f.saved, f.profile != nil, len(f.removed))
	}
}

func TestFailedCertUploadStillRemovesKey(t *testing.T) {
	f := &fakeBIGIP{failUpload: "certpush.crt"}
	srv := fake(t, f)
	leaf, key := testcert.SelfSigned("www.example.com")
	d, _ := New(Config{BaseURL: srv.URL, Username: "admin", Password: "pw", Insecure: true})
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err == nil {
		t.Fatal("want an error")
	}
	if len(f.removed) == 0 || f.removed[0] != "/var/config/rest/downloads/certpush.key" {
		t.Fatalf("removed %v", f.removed)
	}
}

func TestConfigFromEnvSavesByDefault(t *testing.T) {
	t.Setenv("CERTPUSH_BIGIP_URL", "https://bigip.example.com")
	t.Setenv("CERTPUSH_BIGIP_USERNAME", "admin")
	t.Setenv("CERTPUSH_BIGIP_PASSWORD", "pw")
	t.Setenv("CERTPUSH_BIGIP_SAVE", "")
	c, err := ConfigFromEnv()
	if err != nil || !c.Save {
		t.Fatalf("%+v %v", c, err)
	}
}

func TestTildePath(t *testing.T) {
	if tildePath("/Common/a") != "~Common~a" || tildePath("b") != "~Common~b" {
		t.Fatal("tilde path")
	}
}

func itoa(i int) string {
	b, _ := json.Marshal(i)
	return string(b)
}

func TestProfileKeepsOtherKeyTypes(t *testing.T) {
	// A profile with an RSA pair and an ECDSA pair, the ECDSA one with a
	// passphrase and an OCSP stapling setting.
	f := &fakeBIGIP{
		initial: []map[string]string{
			{"name": "default", "cert": "/Common/www-rsa.crt", "key": "/Common/www-rsa.key"},
			{"name": "www-ec", "cert": "/Common/www-ec.crt", "key": "/Common/www-ec.key", "chain": "/Common/old-chain.crt", "passphrase": "$M$xx", "ocspStapling": "enabled",
				"keyReference": "https://localhost/mgmt/tm/sys/file/ssl-key/~Common~www-ec.key"},
		},
		keyTypes: map[string]string{"/Common/www-rsa.key": "rsa-private", "/Common/www-ec.key": "ec-private"},
	}
	srv := fake(t, f)
	leaf, key := testcert.SelfSigned("www.example.com") // an ECDSA certificate
	d, _ := New(Config{BaseURL: srv.URL, Username: "admin", Password: "pw", Profile: "/Common/www-clientssl", Insecure: true})
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	ckc := f.profile["certKeyChain"]
	if len(ckc) != 2 {
		t.Fatalf("want both entries kept, got %v", ckc)
	}
	if ckc[0]["cert"] != "/Common/www-rsa.crt" || ckc[0]["key"] != "/Common/www-rsa.key" {
		t.Fatalf("the RSA pair must stay as it was: %v", ckc[0])
	}
	ec := ckc[1]
	if ec["name"] != "www-ec" || ec["cert"] != "/Common/certpush.crt" || ec["key"] != "/Common/certpush.key" || ec["ocspStapling"] != "enabled" {
		t.Fatalf("the ECDSA entry must point at the new objects and keep its settings: %v", ec)
	}
	if _, ok := ec["chain"]; ok {
		t.Fatalf("no chain was given, so the old chain must go: %v", ec)
	}
	if _, ok := ec["passphrase"]; ok {
		t.Fatalf("the old key's passphrase must go: %v", ec)
	}
	if _, ok := ec["keyReference"]; ok {
		t.Fatalf("links from the GET answer must not be sent back: %v", ec)
	}
}

func TestProfileAddsEntryForNewKeyType(t *testing.T) {
	f := &fakeBIGIP{keyTypes: map[string]string{"/Common/default.key": "rsa-private"}}
	srv := fake(t, f)
	leaf, key := testcert.SelfSigned("www.example.com") // ECDSA
	d, _ := New(Config{BaseURL: srv.URL, Username: "admin", Password: "pw", Profile: "/Common/www-clientssl", Insecure: true})
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	ckc := f.profile["certKeyChain"]
	if len(ckc) != 2 || ckc[0]["cert"] != "/Common/default.crt" || ckc[1]["name"] != "certpush" || ckc[1]["cert"] != "/Common/certpush.crt" {
		t.Fatalf("want the RSA default kept and a new ECDSA entry, got %v", ckc)
	}
}

func TestProfileUnknownKeyTypeLeavesProfile(t *testing.T) {
	f := &fakeBIGIP{
		initial:  []map[string]string{{"name": "default", "cert": "/Common/x.crt", "key": "/Common/x.key"}},
		keyTypes: map[string]string{},
	}
	srv := fake(t, f)
	leaf, key := testcert.SelfSigned("www.example.com")
	d, _ := New(Config{BaseURL: srv.URL, Username: "admin", Password: "pw", Profile: "/Common/www-clientssl", Insecure: true})
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err == nil {
		t.Fatal("want an error when an existing key's type can't be read")
	}
	if f.profile != nil {
		t.Fatal("the profile must not be changed")
	}
}

// F5's Client SSL guide permits one certificate/key chain per key type:
// https://techdocs.f5.com/kb/en-us/products/big-ip_ltm/manuals/product/bigip-ssl-administration-12-1-0/4.html
// A name already used by this profile's RSA entry must not be overwritten
// with ECDSA when a separate ECDSA entry is present.
func TestProfileKeyTypeCollisionDoesNotStageAnything(t *testing.T) {
	f := &fakeBIGIP{
		initial: []map[string]string{
			{"name": "rsa", "cert": "/Common/certpush.crt", "key": "/Common/certpush.key"},
			{"name": "ec", "cert": "/Common/other-ec.crt", "key": "/Common/other-ec.key"},
		},
		keyTypes: map[string]string{"/Common/certpush.key": "rsa-private", "/Common/other-ec.key": "ec-private"},
	}
	srv := fake(t, f)
	leaf, key := testcert.SelfSigned("www.example.com")
	d, err := New(Config{BaseURL: srv.URL, Username: "admin", Password: "pw", Profile: "/Common/www-clientssl", Save: true, Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	err = d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if err == nil || !strings.Contains(err.Error(), "already has another entry with key type ec") {
		t.Fatalf("want a key-type collision error, got %v", err)
	}
	if len(f.uploads) != 0 || len(f.queued) != 0 || f.profile != nil || f.saved {
		t.Fatal("certificate files, objects, profile or saved config changed despite the collision")
	}
}

func TestProfilePreflightDoesNotReportDeviceText(t *testing.T) {
	const marker = "fake private configuration"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || !strings.HasPrefix(r.URL.Path, "/mgmt/tm/ltm/profile/client-ssl/") {
			t.Errorf("unexpected request before profile preflight: %s", r.Method)
		}
		http.Error(w, marker, http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	d, err := New(Config{BaseURL: srv.URL, Username: "admin", Password: "pw", Profile: "/Common/www-clientssl", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	leaf, key := testcert.SelfSigned("www.example.com")
	err = d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if err == nil || !strings.Contains(err.Error(), "HTTP 503") || strings.Contains(err.Error(), marker) {
		t.Fatalf("want only a safe status error; got %v", err)
	}
}
