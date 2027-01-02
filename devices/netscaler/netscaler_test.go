package netscaler

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

type fakeADC struct {
	calls    []string
	files    map[string]string
	certkeys map[string]map[string]string // name -> cert, key, linkcertkeyname
}

// fake answers like NITRO: add returns 201, a missing certkey 599 with
// errorcode 1540, and actions are POST ...?action=<name>.
func fake(t *testing.T, existing map[string]map[string]string) (*httptest.Server, *fakeADC) {
	f := &fakeADC{files: map[string]string{}, certkeys: map[string]map[string]string{}}
	for k, v := range existing {
		f.certkeys[k] = v
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-NITRO-USER") != "nsroot" || r.Header.Get("X-NITRO-PASS") != "pw" {
			w.WriteHeader(401)
			return
		}
		f.calls = append(f.calls, r.Method+" "+r.URL.RequestURI())
		var body map[string]map[string]any
		if r.Method == http.MethodPost {
			_ = json.NewDecoder(r.Body).Decode(&body)
		}
		str := func(res, k string) string { s, _ := body[res][k].(string); return s }
		switch {
		case r.URL.Path == "/nitro/v1/config/systemfile" && r.Method == http.MethodGet:
			if r.URL.Query().Get("args") != "filelocation:/nsconfig/ssl" {
				w.WriteHeader(400)
				return
			}
			var list []map[string]string
			for name := range f.files {
				list = append(list, map[string]string{"filename": name, "filelocation": "/nsconfig/ssl"})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"errorcode": 0, "systemfile": list})
		case strings.HasPrefix(r.URL.Path, "/nitro/v1/config/systemfile/") && r.Method == http.MethodDelete:
			name := strings.TrimPrefix(r.URL.Path, "/nitro/v1/config/systemfile/")
			if _, ok := f.files[name]; !ok || r.URL.Query().Get("args") != "filelocation:/nsconfig/ssl" {
				w.WriteHeader(599)
				_, _ = w.Write([]byte(`{"errorcode":258,"message":"fake: no such file"}`))
				return
			}
			delete(f.files, name)
		case r.URL.Path == "/nitro/v1/config/sslcertkey" && r.Method == http.MethodGet:
			var list []map[string]string
			for name, ck := range f.certkeys {
				list = append(list, map[string]string{"certkey": name, "cert": ck["cert"], "key": ck["key"]})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"errorcode": 0, "sslcertkey": list})
		case r.URL.Path == "/nitro/v1/config/systemfile":
			if str("systemfile", "fileencoding") != "BASE64" || str("systemfile", "filelocation") != "/nsconfig/ssl" {
				w.WriteHeader(400)
				return
			}
			data, _ := base64.StdEncoding.DecodeString(str("systemfile", "filecontent"))
			f.files[str("systemfile", "filename")] = string(data)
			w.WriteHeader(201)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/nitro/v1/config/sslcertkey/"):
			name := strings.TrimPrefix(r.URL.Path, "/nitro/v1/config/sslcertkey/")
			ck, ok := f.certkeys[name]
			if !ok {
				w.WriteHeader(599)
				_, _ = w.Write([]byte(`{"errorcode":1540,"message":"fake: no such certificate","severity":"ERROR"}`))
				return
			}
			out := map[string]any{"errorcode": 0, "message": "Done", "sslcertkey": []map[string]string{{
				"certkey": name, "cert": ck["cert"], "key": ck["key"], "linkcertkeyname": ck["linkcertkeyname"]}}}
			_ = json.NewEncoder(w).Encode(out)
		case r.URL.Path == "/nitro/v1/config/sslcertkey":
			name := str("sslcertkey", "certkey")
			switch r.URL.Query().Get("action") {
			case "":
				if _, ok := f.certkeys[name]; ok {
					w.WriteHeader(409)
					return
				}
				if _, ok := body["sslcertkey"]["bundle"]; ok {
					t.Errorf("bundle should not be used")
				}
				f.certkeys[name] = map[string]string{"cert": str("sslcertkey", "cert"), "key": str("sslcertkey", "key")}
				w.WriteHeader(201)
			case "update":
				if body["sslcertkey"]["nodomaincheck"] != true {
					w.WriteHeader(400)
					return
				}
				f.certkeys[name]["cert"], f.certkeys[name]["key"] = str("sslcertkey", "cert"), str("sslcertkey", "key")
			case "link":
				if f.certkeys[name]["linkcertkeyname"] != "" {
					w.WriteHeader(599)
					_, _ = w.Write([]byte(`{"errorcode":1597,"message":"fake: certificate already linked"}`))
					return
				}
				f.certkeys[name]["linkcertkeyname"] = str("sslcertkey", "linkcertkeyname")
			case "unlink":
				f.certkeys[name]["linkcertkeyname"] = ""
			default:
				w.WriteHeader(400)
			}
		case r.URL.Path == "/nitro/v1/config/nsconfig" && r.URL.Query().Get("action") == "save":
			w.WriteHeader(200)
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, f
}

func icName(p []byte) string {
	b, _ := pem.Decode(p)
	sum := sha256.Sum256(b.Bytes)
	return "certpush-ic-" + hex.EncodeToString(sum[:6])
}

const fixtureGeneration = "0102030405060708090a0b0c0d0e0f10"

func fixedNonce() ([16]byte, error) {
	return [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}, nil
}

const fixturePrivateCert = "certpush-34531898ec178fbf-" + fixtureGeneration + ".crt"
const fixturePrivateKey = "certpush-34531898ec178fbf-" + fixtureGeneration + ".key"

func TestUpdateExistingRelinksNewIntermediate(t *testing.T) {
	// The pair exists and is linked to an old intermediate (as a previous
	// run, or add -bundle yes, left it); the new certificate has a new issuer.
	srv, f := fake(t, map[string]map[string]string{"web": {"cert": "old.crt", "key": "old.key", "linkcertkeyname": "old-ic"}})
	leaf, key := testcert.SelfSigned("www.example.com")
	ica, _ := testcert.SelfSigned("R11")
	d, _ := New(Config{BaseURL: srv.URL, Username: "nsroot", Password: "pw", CertKey: "web", Save: true, Insecure: true, nonce: fixedNonce})
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, ChainPEM: ica, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	// Only the leaf goes into the server certificate file.
	if f.files[newCert] != string(leaf) || f.files[newKey] != string(key) {
		t.Fatalf("files %v", f.files)
	}
	ic := icName(ica)
	if f.certkeys["web"]["cert"] != newCert || f.certkeys["web"]["linkcertkeyname"] != ic {
		t.Fatalf("web %v", f.certkeys["web"])
	}
	if f.certkeys[ic]["cert"] != ic+"-"+fixtureGeneration+".crt" || f.files[ic+"-"+fixtureGeneration+".crt"] != string(ica) {
		t.Fatalf("intermediate %v", f.certkeys[ic])
	}
	all := strings.Join(f.calls, "|")
	if !strings.Contains(all, "POST /nitro/v1/config/sslcertkey?action=update") || !strings.Contains(all, "action=unlink") ||
		!strings.Contains(all, "POST /nitro/v1/config/nsconfig?action=save") {
		t.Fatalf("calls %v", f.calls)
	}
}

func TestCreateWhenMissingWithTwoIntermediates(t *testing.T) {
	srv, f := fake(t, nil)
	leaf, key := testcert.SelfSigned("www.example.com")
	ica1, _ := testcert.SelfSigned("ICA 1")
	ica2, _ := testcert.SelfSigned("ICA 2")
	d, _ := New(Config{BaseURL: srv.URL, Username: "nsroot", Password: "pw", CertKey: "web", Insecure: true, nonce: fixedNonce})
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, ChainPEM: append(append([]byte{}, ica1...), ica2...), KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	if f.certkeys["web"]["linkcertkeyname"] != icName(ica1) || f.certkeys[icName(ica1)]["linkcertkeyname"] != icName(ica2) {
		t.Fatalf("chain %v", f.certkeys)
	}
	if d.Address() != strings.TrimPrefix(srv.URL, "https://") {
		t.Fatal(d.Address())
	}
}

func TestSameIntermediateNotReadded(t *testing.T) {
	leaf, key := testcert.SelfSigned("www.example.com")
	ica, _ := testcert.SelfSigned("R10")
	ic := icName(ica)
	srv, f := fake(t, map[string]map[string]string{
		"web": {"cert": "old.crt", "key": "old.key", "linkcertkeyname": ic},
		ic:    {"cert": "x.crt"},
	})
	d, _ := New(Config{BaseURL: srv.URL, Username: "nsroot", Password: "pw", CertKey: "web", Insecure: true, nonce: fixedNonce})
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, ChainPEM: ica, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(f.calls, "|")
	if strings.Contains(all, "action=link") || strings.Contains(all, "action=unlink") || len(f.files) != 2 {
		t.Fatalf("calls %v files %d", f.calls, len(f.files))
	}
}

func TestConfigFromEnvSavesByDefault(t *testing.T) {
	t.Setenv("CERTPUSH_NETSCALER_URL", "https://adc01.example.com")
	t.Setenv("CERTPUSH_NETSCALER_USERNAME", "nsroot")
	t.Setenv("CERTPUSH_NETSCALER_PASSWORD", "pw")
	t.Setenv("CERTPUSH_NETSCALER_SAVE", "")
	c, err := ConfigFromEnv()
	if err != nil || !c.Save {
		t.Fatalf("%+v %v", c, err)
	}
}

// NITRO answers 599 for many errors; only errorcodes 1540 and 258 ("No such
// resource") mean the pair does not exist. Any other 599 must stop the run,
// not be read as "missing".
func TestOnlyNotFoundCodesMeanMissing(t *testing.T) {
	body := `{"errorcode":1540,"message":"fake: no such certificate","severity":"ERROR"}`
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(599)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	d, _ := New(Config{BaseURL: srv.URL, Username: "nsroot", Password: "pw", Insecure: true})
	if ck, err := d.getCertKey(context.Background(), "web"); ck != nil || err != nil {
		t.Fatalf("1540: got %v %v", ck, err)
	}
	body = `{"errorcode":258,"message":"fake: no such resource","severity":"ERROR"}`
	if ck, err := d.getCertKey(context.Background(), "web"); ck != nil || err != nil {
		t.Fatalf("258: got %v %v", ck, err)
	}
	body = `{"errorcode":444,"message":"fake: session ended","severity":"ERROR"}`
	var receipt pairReceipt
	if ck, err := d.getCertKey(context.Background(), "web"); ck != nil || err == nil || strings.Contains(err.Error(), "fake: session ended") || !errors.As(err, &receipt) || receipt.status != 599 || receipt.code != 444 {
		t.Fatalf("444: got %v %v", ck, err)
	}
	body = `not json`
	if _, err := d.getCertKey(context.Background(), "web"); err == nil {
		t.Fatal("599 without an errorcode read as missing")
	}
}

// Historical files, including prior managed generations, cannot be
// classified as deletable by filename or a non-atomic inventory. Preserve
// all of them with and without a confirmed save.
func TestOldFilesRetainedAfterSave(t *testing.T) {
	ica, _ := testcert.SelfSigned("R11")
	ic := icName(ica)
	before := []string{"web-20270101-000000.crt", "web-20270101-000000.key", "web-20260101-000000.crt", "web-20260101-000000.key",
		"web-20261201-000000.key", "web-lab-20270101-000000.key", "web-20270101-000000.key.bak", "my-web.key", ic + "-20270101-000000.crt",
		"certpush-4b5e57f6eb2f42b9-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.crt",
		"certpush-4b5e57f6eb2f42b9-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.key",
		"certpush-4b5e57f6eb2f42b9-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.key",
		"certpush-ffffffffffffffff-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.key",
	}
	for _, save := range []bool{true, false} {
		existing := map[string]map[string]string{
			"web":   {"cert": "web-20270101-000000.crt", "key": "web-20270101-000000.key"},
			"other": {"cert": "web-20260101-000000.crt", "key": "web-20260101-000000.key"},
			ic:      {"cert": ic + "-20270101-000000.crt"},
		}
		if save {
			existing["web"] = map[string]string{
				"cert": "certpush-4b5e57f6eb2f42b9-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.crt",
				"key":  "certpush-4b5e57f6eb2f42b9-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.key",
			}
		}
		srv, f := fake(t, existing)
		for _, name := range before {
			f.files[name] = "fake: old file"
		}
		leaf, key := testcert.SelfSigned("www.example.com")
		d, _ := New(Config{BaseURL: srv.URL, Username: "nsroot", Password: "pw", CertKey: "web", Save: save, Insecure: true, nonce: fixedNonce})
		if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, ChainPEM: ica, KeyPEM: key}); err != nil {
			t.Fatal(err)
		}
		if saved := strings.Contains(strings.Join(f.calls, "|"), "nsconfig?action=save"); saved != save {
			t.Errorf("save=%v but saved %v", save, saved)
		}
		for _, name := range before {
			if f.files[name] != "fake: old file" {
				t.Errorf("save=%v: previously existing file changed or removed", save)
			}
		}
		if f.files[newCert] != string(leaf) || f.files[newKey] != string(key) {
			t.Fatal("current generation missing or incorrect")
		}
		for _, call := range f.calls {
			if strings.HasPrefix(call, "DELETE ") || call == "GET /nitro/v1/config/sslcertkey" || strings.HasPrefix(call, "GET /nitro/v1/config/systemfile?") {
				t.Fatal("successful install attempted historical cleanup")
			}
		}
	}
}

// A refused update removes the files the run uploaded, the key included.
func TestRefusedUpdateRemovesNewFiles(t *testing.T) {
	srv, f := fake(t, map[string]map[string]string{"web": {"cert": "old.crt", "key": "old.key"}})
	prior := []string{"old.crt", "old.key", "web-20270101-000000.key",
		"certpush-4b5e57f6eb2f42b9-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.crt",
		"certpush-4b5e57f6eb2f42b9-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.key",
		"certpush-ffffffffffffffff-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.key",
	}
	for _, file := range prior {
		f.files[file] = "preexisting"
	}
	refuse := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RequestURI() == "/nitro/v1/config/sslcertkey?action=update" {
			w.WriteHeader(599)
			_, _ = w.Write([]byte(`{"errorcode":1,"message":"fake: refused"}`))
			return
		}
		srv.Config.Handler.ServeHTTP(w, r)
	}))
	defer refuse.Close()
	leaf, key := testcert.SelfSigned("www.example.com")
	d, _ := New(Config{BaseURL: refuse.URL, Username: "nsroot", Password: "pw", CertKey: "web", Save: true, Insecure: true, nonce: fixedNonce})
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err == nil || !strings.Contains(err.Error(), "update web") {
		t.Fatalf("got %v", err)
	}
	if len(f.files) != len(prior) {
		t.Fatal("definite refusal did not remove only this run's fresh files")
	}
	for _, file := range prior {
		if f.files[file] != "preexisting" {
			t.Fatal("definite refusal touched a previous or foreign generation")
		}
	}
	var deletes []string
	for _, call := range f.calls {
		if strings.HasPrefix(call, "DELETE ") {
			deletes = append(deletes, call)
		}
	}
	if len(deletes) != 2 || !strings.Contains(deletes[0], newCert) || !strings.Contains(deletes[1], newKey) {
		t.Fatal("definite refusal cleanup did not target exact fresh files")
	}
}

// When the answer to the update (or the create) of the pair is lost, the
// new files are removed only if the pair, read again, doesn't name them:
// NetScaler may have applied the change, and then the pair uses them.
func TestLostAnswerKeepsFilesThePairUses(t *testing.T) {
	for _, tc := range []struct {
		name      string
		existing  bool
		apply     bool // the change takes effect before the answer is lost
		lookupErr bool // reading the pair again fails too
		status    int  // 0: the connection is cut; else this status with no NITRO answer
		keep      bool
		want      string
	}{
		{"update applied, answer lost", true, true, false, 0, true, "outcome is unconfirmed: web now names"},
		{"create applied, answer lost", false, true, false, 0, true, "outcome is unconfirmed: web now names"},
		{"update applied, status without NITRO answer", true, true, false, http.StatusBadGateway, true, "outcome is unconfirmed: web now names"},
		{"update not applied, answer lost", true, false, false, 0, false, "update web"},
		{"create not applied, answer lost", false, false, false, 0, false, "create web"},
		{"update not applied, status without NITRO answer", true, false, false, http.StatusBadGateway, false, "update web"},
		{"pair can't be read again", true, true, true, 0, true, "could not be read again"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var existing map[string]map[string]string
			if tc.existing {
				existing = map[string]map[string]string{"web": {"cert": "old.crt", "key": "old.key"}}
			}
			base, f := fake(t, existing)
			var lost atomic.Bool
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				uri := r.URL.RequestURI()
				change := uri == "/nitro/v1/config/sslcertkey?action=update" || uri == "/nitro/v1/config/sslcertkey" && r.Method == http.MethodPost
				if change && lost.CompareAndSwap(false, true) {
					if tc.apply {
						base.Config.Handler.ServeHTTP(httptest.NewRecorder(), r)
					}
					if tc.status != 0 {
						w.WriteHeader(tc.status)
						_, _ = w.Write([]byte("fake: gateway"))
						return
					}
					conn, _, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Error(err)
						return
					}
					_ = conn.Close()
					return
				}
				if lost.Load() && tc.lookupErr && r.Method == http.MethodGet && r.URL.Path == "/nitro/v1/config/sslcertkey/web" {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				base.Config.Handler.ServeHTTP(w, r)
			}))
			defer srv.Close()
			leaf, key := testcert.SelfSigned("www.example.com")
			d, _ := New(Config{BaseURL: srv.URL, Username: "nsroot", Password: "pw", CertKey: "web", Save: true, Insecure: true, nonce: fixedNonce})
			err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v", err)
			}
			crt, k := newCert, newKey
			_, haveCrt := f.files[crt]
			_, haveKey := f.files[k]
			if haveCrt != tc.keep || haveKey != tc.keep {
				t.Fatalf("files %v, want kept %v (%v)", f.files, tc.keep, err)
			}
			if tc.apply && (f.certkeys["web"]["cert"] != crt || f.certkeys["web"]["key"] != k) {
				t.Fatalf("pair %v", f.certkeys["web"])
			}
			if !tc.keep && strings.Contains(err.Error(), "unconfirmed") {
				t.Fatalf("got %v", err)
			}
			for _, c := range f.calls {
				if strings.Contains(c, "action=save") {
					t.Fatal("saved after an unconfirmed change")
				}
			}
		})
	}
}

// After a lost answer, a read-back that doesn't name the pair's files (no
// record, or a record without its cert and key) is no evidence: the new
// files stay.
func TestLostAnswerIncompleteReadBackKeepsFiles(t *testing.T) {
	for name, body := range map[string]string{
		"no record":          `{"errorcode":0,"sslcertkey":[]}`,
		"record without key": `{"errorcode":0,"sslcertkey":[{"certkey":"web","cert":"old.crt"}]}`,
		"bare record":        `{"errorcode":0,"sslcertkey":[{"certkey":"web"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			base, f := fake(t, map[string]map[string]string{"web": {"cert": "old.crt", "key": "old.key"}})
			var lost atomic.Bool
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.RequestURI() == "/nitro/v1/config/sslcertkey?action=update" && lost.CompareAndSwap(false, true) {
					conn, _, err := w.(http.Hijacker).Hijack()
					if err == nil {
						_ = conn.Close()
					}
					return
				}
				if lost.Load() && r.Method == http.MethodGet && r.URL.Path == "/nitro/v1/config/sslcertkey/web" {
					_, _ = w.Write([]byte(body))
					return
				}
				base.Config.Handler.ServeHTTP(w, r)
			}))
			defer srv.Close()
			leaf, key := testcert.SelfSigned("www.example.com")
			d, _ := New(Config{BaseURL: srv.URL, Username: "nsroot", Password: "pw", CertKey: "web", Save: true, Insecure: true, nonce: fixedNonce})
			err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			if err == nil || !strings.Contains(err.Error(), "didn't say which files it uses") {
				t.Fatalf("got %v", err)
			}
			for _, n := range []string{newCert, newKey} {
				if _, ok := f.files[n]; !ok {
					t.Fatalf("%s was removed on an incomplete read-back", n)
				}
			}
		})
	}
}

func TestMixedPairReadbackKeepsNewFilesAndRequiresInspection(t *testing.T) {
	const crt, key = "fixture-new.crt", "fixture-new.key"
	for _, tc := range []struct{ name, cert, key string }{
		{"new certificate only", sslDir + "/" + crt, "fixture-private-old.key"},
		{"new key only", "fixture-private-old.crt", sslDir + "/" + key},
		{"new files in wrong roles", key, crt},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reads atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/nitro/v1/config/sslcertkey/web" {
					t.Errorf("mixed readback must not mutate the device: %s", r.Method)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				reads.Add(1)
				_, _ = fmt.Fprintf(w, `{"errorcode":0,"sslcertkey":[{"certkey":"web","cert":%q,"key":%q}]}`, tc.cert, tc.key)
			}))
			defer srv.Close()
			d, err := New(Config{BaseURL: srv.URL, Username: "fixture", Password: "fixture", CertKey: "web", HTTPClient: srv.Client()})
			if err != nil {
				t.Fatal(err)
			}
			cause := io.EOF
			err = d.afterFailedChange(t.Context(), "update web", cause, crt, key)
			want := "update web: the connection dropped (the outcome is unconfirmed: web references at least one new file, but readback did not confirm the new certificate and key as a pair; fixture-new.crt and fixture-new.key stay in /nsconfig/ssl; inspect the pair before retrying)"
			if err == nil || err.Error() != want || !errors.Is(err, cause) || !errors.Is(err, certpush.ErrOutcomeUnknown) || reads.Load() != 1 {
				t.Fatalf("expected one read and the safe wrapped mixed-pair diagnostic; got %v", err)
			}
		})
	}
}
