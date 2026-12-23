package netscaler

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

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
				_, _ = w.Write([]byte(`{"errorcode":1540,"message":"Certificate does not exist","severity":"ERROR"}`))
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
					_, _ = w.Write([]byte(`{"errorcode":1597,"message":"Certificate is already linked"}`))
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

var at = func() time.Time { return time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC) }

func TestUpdateExistingRelinksNewIntermediate(t *testing.T) {
	// The pair exists and is linked to an old intermediate (as a previous
	// run, or add -bundle yes, left it); the new certificate has a new issuer.
	srv, f := fake(t, map[string]map[string]string{"web": {"cert": "old.crt", "key": "old.key", "linkcertkeyname": "old-ic"}})
	leaf, key := testcert.SelfSigned("www.example.com")
	ica, _ := testcert.SelfSigned("R11")
	d, _ := New(Config{BaseURL: srv.URL, Username: "nsroot", Password: "pw", CertKey: "web", Save: true, Insecure: true, now: at})
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, ChainPEM: ica, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	// Only the leaf goes into the server certificate file.
	if f.files["web-20270301-000000.crt"] != string(leaf) || f.files["web-20270301-000000.key"] != string(key) {
		t.Fatalf("files %v", f.files)
	}
	ic := icName(ica)
	if f.certkeys["web"]["cert"] != "web-20270301-000000.crt" || f.certkeys["web"]["linkcertkeyname"] != ic {
		t.Fatalf("web %v", f.certkeys["web"])
	}
	if f.certkeys[ic]["cert"] != ic+"-20270301-000000.crt" || f.files[ic+"-20270301-000000.crt"] != string(ica) {
		t.Fatalf("intermediate %v", f.certkeys[ic])
	}
	all := strings.Join(f.calls, "|")
	if !strings.Contains(all, "POST /nitro/v1/config/sslcertkey?action=update") || !strings.Contains(all, "action=unlink") ||
		!strings.HasSuffix(all, "POST /nitro/v1/config/nsconfig?action=save") {
		t.Fatalf("calls %v", f.calls)
	}
}

func TestCreateWhenMissingWithTwoIntermediates(t *testing.T) {
	srv, f := fake(t, nil)
	leaf, key := testcert.SelfSigned("www.example.com")
	ica1, _ := testcert.SelfSigned("ICA 1")
	ica2, _ := testcert.SelfSigned("ICA 2")
	d, _ := New(Config{BaseURL: srv.URL, Username: "nsroot", Password: "pw", CertKey: "web", Insecure: true, now: at})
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
	d, _ := New(Config{BaseURL: srv.URL, Username: "nsroot", Password: "pw", CertKey: "web", Insecure: true, now: at})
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
	body := `{"errorcode":1540,"message":"Certificate does not exist","severity":"ERROR"}`
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(599)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	d, _ := New(Config{BaseURL: srv.URL, Username: "nsroot", Password: "pw", Insecure: true})
	if ck, err := d.getCertKey(context.Background(), "web"); ck != nil || err != nil {
		t.Fatalf("1540: got %v %v", ck, err)
	}
	body = `{"errorcode":258,"message":"No such resource [certkey, web]","severity":"ERROR"}`
	if ck, err := d.getCertKey(context.Background(), "web"); ck != nil || err != nil {
		t.Fatalf("258: got %v %v", ck, err)
	}
	body = `{"errorcode":444,"message":"Session expired or killed. Please login again","severity":"ERROR"}`
	if ck, err := d.getCertKey(context.Background(), "web"); ck != nil || err == nil || !strings.Contains(err.Error(), "Session expired") {
		t.Fatalf("444: got %v %v", ck, err)
	}
	body = `not json`
	if _, err := d.getCertKey(context.Background(), "web"); err == nil {
		t.Fatal("599 without an errorcode read as missing")
	}
}
