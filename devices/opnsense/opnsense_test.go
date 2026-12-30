package opnsense

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

// fakeOPNsense follows the Trust API in opnsense/core
// (controllers/OPNsense/Trust/Api/CertController.php, CaController.php):
// cert/set and cert/add refuse a crt_payload with more than one certificate,
// ca/search returns rows with
// crt_payload, ca/add with action "existing" imports an authority.
type fakeOPNsense struct {
	restart string // "drop" closes the connection, "fail" answers 500
	calls   []string
	cert    map[string]string
	cas     []string // crt_payload of each authority
	caAdded []map[string]string
}

func (f *fakeOPNsense) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if u, p, _ := r.BasicAuth(); u != "k" || p != "s" {
		w.WriteHeader(401)
		return
	}
	f.calls = append(f.calls, r.Method+" "+r.URL.Path)
	switch r.URL.Path {
	case "/api/trust/cert/search":
		_, _ = w.Write([]byte(`{"rows":[{"uuid":"u-1","descr":"Web GUI default"},{"uuid":"u-2","descr":"certpush"}],"total":2}`))
	case "/api/trust/ca/search":
		rows := []map[string]string{}
		for i, c := range f.cas {
			rows = append(rows, map[string]string{"uuid": "ca-" + string(rune('0'+i)), "crt_payload": c})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"rows": rows})
	case "/api/trust/ca/add":
		var body map[string]map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		ca := body["ca"]
		if ca["action"] != "existing" || strings.Count(ca["crt_payload"], "BEGIN CERTIFICATE") != 1 {
			w.WriteHeader(400)
			_, _ = w.Write([]byte(`{"errorMessage":"Only a single certificate is allowed"}`))
			return
		}
		f.caAdded = append(f.caAdded, ca)
		f.cas = append(f.cas, ca["crt_payload"])
		_, _ = w.Write([]byte(`{"result":"saved","uuid":"ca-new"}`))
	case "/api/trust/cert/set/u-2", "/api/trust/cert/add":
		var body map[string]map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if n := strings.Count(body["cert"]["crt_payload"], "BEGIN CERTIFICATE"); n != 1 {
			w.WriteHeader(400)
			_, _ = w.Write([]byte(`{"errorMessage":"Only a single certificate is allowed (found more sections)","errorTitle":"Certificate error"}`))
			return
		}
		f.cert = body["cert"]
		_, _ = w.Write([]byte(`{"result":"saved","uuid":"u-2"}`))
	case "/api/core/service/restart/webgui":
		if r.Method != http.MethodPost {
			_, _ = w.Write([]byte(`{"result":"failed"}`))
			return
		}
		switch f.restart {
		case "drop": // the web GUI restarts before it answers (OPNsense 26.7)
			conn, _, _ := w.(http.Hijacker).Hijack()
			conn.Close()
			return
		case "fail":
			w.WriteHeader(500)
			return
		}
		_, _ = w.Write([]byte(`{"result":"ok"}`))
	default:
		w.WriteHeader(404)
	}
}

func TestUpdateInPlaceAndRestart(t *testing.T) {
	f := &fakeOPNsense{}
	srv := httptest.NewTLSServer(f)
	defer srv.Close()
	leaf, key := testcert.SelfSigned("fw01.example.com")
	inter, _ := testcert.SelfSigned("Fake Intermediate")
	d, _ := New(Config{BaseURL: srv.URL, APIKey: "k", APISecret: "s", RestartWebGUI: true, Insecure: true})
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, ChainPEM: inter, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	want := []string{"GET /api/trust/cert/search", "GET /api/trust/ca/search", "POST /api/trust/ca/add", "POST /api/trust/cert/set/u-2", "POST /api/core/service/restart/webgui"}
	if strings.Join(f.calls, "|") != strings.Join(want, "|") {
		t.Fatalf("calls %v", f.calls)
	}
	if f.cert["crt_payload"] != string(leaf) || f.cert["prv_payload"] != string(key) || f.cert["action"] != "import" || d.Created {
		t.Fatalf("cert %v created %v", f.cert, d.Created)
	}
	if len(f.caAdded) != 1 || f.caAdded[0]["descr"] != "Fake Intermediate" || strings.TrimSpace(f.caAdded[0]["crt_payload"]) != strings.TrimSpace(string(inter)) {
		t.Fatalf("authorities added %v", f.caAdded)
	}

	// A second run finds the intermediate already trusted and adds nothing.
	f.calls, f.caAdded = nil, nil
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, ChainPEM: inter, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	if len(f.caAdded) != 0 || strings.Contains(strings.Join(f.calls, "|"), "/api/trust/ca/add") {
		t.Fatalf("intermediate imported twice: %v", f.calls)
	}
}

func TestLeafOnlySkipsAuthorities(t *testing.T) {
	f := &fakeOPNsense{}
	srv := httptest.NewTLSServer(f)
	defer srv.Close()
	leaf, key := testcert.SelfSigned("fw01.example.com")
	d, _ := New(Config{BaseURL: srv.URL, APIKey: "k", APISecret: "s", Insecure: true})
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(f.calls, "|"), "/api/trust/ca/") {
		t.Fatalf("no chain, no authority calls expected: %v", f.calls)
	}
}

func TestValidationErrorSurfaces(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/trust/cert/search" {
			_, _ = w.Write([]byte(`{"rows":[]}`))
			return
		}
		_, _ = w.Write([]byte(`{"result":"failed","validations":{"cert.crt_payload":"invalid"}}`))
	}))
	defer srv.Close()
	d, _ := New(Config{BaseURL: srv.URL, APIKey: "k", APISecret: "s", Insecure: true})
	leaf, key := testcert.SelfSigned("fixture.example.test")
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err == nil || !strings.Contains(err.Error(), "not saved (1 fields refused") {
		t.Fatal("expected device validation refusal")
	}
}

func TestConfigFromEnvRestartsByDefault(t *testing.T) {
	t.Setenv("CERTPUSH_OPNSENSE_URL", "https://fw01.example.com")
	t.Setenv("CERTPUSH_OPNSENSE_API_KEY", "k")
	t.Setenv("CERTPUSH_OPNSENSE_API_SECRET", "s")
	t.Setenv("CERTPUSH_OPNSENSE_RESTART_WEBGUI", "")
	c, err := ConfigFromEnv()
	if err != nil || !c.RestartWebGUI {
		t.Fatalf("%+v %v", c, err)
	}
}

func TestRestartDropsConnection(t *testing.T) {
	for mode, wantErr := range map[string]bool{"drop": false, "fail": true} {
		f := &fakeOPNsense{restart: mode}
		srv := httptest.NewTLSServer(f)
		leaf, key := testcert.SelfSigned("fw01.example.com")
		d, _ := New(Config{BaseURL: srv.URL, APIKey: "k", APISecret: "s", RestartWebGUI: true, Insecure: true})
		err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
		srv.Close()
		if (err != nil) != wantErr {
			t.Fatalf("%s: err = %v", mode, err)
		}
	}
}

// Upload errors keep OPNsense's words out: an HTTP refusal of the
// certificate or of an intermediate, and an intermediate that isn't saved.
func TestUploadErrorsKeepDeviceWordsOut(t *testing.T) {
	leaf, key := testcert.SelfSigned("fw01.example.com")
	inter, _ := testcert.SelfSigned("Fake Intermediate")
	cert := certpush.Certificate{CertPEM: leaf, ChainPEM: inter, KeyPEM: key}
	for _, tc := range []struct{ path, answer, want string }{
		{"/api/trust/cert/set/u-2", "", "save certificate: HTTP 400"},
		{"/api/trust/ca/add", "", "import intermediate"},
		{"/api/trust/ca/add", `{"result":"failed","validations":{"ca.descr":"fake: device words 8b2f"}}`, "import intermediate"},
	} {
		f := &fakeOPNsense{}
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == tc.path {
				if tc.answer != "" {
					_, _ = w.Write([]byte(tc.answer))
					return
				}
				w.WriteHeader(400)
				_, _ = w.Write([]byte(`{"errorMessage":"fake: device words 8b2f"}`))
				return
			}
			f.ServeHTTP(w, r)
		}))
		d, _ := New(Config{BaseURL: srv.URL, APIKey: "k", APISecret: "s", Insecure: true})
		err := d.Install(context.Background(), cert)
		srv.Close()
		if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "8b2f") {
			t.Fatalf("%s: got %v", tc.path, err)
		}
	}
}

// A mismatched or unreadable key or leaf must not cause even a search, let
// alone import an intermediate before the firewall refuses the certificate.
func TestInstallRejectsInvalidPairBeforeAPI(t *testing.T) {
	leaf, inter, _ := testcert.Issued(false, "fixture.example.test")
	other, otherKey := testcert.SelfSigned("other.example.test")
	const pairError = "opnsense: a matching PEM certificate and private key are required"
	for _, tc := range []struct {
		name string
		cert certpush.Certificate
		want string
	}{
		{"mismatch", certpush.Certificate{CertPEM: leaf, ChainPEM: inter, KeyPEM: otherKey}, pairError},
		{"mismatch bundled", certpush.Certificate{CertPEM: append(append([]byte{}, leaf...), inter...), KeyPEM: otherKey}, pairError},
		{"unreadable key", certpush.Certificate{CertPEM: leaf, ChainPEM: inter, KeyPEM: []byte("fixture invalid key")}, pairError},
		{"unreadable leaf even if chain matches", certpush.Certificate{CertPEM: []byte("fixture invalid certificate"), ChainPEM: other, KeyPEM: otherKey}, pairError},
		{"malformed key DER", certpush.Certificate{CertPEM: leaf, ChainPEM: inter, KeyPEM: []byte("-----BEGIN EC PRIVATE KEY-----\nAA==\n-----END EC PRIVATE KEY-----\n")}, pairError},
		{"malformed leaf before valid certificate", certpush.Certificate{CertPEM: append([]byte("-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n"), other...), KeyPEM: otherKey}, pairError},
		{"missing leaf even if chain matches", certpush.Certificate{ChainPEM: other, KeyPEM: otherKey}, pairError},
		{"missing key", certpush.Certificate{CertPEM: leaf, ChainPEM: inter}, "opnsense: a private key is required"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			f := &fakeOPNsense{}
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				f.ServeHTTP(w, r)
			}))
			defer srv.Close()
			d, err := New(Config{BaseURL: srv.URL, APIKey: "k", APISecret: "s", RestartWebGUI: true, Insecure: true})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(t.Context(), tc.cert)
			if n := calls.Load(); n != 0 {
				t.Fatalf("invalid pair reached the API (%d calls)", n)
			}
			if err == nil || err.Error() != tc.want {
				t.Fatal("expected fixed local validation error")
			}
		})
	}
}

// Preserve the exact uploaded leaf/key and issuer payload, both for a
// separate chain and for a full chain supplied with the leaf.
func TestInstallAcceptsValidPairs(t *testing.T) {
	for _, tc := range []struct {
		name         string
		rsa, bundled bool
	}{
		{"ECDSA separate", false, false},
		{"ECDSA bundled", false, true},
		{"RSA separate", true, false},
		{"RSA bundled", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			leaf, inter, key := testcert.Issued(tc.rsa, "fixture.example.test")
			cert := certpush.Certificate{CertPEM: leaf, ChainPEM: inter, KeyPEM: key}
			if tc.bundled {
				cert.CertPEM = append(append([]byte{}, leaf...), inter...)
				cert.ChainPEM = nil
			}
			f := &fakeOPNsense{}
			srv := httptest.NewTLSServer(f)
			defer srv.Close()
			d, err := New(Config{BaseURL: srv.URL, APIKey: "k", APISecret: "s", RestartWebGUI: true, Insecure: true})
			if err != nil {
				t.Fatal(err)
			}
			if err := d.Install(t.Context(), cert); err != nil {
				t.Fatal(err)
			}
			want := []string{"GET /api/trust/cert/search", "GET /api/trust/ca/search", "POST /api/trust/ca/add", "POST /api/trust/cert/set/u-2", "POST /api/core/service/restart/webgui"}
			if strings.Join(f.calls, "|") != strings.Join(want, "|") {
				t.Fatal("valid pair changed API sequence")
			}
			if f.cert["crt_payload"] != string(leaf) || f.cert["prv_payload"] != string(key) || len(f.caAdded) != 1 || f.caAdded[0]["crt_payload"] != string(inter) {
				t.Fatal("valid pair changed certificate, key or authority payload")
			}
		})
	}
}

// Pair preflight does not bypass the provider's existing intermediate
// decoding and refusal path, or import a partial authority list.
func TestInstallMalformedIntermediateAfterValidPair(t *testing.T) {
	leaf, inter, key := testcert.Issued(false, "fixture.example.test")
	cert := certpush.Certificate{
		CertPEM:  leaf,
		ChainPEM: append(append([]byte{}, inter...), []byte("-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n")...),
		KeyPEM:   key,
	}
	f := &fakeOPNsense{}
	srv := httptest.NewTLSServer(f)
	defer srv.Close()
	d, err := New(Config{BaseURL: srv.URL, APIKey: "k", APISecret: "s", RestartWebGUI: true, Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Install(t.Context(), cert); err == nil || !strings.Contains(err.Error(), "opnsense: chain certificate:") {
		t.Fatal("expected intermediate decoding error")
	}
	if strings.Join(f.calls, "|") != "GET /api/trust/cert/search" || len(f.caAdded) != 0 || f.cert != nil {
		t.Fatal("malformed intermediate changed the existing local refusal path")
	}
}
