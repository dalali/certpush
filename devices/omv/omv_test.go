package omv

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

type fakeOMV struct {
	certs     map[string]map[string]string // uuid -> object
	gui       webGUI
	calls     []string
	applied   bool
	loggedOut bool
	twoFactor bool
}

func fake(t *testing.T, f *fakeOMV) *httptest.Server {
	if f.certs == nil {
		f.certs = map[string]map[string]string{}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/rpc.php" || r.Header.Get("Content-Type") != "application/json" {
			w.WriteHeader(415)
			return
		}
		var req struct {
			Service, Method string
			Params          json.RawMessage
		}
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &req)
		call := req.Service + "." + req.Method
		f.calls = append(f.calls, call)
		fail := func(code int, msg string) {
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(map[string]any{"response": nil, "error": map[string]any{"code": 0, "message": msg}})
		}
		ok := func(v any) { _ = json.NewEncoder(w).Encode(map[string]any{"response": v, "error": nil}) }
		if call != "Session.login" {
			if c, err := r.Cookie("X-OPENMEDIAVAULT-SESSIONID"); err != nil || c.Value != "s1" {
				fail(401, "Session not authenticated.")
				return
			}
		}
		switch call {
		case "Session.login":
			var p map[string]string
			_ = json.Unmarshal(req.Params, &p)
			if p["username"] != "admin" || p["password"] != "openmediavault" {
				fail(400, "Incorrect username or password.")
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "X-OPENMEDIAVAULT-SESSIONID", Value: "s1", Path: "/"})
			if f.twoFactor {
				ok(map[string]any{"username": "admin", "status": "challengeRequired"})
				return
			}
			ok(map[string]any{"authenticated": true, "username": "admin"})
		case "Session.logout":
			f.loggedOut = true
			ok(nil)
		case "WebGui.getSettings":
			ok(f.gui)
		case "WebGui.setSettings":
			var g map[string]any
			_ = json.Unmarshal(req.Params, &g)
			for _, k := range []string{"port", "enablessl", "sslport", "forcesslonly", "sslcertificateref", "timeout"} {
				if _, there := g[k]; !there {
					fail(400, "missing "+k)
					return
				}
			}
			_ = json.Unmarshal(req.Params, &f.gui)
			ok(f.gui)
		case "CertificateMgmt.getList":
			var data []map[string]string
			for u, o := range f.certs {
				data = append(data, map[string]string{"uuid": u, "comment": o["comment"]})
			}
			ok(map[string]any{"total": len(data), "data": data})
		case "CertificateMgmt.set":
			var p map[string]string
			_ = json.Unmarshal(req.Params, &p)
			if !strings.Contains(p["privatekey"], "PRIVATE KEY") || !strings.Contains(p["certificate"], "CERTIFICATE") {
				fail(500, "Invalid certificate")
				return
			}
			u := p["uuid"]
			if u == newUUID {
				u = "11111111-2222-4333-8444-555555555555"
			} else if _, there := f.certs[u]; !there {
				fail(500, "object not found")
				return
			}
			f.certs[u] = p
			ok(map[string]string{"uuid": u, "comment": p["comment"], "certificate": p["certificate"]})
		case "Config.applyChanges":
			f.applied = true
			ok([]string{"certificates", "nginx"})
		default:
			fail(400, "unknown method "+call)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func cert() certpush.Certificate {
	leaf, key := testcert.SelfSigned("nas.example.com")
	return certpush.Certificate{CertPEM: leaf, ChainPEM: []byte("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"), KeyPEM: key}
}

func device(t *testing.T, srv *httptest.Server) *Device {
	d, err := New(Config{BaseURL: srv.URL, Username: "admin", Password: "openmediavault"})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestFirstInstallAddsCertAndTurnsOnHTTPS(t *testing.T) {
	f := &fakeOMV{gui: webGUI{Port: 80, SSLPort: 443, Timeout: 5, SSLCertificateRef: ""}}
	d := device(t, fake(t, f))
	c := cert()
	if err := d.Install(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	u := "11111111-2222-4333-8444-555555555555"
	if f.certs[u]["certificate"] != string(c.FullChain()) || f.certs[u]["comment"] != "certpush" {
		t.Fatalf("certs = %v", f.certs)
	}
	if !f.gui.EnableSSL || f.gui.SSLCertificateRef != u || f.gui.Port != 80 || f.gui.Timeout != 5 {
		t.Fatalf("web interface settings = %+v", f.gui)
	}
	if !f.applied || !f.loggedOut {
		t.Fatalf("applied %v, logged out %v", f.applied, f.loggedOut)
	}
	if d.Address() != d.base.Hostname()+":443" {
		t.Fatalf("address %s", d.Address())
	}
}


func TestRenewalUpdatesInPlace(t *testing.T) {
	u := "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	f := &fakeOMV{
		certs: map[string]map[string]string{u: {"comment": "certpush"}, "99999999-bbbb-4ccc-8ddd-eeeeeeeeeeee": {"comment": "other"}},
		gui:   webGUI{Port: 80, EnableSSL: true, SSLPort: 8443, SSLCertificateRef: u, Timeout: 5},
	}
	d := device(t, fake(t, f))
	if err := d.Install(context.Background(), cert()); err != nil {
		t.Fatal(err)
	}
	if len(f.certs) != 2 {
		t.Fatalf("a renewal must not add a certificate: %v", f.certs)
	}
	for _, c := range f.calls {
		if c == "WebGui.setSettings" {
			t.Fatal("settings already point at the certificate; nothing to change")
		}
	}
	if d.Address() != d.base.Hostname()+":8443" {
		t.Fatalf("address %s", d.Address())
	}
}

func TestErrors(t *testing.T) {
	srv := fake(t, &fakeOMV{})
	d, _ := New(Config{BaseURL: srv.URL, Username: "admin", Password: "wrong"})
	if err := d.Install(context.Background(), cert()); err == nil || !strings.Contains(err.Error(), "Incorrect username or password") {
		t.Fatalf("got %v", err)
	}
	d = device(t, fake(t, &fakeOMV{twoFactor: true}))
	if err := d.Install(context.Background(), cert()); err == nil || !strings.Contains(err.Error(), "second factor") {
		t.Fatalf("got %v", err)
	}
	if _, err := New(Config{BaseURL: srv.URL, Username: "admin"}); err == nil {
		t.Fatal("want an error without a password")
	}
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: []byte("x")}); err == nil {
		t.Fatal("want an error without a key")
	}
}

func TestConfigFromEnv(t *testing.T) {
	t.Setenv("CERTPUSH_OMV_URL", "http://nas")
	t.Setenv("CERTPUSH_OMV_USERNAME", "admin")
	t.Setenv("CERTPUSH_OMV_PASSWORD", "pw")
	c, err := ConfigFromEnv()
	if err != nil || c.Comment != "certpush" {
		t.Fatalf("%+v %v", c, err)
	}
}
