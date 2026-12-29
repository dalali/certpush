package avi

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

const fixturePass = "fixture-password"
const fixtureCA = "sslkeyandcertificate-30000000-1000-2000-3000-400000000001"

func testConfig(t *testing.T, s *httptest.Server) Config {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ctrl-ca.pem")
	if e := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0600); e != nil {
		t.Fatal(e)
	}
	return Config{BaseURL: s.URL, Username: "fixture-user", Password: fixturePass, CAFile: p, APIVersion: "32.1.3", AllowPortalChange: true}
}

func signed(t *testing.T) ([]byte, []byte, []byte) {
	t.Helper()
	makeKey := func() *ecdsa.PrivateKey {
		k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		return k
	}
	rootKey, issuerKey, leafKey := makeKey(), makeKey(), makeKey()
	template := func(i int64, name string, ca bool) *x509.Certificate {
		c := &x509.Certificate{SerialNumber: big.NewInt(i), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true, IsCA: ca}
		if ca {
			c.KeyUsage = x509.KeyUsageCertSign
		} else {
			c.DNSNames = []string{name}
			c.KeyUsage = x509.KeyUsageDigitalSignature
		}
		return c
	}
	sign := func(c, parent *x509.Certificate, key *ecdsa.PublicKey, signer *ecdsa.PrivateKey) []byte {
		der, e := x509.CreateCertificate(rand.Reader, c, parent, key, signer)
		if e != nil {
			t.Fatal(e)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	root, issuer, leaf := template(1, "Fixture root", true), template(2, "Fixture issuer", true), template(3, "avi.example.test", false)
	_ = sign(root, root, &rootKey.PublicKey, rootKey)
	ca := sign(issuer, root, &issuerKey.PublicKey, rootKey)
	c := sign(leaf, issuer, &leafKey.PublicKey, issuerKey)
	k, e := x509.MarshalECPrivateKey(leafKey)
	if e != nil {
		t.Fatal(e)
	}
	return c, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: k}), ca
}

func TestPortalRotationAndChain(t *testing.T) {
	a, ak, ca := signed(t)
	// Renewal can reuse the pre-provisioned issuer; use the first material
	// again to test refreshing the upload and the active UUID independently.
	var mu sync.Mutex
	current := ""
	var posts, patches, logouts, caGets int
	// Broadcom's portal model and Ansible/Go SDK PATCH envelope cover
	// targeted controller portal changes. No virtual-service call is used.
	// https://developer.broadcom.com/xapis/vmware-avi-load-balancer/latest/data-structures/PortalConfiguration/
	// https://developer.broadcom.com/xapis/vmware-avi-load-balancer/latest/api/sslkeyandcertificate/post/
	// https://github.com/vmware/alb-sdk/blob/eng/go/session/avisession.go
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		send := func(v any) { _ = json.NewEncoder(w).Encode(v) }
		portal := func() jsonObj {
			refs := []string{}
			if current != "" {
				refs = append(refs, current)
			}
			return jsonObj{"portal_configuration": jsonObj{"http_port": 8080, "enable_https": true, "sslkeyandcertificate_refs": refs}, "unrelated": "leave alone"}
		}
		if r.Header.Get("X-Avi-Version") != "32.1.3" || r.Header.Get("X-Avi-Tenant") != "admin" {
			t.Error("wrong version or tenant")
		}
		if r.URL.Path == "/login" {
			var login map[string]string
			_ = json.NewDecoder(r.Body).Decode(&login)
			if r.Method != "POST" || login["password"] != fixturePass {
				t.Error("bad login")
			}
			http.SetCookie(w, &http.Cookie{Name: "sessionid", Value: "fixture-session", Path: "/", Secure: true})
			http.SetCookie(w, &http.Cookie{Name: "csrftoken", Value: "fixture-csrf", Path: "/", Secure: true})
			send(jsonObj{})
			return
		}
		if c, e := r.Cookie("sessionid"); e != nil || c.Value != "fixture-session" {
			t.Error("missing session")
		}
		if r.Method != "GET" && (r.Header.Get("X-CSRFToken") != "fixture-csrf" || r.Referer() == "") {
			t.Error("missing write CSRF protection")
		}
		switch r.Method + " " + r.URL.Path {
		case "POST /logout":
			logouts++
			send(jsonObj{})
		case "GET " + systemPath:
			send(portal())
		case "GET " + certsPath + "/" + fixtureCA:
			caGets++
			send(jsonObj{"uuid": fixtureCA, "certificate": jsonObj{"certificate": string(ca)}})
		case "POST " + certsPath:
			var in struct {
				Name, Type, Format, Key string
				Skip                    bool `json:"skip_auto_chain"`
				Certificate             struct{ Certificate string }
				CA                      []map[string]string `json:"ca_certs"`
			}
			if json.NewDecoder(r.Body).Decode(&in) != nil || in.Type != "SSL_CERTIFICATE_TYPE_SYSTEM" || in.Format != "SSL_PEM" || !in.Skip || len(in.CA) != 1 || !strings.HasSuffix(in.CA[0]["ca_ref"], "/"+fixtureCA) {
				t.Error("bad certificate registration")
			}
			if _, e := tls.X509KeyPair([]byte(in.Certificate.Certificate), []byte(in.Key)); e != nil || !bytes.Equal([]byte(in.Certificate.Certificate), a) {
				t.Error("bad leaf/key")
			}
			posts++
			send(jsonObj{"name": in.Name, "uuid": fmt.Sprintf("sslkeyandcertificate-50000000-1000-2000-3000-%012d", posts)})
		case "PATCH " + systemPath:
			var in map[string]map[string]map[string]json.RawMessage
			if json.NewDecoder(r.Body).Decode(&in) != nil {
				t.Error("bad patch")
			}
			p := in["replace"]["portal_configuration"]
			var refs []string
			if len(in) != 1 || len(in["replace"]) != 1 || len(p) != 3 || string(p["http_port"]) != "8080" || string(p["enable_https"]) != "true" || json.Unmarshal(p["sslkeyandcertificate_refs"], &refs) != nil || len(refs) != 1 {
				t.Error("patch altered settings outside the certificate")
				w.WriteHeader(400)
				return
			}
			if current == refs[0] {
				t.Error("must stage a fresh object before renewal")
			}
			current = refs[0]
			patches++
			send(portal())
		default:
			t.Error("unexpected endpoint")
			w.WriteHeader(404)
		}
	}))
	defer s.Close()
	cfg := testConfig(t, s)
	cfg.CAUUIDs = []string{fixtureCA}
	d, e := New(cfg)
	if e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 2; i++ {
		if e = d.Install(context.Background(), certpush.Certificate{CertPEM: a, ChainPEM: ca, KeyPEM: ak}); e != nil {
			t.Fatal(e)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if posts != 2 || patches != 2 || caGets != 2 || logouts != 2 || d.Name() != "avi" || d.Address() != s.Listener.Addr().String() {
		t.Fatal("unexpected rotation activity")
	}
}

func TestRefusals(t *testing.T) {
	c, k := testcert.SelfSigned("avi.example.test")
	const stage = "sslkeyandcertificate-50000000-1000-2000-3000-000000000001"
	for _, tc := range []struct{ mode, want string }{
		{"login", "HTTP 401"}, {"two", "dual portal"}, {"changed", "settings changed"}, {"reject", "HTTP 403"}, {"redirect", "HTTP 307"}, {"no opt in", "ALLOW_PORTAL_CHANGE"}, {"invalid chain", "invalid certificate bundle"},
		{"recheck failed", "recheck portal settings returned HTTP 503"},
		{"stage in use", "cleanup not confirmed"},
		{"patch lost", "staged certificate retained"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			var mu sync.Mutex
			var gets, deleted, patches int
			var bound bool
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				switch r.Method + " " + r.URL.Path {
				case "POST /login":
					if tc.mode == "login" {
						http.Error(w, fixturePass, http.StatusUnauthorized)
						return
					}
					if tc.mode == "redirect" {
						http.Redirect(w, r, "/unexpected", http.StatusTemporaryRedirect)
						return
					}
					http.SetCookie(w, &http.Cookie{Name: "sessionid", Value: "fixture-session", Path: "/"})
					http.SetCookie(w, &http.Cookie{Name: "csrftoken", Value: "fixture-csrf", Path: "/"})
				case "GET " + systemPath:
					gets++
					var refs []string
					if tc.mode == "two" {
						refs = []string{"rsa", "ec"}
					}
					httpPort := 8080
					if gets == 2 && tc.mode == "recheck failed" {
						http.Error(w, fixturePass, http.StatusServiceUnavailable)
						return
					}
					if gets >= 2 && (tc.mode == "changed" || tc.mode == "stage in use") {
						httpPort = 8081
					}
					if (gets >= 3 && tc.mode == "stage in use") || bound {
						refs = []string{certsPath + "/" + stage}
					}
					_ = json.NewEncoder(w).Encode(jsonObj{"portal_configuration": jsonObj{"sslkeyandcertificate_refs": refs, "http_port": httpPort}})
				case "POST " + certsPath:
					if tc.mode == "reject" {
						http.Error(w, fixturePass, http.StatusForbidden)
						return
					}
					if tc.mode != "changed" && tc.mode != "recheck failed" && tc.mode != "stage in use" && tc.mode != "patch lost" {
						t.Error("unexpected write")
					}
					var in struct{ Name string }
					_ = json.NewDecoder(r.Body).Decode(&in)
					_ = json.NewEncoder(w).Encode(jsonObj{"uuid": stage, "name": in.Name})
				case "PATCH " + systemPath:
					patches++
					if tc.mode != "patch lost" {
						t.Error("unexpected portal update")
					}
					bound = true
					conn, _, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Error("cannot simulate lost response")
						return
					}
					_ = conn.Close()
				case "DELETE " + certsPath + "/" + stage:
					deleted++
					if r.Header.Get("X-CSRFToken") != "fixture-csrf" || bound {
						t.Error("cleanup without authenticated session or after binding")
					}
					w.WriteHeader(http.StatusNoContent)
				case "POST /logout":
				default:
					t.Error("unexpected request after refusal")
				}
			}))
			defer s.Close()
			cfg := testConfig(t, s)
			material := certpush.Certificate{CertPEM: c, KeyPEM: k}
			if tc.mode == "no opt in" {
				cfg.AllowPortalChange = false
			}
			if tc.mode == "invalid chain" {
				material.ChainPEM = []byte("invalid")
			}
			d, e := New(cfg)
			if e == nil {
				e = d.Install(context.Background(), material)
			}
			if e == nil || !strings.Contains(e.Error(), tc.want) || strings.Contains(e.Error(), fixturePass) {
				t.Fatalf("expected sanitized %s error, got %v", tc.mode, e)
			}
			mu.Lock()
			defer mu.Unlock()
			wantDelete := tc.mode == "changed" || tc.mode == "recheck failed"
			if (wantDelete && deleted != 1) || (!wantDelete && deleted != 0) {
				t.Fatalf("unexpected deletes: %d", deleted)
			}
			if tc.mode == "patch lost" && (patches != 1 || !bound) {
				t.Fatal("lost response did not preserve the one applied portal update")
			}
		})
	}
}

func TestConfigAndReference(t *testing.T) {
	for k, v := range map[string]string{"URL": "https://avi.example.test", "USERNAME": "fixture-user", "PASSWORD": fixturePass,
		"CA_FILE": "", "API_VERSION": "32.1.3", "CA_UUIDS": fixtureCA, "ALLOW_PORTAL_CHANGE": "true"} {
		t.Setenv("CERTPUSH_AVI_"+k, v)
	}
	c, e := ConfigFromEnv()
	if e != nil {
		t.Fatal(e)
	}
	d, e := New(c)
	if e != nil || d.Address() != "avi.example.test:443" {
		t.Fatalf("unexpected default origin: %v", e)
	}
	c.APIVersion = "32.1.2"
	if _, e = New(c); e == nil {
		t.Fatal("version before explicit chain support accepted")
	}
	if !objectRefMatches("https://avi.example.test"+certsPath+"/"+fixtureCA+"#example", fixtureCA) || objectRefMatches(certsPath+"/other", fixtureCA) {
		t.Fatal("wrong reference matching")
	}
}
