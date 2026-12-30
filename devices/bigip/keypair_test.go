package bigip

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

func TestInstallRejectsInvalidPairBeforeAPI(t *testing.T) {
	leaf, inter, key := testcert.Issued(false, "fixture.example.test")
	other, otherKey := testcert.SelfSigned("other.example.test")
	rsaLeaf, rsaKey := testcert.SelfSignedRSA("fixture.example.test")
	malformed := []byte("-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n")
	join := func(a, b []byte) []byte { return append(append([]byte{}, a...), b...) }
	const pairError = "bigip: a matching PEM certificate and private key are required"
	for _, profile := range []struct{ name, path string }{
		{"without profile", ""},
		{"with profile", "/Common/www-clientssl"},
	} {
		t.Run(profile.name, func(t *testing.T) {
			for _, tc := range []struct {
				name string
				cert certpush.Certificate
				want string
			}{
				{"mismatched key", certpush.Certificate{CertPEM: leaf, ChainPEM: inter, KeyPEM: otherKey}, pairError},
				{"incompatible RSA key", certpush.Certificate{CertPEM: leaf, KeyPEM: rsaKey}, pairError},
				{"incompatible EC key", certpush.Certificate{CertPEM: rsaLeaf, KeyPEM: key}, pairError},
				{"bundled mismatch", certpush.Certificate{CertPEM: join(leaf, inter), KeyPEM: otherKey}, pairError},
				{"matching later certificate", certpush.Certificate{CertPEM: join(leaf, other), KeyPEM: otherKey}, pairError},
				{"matching separate chain", certpush.Certificate{CertPEM: leaf, ChainPEM: other, KeyPEM: otherKey}, pairError},
				{"missing leaf", certpush.Certificate{ChainPEM: other, KeyPEM: otherKey}, pairError},
				{"unreadable leaf", certpush.Certificate{CertPEM: []byte("synthetic invalid leaf"), ChainPEM: other, KeyPEM: otherKey}, pairError},
				{"malformed leaf", certpush.Certificate{CertPEM: join(malformed, other), KeyPEM: otherKey}, pairError},
				{"unreadable key", certpush.Certificate{CertPEM: leaf, KeyPEM: []byte("synthetic invalid key")}, pairError},
				{"malformed key", certpush.Certificate{CertPEM: leaf, KeyPEM: []byte("-----BEGIN EC PRIVATE KEY-----\nAA==\n-----END EC PRIVATE KEY-----\n")}, pairError},
				{"missing key", certpush.Certificate{CertPEM: leaf}, "bigip: a private key is required"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					var calls atomic.Int32
					srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
						calls.Add(1)
						w.WriteHeader(http.StatusBadRequest)
					}))
					defer srv.Close()
					d, err := New(Config{BaseURL: srv.URL, Username: "admin", Password: "pw", Profile: profile.path, Save: true, HTTPClient: srv.Client()})
					if err != nil {
						t.Fatal(err)
					}
					d.setNote("synthetic previous note")
					err = d.Install(t.Context(), tc.cert)
					if n := calls.Load(); n != 0 {
						t.Fatalf("invalid pair reached API (%d calls)", n)
					}
					if err == nil || err.Error() != tc.want {
						t.Fatal("expected fixed local validation error")
					}
					// A missing key already returned before clearing the previous
					// note; other install attempts must still reset it.
					wantNote := ""
					if len(tc.cert.KeyPEM) == 0 {
						wantNote = "synthetic previous note"
					}
					if d.Note() != wantNote {
						t.Fatal("unexpected install note after local refusal")
					}
				})
			}
		})
	}
}

type pairRecordingTransport struct {
	base     http.RoundTripper
	requests []string
}

func (r *pairRecordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	r.requests = append(r.requests, req.Method+" "+plain(req.URL.Path))
	return r.base.RoundTrip(req)
}

func TestInstallAcceptsMatchingPairs(t *testing.T) {
	for _, profile := range []struct{ name, path string }{
		{"without profile", ""},
		{"with profile", "/Common/www-clientssl"},
	} {
		t.Run(profile.name, func(t *testing.T) {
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
					input := certpush.Certificate{CertPEM: leaf, ChainPEM: inter, KeyPEM: key}
					if tc.bundled {
						input.CertPEM = append(append([]byte{}, leaf...), inter...)
						input.ChainPEM = nil
					}
					f := &fakeBIGIP{initial: []map[string]string{}}
					srv := fake(t, f)
					client := *srv.Client()
					record := &pairRecordingTransport{base: client.Transport}
					client.Transport = record
					d, err := New(Config{BaseURL: srv.URL, Username: "admin", Password: "pw", Profile: profile.path, Save: true, HTTPClient: &client})
					if err != nil {
						t.Fatal(err)
					}
					if err := d.Install(t.Context(), input); err != nil {
						t.Fatal(err)
					}
					if len(f.uploads) != 3 || f.uploads["certpush.key"] != string(key) || f.uploads["certpush.crt"] != string(leaf) || f.uploads["certpush-chain.crt"] != string(inter) {
						t.Fatal("unexpected upload payload")
					}
					const profilePath = "/mgmt/tm/ltm/profile/client-ssl/~Common~www-clientssl"
					var want []string
					if profile.path != "" {
						want = append(want, "GET "+profilePath)
					}
					want = append(want,
						"POST /mgmt/shared/file-transfer/uploads/certpush.key",
						"GET /mgmt/tm/sys/file/ssl-key/~Common~certpush.key",
						"POST /mgmt/shared/file-transfer/uploads/certpush.crt",
						"GET /mgmt/tm/sys/file/ssl-cert/~Common~certpush.crt",
						"POST /mgmt/shared/file-transfer/uploads/certpush-chain.crt",
						"GET /mgmt/tm/sys/file/ssl-cert/~Common~certpush-chain.crt",
						"POST /mgmt/tm/transaction",
						"POST /mgmt/tm/sys/file/ssl-key",
						"POST /mgmt/tm/sys/file/ssl-cert",
						"POST /mgmt/tm/sys/file/ssl-cert",
						"PATCH /mgmt/tm/transaction/1389812351",
						"POST /mgmt/tm/util/unix-rm",
						"POST /mgmt/tm/util/unix-rm",
						"POST /mgmt/tm/util/unix-rm")
					if profile.path != "" {
						want = append(want, "GET "+profilePath, "PATCH "+profilePath)
						entries := f.profile["certKeyChain"]
						if len(entries) != 1 || entries[0]["cert"] != "/Common/certpush.crt" || entries[0]["key"] != "/Common/certpush.key" || entries[0]["chain"] != "/Common/certpush-chain.crt" {
							t.Fatal("unexpected profile")
						}
					} else if f.profile != nil {
						t.Fatal("unexpected profile change")
					}
					want = append(want, "POST /mgmt/tm/sys/config")
					if !slices.Equal(record.requests, want) {
						t.Fatal("unexpected API request sequence")
					}
					if f.validations != 1 || len(f.objects) != 3 || len(f.removed) != 3 || !f.saved || d.Note() != "" {
						t.Fatal("unexpected completed installation result")
					}
				})
			}
		})
	}
}
