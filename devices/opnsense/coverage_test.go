package opnsense

import (
	"context"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

// The fake uses the documented certificate add/search routes; its JSON
// is a synthetic input for certpush's response handling, not device output.
// https://docs.opnsense.org/development/api/core/trust.html
func TestFirstInstallRecordsManualSelection(t *testing.T) {
	var searches, saves atomic.Int32
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /api/trust/cert/search":
			searches.Add(1)
			_, _ = io.WriteString(w, `{"rows":[]}`)
		case "POST /api/trust/cert/add":
			saves.Add(1)
			_, _ = io.WriteString(w, `{"result":"saved","uuid":"synthetic-leaf"}`)
		default:
			t.Error("unexpected operation during the first install")
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer s.Close()
	d, err := New(Config{BaseURL: s.URL, HTTPClient: s.Client(), Description: "example fixture"})
	if err != nil {
		t.Fatal(err)
	}
	leaf, key := testcert.SelfSigned("fw.example.test")
	if d.Note() != "" {
		t.Fatal("note appeared before a certificate was created")
	}
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	if !d.Created || saves.Load() != 1 || searches.Load() != 1 || !strings.Contains(d.Note(), "example fixture") {
		t.Fatal("expected one new certificate and a follow-up selection note")
	}
}

// The authority search and add routes are documented separately from leaf
// creation. The fake supplies only first-party failure responses.
// https://docs.opnsense.org/development/api/core/trust.html
func TestAuthorityFailuresDoNotSaveLeaf(t *testing.T) {
	leaf, key := testcert.SelfSigned("fw.example.test")
	ca, _ := testcert.SelfSigned("fixture-ca.example.test")
	malformed := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not DER")})
	for _, tc := range []struct {
		name, want string
		chain      []byte
		searchCode int
		addCode    int
	}{
		{"invalid DER", "chain certificate", malformed, http.StatusOK, http.StatusOK},
		{"list refused", "list authorities", ca, http.StatusForbidden, http.StatusOK},
		{"add failed", "import intermediate", ca, http.StatusOK, http.StatusBadGateway},
		{"add not saved", "import intermediate", ca, http.StatusOK, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Path {
				case "GET /api/trust/cert/search":
					_, _ = io.WriteString(w, `{"rows":[]}`)
				case "GET /api/trust/ca/search":
					if tc.name == "invalid DER" {
						t.Error("malformed authority reached the HTTP stage")
					}
					w.WriteHeader(tc.searchCode)
					_, _ = io.WriteString(w, `{"rows":[]}`)
				case "POST /api/trust/ca/add":
					w.WriteHeader(tc.addCode)
					_, _ = io.WriteString(w, `{"result":"not-saved"}`)
				default:
					t.Error("failed authority import must not save the leaf or restart the service")
					w.WriteHeader(http.StatusInternalServerError)
				}
			}))
			defer s.Close()
			d, err := New(Config{BaseURL: s.URL, HTTPClient: s.Client(), RestartWebGUI: true})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, ChainPEM: tc.chain, KeyPEM: key})
			if err == nil || !strings.Contains(err.Error(), tc.want) || d.Created {
				t.Fatal("expected failure before saving a leaf")
			}
		})
	}
}
