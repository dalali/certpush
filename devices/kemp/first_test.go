package kemp

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
)

// Progress's guide documents addcert with the name alone, for a certificate
// that isn't there yet, and its answers in ISO-8859-1:
// https://docs.progress.com/bundle/loadmaster-technical-note-restful-api-programmer-guide-ltsf/page/Add-a-Certificate.html
const kempXML = `<?xml version="1.0" encoding="ISO-8859-1"?>`

// TestFirstInstallThenRenewal covers a name the LoadMaster doesn't have yet:
// the first install adds it, and later ones replace it.
func TestFirstInstallThenRenewal(t *testing.T) {
	var log strings.Builder
	e := devtest.Start(t, "kemp", fakedev.Options{Log: &log})
	t.Setenv("CERTPUSH_KEMP_CERT_NAME", "fixture-new")
	d := fromEnv(t)
	for _, rsa := range []bool{true, true, false} {
		if err := d.(*Device).Install(t.Context(), issuedForTest(rsa)); err != nil {
			t.Fatal(err)
		}
	}
	e.Close()
	var got []string
	for _, line := range strings.Split(log.String(), "\n") {
		if _, q, ok := strings.Cut(line, "/access/addcert "); ok {
			got = append(got, strings.TrimSpace(q))
		}
	}
	replace, add := `cert="fixture-new" replace="1"`, `cert="fixture-new" replace=""`
	if !slices.Equal(got, []string{replace, add, replace, replace}) {
		t.Fatalf("addcert requests: %q", got)
	}
}

// TestAddOnlyAfterARefusal: only the LoadMaster's own refusal of the
// replacement leads to a second request, and never to a third.
func TestAddOnlyAfterARefusal(t *testing.T) {
	const (
		no  = kempXML + `<Response stat="422" code="fail"><Error>fixture refusal</Error></Response>`
		yes = kempXML + `<Response stat="200" code="ok"><Success>fixture done</Success></Response>`
	)
	type answer struct {
		code int
		body string
	}
	for _, tc := range []struct {
		name    string
		answers []answer
		want    string
		unknown bool
	}{
		{"replaced", []answer{{200, yes}}, "", false},
		{"added", []answer{{422, no}, {200, yes}}, "", false},
		{"refused with HTTP 200, added", []answer{{200, no}, {200, yes}}, "", false},
		{"both refused", []answer{{422, no}, {422, no}}, "addcert: HTTP 422", false},
		{"refused, then unconfirmed", []answer{{422, no}, {200, "?"}}, "as a new certificate", true},
		{"refused, then a server error", []answer{{422, no}, {502, "?"}}, "as a new certificate", false},
		{"unconfirmed", []answer{{200, "?"}}, "addcert", true},
		{"server error", []answer{{500, no}}, "addcert: HTTP 500", false},
		{"login refused", []answer{{401, ""}}, "refused the login", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := 0
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				if n >= len(tc.answers) {
					t.Error("one request too many")
					return
				}
				a := tc.answers[n]
				if want := []string{"1", ""}[n]; r.URL.Path != "/access/addcert" || r.URL.Query().Get("replace") != want {
					t.Errorf("request %d is %s replace=%q", n+1, r.URL.Path, r.URL.Query().Get("replace"))
				}
				n++
				w.WriteHeader(a.code)
				_, _ = io.WriteString(w, a.body)
			}))
			defer srv.Close()
			d, err := New(Config{BaseURL: srv.URL, APIKey: "fixture-api", CertName: "fixture", HTTPSAddr: "fixture.example.test:443", HTTPClient: srv.Client()})
			if err != nil {
				t.Fatal(err)
			}
			c := issuedForTest(false)
			c.ChainPEM = nil
			err = d.Install(t.Context(), c)
			if (err == nil) != (tc.want == "") || (err != nil && !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
			if errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown {
				t.Fatalf("outcome unknown = %v: %v", !tc.unknown, err)
			}
			if n != len(tc.answers) {
				t.Fatalf("%d requests, want %d", n, len(tc.answers))
			}
		})
	}
}
