package kemp

import (
	"errors"
	"fmt"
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

// listOf is a complete list of certificates: the names are where Keyfactor's
// orchestrator (Apache 2.0) reads them, and the declaration is the one in
// Progress's guide:
// https://docs.progress.com/bundle/loadmaster-technical-note-restful-api-programmer-guide-ltsf/page/Add-a-Certificate.html
func listOf(names ...string) string {
	var b strings.Builder
	for _, n := range names {
		fmt.Fprintf(&b, "<cert><name>%s</name><type>fixture</type></cert>", n)
	}
	return `<?xml version="1.0" encoding="ISO-8859-1"?><Response stat="200" code="ok"><Success><Data>` + b.String() + `</Data></Success></Response>`
}

// listingServer is a test server that has the certificates which the tests
// replace, so that h only sees the requests that follow the list.
func listingServer(h http.Handler) *httptest.Server {
	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/access/listcert" {
			_, _ = io.WriteString(w, listOf("app", "www", "fixture-vs"))
			return
		}
		h.ServeHTTP(w, r)
	}))
}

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
	if !slices.Equal(got, []string{add, replace, replace}) {
		t.Fatalf("addcert requests: %q", got)
	}
}

// TestOneUploadChosenByTheList: a complete list without the name leads to an
// addition, every other answer to a replacement or to no upload at all, and
// none of them to two uploads.
func TestOneUploadChosenByTheList(t *testing.T) {
	const add, replace, none = "add", "replace", "none"
	for _, tc := range []struct {
		name string
		code int
		list string
		want string
	}{
		{"has it", 200, listOf("other", "fixture"), replace},
		{"has others", 200, listOf("other", "fixture2"), add},
		{"has none", 200, listOf(), add},
		{"no data", 200, `<Response stat="200" code="ok"><Success/></Response>`, replace},
		{"an entry without a name", 200, `<Response stat="200" code="ok"><Success><Data><cert/></Data></Success></Response>`, replace},
		{"entries of another kind", 200, `<Response stat="200" code="ok"><Success><Data><item><name>x</name></item></Data></Success></Response>`, replace},
		{"another status inside", 200, strings.Replace(listOf("other"), `stat="200"`, `stat="206"`, 1), none},
		{"HTTP 206", 206, listOf("other"), none},
		{"HTTP 200 with a refusal inside", 200, `<Response stat="422" code="fail"><Error>fixture refusal</Error></Response>`, none},
		{"an entry with two names", 200, strings.Replace(listOf("other"), "<name>", "<name>fixture</name><name>", 1), replace},
		{"too long", 200, listOf("other") + strings.Repeat(" ", maxList), none},
		{"cut short", 200, listOf("other")[:120], none},
		{"not XML", 200, "?", replace},
		{"text before a refusal", 200, "fixture text\n" + `<Response stat="500" code="fail"><Error>fixture refusal</Error></Response>`, replace},
		{"text before a refused command", 200, "fixture text\n" + `<Response stat="422" code="fail"><Error>fixture refusal</Error></Response>`, replace},
		{"text before a list", 200, "fixture text\n" + listOf("other"), none},
		{"text before two statuses, 401 and 200", 200, "fixture text\n" + `<Response stat="401" stat="200" code="fail"><Error>fixture refusal</Error></Response>`, none},
		{"text before two statuses, 401 and 500", 200, "fixture text\n" + `<Response stat="401" stat="500" code="fail"><Error>fixture refusal</Error></Response>`, none},
		{"text before no status", 200, "fixture text\n" + `<Response code="fail"><Error>fixture refusal</Error></Response>`, none},
		{"text before a status of 503", 200, "fixture text\n" + `<Response stat="503" code="fail"><Error>fixture refusal</Error></Response>`, none},
		{"text before two answers", 200, "fixture text\n" + strings.Repeat(`<Response stat="422" code="fail"><Error>fixture refusal</Error></Response>`, 2), none},
		{"text before a refused login", 200, "fixture text\n" + `<Response stat="401" code="fail"><Error>fixture refusal</Error></Response>`, none},
		{"text before a user without rights", 200, "fixture text\n" + `<Response stat="403" code="fail"><Error>fixture refusal</Error></Response>`, none},
		{"text before a web page", 200, "fixture text <!DOCTYPE html><html><body>fixture sign-in</body></html>", none},
		{"text before an answer cut short", 200, "fixture text\n" + listOf("other")[:120], none},
		{"text before other XML", 200, "fixture text\n<other/>", none},
		{"a byte order mark before a list", 200, "\xef\xbb\xbf" + listOf("other"), add},
		{"a byte order mark before a web page", 200, "\xef\xbb\xbf<!DOCTYPE html><html><body>fixture sign-in</body></html>", none},
		{"a byte order mark before a refused login", 200, "\xef\xbb\xbf" + `<Response stat="401" code="fail"><Error>fixture refusal</Error></Response>`, none},
		{"empty", 200, "", none},
		{"blank", 200, " \n", none},
		{"a web page", 200, "<!DOCTYPE html><html><body>fixture sign-in</body></html>", none},
		{"a redirect", 302, "", none},
		{"unknown command", 404, "?", replace},
		{"refused", 422, `<Response stat="422" code="fail"><Error>fixture refusal</Error></Response>`, replace},
		{"login refused", 401, "", none},
		{"login refused in XML", 401, `<Response stat="401" code="fail"><Error>fixture refusal</Error></Response>`, none},
		{"no rights", 403, `<Response stat="403" code="fail"><Error>fixture refusal</Error></Response>`, none},
		{"server error", 502, "?", none},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := none
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				if r.Method+r.URL.Path == "GET/access/listcert" {
					w.Header().Set("Location", "/access/fixture")
					w.WriteHeader(tc.code)
					_, _ = io.WriteString(w, tc.list)
					return
				}
				if r.URL.Path != "/access/addcert" || got != none {
					t.Errorf("one request too many: %s", r.URL.Path)
				}
				got = map[string]string{"1": replace, "": add}[r.URL.Query().Get("replace")]
				_, _ = io.WriteString(w, `<Response stat="200" code="ok"><Success>fixture done</Success></Response>`)
			}))
			defer srv.Close()
			err := installBare(t, srv)
			if (err == nil) != (tc.want != none) || got != tc.want {
				t.Fatalf("upload %q, want %q: %v", got, tc.want, err)
			}
			if err != nil && !strings.Contains(err.Error(), "nothing was uploaded") {
				t.Fatalf("the error leaves open what happened: %v", err)
			}
		})
	}
}

// TestListComesBeforeEveryUpload: without a list there isn't even an
// intermediate, and the name is asked for once.
func TestListComesBeforeEveryUpload(t *testing.T) {
	for _, code := range []int{http.StatusOK, http.StatusBadGateway} {
		var got []string
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			got = append(got, strings.TrimPrefix(r.URL.Path, "/access/"))
			if r.URL.Path == "/access/listcert" {
				w.WriteHeader(code)
				_, _ = io.WriteString(w, listOf())
				return
			}
			_, _ = io.WriteString(w, `<Response stat="200" code="ok"><Success>fixture done</Success></Response>`)
		}))
		d, err := New(Config{BaseURL: srv.URL, APIKey: "fixture-api", CertName: "fixture", HTTPSAddr: "fixture.example.test:443", HTTPClient: srv.Client()})
		if err != nil {
			t.Fatal(err)
		}
		err = d.Install(t.Context(), issuedForTest(false))
		srv.Close()
		want := []string{"listcert"}
		if code == http.StatusOK {
			want = append(want, "addintermediate", "addcert")
		}
		if (err == nil) != (code == http.StatusOK) || !slices.Equal(got, want) {
			t.Fatalf("HTTP %d: requests %q, want %q: %v", code, got, want, err)
		}
	}
}

// TestUploadIsNeverSentTwice: whatever the answer to the one upload is, an
// addition isn't followed by another request.
func TestUploadIsNeverSentTwice(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		code       int
		unknown    bool
	}{
		{"refused", `<Response stat="422" code="fail"><Error>fixture refusal</Error></Response>`, 422, false},
		{"login refused", "", 401, false},
		{"unclear", "?", 200, true},
		{"statuses that disagree", `<Response stat="422" code="ok"><Success/></Response>`, 200, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := 0
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				if r.URL.Path == "/access/listcert" {
					_, _ = io.WriteString(w, listOf())
					return
				}
				n++
				w.WriteHeader(tc.code)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer srv.Close()
			err := installBare(t, srv)
			if err == nil || n != 1 || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown {
				t.Fatalf("%d uploads: %v", n, err)
			}
		})
	}
}

func installBare(t *testing.T, srv *httptest.Server) error {
	t.Helper()
	d, err := New(Config{BaseURL: srv.URL, APIKey: "fixture-api", CertName: "fixture", HTTPSAddr: "fixture.example.test:443", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	c := issuedForTest(false)
	c.ChainPEM = nil
	return d.Install(t.Context(), c)
}
