package bigip

import (
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

type scenarioTransport func(*http.Request) (*http.Response, error)

func (f scenarioTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Delay every request in a local transaction, including the profile and
// cleanup operations; repeated VALIDATING replies must not replay it.
// https://cdn.f5.com/websites/devcentral.f5.com/downloads/icontrol-rest-api-user-guide-15-1-0.pdf
func TestBIGIPSlowRepliesAndRepeatedValidation(t *testing.T) {
	f := &fakeBIGIP{
		initial:      []map[string]string{{"name": "managed", "cert": "/Common/certpush.crt", "key": "/Common/certpush.key"}},
		commitStatus: http.StatusOK,
		commitBody:   `{"state":"VALIDATING"}`,
		txStates:     []string{"VALIDATING", "VALIDATING", "COMPLETED"},
	}
	srv := fake(t, f)
	defer srv.Close()
	var calls []string
	client := *srv.Client()
	base := client.Transport
	client.Transport = scenarioTransport(func(r *http.Request) (*http.Response, error) {
		calls = append(calls, r.Method+" "+plain(r.URL.Path))
		select {
		case <-time.After(8 * time.Millisecond):
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
		return base.RoundTrip(r)
	})
	d, err := New(Config{BaseURL: srv.URL, Username: "admin", Password: "pw",
		Profile: "/Common/www-clientssl", Save: true, HTTPClient: &client,
		commitWait: 3 * time.Second, pollEvery: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	leaf, key := testcert.SelfSigned("slow.example.test")
	if err := d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	const profileRead = "GET /mgmt/tm/ltm/profile/client-ssl/~Common~www-clientssl"
	want := []string{
		profileRead,
		"POST /mgmt/shared/file-transfer/uploads/certpush.key",
		"GET /mgmt/tm/sys/file/ssl-key/~Common~certpush.key",
		"POST /mgmt/shared/file-transfer/uploads/certpush.crt",
		"GET /mgmt/tm/sys/file/ssl-cert/~Common~certpush.crt",
		"POST /mgmt/tm/transaction",
		"POST /mgmt/tm/sys/file/ssl-key",
		"POST /mgmt/tm/sys/file/ssl-cert",
		commitLine + "1389812351",
		pollLine + "1389812351",
		pollLine + "1389812351",
		pollLine + "1389812351",
		removeLine,
		removeLine,
		profileRead,
		strings.Replace(profileRead, "GET", "PATCH", 1),
		saveLine,
	}
	if !slices.Equal(calls, want) || f.validations != 1 || !f.saved {
		t.Fatalf("unexpected requests for delayed commit: %v", calls)
	}
}

// Interrupt replies from the stand-in after the selected request runs.
// Never treat the missing reply as proof or repeat an object write.
// https://cdn.f5.com/websites/devcentral.f5.com/downloads/icontrol-rest-api-user-guide-15-1-0.pdf
func TestBIGIPLostReplyAtNamedRequests(t *testing.T) {
	const profile = "/mgmt/tm/ltm/profile/client-ssl/~Common~www-clientssl"
	for _, tc := range []struct {
		name, method, path string
		commits            int
		confirmed          bool
	}{
		{"profile read", http.MethodGet, profile, 0, false},
		{"certificate upload", http.MethodPost, "/mgmt/shared/file-transfer/uploads/certpush.crt", 0, false},
		{"certificate lookup", http.MethodGet, "/mgmt/tm/sys/file/ssl-cert/~Common~certpush.crt", 0, false},
		{"transaction start", http.MethodPost, "/mgmt/tm/transaction", 0, false},
		{"certificate queue", http.MethodPost, "/mgmt/tm/sys/file/ssl-cert", 0, false},
		{"commit", http.MethodPatch, "/mgmt/tm/transaction/1389812351", 1, true},
		{"profile update", http.MethodPatch, profile, 1, false},
		{"save", http.MethodPost, "/mgmt/tm/sys/config", 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeBIGIP{txStates: []string{"COMPLETED"}}
			srv := fake(t, f)
			defer srv.Close()
			client := *srv.Client()
			base := client.Transport
			matched := 0
			client.Transport = scenarioTransport(func(r *http.Request) (*http.Response, error) {
				resp, err := base.RoundTrip(r)
				if err == nil && r.Method == tc.method && plain(r.URL.Path) == tc.path {
					matched++
					_ = resp.Body.Close()
					return nil, io.ErrUnexpectedEOF
				}
				return resp, err
			})
			d, err := New(Config{BaseURL: srv.URL, Username: "admin", Password: "pw",
				Profile: "/Common/www-clientssl", Save: true, HTTPClient: &client})
			if err != nil {
				t.Fatal(err)
			}
			leaf, key := testcert.SelfSigned("reply.example.test")
			err = d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			if matched != 1 || (err == nil) != tc.confirmed || f.validations != tc.commits {
				t.Fatalf("wrong result after lost reply: got %v, %d matching requests, %d commits", err, matched, f.validations)
			}
			if tc.confirmed && (!slices.Contains(f.events, "state COMPLETED") || !f.saved) {
				t.Fatal("a completed readback did not confirm the committed objects")
			}
			if f.saved && tc.name != "save" && !tc.confirmed {
				t.Fatal("saved configuration after an earlier unconfirmed phase")
			}
		})
	}
}
