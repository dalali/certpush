package synology

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dalali/certpush"
)

func TestInstallFailuresStopAndReleaseSession(t *testing.T) {
	for _, tt := range []struct {
		name, stage, body, want string
		logout                  bool
	}{
		{"invalid login envelope", "login", "broken", "unexpected answer", false},
		{"missing session", "login", `{"success":true,"data":{}}`, "no session id", false},
		{"session timeout", "list", `{"success":false,"error":{"code":106}}`, "session timed out", true},
		{"no permission", "list", `{"success":false,"error":{"code":105}}`, "isn't an administrator", true},
		{"bad list", "list", `{"success":true,"data":[]}`, "list certificates", true},
		{"unknown import refusal", "import", `{"success":false}`, "import: DSM error code 0", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var loggedOut, unexpected atomic.Bool
			var failed atomic.Bool
			base := &fakeDSM{}
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = r.ParseForm()
				method := r.Form.Get("method")
				if method == "logout" {
					loggedOut.Store(r.Form.Get("_sid") == "SID1" && r.Header.Get("X-SYNO-TOKEN") == "TOK1")
				} else if failed.Load() {
					unexpected.Store(true)
				}
				if method == tt.stage {
					failed.Store(true)
					// DSM Login Web API Guide defines the envelope, common status
					// codes and authenticated SID. Invalid payloads here are synthetic.
					// https://global.download.synology.com/download/Document/Software/DeveloperGuide/Firmware/DSM/All/enu/DSM_Login_Web_API_Guide_enu.pdf
					_, _ = io.WriteString(w, tt.body)
					return
				}
				base.ServeHTTP(w, r)
			}))
			defer srv.Close()
			dev, err := New(Config{BaseURL: srv.URL, Username: "fixture-admin", Password: "pw", HTTPClient: srv.Client()})
			if err != nil {
				t.Fatal(err)
			}
			if err = dev.Install(context.Background(), testCert()); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("wrong error: %v", err)
			}
			if loggedOut.Load() != tt.logout || unexpected.Load() {
				t.Fatal("wrong request flow after failure")
			}
		})
	}
}

func TestMissingKeyNeverLogsIn(t *testing.T) {
	dev, err := New(Config{BaseURL: "https://nas.example.test", HTTPClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Error("missing key must not contact DSM")
		return nil, errors.New("unexpected HTTP request")
	})}})
	if err != nil {
		t.Fatal(err)
	}
	if err = dev.Install(context.Background(), certpush.Certificate{}); err == nil || !strings.Contains(err.Error(), "private key") {
		t.Fatalf("wrong error: %v", err)
	}
}

func TestRedactErrorForms(t *testing.T) {
	secret := "test sid/+"
	plain := errors.New("preserved")
	if redactErr(nil, secret) != nil || redactErr(plain, secret) != plain {
		t.Fatal("unrelated errors should be unchanged")
	}
	for _, form := range []string{secret, url.QueryEscape(secret), url.PathEscape(secret)} {
		for _, e := range []error{fmt.Errorf("failed: %s", form), &url.Error{Op: "Get", URL: "https://nas.example.test/", Err: fmt.Errorf("failed: %s", form)}} {
			redacted := redactErr(e, "", secret)
			if strings.Contains(redacted.Error(), form) || !strings.Contains(redacted.Error(), "***") {
				t.Fatal("secret form was not redacted")
			}
		}
	}
}
