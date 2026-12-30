package pfsense

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

var certificate = func() (c certpush.Certificate) {
	c.CertPEM, c.KeyPEM = testcert.SelfSigned("fw01.example.com")
	return c
}()

func fake(t *testing.T, existing string, rejectSave bool) (*httptest.Server, *[]string, *map[string]any) {
	var calls []string
	var saved map[string]any
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "key" {
			w.WriteHeader(401)
			return
		}
		calls = append(calls, r.Method+" "+r.URL.Path)
		switch r.Method + " " + r.URL.Path {
		case "GET /api/v2/system/certificates":
			_, _ = w.Write([]byte(`{"code":200,"data":[{"id":0,"refid":"aaa","descr":"webConfigurator default"}` + existing + `]}`))
		case "POST /api/v2/system/certificate", "PATCH /api/v2/system/certificate":
			if err := json.NewDecoder(r.Body).Decode(&saved); err != nil {
				t.Errorf("decode certificate request: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if rejectSave {
				// pfSense-pkg-RESTAPI Response and ValidationError docs:
				// HTTP 400 with code, status, response_id, message and data.
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"code":400,"status":"bad request","response_id":"VALIDATION_ERROR","message":"fake: certificate refused","data":[]}`))
				return
			}
			_, _ = w.Write([]byte(`{"code":200,"data":{"id":1,"refid":"bbb","descr":"certpush"}}`))
		case "PATCH /api/v2/system/webgui/settings":
			var b map[string]string
			_ = json.NewDecoder(r.Body).Decode(&b)
			if b["sslcertref"] != "bbb" {
				w.WriteHeader(400)
			}
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &calls, &saved
}

func TestCreateWhenMissing(t *testing.T) {
	srv, calls, saved := fake(t, "", false)
	d, _ := New(Config{BaseURL: srv.URL, APIKey: "key", WebGUI: true, Insecure: true})
	if err := d.Install(context.Background(), certificate); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 3 || (*calls)[1] != "POST /api/v2/system/certificate" || (*saved)["prv"] != string(certificate.KeyPEM) || (*saved)["descr"] != "certpush" {
		t.Fatalf("calls %v saved %v", *calls, *saved)
	}
	if (*calls)[2] != "PATCH /api/v2/system/webgui/settings" {
		t.Fatalf("calls %v", *calls)
	}
}

func TestUpdateWhenPresent(t *testing.T) {
	srv, calls, saved := fake(t, `,{"id":1,"refid":"bbb","descr":"certpush"}`, false)
	d, _ := New(Config{BaseURL: srv.URL, APIKey: "key", WebGUI: true, Insecure: true})
	if err := d.Install(context.Background(), certificate); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 3 || (*calls)[1] != "PATCH /api/v2/system/certificate" ||
		(*calls)[2] != "PATCH /api/v2/system/webgui/settings" || (*saved)["id"] != float64(1) {
		t.Fatalf("calls %v saved %v", *calls, *saved)
	}
}

func TestUpdateIdentityMustMatchBeforeWebGUIBinding(t *testing.T) {
	for _, tc := range []struct {
		name, listedRef, wantError string
		wantCalls                  int
	}{
		{"different returned reference", "listed-ref", "different certificate reference", 2},
		{"missing listed reference", "", "listed certificate has no refid", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The fake's save response uses the requested description but
			// returns its fixed reference, which is not the listed one.
			srv, calls, _ := fake(t, `,{"id":1,"refid":"`+tc.listedRef+`","descr":"certpush"}`, false)
			d, err := New(Config{BaseURL: srv.URL, APIKey: "key", WebGUI: true, HTTPClient: srv.Client()})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(context.Background(), certificate)
			if err == nil || !strings.Contains(err.Error(), tc.wantError) {
				t.Errorf("got %v, want %q", err, tc.wantError)
			}
			if len(*calls) != tc.wantCalls {
				t.Fatalf("unexpected requests: %v", *calls)
			}
			if tc.wantCalls == 2 && (*calls)[1] != "PATCH /api/v2/system/certificate" {
				t.Fatalf("unexpected update request: %v", *calls)
			}
		})
	}
}

func TestSaveValidationErrorDoesNotSwitchWebGUI(t *testing.T) {
	srv, calls, _ := fake(t, "", true)
	d, err := New(Config{BaseURL: srv.URL, APIKey: "key", WebGUI: true, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	err = d.Install(context.Background(), certificate)
	if err == nil || !strings.Contains(err.Error(), "save certificate") ||
		!strings.HasSuffix(err.Error(), "HTTP 400") {
		t.Fatalf("pfSense validation error = %v", err)
	}
	if len(*calls) != 2 || (*calls)[1] != "POST /api/v2/system/certificate" {
		t.Fatalf("failed save must not select a WebGUI certificate: %v", *calls)
	}
}

func TestConfigFromEnvWebGUIByDefault(t *testing.T) {
	t.Setenv("CERTPUSH_PFSENSE_URL", "https://fw01.example.com")
	t.Setenv("CERTPUSH_PFSENSE_API_KEY", "key")
	t.Setenv("CERTPUSH_PFSENSE_WEBGUI", "")
	c, err := ConfigFromEnv()
	if err != nil || !c.WebGUI {
		t.Fatalf("%+v %v", c, err)
	}
}

// Whatever the firewall answers, its own text stays out of the error: it
// could repeat the key it was sent.
func TestErrorsHoldNoAnswerText(t *testing.T) {
	const text = "fake-private-text"
	paths := []string{"/api/v2/system/certificates", "/api/v2/system/certificate", "/api/v2/system/webgui/settings"}
	for i, failing := range paths {
		for name, c := range map[string]struct {
			code       int
			body, want string
		}{
			"JSON":              {422, `{"response_id":"FAKE_PRIVATE_TEXT","message":"` + text + `","data":{"prv":"` + text + `"}}`, "HTTP 422"},
			"text as its ID":    {400, `{"response_id":"` + text + `"}`, "HTTP 400"},
			"not JSON":          {500, "<p>" + text + "</p>", "HTTP 500"},
			"success, not JSON": {200, text, "unexpected answer"},
		} {
			if c.code == 200 && failing == paths[2] {
				continue // the answer to this one isn't read
			}
			t.Run(failing+" "+name, func(t *testing.T) {
				srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == failing {
						w.WriteHeader(c.code)
						_, _ = w.Write([]byte(c.body))
						return
					}
					if r.URL.Path == paths[0] {
						_, _ = w.Write([]byte(`{"data":[]}`))
						return
					}
					if i == 2 && r.URL.Path == paths[1] {
						_, _ = w.Write([]byte(`{"data":{"id":1,"refid":"bbb"}}`))
						return
					}
					t.Errorf("went on to %s", r.URL.Path)
				}))
				defer srv.Close()
				d, err := New(Config{BaseURL: srv.URL, APIKey: "key", WebGUI: true, HTTPClient: srv.Client()})
				if err != nil {
					t.Fatal(err)
				}
				d.settle = 50 * time.Millisecond
				err = d.Install(context.Background(), certificate)
				want := c.want
				if c.code == 200 && failing == paths[1] {
					// A malformed save acknowledgment is unconfirmed, not a refusal.
					want = "save certificate was not confirmed"
				}
				if err == nil || !strings.Contains(err.Error(), want) || regexp.MustCompile("(?i)private.text").MatchString(err.Error()) {
					t.Fatalf("got %v", err)
				}
			})
		}
	}
}
