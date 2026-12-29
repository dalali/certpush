package fritzbox

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
)

type importTestTransport func(*http.Request) (*http.Response, error)

func (f importTestTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func importTestReply(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}
}

// The fake models the documented login exchange with a synthetic session.
// https://fritz.com/fileadmin/user_upload/Global/Service/Schnittstellen/AVM%20Technical%20Note%20-%20Session%20ID_englisch.pdf#page=1
func TestAuthenticatedUploadStopsWithoutReplay(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode string
		want string
	}{
		{"cancel while sending", "cancel", "fritzbox: import"},
		{"rejected upload preserves status", "refuse", "HTTP 403"},
		{"lost response leaves the import unconfirmed", "disconnect", "fritzbox: import was not confirmed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const sid = "c047d3b8f6009abe"
			const fixtureBody = "fixture response must not escape"
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var operations []string
			client := &http.Client{Transport: importTestTransport(func(r *http.Request) (*http.Response, error) {
				if r.Body != nil {
					defer r.Body.Close()
				}
				switch {
				case r.URL.Path == "/login_sid.lua" && r.Method == http.MethodGet:
					operations = append(operations, "challenge")
					return importTestReply(http.StatusOK, "<SessionInfo><Challenge>2$7$6A17$5$31AB</Challenge></SessionInfo>"), nil
				case r.URL.Path == "/login_sid.lua" && r.Method == http.MethodPost:
					if err := r.ParseForm(); err != nil {
						t.Fatal(err)
					}
					if r.PostForm.Get("logout") == "1" {
						operations = append(operations, "logout")
						if r.PostForm.Get("sid") != sid || r.Context().Err() != nil {
							t.Error("logout did not use the session with an uncanceled context")
						}
						deadline, ok := r.Context().Deadline()
						remaining := time.Until(deadline)
						if !ok || remaining <= 0 || remaining > 5*time.Second {
							t.Fatal("logout does not have an independent finite deadline")
						}
						if tc.mode == "cancel" {
							// The supplied client has no Timeout. A cleanup failure must
							// not replace or obscure the canceled upload result.
							return nil, context.DeadlineExceeded
						}
					} else {
						operations = append(operations, "login")
						if r.PostForm.Get("response") == "" {
							t.Error("login did not respond to the challenge")
						}
					}
					return importTestReply(http.StatusOK, "<SessionInfo><SID>"+sid+"</SID></SessionInfo>"), nil
				case r.URL.Path == "/cgi-bin/firmwarecfg" && r.Method == http.MethodPost:
					operations = append(operations, "upload")
					if err := r.ParseMultipartForm(1 << 20); err != nil {
						t.Fatal(err)
					}
					defer r.MultipartForm.RemoveAll()
					if r.PostFormValue("sid") != sid || len(r.MultipartForm.File["BoxCertImportFile"]) != 1 {
						t.Error("upload did not use the issued session and exactly one bundle")
					}
					switch tc.mode {
					case "cancel":
						cancel()
						return nil, r.Context().Err()
					case "disconnect":
						return nil, io.ErrUnexpectedEOF
					default:
						return importTestReply(http.StatusForbidden, fixtureBody), nil
					}
				default:
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
					return importTestReply(http.StatusNotFound, ""), nil
				}
			})}
			d, err := New(Config{BaseURL: "https://box.example.test", Password: "fixture-password", HTTPClient: client})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(ctx, rsaCert())
			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), fixtureBody) {
				t.Fatalf("expected safe diagnostic containing %q", tc.want)
			}
			if errors.Is(err, certpush.ErrOutcomeUnknown) != (tc.mode != "refuse") {
				t.Fatal("wrong classification for import reply")
			}
			if tc.mode == "cancel" && !errors.Is(err, context.Canceled) {
				t.Error("upload did not preserve context cancellation")
			}
			if !slices.Equal(operations, []string{"challenge", "login", "upload", "logout"}) {
				t.Fatalf("operations = %v", operations)
			}
		})
	}
}

func TestBadKeyStopsBeforeAnyRequest(t *testing.T) {
	der, err := x509.MarshalPKCS8PrivateKey(ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		key  []byte
		want string
	}{
		{"absent", nil, "a private key is required"},
		{"malformed", []byte("fixture is not a PEM block"), "not PEM"},
		{"pkcs8 ed25519", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), "RSA keys only"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			count := 0
			client := &http.Client{Transport: importTestTransport(func(*http.Request) (*http.Response, error) {
				count++
				return importTestReply(http.StatusForbidden, ""), nil
			})}
			d, err := New(Config{BaseURL: "https://box.example.test", Password: "fixture-password", HTTPClient: client})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(t.Context(), certpush.Certificate{KeyPEM: tc.key})
			if err == nil || !strings.Contains(err.Error(), tc.want) || count != 0 {
				t.Errorf("expected a local %q error without a device request, got %v with %d requests", tc.want, err, count)
			}
		})
	}
}
