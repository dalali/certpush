package eaton

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

// The fixture uses the documented token and webserver certificate operations:
// https://documenter.getpostman.com/view/7058770/2sAYBSjt7J.
func TestSessionLogoutHasIndependentDeadline(t *testing.T) {
	leaf, _ := testcert.SelfSigned("ups.example.test")
	csr := mustCSR(t)
	const bearer = "fixture-session-token"
	const login, discover, logout = "POST " + tokenPath, "GET " + webserverPath, "DELETE " + tokenPath
	for _, operation := range []struct {
		name string
		step string
	}{
		{"generate CSR", "POST " + csrGeneratePath},
		{"import certificate", "POST " + importPath},
	} {
		for _, canceled := range []bool{false, true} {
			name := operation.name + "/success"
			if canceled {
				name = operation.name + "/canceled"
			}
			t.Run(name, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var calls []string
				var cleanup context.Context
				reply := func(body string) *http.Response {
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}
				}
				client := &http.Client{Transport: importBoundaryTransport(func(r *http.Request) (*http.Response, error) {
					if r.Body != nil {
						defer r.Body.Close()
					}
					step := r.Method + " " + r.URL.Path
					calls = append(calls, step)
					if step != login && r.Header.Get("Authorization") != "Bearer "+bearer {
						t.Error("operation did not reuse its established fixture session")
					}
					switch step {
					case login:
						return reply(`{"access_token":"` + bearer + `"}`), nil
					case discover:
						return reply("{}"), nil
					case operation.step:
						if canceled {
							cancel()
							return nil, r.Context().Err()
						}
						if operation.step == "POST "+csrGeneratePath {
							return reply(string(csr)), nil
						}
						return reply("{}"), nil
					case logout:
						cleanup = r.Context()
						deadline, ok := cleanup.Deadline()
						if left := time.Until(deadline); !ok || left <= 0 || left > 5*time.Second || cleanup.Err() != nil {
							t.Error("logout did not receive its own live bounded context")
						}
						return nil, context.DeadlineExceeded
					default:
						return nil, errors.New("unexpected fixture request")
					}
				})}
				d, err := New(Config{BaseURL: "https://ups.example.test", Username: "fixture-user", Password: "fixture-password", HTTPClient: client})
				if err != nil {
					t.Fatal(err)
				}
				var got []byte
				if operation.step == "POST "+csrGeneratePath {
					got, err = d.GenerateCSR(ctx, certpush.CSRRequest{})
				} else {
					err = d.ImportSigned(ctx, certpush.Certificate{CertPEM: leaf})
				}
				if canceled {
					if !errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || len(got) != 0 {
						t.Fatal("logout replaced the original cancellation result")
					}
				} else if err != nil || (operation.step == "POST "+csrGeneratePath && !bytes.Equal(got, csr)) {
					t.Fatal("logout replaced a successful operation result")
				}
				if !slices.Equal(calls, []string{login, discover, operation.step, logout}) {
					t.Fatal("unexpected fixture operation sequence")
				}
				if cleanup == nil || !errors.Is(cleanup.Err(), context.Canceled) {
					t.Fatal("logout context was not released after the cleanup attempt")
				}
			})
		}
	}
}
