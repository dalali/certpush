package oneview

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/httpx"
)

func TestMutationOutcomeWithoutReceipt(t *testing.T) {
	csr, crt := csrAndCert(t, true)
	req := certpush.CSRRequest{CommonName: "site.example.test", AlternativeNames: []string{"127.0.0.1"}}
	for _, method := range []string{http.MethodPost, http.MethodPut} {
		for _, tc := range []struct {
			name    string
			status  int
			unknown bool
		}{
			{"drop", 0, true},
			{"server error", 500, true},
			{"gateway", 503, true},
			{"unexpected success", 201, true},
			{"redirect", 307, true},
			{"request timeout", 408, true},
			{"throttled", 429, true},
			{"refusal", 400, false},
			{"forbidden", 403, false},
		} {
			t.Run(method+"/"+tc.name, func(t *testing.T) {
				var writes, logouts atomic.Int32
				d := serverDevice(t, fixture(t, func(w http.ResponseWriter, r *http.Request) {
					path := csrPath
					if method == http.MethodPut {
						path = httpsCert
					}
					if r.Method != method || r.URL.Path != path {
						t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
						w.WriteHeader(400)
						return
					}
					writes.Add(1)
					if tc.status == 0 {
						// Consume the mutation, then drop its reply.
						_, _ = io.Copy(io.Discard, r.Body)
						conn, _, err := w.(http.Hijacker).Hijack()
						if err != nil {
							t.Error(err)
							return
						}
						_ = conn.Close()
						return
					}
					if tc.status == 307 {
						w.Header().Set("Location", path)
					}
					w.WriteHeader(tc.status)
					_, _ = io.WriteString(w, secret+" "+token+" "+csr)
				}, &logouts))
				var err error
				if method == http.MethodPost {
					_, err = d.GenerateCSR(t.Context(), req)
				} else {
					err = d.ImportSigned(t.Context(), certpush.Certificate{CertPEM: crt})
				}
				if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown ||
					strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), token) || writes.Load() != 1 || logouts.Load() != 1 {
					t.Fatalf("wrong mutation result, writes=%d logouts=%d err=%v", writes.Load(), logouts.Load(), err)
				}
				if tc.status != 0 {
					var status *httpx.StatusError
					if !errors.As(err, &status) || status.Code != tc.status {
						t.Fatalf("lost typed status: %v", err)
					}
				}
				if tc.unknown || method == http.MethodPost {
					if err := d.ImportSigned(t.Context(), certpush.Certificate{CertPEM: crt}); err == nil || writes.Load() != 1 || logouts.Load() != 1 {
						t.Fatalf("ambiguous or invalid CSR allowed another import: %v", err)
					}
				}
			})
		}
	}
}

func TestMutationCancelBeforeDispatch(t *testing.T) {
	_, crt := csrAndCert(t, true)
	var requests atomic.Int32
	d := serverDevice(t, func(w http.ResponseWriter, r *http.Request) { requests.Add(1); w.WriteHeader(500) })
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := d.GenerateCSR(ctx, certpush.CSRRequest{CommonName: "site.example.test", AlternativeNames: []string{"127.0.0.1"}})
	if !errors.Is(err, context.Canceled) || errors.Is(err, certpush.ErrOutcomeUnknown) {
		t.Fatalf("invalid pre-dispatch CSR result: %v", err)
	}
	err = d.ImportSigned(ctx, certpush.Certificate{CertPEM: crt})
	if !errors.Is(err, context.Canceled) || errors.Is(err, certpush.ErrOutcomeUnknown) || requests.Load() != 0 {
		t.Fatalf("invalid pre-dispatch import result: %v", err)
	}
}

func TestMalformedMutationReceipts(t *testing.T) {
	csr, crt := csrAndCert(t, true)
	quoted, _ := json.Marshal(csr)
	for _, mode := range []string{"duplicate CSR", "leading CSR junk", "wrong CSR identity", "duplicate task URI", "duplicate task state", "null task", "trailing task", "duplicate session"} {
		t.Run(mode, func(t *testing.T) {
			var csrs, puts, polls, logouts atomic.Int32
			d := serverDevice(t, func(w http.ResponseWriter, r *http.Request) {
				if mode == "duplicate session" && r.URL.Path == login && r.Method == http.MethodPost {
					_, _ = fmt.Fprintf(w, `{"sessionID":"wrong","SESSIONid":%q}`, token)
					return
				}
				fixture(t, func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case csrPath:
						csrs.Add(1)
						switch mode {
						case "duplicate CSR":
							_, _ = fmt.Fprintf(w, `{"base64Data":"wrong","BASE64data":%s}`, quoted)
						case "leading CSR junk":
							_ = json.NewEncoder(w).Encode(pemData{"junk\n" + csr})
						case "wrong CSR identity":
							key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
							if e != nil {
								t.Error(e)
								return
							}
							der, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "site.example.test"}, DNSNames: []string{"*.example.test"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}, key)
							if e != nil {
								t.Error(e)
								return
							}
							_ = json.NewEncoder(w).Encode(pemData{string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))})
						default:
							t.Error("unexpected CSR")
						}
					case httpsCert:
						puts.Add(1)
						w.WriteHeader(202)
						switch mode {
						case "duplicate task URI":
							_, _ = fmt.Fprintf(w, `{"uri":"/rest/tasks/wrong","URI":%q}`, taskPath)
						case "null task":
							_, _ = io.WriteString(w, "null")
						case "trailing task":
							_, _ = fmt.Fprintf(w, `{"uri":%q}{}`, taskPath)
						default:
							_ = json.NewEncoder(w).Encode(task{URI: taskPath, State: "Running"})
						}
					case taskPath:
						polls.Add(1)
						_, _ = fmt.Fprintf(w, `{"uri":%q,"taskState":"Error","TASKstate":"Completed"}`, taskPath)
					default:
						t.Error("unexpected path")
					}
				}, &logouts)(w, r)
			})
			var err error
			if strings.Contains(mode, "CSR") || mode == "duplicate session" {
				_, err = d.GenerateCSR(t.Context(), certpush.CSRRequest{CommonName: "site.example.test", AlternativeNames: []string{"127.0.0.1"}})
			} else {
				err = d.ImportSigned(t.Context(), certpush.Certificate{CertPEM: crt})
			}
			if mode == "duplicate session" {
				if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) || csrs.Load() != 0 || puts.Load() != 0 || logouts.Load() != 0 {
					t.Fatalf("ambiguous login permitted a mutation: %v", err)
				}
				return
			}
			if !errors.Is(err, certpush.ErrOutcomeUnknown) || logouts.Load() != 1 {
				t.Fatalf("malformed receipt treated as success: %v", err)
			}
			if strings.Contains(mode, "CSR") {
				if csrs.Load() != 1 || puts.Load() != 0 {
					t.Fatal("incorrect CSR writes")
				}
			} else if puts.Load() != 1 || (mode == "duplicate task state" && polls.Load() != 1) || (mode != "duplicate task state" && polls.Load() != 0) {
				t.Fatal("incorrect task writes/polls")
			}
			if err := d.ImportSigned(t.Context(), certpush.Certificate{CertPEM: crt}); err == nil || logouts.Load() != 1 {
				t.Fatalf("invalid receipt allowed follow-up import: %v", err)
			}
		})
	}
}

func TestMutationCanceledAfterDispatchWithoutTrace(t *testing.T) {
	_, crt := csrAndCert(t, true)
	for _, method := range []string{http.MethodPost, http.MethodPut} {
		t.Run(method, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			d, e := New(Config{BaseURL: "https://127.0.0.1", Username: "fixture-user", Password: secret})
			if e != nil {
				t.Fatal(e)
			}
			var mutations, logouts int
			d.client.Transport = logoutTransport(func(r *http.Request) (*http.Response, error) {
				if r.Body != nil {
					defer r.Body.Close()
				}
				switch r.URL.Path {
				case login:
					if r.Method == http.MethodPost {
						return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"sessionID":"` + token + `"}`))}, nil
					}
					logouts++
					if r.Context().Err() != nil {
						t.Error("logout was canceled")
					}
					return &http.Response{StatusCode: 204, Body: http.NoBody}, nil
				case csrPath, httpsCert:
					mutations++
					if r.GetBody != nil {
						t.Error("mutation body is replayable")
					}
					_, _ = io.Copy(io.Discard, r.Body)
					cancel()
					return nil, fmt.Errorf("fixture transport details %s: %w", secret, context.Canceled)
				default:
					t.Error("unexpected request")
					return nil, errors.New("unexpected request")
				}
			})
			if method == http.MethodPost {
				_, e = d.GenerateCSR(ctx, certpush.CSRRequest{CommonName: "site.example.test", AlternativeNames: []string{"127.0.0.1"}})
			} else {
				e = d.ImportSigned(ctx, certpush.Certificate{CertPEM: crt})
			}
			assertSafeOutcomeTree(t, e)
			if !errors.Is(e, certpush.ErrOutcomeUnknown) || !errors.Is(e, context.Canceled) || strings.Contains(e.Error(), secret) || mutations != 1 || logouts != 1 {
				t.Fatalf("post-dispatch outcome lost: %v", e)
			}
		})
	}
}

func TestInitialTaskReceiptDisposition(t *testing.T) {
	_, crt := csrAndCert(t, true)
	for _, tc := range []struct {
		state             string
		unknown, definite bool
	}{
		{"Error", false, true}, {"Cancelled", false, true}, {"Warning", true, false}, {"unexpected", true, false}, {"", false, false}, {"Completed", false, false},
	} {
		t.Run(tc.state, func(t *testing.T) {
			var puts, polls, logouts atomic.Int32
			d := serverDevice(t, fixture(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPut && r.URL.Path == httpsCert {
					puts.Add(1)
					w.WriteHeader(202)
					_ = json.NewEncoder(w).Encode(task{URI: taskPath, State: tc.state})
					return
				}
				if r.Method == http.MethodGet && r.URL.Path == taskPath {
					polls.Add(1)
					_ = json.NewEncoder(w).Encode(task{URI: taskPath, State: "Completed"})
					return
				}
				t.Error("unexpected request")
				w.WriteHeader(400)
			}, &logouts))
			err := d.ImportSigned(t.Context(), certpush.Certificate{CertPEM: crt})
			var terminal taskFailure
			if errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown || errors.As(err, &terminal) != tc.definite ||
				(err != nil) != (tc.unknown || tc.definite) || puts.Load() != 1 || logouts.Load() != 1 {
				t.Fatalf("unexpected initial task disposition: %v", err)
			}
			wantPolls := int32(1)
			if tc.unknown || tc.definite {
				wantPolls = 0
			}
			if polls.Load() != wantPolls {
				t.Fatalf("unexpected task poll count: %d", polls.Load())
			}
		})
	}
}

func TestContradictoryMutationRefusalReceipt(t *testing.T) {
	csr, crt := csrAndCert(t, true)
	for _, tc := range []struct {
		method string
		status int
		body   string
	}{
		{http.MethodPost, 403, fmt.Sprintf(`{"base64Data":%q}`, csr)},
		{http.MethodPost, 400, fmt.Sprintf(`{"base64Data":%q,"BASE64DATA":null}`, csr)},
		{http.MethodPut, 403, `{"uri":"/rest/tasks/test-id","taskState":"Completed"}`},
		{http.MethodPut, 307, `{"URI":"/rest/tasks/test-id","uri":null}`},
		{http.MethodPut, 400, `{"uri":"/rest/tasks/test-id","later":`},
	} {
		t.Run(fmt.Sprintf("%s/%d", tc.method, tc.status), func(t *testing.T) {
			var writes, logouts atomic.Int32
			d := serverDevice(t, fixture(t, func(w http.ResponseWriter, r *http.Request) {
				if tc.method != r.Method || (r.URL.Path != csrPath && r.URL.Path != httpsCert) {
					t.Error("unexpected mutation or poll")
					w.WriteHeader(404)
					return
				}
				writes.Add(1)
				if tc.status == 307 {
					w.Header().Set("Location", r.URL.Path)
				}
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}, &logouts))
			var err error
			if tc.method == http.MethodPost {
				_, err = d.GenerateCSR(t.Context(), certpush.CSRRequest{CommonName: "site.example.test", AlternativeNames: []string{"127.0.0.1"}})
			} else {
				err = d.ImportSigned(t.Context(), certpush.Certificate{CertPEM: crt})
			}
			var status *httpx.StatusError
			if !errors.Is(err, certpush.ErrOutcomeUnknown) || !errors.As(err, &status) || status.Code != tc.status || writes.Load() != 1 || logouts.Load() != 1 {
				t.Fatalf("contradictory receipt treated as refusal: %v", err)
			}
			if err = d.ImportSigned(t.Context(), certpush.Certificate{CertPEM: crt}); err == nil || writes.Load() != 1 || logouts.Load() != 1 {
				t.Fatalf("ambiguous mutation allowed upload: %v", err)
			}
		})
	}
}

func TestContradictoryErrorCodeAndCSRSubject(t *testing.T) {
	csr, crt := csrAndCert(t, true)
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	der, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "site.example.test", ExtraNames: []pkix.AttributeTypeAndValue{
			{Type: []int{2, 5, 4, 3}, Value: "wrong.example.test"}, {Type: []int{2, 5, 4, 3}, Value: "site.example.test"},
		}},
		DNSNames: []string{"site.example.test"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
	}, key)
	if e != nil {
		t.Fatal(e)
	}
	ambiguous := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	for _, mode := range []string{"CSR errorCode", "duplicate CN", "accepted errorCode", "completed errorCode", "completed then error"} {
		t.Run(mode, func(t *testing.T) {
			var csrs, puts, polls, logouts atomic.Int32
			d := serverDevice(t, fixture(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case csrPath:
					csrs.Add(1)
					if mode == "duplicate CN" {
						_ = json.NewEncoder(w).Encode(pemData{ambiguous})
						return
					}
					_ = json.NewEncoder(w).Encode(map[string]string{"base64Data": csr, "errorCode": "SYNTHETIC_FAILURE"})
				case httpsCert:
					puts.Add(1)
					w.WriteHeader(202)
					if mode == "accepted errorCode" {
						_ = json.NewEncoder(w).Encode(map[string]string{"uri": taskPath, "taskState": "Running", "ErrorCode": "SYNTHETIC_FAILURE"})
						return
					}
					state := "Running"
					if mode == "completed then error" {
						state = "Completed"
					}
					_ = json.NewEncoder(w).Encode(task{URI: taskPath, State: state})
				case taskPath:
					polls.Add(1)
					if mode == "completed then error" {
						_ = json.NewEncoder(w).Encode(task{URI: taskPath, State: "Error"})
						return
					}
					_ = json.NewEncoder(w).Encode(map[string]string{"uri": taskPath, "taskState": "Completed", "errorCode": "SYNTHETIC_FAILURE"})
				default:
					t.Error("unexpected path")
					w.WriteHeader(400)
				}
			}, &logouts))
			var err error
			if mode == "CSR errorCode" || mode == "duplicate CN" {
				_, err = d.GenerateCSR(t.Context(), certpush.CSRRequest{CommonName: "site.example.test", AlternativeNames: []string{"127.0.0.1"}})
			} else {
				err = d.ImportSigned(t.Context(), certpush.Certificate{CertPEM: crt})
			}
			if !errors.Is(err, certpush.ErrOutcomeUnknown) || strings.Contains(err.Error(), "SYNTHETIC_FAILURE") || logouts.Load() != 1 {
				t.Fatalf("contradictory response not unknown: %v", err)
			}
			if err = d.ImportSigned(t.Context(), certpush.Certificate{CertPEM: crt}); err == nil || logouts.Load() != 1 {
				t.Fatalf("uncertain response permitted retry: %v", err)
			}
		})
	}
}

func assertSafeOutcomeTree(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), token) || strings.Contains(err.Error(), "https://127.0.0.1") {
		t.Fatal("raw device/transport text retained in error tree")
	}
	switch x := err.(type) {
	case interface{ Unwrap() []error }:
		for _, e := range x.Unwrap() {
			assertSafeOutcomeTree(t, e)
		}
	case interface{ Unwrap() error }:
		assertSafeOutcomeTree(t, x.Unwrap())
	}
}

type privateReceiptError struct{}

func (privateReceiptError) Read([]byte) (int, error) {
	return 0, fmt.Errorf("fixture transport body %s: %w", secret, io.ErrUnexpectedEOF)
}
func (privateReceiptError) Close() error { return nil }

func TestUnreadableMutationReceiptKeepsSafeCause(t *testing.T) {
	_, crt := csrAndCert(t, true)
	for _, method := range []string{http.MethodPost, http.MethodPut} {
		for _, status := range []int{200, 202, 403} {
			if (status == 200 && method == http.MethodPut) || (status == 202 && method == http.MethodPost) {
				continue
			}
			t.Run(fmt.Sprintf("%s/%d", method, status), func(t *testing.T) {
				d, e := New(Config{BaseURL: "https://127.0.0.1", Username: "fixture-user", Password: secret})
				if e != nil {
					t.Fatal(e)
				}
				var writes, logouts int
				d.client.Transport = logoutTransport(func(r *http.Request) (*http.Response, error) {
					if r.Body != nil {
						defer r.Body.Close()
					}
					if r.URL.Path == login {
						if r.Method == http.MethodPost {
							return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"sessionID":"` + token + `"}`))}, nil
						}
						logouts++
						return &http.Response{StatusCode: 204, Body: http.NoBody}, nil
					}
					writes++
					return &http.Response{StatusCode: status, Body: privateReceiptError{}}, nil
				})
				if method == http.MethodPost {
					_, e = d.GenerateCSR(t.Context(), certpush.CSRRequest{CommonName: "site.example.test", AlternativeNames: []string{"127.0.0.1"}})
				} else {
					e = d.ImportSigned(t.Context(), certpush.Certificate{CertPEM: crt})
				}
				assertSafeOutcomeTree(t, e)
				if !errors.Is(e, certpush.ErrOutcomeUnknown) || !errors.Is(e, io.ErrUnexpectedEOF) || writes != 1 || logouts != 1 {
					t.Fatalf("unreadable receipt not safely unknown: %v", e)
				}
			})
		}
	}
}

func TestMalformedDeclaredJSONRefusalIsUnknown(t *testing.T) {
	_, crt := csrAndCert(t, true)
	for _, media := range []string{"application/json; charset=utf-8", "application/problem+json", "text/plain"} {
		for _, body := range []string{"not JSON", "", "  \n"} {
			t.Run(media+"/"+fmt.Sprint(len(body)), func(t *testing.T) {
				var writes, logouts atomic.Int32
				d := serverDevice(t, fixture(t, func(w http.ResponseWriter, r *http.Request) {
					writes.Add(1)
					w.Header().Set("Content-Type", media)
					w.WriteHeader(403)
					_, _ = io.WriteString(w, body)
				}, &logouts))
				err := d.ImportSigned(t.Context(), certpush.Certificate{CertPEM: crt})
				unknown := media != "text/plain"
				if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) != unknown || writes.Load() != 1 || logouts.Load() != 1 {
					t.Fatalf("incorrect declared receipt classification: %v", err)
				}
				if unknown {
					if err = d.ImportSigned(t.Context(), certpush.Certificate{CertPEM: crt}); err == nil || writes.Load() != 1 || logouts.Load() != 1 {
						t.Fatal("malformed refusal allowed upload")
					}
				}
			})
		}
	}
}
