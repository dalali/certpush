package datapower

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devtest"
	"github.com/dalali/certpush/internal/fakedev"
)

type outcomeTransport func(*http.Request) (*http.Response, error)

func (f outcomeTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestDataPowerMutationReceiptOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name, body       string
		status           int
		unknown, success bool
	}{
		{"complete receipt", `{"file":"fixture"}`, 200, false, true},
		{"created", `{"file":"fixture"}`, 201, false, true},
		{"generic stage rejection", "fixture-private", 400, true, false},
		{"redirected stage", "", 307, true, false},
		{"intermediary timeout", "", 408, true, false},
		{"intermediary throttle", "", 429, true, false},
		{"permission error during stage", "", 403, true, false},
		{"invalid UTF8", "{\"file\":\"" + string([]byte{0xff}) + "\"}", 200, true, false},
		{"server failure", "fixture-private", 502, true, false},
		{"unexpected success", "", 204, true, false},
		{"malformed receipt", `{"file":`, 200, true, false},
		{"duplicate property", `{"Idcred":"old","Idcred":"new"}`, 200, true, false},
		{"duplicate nested reference", `{"Idcred":{"value":"old","Value":"new"}}`, 200, true, false},
		{"contradictory error", `{"file":"fixture","Error":"fixture-private"}`, 200, true, false},
		{"trailing object", `{}{}`, 200, true, false},
		{"oversized", `{}` + strings.Repeat(" ", 4<<20), 200, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			d := &Device{origin: "https://fixture.example.test", cfg: Config{Username: "fixture", Password: "fixture-private"}, client: &http.Client{Transport: outcomeTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.Body != nil {
					defer r.Body.Close()
				}
				if r.GetBody != nil {
					t.Error("mutation replay possible")
				}
				return &http.Response{StatusCode: tc.status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})}}
			_, err := d.call(t.Context(), http.MethodPost, filePath, "stage fixture file", payload{"file": "fixture"})
			if calls != 1 || (err == nil) != tc.success || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown || err != nil && strings.Contains(err.Error(), "fixture-private") {
				t.Fatalf("unexpected disposition %v after %d requests", err, calls)
			}
		})
	}
}

func TestDataPowerPreDispatchAndTransportCause(t *testing.T) {
	for _, pre := range []bool{true, false} {
		ctx, cancel := context.WithCancel(t.Context())
		calls := 0
		cause := errors.New("fixture-private-detail")
		d := &Device{origin: "https://fixture.example.test", client: &http.Client{Transport: outcomeTransport(func(r *http.Request) (*http.Response, error) {
			calls++
			if r.Body != nil {
				defer r.Body.Close()
			}
			return nil, cause
		})}}
		if pre {
			cancel()
		}
		_, err := d.call(ctx, http.MethodPut, configBase+"fixture", "switch fixture", payload{"fixture": "x"})
		cancel()
		if pre {
			if calls != 0 || !errors.Is(err, context.Canceled) || errors.Is(err, certpush.ErrOutcomeUnknown) {
				t.Fatalf("pre-dispatch %v after %d calls", err, calls)
			}
		} else if calls != 1 || errors.Is(err, cause) || !errors.Is(err, certpush.ErrOutcomeUnknown) || strings.Contains(err.Error(), cause.Error()) {
			t.Fatalf("transport %v after %d calls", err, calls)
		}
	}
}

func TestDataPowerUnconfirmedStageRetainsDependencies(t *testing.T) {
	for _, fault := range []string{"file-lost", "object-lost", "commit-cut"} {
		t.Run(fault, func(t *testing.T) {
			var log strings.Builder
			e := devtest.Start(t, "datapower", fakedev.Options{Log: &log, Faults: []string{fault}})
			err := devtest.Install(fromEnv(t), devtest.Issue(true))
			e.Close()
			if !errors.Is(err, certpush.ErrOutcomeUnknown) {
				t.Fatalf("unconfirmed mutation not preserved: %v", err)
			}
			if strings.Contains(log.String(), "DELETE ") || strings.Contains(log.String(), "SaveConfig") {
				t.Fatal("unconfirmed mutation attempted deletion or persistence")
			}
		})
	}
}

func TestDataPowerPreActivationConflictRetainsDependencies(t *testing.T) {
	for _, mode := range []string{"already staged", "unreadable"} {
		t.Run(mode, func(t *testing.T) {
			var log strings.Builder
			e := devtest.Start(t, "datapower", fakedev.Options{Log: &log})
			d := fromEnv(t).(*Device)
			base := d.client.Transport
			prop := configBase + "SSLServerProfile/" + d.cfg.Profile + "/Idcred"
			gets := 0
			alias := ""
			d.client.Transport = outcomeTransport(func(r *http.Request) (*http.Response, error) {
				if r.Method == http.MethodPost && r.URL.Path == configBase+"CryptoIdentCred" {
					body, err := io.ReadAll(r.Body)
					if err != nil {
						return nil, err
					}
					r.Body.Close()
					r.Body = io.NopCloser(bytes.NewReader(body))
					var x map[string]json.RawMessage
					if json.Unmarshal(body, &x) == nil {
						alias = text(component(x["CryptoIdentCred"])["name"])
					}
				}
				if r.Method == http.MethodGet && r.URL.Path == prop {
					gets++
					if gets == 2 {
						if mode == "unreadable" {
							return nil, io.ErrUnexpectedEOF
						}
						return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{"Idcred":{"value":"` + alias + `"}}`))}, nil
					}
				}
				return base.RoundTrip(r)
			})
			err := devtest.Install(d, devtest.Issue(true))
			e.Close()
			if !errors.Is(err, certpush.ErrOutcomeUnknown) || alias == "" || gets != 2 {
				t.Fatalf("wrong preactivation outcome: %v, reads %d", err, gets)
			}
			if strings.Contains(log.String(), "DELETE ") || strings.Contains(log.String(), "PUT ") || strings.Contains(log.String(), "SaveConfig") {
				t.Fatal("conflicted preactivation attempted mutation")
			}
		})
	}
}
func TestDataPowerPostVerifyConflictStopsSave(t *testing.T) {
	var log strings.Builder
	e := devtest.Start(t, "datapower", fakedev.Options{Log: &log})
	d := fromEnv(t).(*Device)
	d.verify = func(ctx context.Context, _, _ string, _ []byte) error {
		_, err := d.call(ctx, http.MethodPut, configBase+"SSLServerProfile/"+d.cfg.Profile+"/Idcred", "synthetic concurrent change", payload{"Idcred": "somebody-elses"})
		return err
	}
	err := devtest.Install(d, devtest.Issue(true))
	e.Close()
	if !errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "before saving") {
		t.Fatalf("wrong post-verification outcome: %v", err)
	}
	if strings.Contains(log.String(), "DELETE ") || strings.Contains(log.String(), "SaveConfig") {
		t.Fatal("conflict attempted persistence or cleanup")
	}
}
