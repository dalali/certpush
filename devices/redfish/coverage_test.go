package redfish

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

func coverageDevice(t *testing.T, handler http.Handler, cfg Config) *Device {
	t.Helper()
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)
	cfg.BaseURL, cfg.Username, cfg.Password, cfg.HTTPClient = srv.URL, "root", "secret", srv.Client()
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// This synthetic collection follows the Redfish Certificate data model:
// https://redfish.dmtf.org/schemas/v1/DSP0268_2025.2.pdf
func TestRedfishStopsWhenCollectionIsEmptyOrCancelled(t *testing.T) {
	const collection = "/redfish/v1/Managers/1/NetworkProtocol/HTTPS/Certificates"
	for _, interrupted := range []bool{false, true} {
		name := "empty collection"
		if interrupted {
			name = "cancelled discovery"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var reads atomic.Int32
			d := coverageDevice(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != collection {
					t.Error("discovery failure reached a certificate write or reset")
					w.WriteHeader(http.StatusNotFound)
					return
				}
				reads.Add(1)
				if interrupted {
					cancel()
					<-r.Context().Done()
					return
				}
				_ = json.NewEncoder(w).Encode(map[string][]any{"Members": {}})
			}), Config{CertCollection: collection, Reset: "always"})
			leaf, _ := testcert.SelfSigned("bmc.example.test")
			err := d.ImportSigned(ctx, certpush.Certificate{CertPEM: leaf})
			if interrupted {
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("expected cancelled discovery, got %v", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), "nothing to replace") {
				t.Fatalf("expected an empty-collection error, got %v", err)
			}
			if reads.Load() != 1 {
				t.Fatal("expected exactly one discovery request")
			}
		})
	}
}

// ReplaceCertificate and Manager.Reset are separate actions in the Redfish
// model. The fixture distinguishes a rejected write from a failed reset
// after an accepted certificate, without replaying any appliance output.
// https://redfish.dmtf.org/schemas/v1/DSP0268_2025.2.pdf
func TestRedfishReplacementAndResetFailuresRemainDistinct(t *testing.T) {
	leaf, chain, _ := testcert.Issued(false, "bmc.example.test")
	pair := certpush.Certificate{CertPEM: leaf, ChainPEM: chain}
	for _, tc := range []struct {
		name        string
		rejectWrite bool
	}{
		{"chain and fallback rejected", true},
		{"certificate accepted but reset refused", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var writes, resets atomic.Int32
			fallback := (&fakeBMC{}).handler(t)
			d := coverageDevice(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost && r.URL.Path == replaceTarget {
					n := writes.Add(1)
					var body struct {
						Cert string `json:"CertificateString"`
					}
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						t.Error("invalid fixture certificate payload")
					}
					want := pair.FullChain()
					if n == 2 && tc.rejectWrite {
						want = leaf
					}
					if body.Cert != string(want) {
						t.Error("unexpected certificate material on the replacement attempt")
					}
					if tc.rejectWrite {
						w.WriteHeader(http.StatusBadRequest)
						if n == 1 {
							_, _ = w.Write(syntheticFormatRefusal(body.Cert))
						}
					} else {
						w.WriteHeader(http.StatusNoContent)
					}
					return
				}
				if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/Actions/Manager.Reset") {
					resets.Add(1)
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				fallback.ServeHTTP(w, r)
			}), Config{Reset: "always"})
			err := d.ImportSigned(t.Context(), pair)
			if tc.rejectWrite {
				if !isStatus(err, http.StatusBadRequest) || writes.Load() != 2 || resets.Load() != 0 {
					t.Fatal("expected the bounded leaf fallback, no reset, and an HTTP rejection")
				}
			} else if !isStatus(err, http.StatusServiceUnavailable) ||
				!strings.Contains(err.Error(), "certificate installed, but the BMC reset failed") ||
				writes.Load() != 1 || resets.Load() != 1 {
				t.Fatal("expected to distinguish the accepted replacement from its refused reset")
			}
		})
	}
}

// Some Redfish implementations omit the HTTPS certificate collection. Follow
// the Manager resource links from the standard model, but use synthetic
// responses to exercise cases where discovery has nowhere safe to write.
// https://redfish.dmtf.org/schemas/v1/DSP0268_2025.2.pdf
func TestRedfishMissingCertificateDiscoveryStopsBeforeMutation(t *testing.T) {
	const managers = "/redfish/v1/Managers"
	const manager = managers + "/fixture"
	const protocol = manager + "/NetworkProtocol"
	for _, tc := range []struct {
		name, want string
		responses  map[string]string
	}{
		{"no managers", "no managers found", map[string]string{managers: `{"Members":[]}`}},
		{"no protocol link", "no NetworkProtocol", map[string]string{managers: `{"Members":[{"@odata.id":"` + manager + `"}]}`, manager: `{}`}},
		{"no HTTPS collection", "no HTTPS.Certificates", map[string]string{
			managers: `{"Members":[{"@odata.id":"` + manager + `"}]}`, manager: `{"NetworkProtocol":{"@odata.id":"` + protocol + `"}}`, protocol: `{"HTTPS":{}}`,
		}},
		{"invalid discovery reply", "decode response", map[string]string{managers: `[`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reads atomic.Int32
			d := coverageDevice(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, ok := tc.responses[r.URL.Path]
				if r.Method != http.MethodGet || !ok {
					t.Error("unexpected request after certificate discovery failed")
					w.WriteHeader(http.StatusNotFound)
					return
				}
				reads.Add(1)
				_, _ = w.Write([]byte(body))
			}), Config{Reset: "always"})
			leaf, _ := testcert.SelfSigned("bmc.example.test")
			err := d.ImportSigned(t.Context(), certpush.Certificate{CertPEM: leaf})
			if err == nil || !strings.Contains(err.Error(), tc.want) || reads.Load() != int32(len(tc.responses)) {
				t.Fatalf("expected the missing-discovery error %q without a write", tc.want)
			}
		})
	}
}
