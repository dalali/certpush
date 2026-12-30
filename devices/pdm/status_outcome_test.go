package pdm

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/testcert"
)

func TestInstallHTTPStatusOutcome(t *testing.T) {
	leaf, key := testcert.SelfSigned("pdm.example.test")
	cert := certpush.Certificate{CertPEM: leaf, KeyPEM: key}
	var redirected atomic.Int32
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirected.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer target.Close()
	const reply = "synthetic private reply"
	for _, tc := range []struct {
		status  int
		unknown bool
	}{
		{http.StatusCreated, true},
		{http.StatusNoContent, true},
		{http.StatusFound, false},
		{http.StatusTemporaryRedirect, false},
		{http.StatusPermanentRedirect, false},
		{http.StatusBadRequest, false},
		{http.StatusUnauthorized, false},
		{http.StatusForbidden, false},
		{http.StatusConflict, false},
		{http.StatusInternalServerError, true},
		{http.StatusNotImplemented, true},
		{http.StatusBadGateway, true},
		{http.StatusServiceUnavailable, true},
		{http.StatusGatewayTimeout, true},
		{599, true},
	} {
		t.Run(fmt.Sprint(tc.status), func(t *testing.T) {
			var targetCalls atomic.Int32
			d, _ := setup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				targetCalls.Add(1)
				if r.Method != http.MethodPost || r.URL.Path != uploadPath {
					t.Error("unexpected request")
				}
				if _, err := io.Copy(io.Discard, r.Body); err != nil {
					t.Error("upload body was not received")
				}
				w.Header().Set("Location", target.URL)
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(reply + fixtureSecret + string(key)))
			}))
			err := d.Install(t.Context(), cert)
			if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) != tc.unknown {
				t.Fatal("incorrect upload outcome classification")
			}
			var status *httpx.StatusError
			if !errors.As(err, &status) || status.Code != tc.status || status.Body != "" {
				t.Fatal("HTTP status was not preserved without the response body")
			}
			if !strings.Contains(err.Error(), fmt.Sprintf("HTTP %d", tc.status)) ||
				!strings.Contains(err.Error(), "verify which certificate is served before retrying") ||
				strings.Contains(err.Error(), reply) || strings.Contains(err.Error(), fixtureSecret) ||
				strings.Contains(err.Error(), "PRIVATE KEY") {
				t.Fatal("incorrect or non-private upload error")
			}
			if targetCalls.Load() != 1 || redirected.Load() != 0 {
				t.Fatal("upload replayed or redirect followed")
			}
		})
	}
}
