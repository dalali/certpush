package legoflow

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/go-acme/lego/v4/certcrypto"
)

// fakeAccountCA is the part of an ACME server that newClient talks to: the
// directory, nonces and newAccount. lookup is the problem type answered to
// a lookup (onlyReturnExisting); empty means the account exists.
type fakeAccountCA struct {
	lookup     string
	lookupCode int

	mu        sync.Mutex
	lookups   int
	registers int
}

func (f *fakeAccountCA) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/dir", func(w http.ResponseWriter, r *http.Request) {
		base := "https://" + r.Host
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"newNonce":%q,"newAccount":%q,"newOrder":%q,"revokeCert":%q,"keyChange":%q}`,
			base+"/nonce", base+"/account", base+"/order", base+"/revoke", base+"/key-change")
	})
	mux.HandleFunc("/nonce", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "fake-nonce")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/account", func(w http.ResponseWriter, r *http.Request) {
		base := "https://" + r.Host
		w.Header().Set("Replay-Nonce", "fake-nonce")
		var jws struct {
			Payload string `json:"payload"`
		}
		if err := json.NewDecoder(r.Body).Decode(&jws); err != nil {
			http.Error(w, "fake: bad JWS", http.StatusBadRequest)
			return
		}
		raw, err := base64.RawURLEncoding.DecodeString(jws.Payload)
		if err != nil {
			http.Error(w, "fake: bad payload", http.StatusBadRequest)
			return
		}
		var req struct {
			OnlyReturnExisting bool `json:"onlyReturnExisting"`
		}
		_ = json.Unmarshal(raw, &req)
		f.mu.Lock()
		defer f.mu.Unlock()
		if req.OnlyReturnExisting {
			f.lookups++
			if f.lookup != "" {
				w.Header().Set("Content-Type", "application/problem+json")
				w.WriteHeader(f.lookupCode)
				fmt.Fprintf(w, `{"type":"urn:ietf:params:acme:error:%s","detail":"fake: lookup answer","status":%d}`, f.lookup, f.lookupCode)
				return
			}
			w.Header().Set("Location", base+"/account/1")
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"status":"valid"}`)
			return
		}
		f.registers++
		w.Header().Set("Location", base+"/account/1")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		fmt.Fprint(w, `{"status":"valid"}`)
	})
	return mux
}

// newClient registers a new ACME account only when the CA says there is no
// account for the key; any other answer to the lookup stops the run, so a
// passing network error or rate limit can't make a second account.
func TestNewClientRegistersOnlyWhenNoAccount(t *testing.T) {
	for _, tc := range []struct {
		name          string
		lookup        string
		code          int
		wantRegisters int
		wantErr       string
	}{
		{name: "existing account", wantRegisters: 0},
		{name: "no account for the key", lookup: "accountDoesNotExist", code: http.StatusBadRequest, wantRegisters: 1},
		{name: "unauthorized", lookup: "unauthorized", code: http.StatusForbidden, wantErr: "look up ACME account"},
		{name: "rate limited", lookup: "rateLimited", code: http.StatusTooManyRequests, wantErr: "look up ACME account"},
		{name: "server error", lookup: "serverInternal", code: http.StatusInternalServerError, wantErr: "look up ACME account"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ca := &fakeAccountCA{lookup: tc.lookup, lookupCode: tc.code}
			srv := httptest.NewTLSServer(ca.handler())
			defer srv.Close()
			// lego reads the CAs it trusts from this variable.
			roots := filepath.Join(t.TempDir(), "fake-ca.pem")
			if err := os.WriteFile(roots, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("LEGO_CA_CERTIFICATES", roots)
			o := Options{Email: "fixture-account", DNSProvider: "manual", CADirURL: srv.URL + "/dir", KeyType: certcrypto.RSA2048}
			_, err := newClient(context.Background(), o, t.TempDir())
			ca.mu.Lock()
			defer ca.mu.Unlock()
			if ca.lookups < 1 {
				t.Fatalf("no account lookup was made (err %v)", err)
			}
			if ca.registers != tc.wantRegisters {
				t.Fatalf("%d account(s) registered, want %d (err %v)", ca.registers, tc.wantRegisters, err)
			}
			if tc.wantErr == "" && err != nil {
				t.Fatal(err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

// Options.Verify false installs without checking what the device serves.
func TestRunVerifyFalseSkipsVerification(t *testing.T) {
	// The device takes the certificate but keeps serving its old one, so a
	// verification, had one run, would fail.
	dev := &fakeUploader{fakeDev: fakeDev{"ssh", "web.example.test:443"}, ignore: true}
	h := newHarness(t, func() []byte { return dev.served })
	calls := 0
	verify = func(context.Context, string, string, []byte) error {
		calls++
		return errors.New("fake: device serves another certificate")
	}
	o := h.opts()
	o.Verify = false
	res, err := Run(context.Background(), dev, o)
	if err != nil || !res.Renewed || dev.installs != 1 {
		t.Fatalf("want one install and no error, got %+v, %d installs, err %v", res, dev.installs, err)
	}
	if calls != 0 {
		t.Fatalf("verification ran %d time(s) with Verify false", calls)
	}
	// With Verify on, the same device fails the check: the fake is sound.
	o.Verify, o.Force = true, true
	if _, err := Run(context.Background(), dev, o); err == nil || calls == 0 {
		t.Fatalf("with Verify true: err %v after %d check(s), want a verification error", err, calls)
	}
}
