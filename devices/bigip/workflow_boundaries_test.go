package bigip

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/fakedev"
	"github.com/dalali/certpush/internal/httpx"
	"github.com/dalali/certpush/internal/testcert"
)

func TestInterruptedStagingRemovesOnlyAttemptedFile(t *testing.T) {
	log, err := commitRun(t, fakedev.Options{}, "upload-answer-lost", time.Second)
	if err == nil || !strings.Contains(err.Error(), "upload certpush.key") {
		t.Fatalf("want interrupted key staging, got %v", err)
	}
	for _, op := range []string{"POST /mgmt/tm/transaction", profileLine, saveLine} {
		if strings.Contains(log, op) {
			t.Fatalf("interrupted staging must not reach %s", op)
		}
	}
	if strings.Count(log, "POST /mgmt/shared/file-transfer/uploads/") != 1 ||
		strings.Count(log, removeLine) != 1 ||
		!runPart.MatchString(log) || strings.Contains(log, "certpush.crt") {
		t.Fatal("want one attempt to stage and remove the interrupted key")
	}
}

func TestTransactionSetupFailureRemovesStagedFiles(t *testing.T) {
	for _, tc := range []struct {
		name    string
		fake    *fakeBIGIP
		wantErr string
	}{
		{"missing receipt", &fakeBIGIP{noTransID: true}, "no transId"},
		{"object queue refused", &fakeBIGIP{refuseQueue: true}, "queue ssl-key certpush.key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := tc.fake
			err := stubInstall(t, t.Context(), f)
			if err == nil || errors.Is(err, errUnconfirmed) || errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("want a definite setup failure containing %q, got %v", tc.wantErr, err)
			}
			if f.validations != 0 || len(f.objects) != 0 || f.profile != nil || f.saved {
				t.Fatal("failed setup must not commit objects, change the profile or save")
			}
			if !slices.Equal(f.removed, []string{downloads + "certpush.key", downloads + "certpush.crt"}) {
				t.Fatalf("cleanup %v", f.removed)
			}
		})
	}
}

// The current provider uses Basic authentication, not F5 token acquisition.
// A mid-run rejection models a loss of access, not a new login protocol.
// https://clouddocs.f5.com/products/extensions/f5-appsvcs-extension/latest/userguide/best-practices.html
func TestCommitAccessLostAlsoPreventsReadback(t *testing.T) {
	f := &fakeBIGIP{commitStatus: http.StatusUnauthorized, denyReadback: true}
	err := stubInstall(t, t.Context(), f)
	var status *httpx.StatusError
	if !errors.Is(err, errUnconfirmed) || !errors.Is(err, certpush.ErrOutcomeUnknown) || !errors.As(err, &status) || status.Code != http.StatusUnauthorized {
		t.Fatalf("want an unconfirmed commit with the authorization error, got %v", err)
	}
	if f.validations != 1 || !slices.Equal(f.events, []string{"state 401"}) ||
		f.profile != nil || f.saved || len(f.removed) != 0 {
		t.Fatal("lost access must permit one readback, with no replay, profile change, save or cleanup")
	}
}

// The profile resource is identified by name, partition and subpath.
// The managed file objects still live in /Common, regardless of profile.
// https://clouddocs.f5.com/api/icontrol-rest/APIRef_tm_ltm_profile_client-ssl.html
func TestPartitionedProfileKeyTypeSwitchAfterLostCommit(t *testing.T) {
	for _, tc := range []struct {
		name string
		rsa  bool
	}{
		{"RSA to ECDSA without intermediates", false},
		{"ECDSA to RSA with intermediate", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			managed := map[string]string{
				"name": "managed", "cert": "/Common/certpush.crt", "key": "/Common/certpush.key",
				"chain": "/Common/older-chain.crt", "passphrase": "fixture-placeholder", "ocspStapling": "enabled",
			}
			other := map[string]string{"name": "other", "cert": "/Tenant/Apps/other.crt", "key": "/Tenant/Apps/other.key"}
			f := &fakeBIGIP{
				initial:     []map[string]string{other, managed},
				keyTypes:    map[string]string{other["key"]: "dsa-private"},
				profilePath: "/mgmt/tm/ltm/profile/client-ssl/~Tenant~Apps~frontend",
				drop:        "applied", txStates: []string{"VALIDATING", "COMPLETED"}, inUse: true,
			}
			srv := fake(t, f)
			defer srv.Close()
			f.objects["ssl-key/certpush.key"], f.objects["ssl-cert/certpush.crt"] = "previous key", "previous leaf"
			f.objects["ssl-key/other.key"], f.objects["ssl-cert/other.crt"] = "unrelated key", "unrelated leaf"
			f.keyTypes["/Common/certpush.key"] = "rsa-private"
			if tc.rsa {
				f.keyTypes["/Common/certpush.key"] = "ec-private"
			}
			var leaf, chain, key []byte
			if tc.rsa {
				leaf, chain, key = testcert.Issued(true, "next.example.test")
			} else {
				leaf, key = testcert.SelfSigned("next.example.test")
			}
			d, err := New(Config{BaseURL: srv.URL, Username: "admin", Password: "pw",
				Profile: "/Tenant/Apps/frontend", Save: true, HTTPClient: srv.Client(),
				commitWait: time.Second, pollEvery: time.Millisecond})
			if err != nil {
				t.Fatal(err)
			}
			if err := d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, ChainPEM: chain, KeyPEM: key}); err != nil {
				t.Fatal(err)
			}
			n := 2
			want := maps.Clone(managed)
			delete(want, "passphrase")
			delete(want, "chain")
			if len(chain) != 0 {
				want["chain"] = "/Common/certpush-chain.crt"
				n++
			}
			entries := f.profile["certKeyChain"]
			if len(entries) != 2 || !maps.Equal(entries[0], other) || !maps.Equal(entries[1], want) || !f.saved {
				t.Fatal("replacement must preserve the other entry and unrelated settings in the managed slot")
			}
			if f.validations != 1 || len(f.queued) != n ||
				f.queued[0].method != http.MethodPatch || f.queued[1].method != http.MethodPatch ||
				len(f.removed) != n || len(f.events) != n+2 || !slices.Equal(f.events[:2], []string{"state VALIDATING", "state COMPLETED"}) {
				t.Fatalf("expected one transaction and cleanup only after completed readback, got events %v", f.events)
			}
			if f.uploads["certpush.key"] != string(key) || f.uploads["certpush.crt"] != string(leaf) ||
				f.uploads["certpush-chain.crt"] != string(chain) ||
				f.objects["ssl-key/other.key"] != "unrelated key" || f.objects["ssl-cert/other.crt"] != "unrelated leaf" {
				t.Fatal("wrong staged certificate, key or chain, or an unrelated object changed")
			}
		})
	}
}

type workflowTransport func(*http.Request) (*http.Response, error)

func (f workflowTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestCancellationAtWorkflowBoundaries(t *testing.T) {
	const (
		p = "/mgmt/tm/ltm/profile/client-ssl/~Common~www-clientssl"
		u = "/mgmt/shared/file-transfer/uploads/"
	)
	for _, tc := range []struct {
		name, method, path string
		clean, commits     int
		profileChanged     bool
	}{
		{"read profile", http.MethodGet, p, 0, 0, false},
		{"upload key", http.MethodPost, u + "certpush.key", 1, 0, false},
		{"upload certificate", http.MethodPost, u + "certpush.crt", 2, 0, false},
		{"read certificate object", http.MethodGet, "/mgmt/tm/sys/file/ssl-cert/~Common~certpush.crt", 2, 0, false},
		{"start transaction", http.MethodPost, "/mgmt/tm/transaction", 2, 0, false},
		{"queue key", http.MethodPost, "/mgmt/tm/sys/file/ssl-key", 2, 0, false},
		{"update profile", http.MethodPatch, p, 2, 1, false},
		{"save configuration", http.MethodPost, "/mgmt/tm/sys/config", 2, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			f := &fakeBIGIP{}
			srv := fake(t, f)
			defer srv.Close()
			baseClient := srv.Client()
			client := *baseClient
			stopped := false
			client.Transport = workflowTransport(func(r *http.Request) (*http.Response, error) {
				if r.Method == tc.method && plain(r.URL.Path) == tc.path {
					stopped = true
					cancel()
					return nil, r.Context().Err()
				}
				return baseClient.Transport.RoundTrip(r)
			})
			d, err := New(Config{BaseURL: srv.URL, Username: "admin", Password: "pw",
				Profile: "/Common/www-clientssl", Save: true, HTTPClient: &client})
			if err != nil {
				t.Fatal(err)
			}
			leaf, key := testcert.SelfSigned("cancel.example.test")
			err = d.Install(ctx, certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			if !stopped || !errors.Is(err, context.Canceled) || errors.Is(err, errUnconfirmed) || errors.Is(err, certpush.ErrOutcomeUnknown) != (tc.commits > 0) {
				t.Fatalf("want cancellation at %s with the correct whole-install disposition, got %v", tc.name, err)
			}
			if f.validations != tc.commits || (f.profile != nil) != tc.profileChanged ||
				f.saved || len(f.removed) != tc.clean {
				t.Fatalf("commits=%d profile=%t saved=%t cleanup=%d", f.validations, f.profile != nil, f.saved, len(f.removed))
			}
		})
	}
}

// A completed receipt and an in-progress receipt are different documented
// states. Missing and unrecognized states here are synthetic fault cases.
// https://cdn.f5.com/websites/devcentral.f5.com/downloads/icontrol-rest-api-user-guide-15-1-0.pdf
func TestIncompleteCommitReceiptNeedsRecognizedReadback(t *testing.T) {
	for _, tc := range []struct {
		name, state string
		wantSuccess bool
	}{
		{"confirmed by readback", "COMPLETED", true},
		{"no state on readback", "", false},
		{"unrecognized state on readback", "FIXTURE_UNKNOWN", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeBIGIP{commitStatus: http.StatusOK, commitBody: `{}`, txStates: []string{tc.state}}
			err := stubInstall(t, t.Context(), f)
			if tc.wantSuccess {
				if err != nil || !f.saved || f.profile == nil || len(f.removed) != 2 {
					t.Fatalf("confirmed readback must allow cleanup, binding and save, got %v", err)
				}
			} else if !errors.Is(err, errUnconfirmed) || !errors.Is(err, certpush.ErrOutcomeUnknown) || f.saved || f.profile != nil || len(f.removed) != 0 {
				t.Fatalf("unrecognized readback must leave files in place without binding or saving, got %v", err)
			}
			if f.validations != 1 || len(f.events) == 0 || f.events[0] != "state "+tc.state {
				t.Fatalf("expected one commit and a readback, got %d commits and events %v", f.validations, f.events)
			}
		})
	}
}

func TestCanceledStagingSharesOneUploadCleanupBudget(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	const transfer = "/mgmt/shared/file-transfer/uploads/"
	var uploads []string
	var removals int
	d, err := New(Config{BaseURL: "https://fixture.example.test", Username: "fixture", Password: "fixture",
		cleanupWait: 60 * time.Millisecond,
		HTTPClient: &http.Client{Transport: workflowTransport(func(r *http.Request) (*http.Response, error) {
			switch {
			case strings.HasPrefix(r.URL.Path, transfer):
				uploads = append(uploads, strings.TrimPrefix(r.URL.Path, transfer))
				if len(uploads) == 2 {
					cancel()
					return nil, context.Canceled
				}
				return &http.Response{StatusCode: http.StatusOK}, nil
			case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/mgmt/tm/sys/file/ssl-key/"):
				return &http.Response{StatusCode: http.StatusNotFound}, nil
			case r.URL.Path == "/mgmt/tm/util/unix-rm":
				removals++
				if _, bounded := r.Context().Deadline(); !bounded || r.Context().Err() != nil {
					t.Error("cleanup must begin live despite caller cancellation and have a deadline")
					return nil, errors.New("missing cleanup budget")
				}
				select {
				case <-r.Context().Done():
					return nil, r.Context().Err()
				case <-time.After(2 * time.Second):
					t.Error("stalled removal outlived the cleanup budget")
					return nil, errors.New("fixture timeout")
				}
			default:
				t.Errorf("unexpected operation before staging finished: %s", r.Method)
				return nil, errors.New("unexpected operation")
			}
		})},
	})
	if err != nil {
		t.Fatal(err)
	}
	leaf, key := testcert.SelfSigned("fixture.example.test")
	err = d.Install(ctx, certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if !errors.Is(err, context.Canceled) || len(uploads) != 2 || removals != 1 {
		t.Fatalf("expected canceled staging and one bounded removal, got %d uploads, %d removals: %v", len(uploads), removals, err)
	}
	for _, file := range uploads {
		if !strings.Contains(err.Error(), downloads+file) {
			t.Fatalf("unconfirmed path %s missing from cleanup report: %v", file, err)
		}
	}
}

// An unrecognized state returned directly from the commit is not a
// confirmation either. Do not replay it or remove files it may still need.
func TestUnrecognizedCommitReceiptIsUnconfirmed(t *testing.T) {
	f := &fakeBIGIP{commitStatus: http.StatusOK, commitBody: `{"state":"FIXTURE_UNKNOWN"}`}
	err := stubInstall(t, t.Context(), f)
	if !errors.Is(err, errUnconfirmed) || !errors.Is(err, certpush.ErrOutcomeUnknown) ||
		!strings.Contains(err.Error(), "could not confirm") || !strings.Contains(err.Error(), "unknown state") {
		t.Fatal("want the shared unconfirmed outcome with the existing diagnostic")
	}
	if f.validations != 1 || len(f.events) != 0 || f.profile != nil || f.saved || len(f.removed) != 0 {
		t.Fatal("unrecognized commit must retain files without replay, binding or saving")
	}
}
