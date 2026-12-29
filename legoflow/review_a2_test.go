package legoflow

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/go-acme/lego/v4/acme"
	"github.com/go-acme/lego/v4/certificate"
)

// First runs at the same time on one state folder end up with one key.
func TestAccountKeyConcurrentFirstRuns(t *testing.T) {
	dir := t.TempDir()
	const n = 16
	keys := make([]any, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			keys[i], errs[i] = accountKey(dir, "ops@example.com")
		}(i)
	}
	wg.Wait()
	kept, err := accountKey(dir, "ops@example.com")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		if errs[i] != nil {
			t.Fatalf("run %d: %v", i, errs[i])
		}
		if !keys[i].(*ecdsa.PrivateKey).Equal(kept) {
			t.Fatalf("run %d got a key that wasn't kept", i)
		}
	}
	left, _ := filepath.Glob(filepath.Join(dir, "accounts", ".new-key-*"))
	if len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}
	fi, err := os.Stat(filepath.Join(dir, "accounts", "ops@example.com"+".key"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode %v %v", fi.Mode(), err)
	}
}

// When the CA refuses the replaces field and the order without it is rate
// limited, the wait follows the CA's Retry-After.
func TestReplacesFallbackKeepsRateLimit(t *testing.T) {
	refusal := &acme.ProblemDetails{Type: "urn:ietf:params:acme:error:malformed", Detail: "fake: cannot replace this certificate", HTTPStatus: 400}
	limit := &acme.RateLimitedError{ProblemDetails: &acme.ProblemDetails{Type: acme.RateLimitedErr, HTTPStatus: http.StatusTooManyRequests}, RetryAfter: "7200"}
	calls := 0
	_, err := withoutReplacesOnRefusal(context.Background(), "id", func(r string) (*certificate.Resource, error) {
		calls++
		if r != "" {
			return nil, refusal
		}
		return nil, limit
	})
	if calls != 2 || err == nil {
		t.Fatalf("calls %d, err %v", calls, err)
	}
	if next := nextTry(t0, 1, err); next.Before(t0.Add(2 * time.Hour)) {
		t.Fatalf("next try %s, want after the CA's two hours", next.Sub(t0))
	}
}

func TestASCIIName(t *testing.T) {
	for in, want := range map[string]string{
		"bücher.example.com":    "xn--bcher-kva.example.com",
		"Bücher.Example.COM.":   "xn--bcher-kva.example.com",
		"*.bücher.example.com":  "*.xn--bcher-kva.example.com",
		"plain.example.com":     "plain.example.com",
		"nas_01.lan":            "nas_01.lan",
		"NAS_01.Lan.":           "nas_01.lan",
		"xn--bcher-kva.example": "xn--bcher-kva.example",
	} {
		got, err := asciiName(in)
		if err != nil || got != want {
			t.Errorf("%q: got %q %v, want %q", in, got, err, want)
		}
	}
}

// A name typed with non-ASCII letters is ordered once, not on every run.
func TestRunNonASCIINameOrderedOnce(t *testing.T) {
	dev := &fakeUploader{fakeDev: fakeDev{"ssh", "web:443"}}
	h := newHarness(t, func() []byte { return dev.served })
	o := h.opts()
	o.Domains = []string{"bücher.example.com"}
	for i := 0; i < 4; i++ {
		h.now = t0.Add(time.Duration(i) * 12 * time.Hour)
		if _, err := Run(context.Background(), dev, o); err != nil {
			t.Fatalf("run %d: %v", i, err)
		}
	}
	if len(h.acme.orders) != 1 {
		t.Fatalf("orders = %d, want 1", len(h.acme.orders))
	}
}

// A state folder that can't be written stops the run before it orders.
func TestRunUnwritableStateOrdersNothing(t *testing.T) {
	dev := &fakeUploader{fakeDev: fakeDev{"ssh", "web:443"}}
	h := newHarness(t, func() []byte { return dev.served })
	// A file where the issued certificates' folder goes: no write can
	// succeed there, also as root.
	if err := os.WriteFile(filepath.Join(h.dir, "issued"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := Run(context.Background(), dev, h.opts()); err == nil || !strings.Contains(err.Error(), "no certificate was ordered") {
			t.Fatalf("run %d: %v", i, err)
		}
	}
	if len(h.acme.orders) != 0 || dev.installs != 0 {
		t.Fatalf("orders %d, installs %d; want none", len(h.acme.orders), dev.installs)
	}
}

// State files are 0600 and their folders 0700.
func TestStateFileModes(t *testing.T) {
	dir := t.TempDir()
	st := newState(dir, fakeDev{name: "ssh", addr: "web:443"}, []string{"a.example.com"}, "")
	_, p := newTestCA(t).issue(t, t0, 90*24*time.Hour, "a.example.com")
	if err := st.saveIssued(p); err != nil {
		t.Fatal(err)
	}
	if err := st.saveInstalled(p); err != nil {
		t.Fatal(err)
	}
	if err := st.recordFailure(t0, os.ErrPermission); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"issued", "certs", "failures"} {
		fi, err := os.Stat(filepath.Join(dir, kind))
		if err != nil || fi.Mode().Perm() != 0o700 {
			t.Errorf("%s folder: %v %v", kind, fi.Mode(), err)
		}
		files, _ := filepath.Glob(filepath.Join(dir, kind, "*"))
		for _, f := range files {
			if fi, err := os.Stat(f); err != nil || fi.Mode().Perm() != 0o600 {
				t.Errorf("%s: %v %v", f, fi.Mode(), err)
			}
		}
		if len(files) == 0 {
			t.Errorf("%s: no file", kind)
		}
	}
}

// A short-lived certificate gets half its life to be served, not a week.
func TestNotServedGraceShortLived(t *testing.T) {
	c, _ := newTestCA(t).issue(t, t0, 6*24*time.Hour, "a.example.com")
	if g := notServedGrace(c); g != 3*24*time.Hour {
		t.Fatalf("6-day certificate: grace %s, want 72h", g)
	}
	c, _ = newTestCA(t).issue(t, t0, 90*24*time.Hour, "a.example.com")
	if g := notServedGrace(c); g != 7*24*time.Hour {
		t.Fatalf("90-day certificate: grace %s, want a week", g)
	}
}

// Without hard links (FAT, some network shares) the first run still keeps
// one key, also with many first runs at once.
func TestAccountKeyWithoutHardLinks(t *testing.T) {
	old := linkFile
	t.Cleanup(func() { linkFile = old })
	linkFile = func(string, string) error { return &os.LinkError{Op: "link", Err: syscall.EPERM} }
	dir := t.TempDir()
	const n = 16
	keys := make([]any, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			keys[i], errs[i] = accountKey(dir, "ops@example.com")
		}(i)
	}
	wg.Wait()
	kept, err := accountKey(dir, "ops@example.com")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		if errs[i] != nil {
			t.Fatalf("run %d: %v", i, errs[i])
		}
		if !keys[i].(*ecdsa.PrivateKey).Equal(kept) {
			t.Fatalf("run %d got a key that wasn't kept", i)
		}
	}
}

// A key path that is a link to a missing file is an error, at once.
func TestAccountKeyDanglingLink(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "accounts"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "gone"), filepath.Join(dir, "accounts", "ops@example.com"+".key")); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := accountKey(dir, "ops@example.com"); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("want an error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("accountKey didn't return")
	}
}

func TestFailureSummary(t *testing.T) {
	limit := &acme.RateLimitedError{ProblemDetails: &acme.ProblemDetails{Type: acme.RateLimitedErr, HTTPStatus: http.StatusTooManyRequests, Detail: "fake: detail 9q"}}
	for name, c := range map[string]struct {
		err  error
		want string
	}{
		"rate limit":     {stageError{stageOrder, limit}, "the certificate authority: rateLimited (HTTP 429)"},
		"refused name":   {stageError{stageOrder, &acme.ProblemDetails{Type: "urn:ietf:params:acme:error:rejectedIdentifier", HTTPStatus: 400, Detail: "fake: detail 9q"}}, "the certificate authority: rejectedIdentifier (HTTP 400)"},
		"DNS timeout":    {stageError{stageOrder, errors.New("fake: dns01: propagation: time limit exceeded 9q")}, "the DNS step"},
		"DNS credential": {stageError{stageOrder, errors.New("fake: error presenting token: credentials 9q")}, "the DNS step"},
		"device":         {stageError{stageDevice, errors.New("fake: device words 9q")}, "the device: refused"},
		"unknown type":   {stageError{stageOrder, &acme.ProblemDetails{Type: "urn:ietf:params:acme:error:fake9q", HTTPStatus: 400}}, "the certificate authority: an error (HTTP 400)"},
		"other prefix":   {stageError{stageOrder, &acme.ProblemDetails{Type: "dns", HTTPStatus: 400}}, "the certificate authority: an error (HTTP 400)"},
	} {
		got := failureSummary(c.err)
		if !strings.HasPrefix(got, c.want) || strings.Contains(got, "9q") {
			t.Errorf("%s: got %q, want it to start %q and hold no free text", name, got, c.want)
		}
	}
}

// A failure record from an older version may hold free text in last_error:
// it isn't shown. A record written now keeps its fixed words.
func TestOlderFailureRecordIsNotShown(t *testing.T) {
	st := &state{dir: t.TempDir(), key: "example.com"}
	if err := os.MkdirAll(filepath.Dir(st.path("failures", ".json")), 0o700); err != nil {
		t.Fatal(err)
	}
	old := `{"count":1,"last":"2022-01-01T00:00:00Z","next_try":"2022-01-01T00:01:00Z", "last_error": "fake: words a device sent 9q"}`
	if err := os.WriteFile(st.path("failures", ".json"), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	if f := st.loadFailures(); f == nil || strings.Contains(f.LastError, "9q") || !strings.Contains(f.LastError, "details aren't kept") {
		got := ""
		if f != nil {
			got = f.LastError
		}
		t.Fatalf("older record: got %q", got)
	}
	if err := st.recordFailure(t0, stageError{stageDevice, errors.New("fake: device words 9q")}); err != nil {
		t.Fatal(err)
	}
	if got := installFailure(st.loadFailures()); !strings.HasPrefix(got, "the device: ") || strings.Contains(got, "9q") {
		t.Fatalf("new record: got %q", got)
	}
}
