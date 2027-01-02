package redfish

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The fake Manager and CertificateService implement the repository's
// existing synthetic DMTF-style discovery resources.
func TestConcurrentDiscoveryCaches(t *testing.T) {
	f := &fakeBMC{model: "13G Monolithic"}
	d := newFakeCfg(t, f, Config{Vendor: "idrac"})
	const workers = 24
	start := make(chan struct{})
	var wg sync.WaitGroup
	managers := make([]*managerInfo, workers)
	services := make([]*certService, workers)
	for i := range workers {
		wg.Go(func() {
			<-start
			var err error
			if i%2 == 0 {
				services[i] = d.certService(t.Context())
				managers[i], err = d.manager(t.Context())
			} else {
				managers[i], err = d.manager(t.Context())
				services[i] = d.certService(t.Context())
			}
			if err != nil {
				t.Error(err)
			}
		})
	}
	close(start)
	wg.Wait()
	for i := range workers {
		if managers[i] == nil || managers[i] != managers[0] ||
			managers[i].Model != f.model || managers[i].ID != "/redfish/v1/Managers/1" {
			t.Fatal("inconsistent cached manager")
		}
		if services[i] == nil || services[i] != services[0] ||
			services[i].replaceCert != replaceTarget || services[i].generateCSR != csrTarget ||
			services[i].replaceActionInfo != "/redfish/v1/CertificateService/ReplaceCertificateActionInfo" {
			t.Fatal("inconsistent cached certificate service")
		}
	}
	f.mu.Lock()
	count := len(f.paths)
	f.mu.Unlock()
	// Concurrent uncached callers can do their own read-only discovery,
	// but subsequent readers must reuse the published snapshot.
	if got, err := d.manager(t.Context()); err != nil || got != managers[0] {
		t.Fatal("manager snapshot replaced")
	}
	if got := d.certService(t.Context()); got != services[0] {
		t.Fatal("service snapshot replaced")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.paths) != count {
		t.Fatalf("cached discovery repeated: %v", f.paths)
	}
	for _, path := range []string{"GET /redfish/v1/Managers", "GET /redfish/v1/Managers/1", "GET /redfish/v1/CertificateService"} {
		if !slices.Contains(f.paths, path) {
			t.Errorf("missing discovery request: %s", path)
		}
	}
}

func TestManagerDiscoveryFailureIsNotCached(t *testing.T) {
	f := &fakeBMC{failManager: true, model: "13G Monolithic"}
	d := newFakeCfg(t, f, Config{})
	if m, err := d.manager(t.Context()); err == nil || m != nil {
		t.Fatal("failed manager discovery returned a cached value")
	}
	f.mu.Lock()
	f.failManager = false
	f.mu.Unlock()
	m, err := d.manager(t.Context())
	if err != nil || m == nil || m.Model != f.model {
		t.Fatalf("failed to retry manager discovery: %v", err)
	}
	again, err := d.manager(t.Context())
	if err != nil || again != m {
		t.Fatalf("successful manager was not cached: %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.paths) != 4 {
		t.Fatalf("unexpected manager discovery requests: %v", f.paths)
	}
}

// Reading CertificateService only refines the standard action URIs.
// Retain the existing default snapshot if discovery fails.
func TestCertificateServiceDiscoveryFailureCachesDefaults(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/redfish/v1/CertificateService" {
			t.Error("unexpected discovery request")
		}
		calls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	d, err := New(Config{BaseURL: server.URL, Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	const workers = 16
	var wg sync.WaitGroup
	start := make(chan struct{})
	services := make([]*certService, workers)
	for i := range workers {
		wg.Go(func() {
			<-start
			services[i] = d.certService(t.Context())
		})
	}
	close(start)
	wg.Wait()
	for _, svc := range services {
		if svc == nil || svc != services[0] || svc.generateCSR != csrTarget ||
			svc.replaceCert != replaceTarget || svc.replaceActionInfo != "" {
			t.Fatal("unexpected certificate service defaults")
		}
	}
	count := calls.Load()
	if count < 1 || d.certService(t.Context()) != services[0] || calls.Load() != count {
		t.Fatal("default certificate service was not cached")
	}
}

type discoveryTransport func(*http.Request) (*http.Response, error)

func (f discoveryTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// A caller's deadline cannot depend on an unrelated HTTP discovery.
// Deliberately block the first transport even if its own context ends.
func TestCanceledDiscoveryDoesNotWaitForAnotherCaller(t *testing.T) {
	for _, manager := range []bool{true, false} {
		name := "service"
		if manager {
			name = "manager"
		}
		t.Run(name, func(t *testing.T) {
			started, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			unblock := func() { once.Do(func() { close(release) }) }
			defer unblock()
			var calls atomic.Int32
			d, err := New(Config{BaseURL: "https://bmc.example.test", HTTPClient: &http.Client{
				Transport: discoveryTransport(func(r *http.Request) (*http.Response, error) {
					if calls.Add(1) == 1 {
						close(started)
						<-release
					}
					var body string
					switch r.URL.Path {
					case "/redfish/v1/Managers":
						body = `{"Members":[{"@odata.id":"/redfish/v1/Managers/1"}]}`
					case "/redfish/v1/Managers/1":
						body = `{"Model":"13G Monolithic"}`
					case "/redfish/v1/CertificateService":
						body = `{"Actions":{"#CertificateService.ReplaceCertificate":{"target":"/redfish/v1/fixture-replace"}}}`
					default:
						t.Error("unexpected discovery request")
					}
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}, nil
				}),
			}})
			if err != nil {
				t.Fatal(err)
			}
			firstDone := make(chan struct{})
			go func() {
				defer close(firstDone)
				if manager {
					m, err := d.manager(t.Context())
					if err != nil || m == nil || m.Model != "13G Monolithic" {
						t.Errorf("first manager: %v", err)
					}
				} else if d.certService(t.Context()).replaceCert != "/redfish/v1/fixture-replace" {
					t.Error("first service discovery was not published")
				}
			}()
			defer func() {
				unblock()
				<-firstDone
			}()
			<-started
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			secondDone := make(chan struct{})
			go func() {
				defer close(secondDone)
				if manager {
					m, err := d.manager(ctx)
					if m != nil || !errors.Is(err, context.Canceled) {
						t.Error("canceled manager did not preserve cancellation")
					}
				} else {
					svc := d.certService(ctx)
					if svc.replaceCert != replaceTarget || d.svc.Load() != nil {
						t.Error("canceled service poisoned the cache")
					}
				}
			}()
			select {
			case <-secondDone:
			case <-time.After(time.Second):
				unblock()
				<-secondDone
				t.Fatal("canceled discovery waited on unrelated I/O")
			}
			if calls.Load() != 1 {
				t.Fatal("canceled caller made another HTTP request")
			}
		})
	}
}

// Cancellation during service discovery must not permanently replace
// discoverable action targets with defaults.
func TestCanceledServiceReadDoesNotCacheDefaults(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var calls atomic.Int32
	d, err := New(Config{BaseURL: "https://bmc.example.test", HTTPClient: &http.Client{
		Transport: discoveryTransport(func(r *http.Request) (*http.Response, error) {
			if calls.Add(1) == 1 {
				cancel()
				return nil, r.Context().Err()
			}
			body := `{"Actions":{"#CertificateService.ReplaceCertificate":{"target":"/redfish/v1/fixture-replace"}}}`
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}, nil
		}),
	}})
	if err != nil {
		t.Fatal(err)
	}
	if svc := d.certService(ctx); svc.replaceCert != replaceTarget || d.svc.Load() != nil {
		t.Fatal("canceled discovery cached default targets")
	}
	if svc := d.certService(t.Context()); svc.replaceCert != "/redfish/v1/fixture-replace" ||
		d.certService(t.Context()) != svc || calls.Load() != 2 {
		t.Fatal("subsequent discovery did not publish the actual target")
	}
}
