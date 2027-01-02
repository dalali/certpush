package netscaler

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

func TestGenerationNamesBoundedAndOpaque(t *testing.T) {
	// Historical NetScaler systemfile accepts at most 63 bytes for a
	// filename, regardless of the configured certificate-key alias.
	shape := regexp.MustCompile(`^certpush-[0-9a-f]{16}-[0-9a-f]{32}\.(crt|key)$`)
	seen := map[string]bool{}
	for _, alias := range []string{"web", strings.Repeat("a", 2048), strings.Repeat("例", 100), "../fixture private/path"} {
		crt, key := serverFiles(alias, fixtureGeneration)
		for _, file := range []string{crt, key} {
			if len(file) != 62 || !shape.MatchString(file) || seen[file] {
				t.Fatal("generation name exceeded the safe namespace or collided")
			}
			seen[file] = true
		}
		if strings.TrimSuffix(crt, ".crt") != strings.TrimSuffix(key, ".key") {
			t.Fatal("server files do not share a generation")
		}
	}
	if crt, key := serverFiles("web", fixtureGeneration); crt != newCert || key != newKey {
		t.Fatal("known alias and nonce fixture did not produce the expected filenames")
	}
	// The intermediate identity is unchanged (48-bit digest); only the
	// staged file carries the run's 128-bit nonce.
	ca, _ := testcert.SelfSigned("issuer.example.test")
	intermediate := icName(ca) + "-" + fixtureGeneration + ".crt"
	if len(intermediate) != 61 || !strings.HasPrefix(intermediate, "certpush-ic-") {
		t.Fatal("intermediate staging filename exceeded historical bound")
	}
}

// Both Devices use the same alias and start staging concurrently. A
// transport barrier ensures the two uploads overlap, without relying on
// wall-clock timing. Stop after both files, before touching any pair.
func TestIndependentConcurrentStagingGenerations(t *testing.T) {
	leaf, key := testcert.SelfSigned("server.example.test")
	const alias = "configured-pair-with-long-name-abcdefghijklmnopqrstuvwxyz-0123456789"
	var mu sync.Mutex
	var workers sync.WaitGroup
	files := map[string]bool{}
	var staged [2][]string
	ready := make(chan struct{}, 2)
	release := make(chan struct{})
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	dones := make(chan error, 2)
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
		cancel()
		workers.Wait()
	}()
	for i := range 2 {
		client := &http.Client{Transport: pairFixtureTransport(func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodGet && r.URL.Path == "/nitro/v1/config/sslcertkey/"+alias {
				return pairReply(r, 403, `{"errorcode":269,"severity":"ERROR"}`), nil
			}
			if r.Method != http.MethodPost || r.URL.Path != "/nitro/v1/config/systemfile" {
				t.Error("unexpected pair mutation, save or cleanup during generation test")
				return pairReply(r, 400, ""), nil
			}
			var raw map[string]map[string]string
			if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
				t.Error("invalid stage payload")
				return pairReply(r, 400, ""), nil
			}
			name := raw["systemfile"]["filename"]
			mu.Lock()
			if files[name] {
				t.Error("two independent uploads collided")
			}
			files[name] = true
			staged[i] = append(staged[i], name)
			first := len(staged[i]) == 1
			mu.Unlock()
			if first {
				ready <- struct{}{}
				select {
				case <-release:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			return pairReply(r, 201, ""), nil
		})}
		d, err := New(Config{BaseURL: "https://fixture.example.test", Username: "fixture", Password: "fixture", CertKey: alias, HTTPClient: client})
		if err != nil {
			t.Fatal(err)
		}
		workers.Add(1)
		go func() {
			defer workers.Done()
			dones <- d.Install(ctx, certpush.Certificate{CertPEM: leaf, KeyPEM: key})
		}()
	}
	for range 2 {
		select {
		case <-ready:
		case <-ctx.Done():
			t.Fatal("both publishers did not reach the staging barrier")
		}
	}
	close(release)
	for range 2 {
		select {
		case err := <-dones:
			if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "server-pair change was not attempted") {
				t.Fatalf("wrong pre-pair stop: %v", err)
			}
		case <-ctx.Done():
			t.Fatal("concurrent staging did not terminate")
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(files) != 4 {
		t.Fatalf("want four independent staged names, got %d", len(files))
	}
	for _, names := range staged {
		if len(names) != 2 || len(names[0]) != 62 || len(names[1]) != 62 ||
			strings.TrimSuffix(names[0], ".crt") != strings.TrimSuffix(names[1], ".key") {
			t.Fatal("wrong generation file pair")
		}
	}
}

func TestGenerationEntropyFailureStopsBeforeNetwork(t *testing.T) {
	leaf, key := testcert.SelfSigned("server.example.test")
	for _, tc := range []struct {
		name   string
		source io.Reader
	}{
		{"short entropy", strings.NewReader("partial")},
		{"entropy error", pairFaultBody{errors.New("fixture-private-entropy")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			client := &http.Client{Transport: pairFixtureTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				return pairReply(r, 500, ""), nil
			})}
			d, err := New(Config{BaseURL: "https://fixture.example.test", HTTPClient: client,
				nonce: func() ([16]byte, error) { return readNonce(tc.source) }})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
			var refusal interface{ DeviceRefused() }
			if err == nil || errors.Is(err, certpush.ErrOutcomeUnknown) || errors.As(err, &refusal) || calls != 0 ||
				!strings.Contains(err.Error(), "could not generate unique staging file names") {
				t.Fatalf("wrong entropy failure: %v", err)
			}
			assertPairSafe(t, err)
		})
	}
}
