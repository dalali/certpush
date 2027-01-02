//go:build e2e

package legoflow

import (
	"context"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/devices"
	"github.com/dalali/certpush/internal/fakedev"
	"github.com/go-acme/lego/v4/certcrypto"
)

// rsaOnly are the devices that take no ECDSA keys.
var rsaOnly = map[string]bool{"vcenter": true, "unifi": true}

// leafOnly are the devices that serve no intermediates.
var leafOnly = map[string]bool{"fortimanager": true, "ome": true}

// TestFakeLives runs the whole renewal life against every fake
// device in internal/fakedev, configured only through CERTPUSH_* settings,
// as a user would. CERTPUSH_E2E_FAKES limits it to a
// comma-separated list.
func TestFakeLives(t *testing.T) {
	only, err := fakeSelection(os.Getenv("CERTPUSH_E2E_FAKES"), fakedev.List())
	if err != nil {
		t.Fatal(err)
	}
	p := startPebble(t)
	setTrust(t, p.roots)
	ran := map[string]bool{}
	var ranMu, localhost sync.Mutex
	t.Cleanup(func() {
		ranMu.Lock()
		defer ranMu.Unlock()
		for name := range only {
			if !ran[name] {
				t.Errorf("CERTPUSH_E2E_FAKES names %s, but its life didn't run", name)
			}
		}
	})
	for _, info := range fakedev.List() {
		if only != nil && !only[info.Name] {
			continue
		}
		trust := p.rootPEM
		if leafOnly[info.Name] {
			// Once it serves its new certificate, such a device sends the
			// leaf alone, so the provider's own next connection needs the
			// intermediate in its CA file, as README says for users.
			trust = append(append([]byte{}, p.rootPEM...), p.interPEM...)
		}
		e, err := fakedev.Start(info.Name, fakedev.Options{JobTime: time.Second, RestartTime: time.Second, Trust: trust})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { e.Close() })
		for _, kv := range e.Env() {
			k, v, _ := strings.Cut(kv, "=")
			t.Setenv(k, v)
		}
		dev, err := devices.NewFromEnv(info.Name)
		if err != nil && strings.HasPrefix(err.Error(), "unknown device") {
			t.Logf("%s isn't in the registry yet", info.Name)
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		// The device has its settings now, so the lives can run side by side.
		name := info.Name
		t.Run(info.Name, func(t *testing.T) {
			ranMu.Lock()
			ran[name] = true // set when the life runs, not when it is listed
			ranMu.Unlock()
			t.Parallel()
			domain := info.Name + "-fake.certpush.test"
			if info.Domain != "" {
				domain = info.Domain
			}
			if info.Verified {
				domain = "localhost" // the name the provider verifies
				// One at a time: the end of one's DNS challenge removes the
				// TXT records of the name, the other's too.
				localhost.Lock()
				defer localhost.Unlock()
			}
			lifecycle(t, p, dev, domain)
			if _, ok := dev.(certpush.Uploader); ok {
				o := pebbleOptions(t.TempDir(), domain)
				o.KeyType, o.Force = certcrypto.EC256, true
				res, err := Run(context.Background(), dev, o)
				if rsaOnly[info.Name] {
					if err == nil || !strings.Contains(err.Error(), "RSA key") {
						t.Fatalf("ECDSA run on a device that takes RSA only: %v", err)
					}
				} else if err != nil || !res.Renewed {
					t.Fatalf("ECDSA run: renewed=%v reason=%q: %v", res.Renewed, res.Reason, err)
				}
			}
			chain, err := certpush.ServedChain(context.Background(), dev.Address(), domain)
			if err != nil {
				t.Fatal(err)
			}
			if len(chain) < 2 && !leafOnly[info.Name] {
				t.Fatal("the leaf is served without its intermediate")
			}
		})
	}
}
