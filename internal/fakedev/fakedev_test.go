package fakedev

import (
	"cmp"
	"crypto/tls"
	"strings"
	"testing"
	"time"
)

// Rules every fake has to keep.
func TestEveryFake(t *testing.T) {
	for _, info := range List() {
		t.Run(info.Name, func(t *testing.T) {
			prefix := "CERTPUSH_" + strings.ToUpper(cmp.Or(info.Settings, info.Name)) + "_"
			for _, v := range append([]string{""}, info.Variants...) {
				e, err := Start(info.Name, Options{Variant: v})
				if err != nil {
					t.Fatal(err)
				}
				var hasURL bool
				for _, kv := range e.Env() {
					if !strings.HasPrefix(kv, prefix) || !strings.Contains(kv, "=") {
						t.Errorf("setting %q doesn't start with %s", kv, prefix)
					}
					hasURL = hasURL || strings.Contains(kv, e.URL()) || strings.Contains(kv, e.Addr())
				}
				if !hasURL {
					t.Error("no setting points at the fake")
				}
				// It serves its own factory certificate, for no real name.
				conn, err := tls.Dial("tcp", e.Addr(), &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // looking, not trusting
				if err != nil {
					t.Fatal(err)
				}
				if cn := conn.ConnectionState().PeerCertificates[0].Subject.CommonName; !strings.HasSuffix(cn, "-fake.invalid") {
					t.Errorf("factory certificate for %q", cn)
				}
				conn.Close()
				if err := e.Close(); err != nil {
					t.Error(err)
				}
				if conn, err := tls.Dial("tcp", e.Addr(), &tls.Config{InsecureSkipVerify: true}); err == nil { //nolint:gosec // as above
					conn.Close()
					t.Error("still serving after Close")
				}
			}
			for _, f := range info.Faults {
				e, err := Start(info.Name, Options{Faults: []string{f.Name}})
				if err != nil {
					t.Fatalf("fault %s: %v", f.Name, err)
				}
				e.Close()
			}
		})
	}
}

func TestStartRefuses(t *testing.T) {
	for _, c := range []struct {
		name string
		o    Options
		want string
	}{
		{"no-such-device", Options{}, `no fake for "no-such-device"`},
		{"paloalto", Options{Variant: "toaster"}, `no variant "toaster"`},
		{"paloalto", Options{Faults: []string{"smoke"}}, `no fault "smoke"`},
	} {
		if e, err := Start(c.name, c.o); err == nil {
			e.Close()
			t.Errorf("%+v started", c)
		} else if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: %v", c, err)
		}
	}
}

// Addr, URL and Env may be read while the web server restarts (run with
// -race), and the address stays the same.
func TestAddressDuringRestart(t *testing.T) {
	e, err := Start("paloalto", Options{RestartTime: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	addr, stop, done := e.Addr(), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				if e.Addr() != addr || e.URL() != "https://"+addr || len(e.Env()) == 0 {
					t.Error("the address changed")
					return
				}
			}
		}
	}()
	cert, err := factoryCert("another")
	if err != nil {
		t.Fatal(err)
	}
	for range 5 {
		e.web.serve(cert)
	}
	e.web.restart.Wait()
	close(stop)
	<-done
}
