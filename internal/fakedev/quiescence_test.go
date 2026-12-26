package fakedev

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"testing"
	"time"
)

// A client can return from a canceled install while a request already
// admitted by the fixture still has to apply its configuration change.
func TestSettleTracksCanceledRequestBeforeRestart(t *testing.T) {
	t.Run("management", func(t *testing.T) { assertSettleAfterCancel(t, false) })
	t.Run("auxiliary", func(t *testing.T) { assertSettleAfterCancel(t, true) })
}

func assertSettleAfterCancel(t *testing.T, auxiliary bool) {
	t.Helper()
	first, err := factoryCert("first", "localhost")
	if err != nil {
		t.Fatal(err)
	}
	next, err := factoryCert("next", "localhost")
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	firstLeaf, err := x509.ParseCertificate(first.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots.AddCert(firstLeaf)
	reached, release := make(chan struct{}), make(chan struct{})
	e := &Fake{log: &logger{}, opt: Options{RestartTime: time.Millisecond}}
	var target *webServer
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(reached)
		<-release
		target.serve(next)
		w.WriteHeader(http.StatusNoContent)
	})
	primary := handler
	if auxiliary {
		primary = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) }
	}
	e.web, err = startWeb(primary, first, e.opt.RestartTime, e.log)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	target = e.web
	if auxiliary {
		target, err = e.listen(handler, first)
		if err != nil {
			t.Fatal(err)
		}
	}
	released := false
	defer func() {
		if !released {
			close(release)
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+target.addr+"/fixture-update", nil)
	if err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS12}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport}
	finished := make(chan error, 1)
	go func() {
		resp, err := client.Do(req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		finished <- err
	}()
	select {
	case <-reached:
		cancel()
	case err := <-finished:
		t.Fatalf("fixture request ended before admission: %v", err)
	case <-ctx.Done():
		t.Fatal("fixture request did not reach the handler")
	}
	select {
	case err := <-finished:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("fixture request did not return cancellation: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("canceled client did not return")
	}
	if !e.busy() {
		t.Fatal("fixture reports settled while a canceled client's handler can still request a restart")
	}
	close(release)
	released = true
	e.Settle()
	if e.busy() || !bytes.Equal((*target.certs.Load())[0].Certificate[0], next.Certificate[0]) {
		t.Fatal("Settle returned before the admitted update and its restart completed")
	}
}
