package fakedev

import (
	"bytes"
	"crypto/tls"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// Two binding changes can be accepted in quick succession, for example
// installing a certificate and then restoring the old one on rollback.
// The asynchronous restarts must apply them in the same order.
func TestRestartOrder(t *testing.T) {
	previous, err := factoryCert("previous")
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := factoryCert("candidate")
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	w, err := startWeb(http.NotFoundHandler(), previous, time.Millisecond, &logger{w: &log})
	if err != nil {
		t.Fatal(err)
	}
	defer w.close()

	// Queue multiple pairs of updates on one P without yielding between them.
	// The test intentionally creates competing runnable restart workers.
	old := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(old)
	var want []string
	for range 10 {
		w.serve(candidate)
		w.serve(previous)
		want = append(want, describe(candidate), describe(previous))
	}
	w.restart.Wait()

	var got []string
	for _, line := range strings.Split(log.String(), "\n") {
		if _, cert, ok := strings.Cut(line, "web server back, serving "); ok {
			got = append(got, cert)
		}
	}
	if !slices.Equal(got, want) {
		t.Error("restart completion order differed from request order")
	}
	if w.pending.Load() != 0 {
		t.Fatal("restart wait returned with pending work")
	}
	conn, err := tls.Dial("tcp", w.addr, &tls.Config{InsecureSkipVerify: true}) // looking at the fake certificate, not trusting it
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if !bytes.Equal(conn.ConnectionState().PeerCertificates[0].Raw, previous.Certificate[0]) {
		t.Fatal("last restart did not restore the previous certificate")
	}
}
