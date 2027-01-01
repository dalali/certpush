package fakedev

import (
	"bytes"
	"crypto/tls"
	"testing"
	"time"

	"github.com/dalali/certpush/internal/testcert"
)

// Uses has what a client could get, in order: nothing that was only queued
// for a restart, and nothing that stands behind another certificate.
func TestUses(t *testing.T) {
	e, err := Start("jetkvm", Options{RestartTime: 400 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	pair := func(rsa bool) tls.Certificate {
		leaf, _, key := testcert.Issued(rsa, "device.example.com")
		c, err := tls.X509KeyPair(leaf, key)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	a, b, c, second := pair(true), pair(true), pair(true), pair(false)
	check := func(when string, want ...tls.Certificate) {
		t.Helper()
		got := e.Uses(e.Addr())[1:] // after the one it came with
		ok := len(got) == len(want)
		for i := 0; ok && i < len(want); i++ {
			ok = bytes.Equal(got[i], want[i].Certificate[0])
		}
		if !ok {
			t.Errorf("%s: %d certificates came into use, or other ones than the %d expected", when, len(got), len(want))
		}
	}
	check("at the start")
	e.web.swap(a)
	check("after a change without a restart", a)
	e.web.swap(a, second)
	check("with a second one behind it", a, a)
	e.web.serve(b)
	e.web.serve(c)
	check("while the restarts are to come", a, a)
	e.Settle()
	check("after the restarts", a, a, b, c)
	conn, err := tls.Dial("tcp", e.Addr(), &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // a fake
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if !bytes.Equal(conn.ConnectionState().PeerCertificates[0].Raw, c.Certificate[0]) {
		t.Error("a client gets another certificate than the last one in use")
	}
	if e.Uses("127.0.0.1:1") != nil {
		t.Error("something is in use at another address")
	}
}
