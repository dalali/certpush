package main

import (
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

// Leftover words and timeouts that aren't more than zero stop the command
// with exit status 2, before it reaches a device or the CA.
func TestCommandLineMistakes(t *testing.T) {
	dir := t.TempDir()
	for _, c := range []struct {
		name string
		args []string
		want string
	}{
		{"space after a comma", []string{"run", "--device", "ssh", "--domains", "a.example.com,", "b.example.com", "--staging"}, `unexpected "b.example.com"`},
		{"verify false", []string{"install", "--device", "ssh", "--verify", "false"}, `unexpected "false"`},
		{"csr", []string{"csr", "--device", "idrac", "extra"}, `unexpected "extra"`},
		{"import", []string{"import", "--device", "idrac", "extra"}, `unexpected "extra"`},
		{"verify", []string{"verify", "--addr", "a:443", "extra"}, `unexpected "extra"`},
		{"negative verify timeout", []string{"install", "--device", "ssh", "--verify-timeout", "-1s"}, "more than 0"},
		{"zero verify timeout", []string{"run", "--device", "ssh", "--verify-timeout", "0"}, "more than 0"},
		{"zero import timeout", []string{"import", "--device", "idrac", "--verify-timeout", "0s"}, "more than 0"},
		{"zero check timeout", []string{"verify", "--addr", "a:443", "--timeout", "0"}, "more than 0"},
	} {
		code, out := runCLIChild(t, dir, c.args, nil)
		if code != 2 || !strings.Contains(out, c.want) {
			t.Errorf("%s: exit %d, output %q; want 2 and %q", c.name, code, out, c.want)
		}
	}
}

func TestCheckPair(t *testing.T) {
	leaf, chain, key := testcert.Issued(false, "pair.example.test")
	_, _, otherKey := testcert.Issued(false, "other.example.test")
	// A combined file with the key first: only the certificates stay.
	c := certpush.Certificate{CertPEM: append(append([]byte{}, key...), leaf...), ChainPEM: append(append([]byte{}, chain...), key...), KeyPEM: key}
	if err := checkPair(&c); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(c.FullChain()), "PRIVATE KEY") {
		t.Fatal("the private key stayed in the certificate or chain")
	}
	if !strings.HasPrefix(string(c.CertPEM), "-----BEGIN CERTIFICATE") {
		t.Fatalf("certificate = %q", c.CertPEM)
	}
	c = certpush.Certificate{CertPEM: leaf, KeyPEM: otherKey}
	if err := checkPair(&c); err == nil || !strings.Contains(err.Error(), "doesn't belong") {
		t.Fatalf("a key of another certificate: got %v", err)
	}
	c = certpush.Certificate{CertPEM: key, KeyPEM: key}
	if err := checkPair(&c); err == nil {
		t.Fatal("no certificate in --cert: want an error")
	}
}
