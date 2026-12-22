package sshx

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// A server with several host keys must be asked for the type known_hosts
// holds; found against real OpenSSH, which offered ECDSA while known_hosts
// held only ed25519 and Go reported "key mismatch".
func TestHostKeyAlgorithms(t *testing.T) {
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	ed, _ := ssh.NewPublicKey(edPub)
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	rs, _ := ssh.NewPublicKey(&rk.PublicKey)
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ec, _ := ssh.NewPublicKey(&ek.PublicKey)

	dir := t.TempDir()
	write := func(lines ...string) ssh.HostKeyCallback {
		p := filepath.Join(dir, "kh")
		data := ""
		for _, l := range lines {
			data += l + "\n"
		}
		if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		cb, err := knownhosts.New(p)
		if err != nil {
			t.Fatal(err)
		}
		return cb
	}

	cb := write(knownhosts.Line([]string{"10.0.0.5"}, ed), knownhosts.Line([]string{"10.0.0.6"}, ec))
	if got := HostKeyAlgorithms(cb, "10.0.0.5:22"); !reflect.DeepEqual(got, []string{ssh.KeyAlgoED25519}) {
		t.Errorf("ed25519 only: got %v", got)
	}
	cb = write(knownhosts.Line([]string{"[10.0.0.5]:2222"}, rs), knownhosts.Line([]string{"[10.0.0.5]:2222"}, ec))
	want := []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA, ssh.KeyAlgoECDSA256}
	if got := HostKeyAlgorithms(cb, "10.0.0.5:2222"); !reflect.DeepEqual(got, want) {
		t.Errorf("rsa+ecdsa: got %v, want %v", got, want)
	}
	if got := HostKeyAlgorithms(cb, "10.0.0.9:22"); got != nil {
		t.Errorf("unknown host: got %v, want nil", got)
	}
}
