package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"testing"
)

func TestLegoHookPaths(t *testing.T) {
	for name, c := range map[string]struct {
		env               map[string]string
		wantCert, wantKey string
	}{
		"lego v5": {map[string]string{"LEGO_HOOK_CERT_PATH": "/v5/a.crt", "LEGO_HOOK_CERT_KEY_PATH": "/v5/a.key"}, "/v5/a.crt", "/v5/a.key"},
		"lego v4": {map[string]string{"LEGO_CERT_PATH": "/v4/a.crt", "LEGO_CERT_KEY_PATH": "/v4/a.key"}, "/v4/a.crt", "/v4/a.key"},
		"both, v5 wins": {map[string]string{
			"LEGO_HOOK_CERT_PATH": "/v5/a.crt", "LEGO_HOOK_CERT_KEY_PATH": "/v5/a.key",
			"LEGO_CERT_PATH": "/v4/a.crt", "LEGO_CERT_KEY_PATH": "/v4/a.key"}, "/v5/a.crt", "/v5/a.key"},
		"neither": {map[string]string{}, "", ""},
	} {
		cert, key := legoHookPaths(func(k string) string { return c.env[k] })
		if cert != c.wantCert || key != c.wantKey {
			t.Errorf("%s: got %q %q, want %q %q", name, cert, key, c.wantCert, c.wantKey)
		}
	}
}

func TestLegoHookPathsSameVersion(t *testing.T) {
	// A v5 certificate path never pairs with a v4 key path.
	env := map[string]string{"LEGO_HOOK_CERT_PATH": "/v5/a.crt", "LEGO_CERT_KEY_PATH": "/v4/a.key"}
	cert, key := legoHookPaths(func(k string) string { return env[k] })
	if cert != "/v5/a.crt" || key != "" {
		t.Fatalf("got %q %q, want the v5 certificate and no key", cert, key)
	}
}

func TestTraditionalKey(t *testing.T) {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for name, c := range map[string]struct {
		key      any
		wantType string
	}{"rsa": {rsaKey, "RSA PRIVATE KEY"}, "ec": {ecKey, "EC PRIVATE KEY"}} {
		der, err := x509.MarshalPKCS8PrivateKey(c.key)
		if err != nil {
			t.Fatal(err)
		}
		out, err := traditionalKey(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		b, _ := pem.Decode(out)
		if b == nil || b.Type != c.wantType {
			t.Fatalf("%s: got %v, want %s", name, b, c.wantType)
		}
		var got any
		if c.wantType == "RSA PRIVATE KEY" {
			got, err = x509.ParsePKCS1PrivateKey(b.Bytes)
		} else {
			got, err = x509.ParseECPrivateKey(b.Bytes)
		}
		if err != nil || !got.(interface{ Equal(crypto.PrivateKey) bool }).Equal(c.key) {
			t.Fatalf("%s: converted key differs: %v", name, err)
		}
		// Already in that form: unchanged.
		if again, _ := traditionalKey(out); string(again) != string(out) {
			t.Fatalf("%s: a traditional key was changed", name)
		}
	}
	if _, err := traditionalKey([]byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")); err == nil {
		t.Fatal("a broken PKCS #8 key: want an error")
	}
}
