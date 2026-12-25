package main

import "testing"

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
