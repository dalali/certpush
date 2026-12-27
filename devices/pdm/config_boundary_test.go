package pdm

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConfiguredCAFileMustLoad(t *testing.T) {
	dir := t.TempDir()
	badFile := filepath.Join(dir, "not-a-certificate.pem")
	if err := os.WriteFile(badFile, []byte("synthetic invalid trust material"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, path, want string
	}{
		{"missing", filepath.Join(dir, "missing.pem"), "pdm: could not read CA file"},
		{"not a certificate", badFile, "pdm: could not load CA file into the trust store"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, err := New(Config{BaseURL: "https://pdm.example.test", TokenID: fixtureToken, TokenSecret: fixtureSecret, CAFile: tc.path})
			if d != nil || err == nil || err.Error() != tc.want {
				t.Fatal("configured trust material must load or initialization must fail without exposing the local path")
			}
		})
	}
}

// The documented token header uses a colon to separate the identifier and secret.
// https://pdm.proxmox.com/docs/access-control.html#api-tokens
func TestTokenPartsMustBePresentAndUnambiguous(t *testing.T) {
	for _, tc := range []struct {
		name, id, secret string
	}{
		{"missing identifier", "", fixtureSecret},
		{"missing secret", fixtureToken, ""},
		{"identifier contains separator", fixtureToken + ":", fixtureSecret},
		{"secret contains separator", fixtureToken, fixtureSecret + ":extra"},
		{"secret contains whitespace", fixtureToken, fixtureSecret + " extra"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, err := New(Config{BaseURL: "https://pdm.example.test", TokenID: tc.id, TokenSecret: tc.secret})
			if d != nil || err == nil || !strings.Contains(err.Error(), "valid API token ID and secret are required") {
				t.Fatal("expected constructor to reject invalid token parts")
			}
			if strings.Contains(err.Error(), fixtureToken) || strings.Contains(err.Error(), fixtureSecret) {
				t.Fatal("configuration diagnostic contains token material")
			}
		})
	}
}
