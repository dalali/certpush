package devmsg

import (
	"strings"
	"testing"
)

func TestShort(t *testing.T) {
	for name, c := range map[string]struct{ in, want string }{
		"empty":     {" \n\t", ""},
		"plain":     {"  bad request\n", "bad request"},
		"one line":  {"line one\r\nline two\x1b[2Jthree", "line one line two [2Jthree"},
		"pem":       {"refused: -----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY----- done", "refused: [PEM removed] done"},
		"open pem":  {"echo -----BEGIN CERTIFICATE-----\nMIIB", "echo [PEM removed]"},
		"two pem":   {"-----BEGIN A-----x-----END A----- and -----BEGIN B-----y-----END B-----", "[PEM removed] and [PEM removed]"},
		"wrong end": {"-----BEGIN PRIVATE KEY-----x-----END CERTIFICATE----- secret", "[PEM removed]"},
		"blob":      {"key was " + strings.Repeat("QUJD", 20) + " rejected", "key was [data removed] rejected"},
		"words":     {"certificate-chain-does-not-match-the-private-key", "certificate-chain-does-not-match-the-private-key"},
		"bad utf-8": {"a\xffb", "a?b"},
	} {
		if got := Short(c.in); got != c.want {
			t.Errorf("%s: Short(%q) = %q, want %q", name, c.in, got, c.want)
		}
	}
}

func TestShortCutsByCharacter(t *testing.T) {
	got := Short(strings.Repeat("é", Max+10))
	if !strings.HasSuffix(got, "...") || len([]rune(got)) != Max {
		t.Fatalf("got %d characters", len([]rune(got)))
	}
	if got := Short(strings.Repeat("é", Max)); got != strings.Repeat("é", Max) {
		t.Fatal("cut text that fits")
	}
}
