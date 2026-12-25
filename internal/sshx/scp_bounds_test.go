package sshx

import (
	"bufio"
	"strings"
	"testing"
)

func TestSCPHeaderBounds(t *testing.T) {
	for line, ok := range map[string]bool{
		"C0644 12 a.pem\n":       true,
		"C0644 0 a.pem\n":        true,
		"C0644 -1 a.pem\n":       false,
		"C0644 99999999 a.pem\n": false,
		"C0644 x a.pem\n":        false,
		"C0644\n":                false,
	} {
		_, err := scpSize(line)
		if (err == nil) != ok {
			t.Errorf("%q: err %v", line, err)
		}
		if err != nil && strings.Contains(err.Error(), "a.pem") {
			t.Errorf("%q: the device's header is quoted in %v", line, err)
		}
	}
	if _, err := readSCPLine(bufio.NewReader(strings.NewReader(strings.Repeat("C", 5000)))); err == nil {
		t.Fatal("a header line without end: want an error")
	}
}
