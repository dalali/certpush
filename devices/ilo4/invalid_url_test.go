package ilo4

import (
	"strings"
	"testing"
)

// New refuses a base URL with no usable scheme or host, and the error
// leaves out the password that such a URL may hold.
func TestNewRefusesInvalidURLWithoutShowingPassword(t *testing.T) {
	const secret = "s3cret-pw"
	login := "admin:" + secret + "@"
	for _, raw := range []string{
		"https://" + login,                          // no host
		"https://" + login + "/fake/path",           // no host, a path
		"https://" + login + "host.example.test:9x", // a port that isn't a number
		login + "host.example.test",                 // no scheme
	} {
		d, err := New(Config{BaseURL: raw, Username: "admin", Password: secret})
		if err == nil {
			t.Errorf("New accepted an invalid URL (device %v)", d != nil)
			continue
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("the error shows the password: %v", err)
		}
		if !strings.Contains(err.Error(), "invalid URL") {
			t.Errorf("err = %v, want it to say the URL is invalid", err)
		}
	}
}

func TestPlainHTTPRefusedWithoutShowingPassword(t *testing.T) {
	raw := "http://admin:s3cret-pw" + "@" + "ilo.example.test"
	_, err := New(Config{BaseURL: raw, Username: "a", Password: "b"})
	if err == nil || strings.Contains(err.Error(), "s3cret-pw") {
		t.Fatalf("got %v; want an https error without the password", err)
	}
}
