package apisix

import (
	"net/http"
	"testing"
)

func TestNewRefusesBadSettings(t *testing.T) {
	good := Config{BaseURL: "https://apisix.example.test:9180", APIKey: "k", SSLID: "certpush-site", VerifyAddr: "site.example.test:9443"}
	if _, err := New(good); err != nil {
		t.Fatalf("good settings refused: %v", err)
	}
	for name, change := range map[string]func(*Config){
		"http admin URL":       func(c *Config) { c.BaseURL = "http://apisix.example.test:9180" },
		"credentials in URL":   func(c *Config) { c.BaseURL = "https://u:p@apisix.example.test:9180" },
		"query in URL":         func(c *Config) { c.BaseURL = "https://apisix.example.test:9180/?x=1" },
		"no API key":           func(c *Config) { c.APIKey = "  " },
		"SSL ID with a slash":  func(c *Config) { c.SSLID = "a/b" },
		"empty SSL ID":         func(c *Config) { c.SSLID = "" },
		"verify without port":  func(c *Config) { c.VerifyAddr = "site.example.test" },
		"verify port too big":  func(c *Config) { c.VerifyAddr = "site.example.test:70000" },
		"verify host has path": func(c *Config) { c.VerifyAddr = "site/x:443" },
	} {
		c := good
		change(&c)
		if _, err := New(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestNewInsecureSkipsOnlyCertificateChecks(t *testing.T) {
	for _, insecure := range []bool{false, true} {
		d, err := New(Config{BaseURL: "https://apisix.example.test:9180", APIKey: "k", SSLID: "s", VerifyAddr: "h:9443", Insecure: insecure})
		if err != nil {
			t.Fatal(err)
		}
		tr, ok := d.client.Transport.(*http.Transport)
		if !ok || tr.TLSClientConfig == nil || tr.TLSClientConfig.InsecureSkipVerify != insecure {
			t.Errorf("Insecure=%v: transport doesn't match", insecure)
		}
		if d.endpoint != "https://apisix.example.test:9180/apisix/admin/ssls/s" {
			t.Errorf("endpoint %q", d.endpoint)
		}
	}
}
