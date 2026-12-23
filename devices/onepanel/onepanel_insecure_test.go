package onepanel

import (
	"net/http"
	"testing"
)

func TestNewInsecureSkipsOnlyCertificateChecks(t *testing.T) {
	for _, insecure := range []bool{false, true} {
		d, err := New(Config{BaseURL: "https://panel.example.test:10086", APIKey: "k", WebsiteID: 3, VerifyAddr: "site.example.test:443", Insecure: insecure})
		if err != nil {
			t.Fatal(err)
		}
		tr, ok := d.client.Transport.(*http.Transport)
		if !ok || tr.TLSClientConfig == nil || tr.TLSClientConfig.InsecureSkipVerify != insecure {
			t.Errorf("Insecure=%v: transport doesn't match", insecure)
		}
	}
	// Still HTTPS only.
	if _, err := New(Config{BaseURL: "http://panel.example.test:10086", APIKey: "k", WebsiteID: 3, VerifyAddr: "h:443", Insecure: true}); err == nil {
		t.Error("an http panel URL was accepted")
	}
}
