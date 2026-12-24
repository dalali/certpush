package portainer

import (
	"net/http"
	"testing"
)

func TestNewInsecureSkipsOnlyCertificateChecks(t *testing.T) {
	for _, insecure := range []bool{false, true} {
		d, err := New(Config{BaseURL: "https://portainer.example.test:9443", APIKey: "k", Insecure: insecure})
		if err != nil {
			t.Fatal(err)
		}
		tr, ok := d.client.Transport.(*http.Transport)
		if !ok || tr.TLSClientConfig == nil || tr.TLSClientConfig.InsecureSkipVerify != insecure {
			t.Errorf("Insecure=%v: transport doesn't match", insecure)
		}
		if d.Address() != "portainer.example.test:9443" {
			t.Errorf("address %q", d.Address())
		}
	}
	if _, err := New(Config{BaseURL: "http://portainer.example.test:9000", APIKey: "k", Insecure: true}); err == nil {
		t.Error("an http URL was accepted")
	}
}
