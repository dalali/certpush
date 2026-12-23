package kemp

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The LoadMaster's own error text can echo what it was sent; neither the API
// key nor the password may reach the error, as sent or URL-encoded.
func TestDeviceErrorsAreRedacted(t *testing.T) {
	cases := []struct {
		name string
		cfg  Config
		body string
		code int
	}{
		{"api key in an XML error", Config{APIKey: "key+with/specials"}, `<Response stat="422" code="fail"><Error>rejected key+with/specials</Error></Response>`, 422},
		{"encoded api key in an XML error", Config{APIKey: "key+with/specials"}, `<Response stat="422" code="fail"><Error>rejected apikey=key%2Bwith%2Fspecials</Error></Response>`, 422},
		{"password in a plain error", Config{Username: "bal", Password: "pa ss&word"}, `bad login pa ss&word`, 500},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(c.code)
				_, _ = io.WriteString(w, c.body)
			}))
			defer srv.Close()
			cfg := c.cfg
			cfg.BaseURL, cfg.CertName, cfg.HTTPSAddr, cfg.HTTPClient = srv.URL, "app", "lb.example.com:443", srv.Client()
			d, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(context.Background(), cert())
			if err == nil {
				t.Fatal("want an error")
			}
			for _, secret := range []string{"key+with/specials", "key%2Bwith%2Fspecials", "pa ss&word"} {
				if strings.Contains(err.Error(), secret) {
					t.Fatalf("error shows a secret: %v", err)
				}
			}
		})
	}
}
