package httpx

import (
	"errors"
	"net/http"
	"strings"
	"testing"
)

func TestParseBaseHidesPassword(t *testing.T) {
	for _, raw := range []string{"https://admin:s3cret-pw" + "@", "admin:s3cret-pw" + "@host:443", "https://admin:s3cret-pw" + "@host:443/%zz"} {
		_, err := ParseBase("fake", raw)
		if err == nil || strings.Contains(err.Error(), "s3cret-pw") {
			t.Errorf("%q: got %v; want an error without the password", raw, err)
		}
	}
}

// A redirect from https to http on the same host is refused.
func TestRedirectToPlainHTTPSameHostRefused(t *testing.T) {
	c := SameHostRedirects(&http.Client{})
	from, _ := http.NewRequest(http.MethodGet, "https://device.example:443/a", nil)
	to, _ := http.NewRequest(http.MethodGet, "http://device.example:443/a", nil)
	err := c.CheckRedirect(to, []*http.Request{from})
	var rr interface{ RedirectRefused() bool }
	if err == nil || !errors.As(err, &rr) {
		t.Fatalf("https to http: got %v, want a refused redirect", err)
	}
	same, _ := http.NewRequest(http.MethodGet, "https://DEVICE.example:443/b", nil)
	if err := c.CheckRedirect(same, []*http.Request{from}); err != nil {
		t.Fatalf("same scheme and host: %v", err)
	}
}
