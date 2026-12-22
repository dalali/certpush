// Package httpx holds the small HTTP helpers shared by the API-based
// providers.
package httpx

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Client returns an HTTP client. insecure skips TLS verification, which is
// usually needed on the first run while a device still has its factory
// certificate.
func Client(insecure bool) *http.Client {
	return &http.Client{
		Timeout: 90 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyFromEnvironment,
			TLSClientConfig: &tls.Config{InsecureSkipVerify: insecure}, //nolint:gosec // explicit opt-in
		},
	}
}

// ParseBase parses a base URL such as https://nas01.example.com:5001.
func ParseBase(provider, raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimRight(raw, "/"))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("%s: invalid URL %q", provider, raw)
	}
	return u, nil
}

// HostPort returns host:port for a base URL, using defPort when the URL has
// none.
func HostPort(u *url.URL, defPort string) string {
	if u.Port() != "" {
		return u.Host
	}
	return net.JoinHostPort(u.Hostname(), defPort)
}

// StatusError is returned for HTTP responses outside 2xx.
type StatusError struct {
	Code int
	Body string
}

func (e *StatusError) Error() string {
	b := strings.TrimSpace(e.Body)
	if len(b) > 300 {
		b = b[:300] + "..."
	}
	if b == "" {
		return fmt.Sprintf("HTTP %d", e.Code)
	}
	return fmt.Sprintf("HTTP %d: %s", e.Code, b)
}

// Do sends req and returns the body. Non-2xx answers become *StatusError.
func Do(client *http.Client, req *http.Request) ([]byte, error) {
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return data, &StatusError{Code: resp.StatusCode, Body: string(data)}
	}
	return data, nil
}

// JSON sends body as JSON (when not nil) with the given headers and decodes
// the answer into out (when not nil).
func JSON(ctx context.Context, client *http.Client, method, endpoint string, headers map[string]string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, rd)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	data, err := Do(client, req)
	if err != nil {
		return err
	}
	if out != nil && len(bytes.TrimSpace(data)) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("unexpected answer from %s: %w", req.URL.Path, err)
		}
	}
	return nil
}

// Stamp returns a timestamp for unique object names, for example
// 20270210-031500.
func Stamp(t time.Time) string { return t.UTC().Format("20060102-150405") }
