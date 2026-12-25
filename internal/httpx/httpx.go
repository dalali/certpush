// Package httpx holds the small HTTP helpers shared by the API-based
// providers.
package httpx

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"time"

	"github.com/dalali/certpush/internal/devmsg"
)

// Client returns an HTTP client. insecure skips TLS verification, which is
// usually needed on the first run while a device still has its factory
// certificate. The client refuses redirects that change scheme or host, so
// credential headers (X-NITRO-PASS, X-PAN-KEY, X-API-Key and the like) and
// request bodies holding private keys never follow a redirect to another
// host or to plain http.
func Client(insecure bool) *http.Client {
	return SameHostRedirects(&http.Client{
		Timeout: 90 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyFromEnvironment,
			TLSClientConfig: &tls.Config{InsecureSkipVerify: insecure}, //nolint:gosec // explicit opt-in
		},
	})
}

// SameHostRedirects returns a copy of c that refuses redirects to another
// scheme or host. Go forwards custom headers on same-host redirects and, on
// 307/308, the request body too; a redirect elsewhere could leak them.
func SameHostRedirects(c *http.Client) *http.Client {
	cc := *c
	prev := c.CheckRedirect
	cc.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != via[0].URL.Scheme || !strings.EqualFold(req.URL.Host, via[0].URL.Host) {
			return redirectRefused{fmt.Sprintf("refusing redirect from %s://%s to %s://%s",
				via[0].URL.Scheme, via[0].URL.Host, req.URL.Scheme, req.URL.Host)}
		}
		if prev != nil {
			return prev(req, via)
		}
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		return nil
	}
	return &cc
}

// redirectRefused is the error for a redirect to another scheme or host.
type redirectRefused struct{ msg string }

func (e redirectRefused) Error() string         { return e.msg }
func (e redirectRefused) RedirectRefused() bool { return true }

// ParseBase parses a base URL such as https://nas01.example.com:5001.
func ParseBase(provider, raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimRight(raw, "/"))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("%s: invalid URL %s", provider, ShowURL(raw))
	}
	return u, nil
}

// RequireHTTPS refuses a base URL that isn't https://, for devices that
// always serve their API over HTTPS: over http:// the login, and often the
// private key, would cross the network unencrypted.
func RequireHTTPS(provider string, u *url.URL) error {
	if u.Scheme != "https" {
		return fmt.Errorf("%s: use an https:// URL: the device serves its API over HTTPS, and over %s:// the login and the private key would cross the network unencrypted", provider, u.Scheme)
	}
	return nil
}

// ShowURL quotes a URL for an error message without any password in it,
// which a user may have put in the address.
func ShowURL(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.User != nil {
		return fmt.Sprintf("%q", u.Redacted())
	}
	if strings.Contains(raw, "@") {
		return "(not shown: it holds an @, which may be a login)"
	}
	return fmt.Sprintf("%q", raw)
}

// HostPort returns host:port for a base URL, using defPort when the URL has
// none.
func HostPort(u *url.URL, defPort string) string {
	if u.Port() != "" {
		return u.Host
	}
	return net.JoinHostPort(u.Hostname(), defPort)
}

// ConnectionDropped reports whether err means the server closed the
// connection before answering, as a web server does when a request makes it
// restart itself.
func ConnectionDropped(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) ||
		errors.Is(err, syscall.ECONNRESET)
}

// StatusError is returned for HTTP responses outside 2xx.
type StatusError struct {
	Code int
	Body string
}

// HTTPStatus lets devmsg.Upload report the status without the body.
func (e *StatusError) HTTPStatus() int { return e.Code }

// SafeError is the error without the body, for devmsg.Upload.
func (e *StatusError) SafeError() string { return fmt.Sprintf("HTTP %d", e.Code) }

func (e *StatusError) Error() string {
	b := devmsg.Short(e.Body)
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
