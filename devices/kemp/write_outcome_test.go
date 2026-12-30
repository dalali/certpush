package kemp

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/httpx"
)

type writeFixtureTransport func(*http.Request) (*http.Response, error)

func (f writeFixtureTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

const fixturePrivateText = "untrusted-fixture-opaque-marker"
const fixtureSuccessReceipt = `<Response stat="200" code="ok"><Success>accepted</Success></Response>`
const fixtureFailReceipt = `<Response stat="422" code="fail"><Error>` + fixturePrivateText + `</Error></Response>`

func checkWriteFixtureError(t *testing.T, err error, status int, unknown, refused bool, marker error) {
	t.Helper()
	if err == nil {
		t.Fatal("missing error")
	}
	if errors.Is(err, certpush.ErrOutcomeUnknown) != unknown {
		t.Errorf("unexpected disposition: %v", err)
	}
	var refusal interface{ DeviceRefused() }
	if errors.As(err, &refusal) != refused {
		t.Errorf("unexpected explicit refusal marker: %v", err)
	}
	if marker != nil && !errors.Is(err, marker) {
		t.Errorf("missing marker %v: %v", marker, err)
	}
	var se devmsg.HTTPStatuser
	if status != 0 && (!errors.As(err, &se) || se.HTTPStatus() != status) {
		t.Errorf("want actual status %d: %v", status, err)
	}
	var he *httpx.StatusError
	if errors.As(err, &he) && len(he.Body) != 0 {
		t.Error("raw status body preserved")
	}
	var walk func(error)
	walk = func(e error) {
		if e == nil {
			return
		}
		if strings.Contains(e.Error(), fixturePrivateText) {
			t.Error("untrusted text retained")
		}
		if many, ok := e.(interface{ Unwrap() []error }); ok {
			for _, child := range many.Unwrap() {
				walk(child)
			}
		} else {
			walk(errors.Unwrap(e))
		}
	}
	walk(err)
}

func fixtureListResponse(r *http.Request) *http.Response {
	body := listOf("fixture-vs")
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header), ContentLength: int64(len(body)), Request: r}
}

func TestKempWriteReceiptDisposition(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  int
		body    string
		unknown bool
		success bool
		app     string
		length  int64
	}{
		{"confirmed", 200, fixtureSuccessReceipt, false, true, "", 0},
		{"confirmed Latin1", 200, `<?xml version="1.0" encoding="ISO-8859-1"?>` + fixtureSuccessReceipt + "\n<!-- fixture -->", false, true, "", 0},
		{"http refusal", 422, fixtureFailReceipt, false, false, "", 0},
		{"login refusal", 401, fixtureFailReceipt, false, false, "", 0},
		{"contradictory XML refusal", 200, fixtureFailReceipt, true, false, "422", 0},
		{"xml refusal without stat", 200, `<Response code="fail"><Error>` + fixturePrivateText + `</Error></Response>`, false, false, "", 0},
		{"xml error only", 200, `<Response><Error>` + fixturePrivateText + `</Error></Response>`, false, false, "", 0},
		{"server refusal", 500, fixtureFailReceipt, true, false, "", 0},
		{"gateway refusal", 502, fixtureFailReceipt, true, false, "", 0},
		{"unavailable", 503, fixturePrivateText, true, false, "", 0},
		{"gateway timeout", 504, fixtureFailReceipt, true, false, "", 0},
		{"request timeout", 408, fixtureFailReceipt, true, false, "", 0},
		{"created", 201, fixtureSuccessReceipt, true, false, "", 0},
		{"accepted", 202, fixtureSuccessReceipt, true, false, "", 0},
		{"xml server error", 200, `<Response stat="500" code="fail"><Error>` + fixturePrivateText + `</Error></Response>`, true, false, "500", 0},
		{"duplicate status", 200, `<Response stat="500" stat="200" code="ok"><Success/></Response>`, true, false, "", 0},
		{"duplicate code", 200, `<Response stat="200" code="fail" code="ok"><Success/></Response>`, true, false, "", 0},
		{"duplicate success", 200, `<Response stat="200" code="ok"><Success/><Success/></Response>`, true, false, "", 0},
		{"contradictory", 200, `<Response stat="200" code="ok"><Error/><Success/></Response>`, true, false, "", 0},
		{"malformed", 200, `<Response stat="200" code="ok"><Success>`, true, false, "", 0},
		{"trailing junk", 200, fixtureSuccessReceipt + fixturePrivateText, true, false, "", 0},
		{"leading junk", 200, fixturePrivateText + fixtureSuccessReceipt, true, false, "", 0},
		{"unexpected structure", 200, `<Response stat="200" code="ok"><Success/><Other><Error/></Other></Response>`, true, false, "", 0},
		{"truncated length", 200, fixtureSuccessReceipt, true, false, "", 1000},
		{"oversize", 200, fixtureSuccessReceipt + strings.Repeat(" ", 8<<20), true, false, "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			given := cert()
			given.ChainPEM = nil
			calls, lists := 0, 0
			c := &http.Client{Transport: writeFixtureTransport(func(r *http.Request) (*http.Response, error) {
				if r.Method == http.MethodGet && r.URL.Path == "/access/listcert" {
					lists++
					return fixtureListResponse(r), nil
				}
				calls++
				if r.Method != "POST" || r.URL.Path != "/access/addcert" {
					t.Error("unexpected request")
				}
				n := tc.length
				if n == 0 {
					n = int64(len(tc.body))
				}
				return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(tc.body)), Header: make(http.Header), ContentLength: n}, nil
			})}
			d, err := New(Config{BaseURL: "https://fixture.example.test", APIKey: fixturePrivateText, CertName: "fixture-vs", HTTPSAddr: "fixture.example.test:443", HTTPClient: c})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(t.Context(), given)
			if tc.success {
				if err != nil {
					t.Fatal(err)
				}
			} else {
				checkWriteFixtureError(t, err, tc.status, tc.unknown, !tc.unknown, nil)
				if tc.app != "" {
					var code devmsg.VendorCoder
					if !errors.As(err, &code) || code.VendorCode() != tc.app {
						t.Errorf("want XML status %s: %v", tc.app, err)
					}
				}
			}
			if calls != 1 || lists != 1 {
				t.Errorf("want one list and one write, got lists=%d writes=%d", lists, calls)
			}
		})
	}
}

func TestKempWriteTransportDisposition(t *testing.T) {
	for _, tc := range []struct {
		name                               string
		err                                error
		marker                             error
		cancelBefore, cancelAfter, unknown bool
	}{
		{"pre-cancel", nil, context.Canceled, true, false, false},
		{"drop", fmt.Errorf("%s: %w", fixturePrivateText, io.ErrUnexpectedEOF), io.ErrUnexpectedEOF, false, false, true},
		{"opaque", errors.New(fixturePrivateText), nil, false, false, true},
		{"opaque transport dial refusal", &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}, syscall.ECONNREFUSED, false, false, true},
		{"opaque transport TLS hostname mismatch", x509.HostnameError{Certificate: &x509.Certificate{DNSNames: []string{fixturePrivateText}}, Host: fixturePrivateText}, nil, false, false, true},
		{"source timeout", fmt.Errorf("%s: %w", fixturePrivateText, context.DeadlineExceeded), context.DeadlineExceeded, false, false, true},
		{"caller cancel", errors.New(fixturePrivateText), context.Canceled, false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			given := cert()
			given.ChainPEM = nil
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.cancelBefore {
				cancel()
			}
			calls, lists := 0, 0
			c := &http.Client{Transport: writeFixtureTransport(func(r *http.Request) (*http.Response, error) {
				if r.Method == http.MethodGet && r.URL.Path == "/access/listcert" {
					lists++
					return fixtureListResponse(r), nil
				}
				calls++
				if tc.cancelAfter {
					cancel()
				}
				return nil, tc.err
			})}
			d, err := New(Config{BaseURL: "https://fixture.example.test", APIKey: fixturePrivateText, CertName: "fixture-vs", HTTPSAddr: "fixture.example.test:443", HTTPClient: c})
			if err != nil {
				t.Fatal(err)
			}
			checkWriteFixtureError(t, d.Install(ctx, given), 0, tc.unknown, false, tc.marker)
			want := 1
			if tc.cancelBefore {
				want = 0
			}
			if calls != want || lists != want {
				t.Errorf("requests: got lists=%d writes=%d want %d each", lists, calls, want)
			}
		})
	}
}

func TestKempWriteNoRedirectReplay(t *testing.T) {
	for _, status := range []int{307, 308} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			given := cert()
			given.ChainPEM = nil
			var calls, lists atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet && r.URL.Path == "/access/listcert" {
					lists.Add(1)
					_, _ = io.WriteString(w, listOf("fixture-vs"))
					return
				}
				calls.Add(1)
				if r.URL.Path != "/access/addcert" {
					t.Error("replayed write")
					w.WriteHeader(200)
					return
				}
				w.Header().Set("Location", "/replayed")
				w.WriteHeader(status)
			}))
			defer srv.Close()
			c := srv.Client()
			c.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("caller redirect policy invoked"); return nil }
			d, err := New(Config{BaseURL: srv.URL, APIKey: fixturePrivateText, CertName: "fixture-vs", HTTPSAddr: "fixture.example.test:443", HTTPClient: c})
			if err != nil {
				t.Fatal(err)
			}
			checkWriteFixtureError(t, d.Install(t.Context(), given), status, true, false, nil)
			if calls.Load() != 1 || lists.Load() != 1 {
				t.Errorf("requests: lists=%d writes=%d", lists.Load(), calls.Load())
			}
		})
	}
}

func TestKempWriteIntermediateDisposition(t *testing.T) {
	given := issuedForTest(false)
	block, _ := pem.Decode(given.ChainPEM)
	exact := base64.StdEncoding.EncodeToString(block.Bytes)
	for _, tc := range []struct {
		name, read string
		cancelRead bool
		readStatus int
		wantLeaf   bool
		readLength int64
		redirect   bool
	}{
		{"uncertain missing", fixturePrivateText, false, 404, false, 0, false},
		{"uncertain exact", `<Response stat="200" code="ok"><Success><Data><certificate>` + exact + `</certificate></Data></Success></Response>`, false, 200, true, 0, false},
		{"caller cancelled readback", fixturePrivateText, true, 404, false, 0, false},
		{name: "partial exact readback", read: `<Response stat="200" code="ok"><Success><Data><certificate>` + exact + `</certificate></Data></Success></Response>`, readStatus: 206},
		{name: "redirected exact readback", readStatus: 302, redirect: true},
		{name: "oversize exact readback", read: `<Response stat="200" code="ok"><Success><Data><certificate>` + exact + `</certificate></Data></Success></Response>` + strings.Repeat(" ", maxWriteReceipt) + "x", readStatus: 200},
		{name: "truncated framed exact readback", read: `<Response stat="200" code="ok"><Success><Data><certificate>` + exact + `</certificate></Data></Success></Response>`, readLength: int64(len(exact) + 1000), readStatus: 200},
		{name: "duplicate exact certificate", read: `<Response stat="200" code="ok"><Success><Data><certificate>different</certificate><certificate>` + exact + `</certificate></Data></Success></Response>`, readStatus: 200},
		{name: "duplicate readback status", read: `<Response stat="422" stat="200" code="ok"><Success><Data><certificate>` + exact + `</certificate></Data></Success></Response>`, readStatus: 200},
		{name: "invalid base64 suffix", read: `<Response stat="200" code="ok"><Success><Data><certificate>` + exact + `!</certificate></Data></Success></Response>`, readStatus: 200},
		{name: "PEM trailing data", read: `<Response stat="200" code="ok"><Success><Data><certificate>` + string(given.ChainPEM) + `junk</certificate></Data></Success></Response>`, readStatus: 200},
		{name: "PEM leading data", read: `<Response stat="200" code="ok"><Success><Data><certificate>junk
` + string(given.ChainPEM) + `</certificate></Data></Success></Response>`, readStatus: 200},
		{name: "PEM multiple blocks", read: `<Response stat="200" code="ok"><Success><Data><certificate>` + string(given.ChainPEM) + string(given.ChainPEM) + `</certificate></Data></Success></Response>`, readStatus: 200},
		{name: "malformed PEM block before exact", read: `<Response stat="200" code="ok"><Success><Data><certificate>` + "-----BEGIN CERTIFICATE-----\n!\n-----END CERTIFICATE-----\n" + string(given.ChainPEM) + `</certificate></Data></Success></Response>`, readStatus: 200},
		{name: "exact PEM", read: `<Response stat="200" code="ok"><Success><Data><certificate>` + string(given.ChainPEM) + `</certificate></Data></Success></Response>`, readStatus: 200, wantLeaf: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var requests []string
			c := &http.Client{Transport: writeFixtureTransport(func(r *http.Request) (*http.Response, error) {
				request := r.Method + " " + r.URL.Path
				requests = append(requests, request)
				status, body := 200, fixtureSuccessReceipt
				switch request {
				case "GET /access/listcert":
					return fixtureListResponse(r), nil
				case "POST /access/addintermediate":
					status, body = 502, fixtureFailReceipt
				case "GET /access/readintermediate":
					status, body = tc.readStatus, tc.read
					if tc.cancelRead {
						cancel()
					}
				case "POST /access/addcert":
				default:
					t.Error("unexpected request")
				}
				resp := &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header), ContentLength: int64(len(body))}
				if request == "GET /access/readintermediate" {
					if tc.readLength > 0 {
						resp.ContentLength = tc.readLength
					}
					if tc.redirect {
						resp.Header.Set("Location", "/unexpected-readback")
					}
				}
				return resp, nil
			})}
			d, err := New(Config{BaseURL: "https://fixture.example.test", APIKey: fixturePrivateText, CertName: "fixture-vs", HTTPSAddr: "fixture.example.test:443", HTTPClient: c})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(ctx, given)
			if tc.wantLeaf {
				if err != nil {
					t.Fatal(err)
				}
			} else {
				var marker error
				if tc.cancelRead {
					marker = context.Canceled
				}
				checkWriteFixtureError(t, err, 502, true, false, marker)
			}
			want := "GET /access/listcert,POST /access/addintermediate,GET /access/readintermediate"
			if tc.wantLeaf {
				want += ",POST /access/addcert"
			}
			if strings.Join(requests, ",") != want {
				t.Errorf("unexpected requests: %v", requests)
			}
		})
	}
}

func TestKempWriteConcurrentRefusalAndCaller(t *testing.T) {
	for _, tc := range []struct {
		name, body, app string
		status          int
	}{
		{"http", fixturePrivateText, "", 401},
		{"xml", fixtureFailReceipt, "422", 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			given := cert()
			given.ChainPEM = nil
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			calls, lists := 0, 0
			c := &http.Client{Transport: writeFixtureTransport(func(r *http.Request) (*http.Response, error) {
				if r.Method == http.MethodGet && r.URL.Path == "/access/listcert" {
					lists++
					return fixtureListResponse(r), nil
				}
				calls++
				cancel()
				return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(tc.body)), Header: make(http.Header)}, nil
			})}
			d, err := New(Config{BaseURL: "https://fixture.example.test", APIKey: fixturePrivateText, CertName: "fixture-vs", HTTPSAddr: "fixture.example.test:443", HTTPClient: c})
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(ctx, given)
			checkWriteFixtureError(t, err, tc.status, tc.name == "xml", tc.name != "xml", context.Canceled)
			if tc.app != "" {
				var code devmsg.VendorCoder
				if !errors.As(err, &code) || code.VendorCode() != tc.app {
					t.Errorf("want XML status %s: %v", tc.app, err)
				}
			}
			if calls != 1 || lists != 1 {
				t.Errorf("want one list and one write, got lists=%d writes=%d", lists, calls)
			}
		})
	}
}

func TestKempReadbackFailureIsNotWriteRefusal(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c := &http.Client{Transport: writeFixtureTransport(func(r *http.Request) (*http.Response, error) {
		cancel()
		return &http.Response{StatusCode: 404, Body: io.NopCloser(strings.NewReader(fixturePrivateText)), Header: make(http.Header)}, nil
	})}
	d, err := New(Config{BaseURL: "https://fixture.example.test", APIKey: fixturePrivateText, CertName: "fixture-vs", HTTPSAddr: "fixture.example.test:443", HTTPClient: c})
	if err != nil {
		t.Fatal(err)
	}
	_, err = d.call(ctx, http.MethodGet, "readintermediate", url.Values{"cert": {"fixture-ca"}}, nil)
	checkWriteFixtureError(t, err, 404, false, false, context.Canceled)
}

func TestKempListPreflightIsNonMutatingAndSafe(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		err        error
		length     int64
		cancel     bool
		status     int
	}{
		{name: "opaque URL transport", err: &url.Error{Op: "Get", URL: "https://fixture.example.test/?apikey=" + fixturePrivateText, Err: io.EOF}},
		{name: "caller cancelled transport", err: errors.New(fixturePrivateText), cancel: true},
		{name: "framing mismatch", body: listOf("other"), length: 10000, status: 200},
		{name: "contradictory duplicate response", body: `<Response stat="422" stat="200" code="ok"><Success><Data/></Success></Response>`, status: 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			calls := 0
			c := &http.Client{Transport: writeFixtureTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.Method != "GET" || r.URL.Path != "/access/listcert" {
					t.Error("unconfirmed preflight reached upload")
				}
				if tc.cancel {
					cancel()
				}
				if tc.err != nil {
					return nil, tc.err
				}
				n := tc.length
				if n == 0 {
					n = int64(len(tc.body))
				}
				return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(tc.body)), Header: make(http.Header), ContentLength: n}, nil
			})}
			d, err := New(Config{BaseURL: "https://fixture.example.test", APIKey: fixturePrivateText, CertName: "fixture-vs", HTTPSAddr: "fixture.example.test:443", HTTPClient: c})
			if err != nil {
				t.Fatal(err)
			}
			var marker error
			if tc.cancel {
				marker = context.Canceled
			}
			err = d.Install(ctx, cert())
			checkWriteFixtureError(t, err, tc.status, false, false, marker)
			var urlErr *url.Error
			if errors.As(err, &urlErr) || calls != 1 || !strings.Contains(err.Error(), "nothing was uploaded") {
				t.Fatal("unsafe or mutating preflight")
			}
		})
	}
}

func TestKempDuplicateInventoryCannotAuthorizeAdd(t *testing.T) {
	calls := 0
	c := &http.Client{Transport: writeFixtureTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		body := fixtureSuccessReceipt
		if r.Method == http.MethodGet && r.URL.Path == "/access/listcert" {
			body = `<Response stat="200" code="ok"><Success><Data/><Data><cert><name>other</name></cert></Data></Success></Response>`
		} else if r.Method != http.MethodPost || r.URL.Path != "/access/addcert" || r.URL.Query().Get("replace") != "1" {
			t.Error("ambiguous inventory authorized add or extra operation")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body)), Header: make(http.Header)}, nil
	})}
	d, err := New(Config{BaseURL: "https://fixture.example.test", APIKey: fixturePrivateText, CertName: "fixture-vs", HTTPSAddr: "fixture.example.test:443", HTTPClient: c})
	if err != nil {
		t.Fatal(err)
	}
	given := cert()
	given.ChainPEM = nil
	if err := d.Install(t.Context(), given); err != nil || calls != 2 {
		t.Fatalf("legacy replacement not preserved: %v", err)
	}
}
