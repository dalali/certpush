package ome

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/iotest"
	"time"

	"github.com/dalali/certpush"
)

const (
	user  = "admin"
	pass  = "fixture-password"
	token = "fixture-token"
)

type fakeOME struct {
	mu                                      sync.Mutex
	key                                     *rsa.PrivateKey
	gen, uploads, rotations                 int
	current                                 *x509.Certificate
	failAuth, failUpload, dropSAN, redirect bool
	inJSON                                  bool
	// eol replaces the line breaks inside the JSON form's PEM.
	eol string
	// uploaded is the upload's success status, 200 when it is zero.
	uploaded int
	// dropCSR is the number of CSR requests left whose connection closes
	// without an answer.
	dropCSR int
}

func (f *fakeOME) server(t *testing.T) *httptest.Server {
	t.Helper()
	// OME 3.10 API Guide: Basic over TLS, GenerateCSR JSON/PEM 200,
	// UploadCertificate octet-stream/success 200. Specific API examples:
	// https://www.dell.com/support/manuals/en-us/dell-openmanage-enterprise/ome_p_3.10_api_guide/authentication?guid=guid-12bfee52-90ef-4ef0-b37c-f7071363fb11&lang=en-us
	// https://www.dell.com/support/manuals/en-us/dell-openmanage-enterprise/ome_p_3.10_api_guide/post-method-for-generatecsr?guid=guid-33a5e324-cdb3-4149-ab56-a184d5f72940&lang=en-us
	// https://www.dell.com/support/manuals/en-us/dell-openmanage-enterprise/ome_p_3.10_api_guide/post-method-for-uploadcertificate?guid=guid-04bd3344-ecc2-4d95-9884-386134aa82a7&lang=en-us
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.Method != http.MethodPost {
			t.Errorf("wrong method: %s", r.Method)
			w.WriteHeader(405)
			return
		}
		u, p, ok := r.BasicAuth()
		if !ok || u != user || p != pass || f.failAuth {
			w.Header().Set("WWW-Authenticate", `Basic realm="OME"`)
			http.Error(w, "untrusted error with "+pass+" and "+token, http.StatusUnauthorized)
			return
		}
		if f.redirect {
			w.Header().Set("Location", "/must-not-follow")
			w.WriteHeader(http.StatusTemporaryRedirect)
			return
		}
		switch r.URL.Path {
		case "/api/ApplicationService/Actions/ApplicationService.GenerateCSR":
			if r.Header.Get("Content-Type") != "application/json" {
				t.Error("incorrect CSR content type")
				w.WriteHeader(415)
				return
			}
			var args csrArgs
			if err := json.NewDecoder(r.Body).Decode(&args); err != nil {
				t.Error("bad CSR body")
				w.WriteHeader(400)
				return
			}
			if args.DistinguishedName != "ome.example.test" || args.BusinessName != "Fixture Org" ||
				args.DepartmentName != "Fixture Dept" || args.State != "Test State" || args.Locality != "Test City" ||
				args.Country != "US" || args.Email != "" || args.San != "ome.example.test,192.0.2.1,2001:db8::10" ||
				args.KeySize != "2048" {
				t.Error("CSR fields do not match the documented fixture")
				w.WriteHeader(400)
				return
			}
			size, _ := strconv.Atoi(args.KeySize)
			k, err := rsa.GenerateKey(rand.Reader, size)
			if err != nil {
				t.Errorf("fixture RSA key: %v", err)
				w.WriteHeader(500)
				return
			}
			f.key = k
			f.gen++
			if f.dropCSR > 0 {
				f.dropCSR--
				if c, _, err := w.(http.Hijacker).Hijack(); err == nil {
					_ = c.Close()
				}
				return
			}
			req := &x509.CertificateRequest{Subject: pkix.Name{
				CommonName: args.DistinguishedName, Organization: []string{args.BusinessName},
				OrganizationalUnit: []string{args.DepartmentName}, Locality: []string{args.Locality},
				Province: []string{args.State}, Country: []string{args.Country},
			}}
			for _, n := range strings.Split(args.San, ",") {
				if f.dropSAN && n == "2001:db8::10" {
					continue
				}
				if ip := net.ParseIP(n); ip != nil {
					req.IPAddresses = append(req.IPAddresses, ip)
				} else {
					req.DNSNames = append(req.DNSNames, n)
				}
			}
			der, err := x509.CreateCertificateRequest(rand.Reader, req, k)
			if err != nil {
				t.Errorf("fixture CSR: %v", err)
				w.WriteHeader(500)
				return
			}
			out := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
			if f.inJSON {
				// Dell's Ansible module documents the answer in this form.
				out, _ = json.Marshal(map[string]string{"CertificateData": strings.ReplaceAll(string(out), "\n", f.eol)})
			}
			w.Write(out)
		case "/api/ApplicationService/Actions/ApplicationService.UploadCertificate":
			f.uploads++
			if r.Header.Get("Content-Type") != "application/octet-stream" {
				t.Error("incorrect upload content type")
				w.WriteHeader(415)
				return
			}
			if f.failUpload {
				http.Error(w, "untrusted error with "+pass+" and "+token, http.StatusBadRequest)
				return
			}
			raw, err := io.ReadAll(io.LimitReader(r.Body, maxPEM+1))
			block, rest := pem.Decode(raw)
			if err != nil || block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 {
				t.Error("expected one raw PEM certificate")
				w.WriteHeader(400)
				return
			}
			leaf, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				t.Error("invalid leaf")
				w.WriteHeader(400)
				return
			}
			pk, ok := leaf.PublicKey.(*rsa.PublicKey)
			if !ok || f.key == nil || !pk.Equal(&f.key.PublicKey) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			f.rotations++
			f.current = leaf
			if f.uploaded == 0 {
				f.uploaded = http.StatusOK
			}
			w.WriteHeader(f.uploaded)
		default:
			t.Errorf("unexpected path: %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func device(t *testing.T, s *httptest.Server) *Device {
	t.Helper()
	ca := filepath.Join(t.TempDir(), "appliance.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	d, err := New(Config{BaseURL: s.URL, Username: user, Password: pass, CAFile: ca, AllowLeafOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	d.settle = 600 * time.Millisecond
	return d
}

func request() certpush.CSRRequest {
	return certpush.CSRRequest{
		CommonName: "ome.example.test", AlternativeNames: []string{"ome.example.test", "192.0.2.1", "2001:db8::10"},
		Organization: "Fixture Org", OrgUnit: "Fixture Dept", State: "Test State", City: "Test City", Country: "US",
	}
}

func signed(t *testing.T, csrPEM []byte, mutate func(*x509.Certificate)) certpush.Certificate {
	t.Helper()
	block, _ := pem.Decode(csrPEM)
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Fixture root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	template := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: csr.Subject, DNSNames: csr.DNSNames, IPAddresses: csr.IPAddresses,
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if mutate != nil {
		mutate(template)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, root, csr.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return certpush.Certificate{CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func TestGenerateCSRRequiresLeafOnlyOptInBeforeAnyRequest(t *testing.T) {
	var hits atomic.Int32
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "unexpected request", http.StatusInternalServerError)
	}))
	defer s.Close()
	d, err := New(Config{BaseURL: s.URL, Username: user, Password: pass})
	if err != nil {
		t.Fatal(err)
	}
	d.client = s.Client()
	csr, err := d.GenerateCSR(context.Background(), request())
	if csr != nil || !errors.Is(err, errLeafOnlyOptIn) || !strings.Contains(err.Error(), "CERTPUSH_OME_ALLOW_LEAF_ONLY") {
		t.Fatalf("expected actionable local error and no CSR, got %v", err)
	}
	if hits.Load() != 0 {
		t.Fatal("refused CSR reached the appliance")
	}
}

func TestSubjectFromSettings(t *testing.T) {
	f := &fakeOME{inJSON: true}
	s := f.server(t)
	ca := filepath.Join(t.TempDir(), "appliance.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CERTPUSH_OME_URL", s.URL)
	t.Setenv("CERTPUSH_OME_USERNAME", user)
	t.Setenv("CERTPUSH_OME_PASSWORD", pass)
	t.Setenv("CERTPUSH_OME_CA_FILE", ca)
	t.Setenv("CERTPUSH_OME_ALLOW_LEAF_ONLY", "true")
	t.Setenv("CERTPUSH_OME_ORG_UNIT", "Fixture Dept")
	t.Setenv("CERTPUSH_OME_CITY", " Test City ")
	t.Setenv("CERTPUSH_OME_STATE", "Test State")
	t.Setenv("CERTPUSH_OME_ORGANIZATION", "")
	t.Setenv("CERTPUSH_OME_COUNTRY", "")
	t.Setenv("CERTPUSH_OME_EMAIL", "")
	generate := func(r certpush.CSRRequest) error {
		t.Helper()
		c, err := ConfigFromEnv()
		if err != nil {
			t.Fatal(err)
		}
		d, err := New(c)
		if err != nil {
			t.Fatal(err)
		}
		d.settle = 600 * time.Millisecond
		_, err = d.GenerateCSR(context.Background(), r)
		return err
	}
	// An automatic run knows only the names.
	names := certpush.CSRRequest{CommonName: request().CommonName, AlternativeNames: request().AlternativeNames}
	if err := generate(names); err == nil || !strings.HasSuffix(err.Error(), "set CERTPUSH_OME_ORGANIZATION, CERTPUSH_OME_COUNTRY") {
		t.Fatalf("want the two missing settings by name, got %v", err)
	}
	t.Setenv("CERTPUSH_OME_ORGANIZATION", "Another Org")
	for _, c := range []string{"USA", "U", "1L", "Ü"} {
		t.Setenv("CERTPUSH_OME_COUNTRY", c)
		if err := generate(names); err == nil || !strings.Contains(err.Error(), "two-letter code") {
			t.Fatalf("country %q: %v", c, err)
		}
	}
	if f.gen != 0 {
		t.Fatal("an incomplete request reached the appliance")
	}
	t.Setenv("CERTPUSH_OME_COUNTRY", "US")
	// What the request says wins over the settings.
	names.Organization = "Fixture Org"
	for i, eol := range []string{"", "\n", "\r\n"} {
		f.eol = eol
		if err := generate(names); err != nil {
			t.Fatalf("line break %q: %v", eol, err)
		}
		if f.gen != i+1 {
			t.Fatalf("%d requests reached the appliance, want %d", f.gen, i+1)
		}
	}
}

// A run right after another one finds the web server restarting: refused at
// first, then a connection that closes before the TLS handshake.
func TestCSRWaitsForTheWebServer(t *testing.T) {
	f := &fakeOME{}
	d := device(t, f.server(t))
	// Leave time for a real loopback TLS observation and the three
	// synthetic connection attempts under the race suite.
	d.settle = 5 * time.Second
	closing, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer closing.Close()
	go func() {
		if c, err := closing.Accept(); err == nil {
			c.Close()
		}
	}()
	tr := d.client.Transport.(*http.Transport)
	var dials atomic.Int32
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		switch dials.Add(1) {
		case 1:
			return nil, &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}
		case 2:
			addr = closing.Addr().String()
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	csr, err := d.GenerateCSR(context.Background(), request())
	if err != nil {
		t.Fatal(err)
	}
	other := signed(t, csr, nil)
	if dials.Load() != 3 || f.gen != 1 {
		t.Fatalf("%d connections and %d requests, want 3 and 1", dials.Load(), f.gen)
	}

	// The connection can also go away after the request, without an answer.
	// The appliance has made a new key then: no second request goes out, and
	// nothing is uploaded before a later one is answered.
	f.dropCSR = 1
	if _, err := d.GenerateCSR(context.Background(), request()); !errors.Is(err, certpush.ErrOutcomeUnknown) || f.gen != 2 {
		t.Fatalf("%d requests, want 2: %v", f.gen, err)
	}
	if err := d.ImportSigned(context.Background(), other); err == nil || f.uploads != 0 {
		t.Fatalf("%d uploads after a lost CSR: %v", f.uploads, err)
	}

	// It ends with the last error, and at once when the run is cancelled.
	// The synthetic retry window must not be consumed by the
	// initial TLS steady-state check before the first dial.
	d.settle = 3 * time.Second
	tr.CloseIdleConnections()
	tr.DialContext = func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		return nil, &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}
	}
	dials.Store(0)
	if _, err := d.GenerateCSR(context.Background(), request()); err == nil || !strings.Contains(err.Error(), "check HTTPS connectivity") || dials.Load() < 2 {
		t.Fatalf("%d connections: %v", dials.Load(), err)
	}
	d.settle = time.Hour
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := d.GenerateCSR(ctx, request()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("cancelled: %v", err)
	}
}

// Once the CSR request is out, only a refusal says that the appliance made no
// new key. Anything else stays open, keeps its cause, isn't sent again and
// blocks the upload for an older CSR.
func TestCSROutcomeUnknown(t *testing.T) {
	answer := func(status int, body io.Reader) func(*http.Request) (*http.Response, error) {
		return func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(body)}, nil
		}
	}
	badSignature := func(csr []byte) []byte {
		b, _ := pem.Decode(csr)
		b.Bytes[len(b.Bytes)-1] ^= 1
		return pem.EncodeToMemory(b)
	}
	secret := errors.New("synthetic-private-detail")
	for _, tc := range []struct {
		name  string
		reply func(csr []byte, cancel context.CancelFunc) func(*http.Request) (*http.Response, error)
		cause error
		want  string // empty: a refusal, so the outcome is known
	}{
		{"cancelled", func(_ []byte, cancel context.CancelFunc) func(*http.Request) (*http.Response, error) {
			return func(r *http.Request) (*http.Response, error) {
				httptrace.ContextClientTrace(r.Context()).GotConn(httptrace.GotConnInfo{})
				cancel()
				return nil, r.Context().Err()
			}
		}, context.Canceled, "cancel"},
		{"any error after the connection", func([]byte, context.CancelFunc) func(*http.Request) (*http.Response, error) {
			return func(r *http.Request) (*http.Response, error) {
				httptrace.ContextClientTrace(r.Context()).GotConn(httptrace.GotConnInfo{})
				return nil, secret
			}
		}, secret, "network error"},
		{"500", func([]byte, context.CancelFunc) func(*http.Request) (*http.Response, error) {
			return answer(500, strings.NewReader("synthetic-private-detail"))
		}, nil, "HTTP 500"},
		{"no content", func([]byte, context.CancelFunc) func(*http.Request) (*http.Response, error) {
			return answer(204, strings.NewReader(""))
		}, nil, "HTTP 204"},
		{"cut answer", func(csr []byte, _ context.CancelFunc) func(*http.Request) (*http.Response, error) {
			return answer(200, io.MultiReader(bytes.NewReader(csr[:99]), iotest.ErrReader(io.ErrUnexpectedEOF)))
		}, io.ErrUnexpectedEOF, "could not be read"},
		{"cancelled in the answer", func(csr []byte, cancel context.CancelFunc) func(*http.Request) (*http.Response, error) {
			cancel()
			return answer(200, iotest.ErrReader(secret))
		}, context.Canceled, "could not be read"},
		{"too long", func([]byte, context.CancelFunc) func(*http.Request) (*http.Response, error) {
			return answer(200, bytes.NewReader(make([]byte, maxPEM+1)))
		}, nil, "could not be read"},
		{"half a CSR", func(csr []byte, _ context.CancelFunc) func(*http.Request) (*http.Response, error) {
			return answer(200, bytes.NewReader(csr[:99]))
		}, nil, "invalid PEM"},
		{"bad signature", func(csr []byte, _ context.CancelFunc) func(*http.Request) (*http.Response, error) {
			return answer(200, bytes.NewReader(badSignature(csr)))
		}, nil, "invalid CSR signature"},
		{"refused", func([]byte, context.CancelFunc) func(*http.Request) (*http.Response, error) {
			return answer(400, strings.NewReader("synthetic-private-detail"))
		}, nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeOME{}
			d := device(t, f.server(t))
			d.settle = 50 * time.Millisecond
			csr, err := d.GenerateCSR(context.Background(), request())
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			reply, calls, real := tc.reply, 0, d.client.Transport
			d.client.Transport = uploadTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				return reply(csr, cancel)(r)
			})
			_, err = d.GenerateCSR(ctx, request())
			if err == nil || calls != 1 || errors.Is(err, certpush.ErrOutcomeUnknown) != (tc.want != "") ||
				tc.cause != nil && !errors.Is(err, tc.cause) || !strings.Contains(err.Error(), tc.want) ||
				strings.Contains(err.Error(), "check the appliance's pending CSR") != (tc.want != "") ||
				strings.Contains(err.Error(), "synthetic-private-detail") {
				t.Fatalf("%d requests: %v", calls, err)
			}
			d.client.Transport = real
			if err := d.ImportSigned(context.Background(), signed(t, csr, nil)); err == nil || f.uploads != 0 {
				t.Fatalf("%d uploads for the older CSR: %v", f.uploads, err)
			}
		})
	}
}

// The web server comes and goes: the request waits until it has answered
// without a gap.
func TestCSRWaitsUntilTheWebServerIsSteady(t *testing.T) {
	f := &fakeOME{}
	d := device(t, f.server(t))
	d.settle = 6 * time.Second // steady means one second then
	target := d.addr
	front, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer front.Close()
	var conns atomic.Int32
	var gap atomic.Int64
	go func() {
		for {
			c, err := front.Accept()
			if err != nil {
				return
			}
			// It answers twice, goes away for two connections and comes back.
			if n := conns.Add(1); n == 3 || n == 4 {
				gap.Store(time.Now().UnixNano())
				c.Close()
				continue
			}
			go func() {
				defer c.Close()
				up, err := net.Dial("tcp", target)
				if err != nil {
					return
				}
				defer up.Close()
				go io.Copy(up, c)
				io.Copy(c, up)
			}()
		}
	}()
	d.addr, d.base = front.Addr().String(), "https://"+front.Addr().String()
	if _, err := d.GenerateCSR(context.Background(), request()); err != nil {
		t.Fatal(err)
	}
	if since := time.Since(time.Unix(0, gap.Load())); f.gen != 1 || conns.Load() < 5 || since < time.Second {
		t.Fatalf("%d requests, %d connections, %s after the gap", f.gen, conns.Load(), since)
	}
}

func TestUploadStatus(t *testing.T) {
	for status, ok := range map[int]bool{200: true, 204: true, 202: false, 205: false} {
		f := &fakeOME{uploaded: status}
		d := device(t, f.server(t))
		csr, err := d.GenerateCSR(context.Background(), request())
		if err != nil {
			t.Fatal(err)
		}
		if err := d.ImportSigned(context.Background(), signed(t, csr, nil)); (err == nil) != ok || errors.Is(err, certpush.ErrOutcomeUnknown) == ok {
			t.Errorf("HTTP %d: %v", status, err)
		}
	}
}

// An accepted upload isn't proof: a web server that goes on with its old
// certificate has to fail the check that certpush makes after every install.
func TestAcceptedUploadIsNotProof(t *testing.T) {
	f := &fakeOME{uploaded: http.StatusNoContent}
	d := device(t, f.server(t)) // the fake's own TLS certificate never changes
	csr, err := d.GenerateCSR(context.Background(), request())
	if err != nil {
		t.Fatal(err)
	}
	cert := signed(t, csr, nil)
	if err := d.ImportSigned(context.Background(), cert); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if err := certpush.Verify(ctx, d.Address(), "", cert.CertPEM); err == nil {
		t.Fatal("the old certificate passed as the new one")
	}
}

func TestCSRInJSONRefused(t *testing.T) {
	for _, data := range []string{
		`{"CertificateData":"MIIC"}`,
		`{"CertificateData":"-----BEGIN CERTIFICATE REQUEST-----MIIC"}`,
		`{"CertificateData":"-----BEGIN CERTIFICATE REQUEST-----not base64!-----END CERTIFICATE REQUEST-----"}`,
		`{"CertificateData":"-----BEGIN PRIVATE KEY-----MIIC-----END PRIVATE KEY-----"}`,
	} {
		if got := csrPEM([]byte(data)); got != nil {
			t.Errorf("%s: got %q", data, got)
		}
	}
}

func TestFirstAndRenewal(t *testing.T) {
	f := &fakeOME{}
	s := f.server(t)
	d := device(t, s)
	ctx := context.Background()
	var old *x509.Certificate
	for i := 1; i <= 2; i++ {
		csr, err := d.GenerateCSR(ctx, request())
		if err != nil {
			t.Fatal(err)
		}
		leaf := signed(t, csr, nil)
		// The CLI constructs a new provider for a separate import invocation.
		importer := d
		if i == 2 {
			importer = device(t, s)
		}
		if err := importer.ImportSigned(ctx, leaf); err != nil {
			t.Fatal(err)
		}
		f.mu.Lock()
		newCert, count := f.current, f.rotations
		f.mu.Unlock()
		if count != i || newCert == nil || (old != nil && bytes.Equal(old.RawSubjectPublicKeyInfo, newCert.RawSubjectPublicKeyInfo)) {
			t.Fatal("appliance did not rotate to the freshly generated key")
		}
		old = newCert
	}
	if d.Name() != "ome" || d.Address() != strings.TrimPrefix(s.URL, "https://") {
		t.Fatal("unexpected management endpoint")
	}
}

func TestNoEchoAndNoRedirect(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name, status string
		f            *fakeOME
	}{
		{"auth denied", "401", &fakeOME{failAuth: true}},
		{"redirect", "307", &fakeOME{redirect: true}},
		{"bad import", "400", &fakeOME{failUpload: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := device(t, tc.f.server(t))
			csr, err := d.GenerateCSR(ctx, request())
			if tc.f.failUpload {
				if err != nil {
					t.Fatal(err)
				}
				err = d.ImportSigned(ctx, signed(t, csr, nil))
			}
			if err == nil || !strings.Contains(err.Error(), tc.status) ||
				strings.Contains(err.Error(), pass) || strings.Contains(err.Error(), token) {
				t.Fatalf("unexpected redacted error: %v", err)
			}
		})
	}
}

type uploadTransport func(*http.Request) (*http.Response, error)

func (f uploadTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestUploadFailureKeepsSafeCause(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"lookup", &net.DNSError{IsNotFound: true, Name: "synthetic-private-detail"}, "host name not found"},
		{"opaque", errors.New("synthetic-private-detail"), "network error"},
		{"interrupted", io.ErrUnexpectedEOF, "the connection dropped"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := device(t, (&fakeOME{}).server(t))
			d.settle = 50 * time.Millisecond
			csr, err := d.GenerateCSR(context.Background(), request())
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			d.client.Transport = uploadTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.URL.Path != uploadPath {
					t.Error("unexpected request after CSR")
				}
				if tc.name == "interrupted" {
					trace := httptrace.ContextClientTrace(r.Context())
					trace.GotConn(httptrace.GotConnInfo{})
					trace.WroteRequest(httptrace.WroteRequestInfo{})
				}
				return nil, tc.err
			})
			err = d.ImportSigned(context.Background(), signed(t, csr, nil))
			if calls != 1 || !errors.Is(err, tc.err) || !strings.Contains(err.Error(), tc.want) ||
				strings.Contains(err.Error(), "synthetic-private-detail") || strings.Contains(err.Error(), d.base) ||
				strings.Contains(err.Error(), pass) {
				t.Fatalf("wanted one upload request and a safely wrapped cause, got %d request(s): %v", calls, err)
			}
			if !errors.Is(err, certpush.ErrOutcomeUnknown) || tc.name == "interrupted" && !errors.Is(err, errUploadInterrupted) {
				t.Fatalf("interruption must remain an unknown upload outcome: %v", err)
			}
		})
	}
}

func TestMaterialAndCSRValidation(t *testing.T) {
	ctx := context.Background()
	f := &fakeOME{}
	d := device(t, f.server(t))
	invalid := request()
	invalid.AlternativeNames = append(invalid.AlternativeNames, "one.example.test", "two.example.test")
	if _, err := d.GenerateCSR(ctx, invalid); err == nil {
		t.Fatal("accepted five SANs")
	}
	invalid = request()
	invalid.KeyAlgorithm = "ECDSA"
	if _, err := d.GenerateCSR(ctx, invalid); err == nil {
		t.Fatal("accepted non-RSA key")
	}
	csr, err := d.GenerateCSR(ctx, request())
	if err != nil {
		t.Fatal(err)
	}
	leaf := signed(t, csr, nil)
	if err := d.ImportSigned(ctx, signed(t, csr, func(c *x509.Certificate) { c.IPAddresses = nil })); err == nil {
		t.Fatal("certificate with missing CSRs' SANs accepted")
	}
	second, err := d.GenerateCSR(ctx, request())
	if err != nil {
		t.Fatal(err)
	}
	if err := d.ImportSigned(ctx, leaf); err == nil || !strings.Contains(err.Error(), "do not match") {
		t.Fatalf("stale key accepted: %v", err)
	}
	newLeaf := signed(t, second, nil)
	for _, candidate := range []certpush.Certificate{
		{CertPEM: newLeaf.CertPEM, ChainPEM: []byte("not supported")},
		{CertPEM: append(bytes.Clone(newLeaf.CertPEM), newLeaf.CertPEM...)},
		{CertPEM: newLeaf.CertPEM, KeyPEM: []byte("fixture")},
		{CertPEM: []byte("malformed")},
	} {
		if err := d.ImportSigned(ctx, candidate); err == nil {
			t.Fatal("invalid upload accepted")
		}
	}
	f.mu.Lock()
	uploads := f.uploads
	f.mu.Unlock()
	if uploads != 0 {
		t.Fatal("rejected local material reached the appliance")
	}
	if err := d.ImportSigned(ctx, newLeaf); err != nil {
		t.Fatal(err)
	}
	drop := device(t, (&fakeOME{dropSAN: true}).server(t))
	if _, err := drop.GenerateCSR(ctx, request()); err == nil || !strings.Contains(err.Error(), "do not match") {
		t.Fatalf("accepted CSR with missing name: %v", err)
	}
	if err := drop.ImportSigned(ctx, newLeaf); err == nil || !strings.Contains(err.Error(), "generate a valid CSR") {
		t.Fatalf("successful import after invalid CSR: %v", err)
	}
}

func TestACMEBundle(t *testing.T) {
	ctx := context.Background()
	f := &fakeOME{}
	d := device(t, f.server(t))
	csrPEM, err := d.GenerateCSR(ctx, request())
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(csrPEM)
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	newCA := func(n int64, name string, parent *x509.Certificate, signer *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
		t.Helper()
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		c := &x509.Certificate{SerialNumber: big.NewInt(n), Subject: pkix.Name{CommonName: name},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true,
			BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
		if parent == nil {
			parent, signer = c, k
		}
		der, err := x509.CreateCertificate(rand.Reader, c, parent, k.Public(), signer)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return parsed, k, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	root, rootKey, rootPEM := newCA(1, "Fixture root", nil, nil)
	issuer, issuerKey, issuerPEM := newCA(2, "Fixture issuer", root, rootKey)
	_, _, unrelated := newCA(3, "Fixture issuer", root, rootKey)
	template := &x509.Certificate{SerialNumber: big.NewInt(4), Subject: csr.Subject,
		DNSNames: csr.DNSNames, IPAddresses: csr.IPAddresses,
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, csr.PublicKey, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	join := func(a, b []byte) []byte { return append(bytes.Clone(a), b...) }
	inline := certpush.Certificate{CertPEM: join(leaf, issuerPEM)}
	d.allowLeafOnly = false
	if err := d.ImportSigned(ctx, inline); err == nil || !strings.Contains(err.Error(), "ALLOW_LEAF_ONLY") {
		t.Fatalf("default should refuse leaf-only import from bundle: %v", err)
	}
	d.allowLeafOnly = true
	for _, chain := range [][]byte{
		join(rootPEM, issuerPEM), unrelated, join(issuerPEM, issuerPEM),
		join(issuerPEM, []byte("unexpected trailer")),
	} {
		if err := d.ImportSigned(ctx, certpush.Certificate{CertPEM: leaf, ChainPEM: chain}); err == nil {
			t.Fatal("invalid chain reached upload")
		}
	}
	f.mu.Lock()
	attempts := f.uploads
	f.mu.Unlock()
	if attempts != 0 {
		t.Fatalf("invalid bundles caused %d uploads", attempts)
	}
	for _, input := range []certpush.Certificate{inline, {CertPEM: leaf, ChainPEM: join(issuerPEM, rootPEM)}} {
		if err := d.ImportSigned(ctx, input); err != nil {
			t.Fatal(err)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.uploads != 2 || f.rotations != 2 || !bytes.Equal(f.current.Raw, der) {
		t.Fatal("expected two leaf-only uploads")
	}
}

func TestConfigAndTLS(t *testing.T) {
	withUserInfo := (&url.URL{Scheme: "https", Host: "ome.example.test", User: url.UserPassword("user", "secret")}).String()
	for _, u := range []string{"http://ome.example.test", withUserInfo,
		"https://ome.example.test/elsewhere", "https://ome.example.test?x=secret", "https://ome.example.test:99999"} {
		if _, err := New(Config{BaseURL: u, Username: user, Password: pass}); err == nil || strings.Contains(err.Error(), "secret") {
			t.Fatal("invalid origin accepted or echoed")
		}
	}
	f := &fakeOME{}
	s := f.server(t)
	d, err := New(Config{BaseURL: s.URL, Username: user, Password: pass, AllowLeafOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.GenerateCSR(context.Background(), request()); err == nil || !strings.Contains(err.Error(), "HTTPS connectivity and trust") {
		t.Fatalf("expected TLS trust failure, got %v", err)
	}
}
