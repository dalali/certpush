package fakedev

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// webServer is a device's HTTPS server. Like a device's, it serves one
// certificate and has to restart to serve another: the port is closed for a
// moment and open connections are dropped.
type webServer struct {
	addr    string // where it serves; set once, by startWeb
	certs   atomic.Pointer[[]tls.Certificate]
	handler http.Handler
	down    atomic.Int64 // a time.Duration
	log     *logger
	release func() // gives the port back

	mu          sync.Mutex
	srv         *http.Server
	closed      bool
	quit        chan struct{} // closed with it
	usedMu      sync.Mutex    // for the next three, and for changes of certs
	epoch       int           // counts the calls of forget
	up          bool          // whether it listens
	used        [][]byte      // the leaf certificates that came into use, in order
	restart     sync.WaitGroup
	active      sync.WaitGroup // requests being answered at close
	held        atomic.Int32   // requests that wait for another run to end
	in          inbounds       // open connections
	inFlight    atomic.Int32   // admitted handlers that may still schedule work
	pending     atomic.Int32   // restarts not finished yet
	restartTail chan struct{}  // completion of the last queued restart, under mu
}

func startWeb(h http.Handler, cert tls.Certificate, down time.Duration, log *logger) (*webServer, error) {
	w := &webServer{log: log, quit: make(chan struct{})}
	w.down.Store(int64(down))
	// Count the requests being answered, so close can wait for them:
	// http.Server.Close doesn't wait for its handlers.
	w.handler = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		// Admitted under the same lock as closed, so close's wait sees
		// every request that gets in; after close, none does.
		w.mu.Lock()
		if w.closed {
			w.mu.Unlock()
			http.Error(rw, "fake: shutting down", http.StatusServiceUnavailable)
			return
		}
		w.active.Add(1)
		w.inFlight.Add(1)
		w.mu.Unlock()
		defer func() {
			w.inFlight.Add(-1)
			w.active.Done()
		}()
		h.ServeHTTP(rw, r)
	})
	w.swap(cert)
	free, release, err := holdPort()
	if err != nil {
		return nil, fmt.Errorf("fakedev: %w", err)
	}
	ln, err := net.Listen("tcp", free)
	if err != nil {
		release()
		return nil, fmt.Errorf("fakedev: %w", err)
	}
	w.release = release
	// Written only here: Addr, URL and Env read it while a restart runs.
	w.addr = ln.Addr().String()
	w.start(ln)
	return w, nil
}

// swap changes what new connections get without a restart, as load balancers
// do. With several certificates each client gets the first one it supports,
// and with none every TLS handshake fails.
func (w *webServer) swap(certs ...tls.Certificate) {
	w.usedMu.Lock()
	defer w.usedMu.Unlock()
	w.certs.Store(&certs)
	if w.up {
		w.note()
	}
}

// off stops the web server at once, until the restart that has to follow.
func (w *webServer) off() {
	w.mu.Lock()
	srv := w.srv
	w.mu.Unlock()
	w.listens(false)
	_ = srv.Close()
}

// forget takes back the certificates that queued restarts would bring. The
// restarts themselves still come.
func (w *webServer) forget() {
	w.usedMu.Lock()
	defer w.usedMu.Unlock()
	w.epoch++
}

// swapQueued is swap for a restart that was queued at this epoch.
func (w *webServer) swapQueued(cert tls.Certificate, epoch int) {
	w.usedMu.Lock()
	defer w.usedMu.Unlock()
	if w.epoch == epoch {
		w.certs.Store(&[]tls.Certificate{cert})
	}
}

// drop takes the certificate with this leaf out of use, if it is the one that
// new connections get, and says whether it was. Every handshake fails then.
func (w *webServer) drop(leaf []byte) bool {
	w.usedMu.Lock()
	defer w.usedMu.Unlock()
	certs := *w.certs.Load()
	if len(certs) == 0 || !bytes.Equal(certs[0].Certificate[0], leaf) {
		return false
	}
	w.certs.Store(&[]tls.Certificate{})
	return true
}

// listens notes that new connections are taken from now on, or aren't.
func (w *webServer) listens(up bool) {
	w.usedMu.Lock()
	defer w.usedMu.Unlock()
	if w.up = up; up {
		w.note()
	}
}

// note keeps the leaf that a client gets now, for callers that hold usedMu. A
// certificate that is only queued for a restart, or that stands behind another
// one for such a client, doesn't count as used.
func (w *webServer) note() {
	c, err := w.pick(&tls.ClientHelloInfo{
		SupportedVersions: []uint16{tls.VersionTLS13, tls.VersionTLS12},
		CipherSuites:      []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
		SignatureSchemes: []tls.SignatureScheme{tls.PSSWithSHA256, tls.ECDSAWithP256AndSHA256, tls.Ed25519, tls.PSSWithSHA384, tls.PSSWithSHA512,
			tls.PKCS1WithSHA256, tls.ECDSAWithP384AndSHA384, tls.ECDSAWithP521AndSHA512},
		SupportedCurves: []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521},
		SupportedPoints: []uint8{0},
	})
	if err == nil && len(c.Certificate) > 0 {
		w.used = append(w.used, c.Certificate[0])
	}
}

func (w *webServer) pick(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	certs := *w.certs.Load()
	if len(certs) == 0 {
		return nil, errors.New("fake: nothing to serve")
	}
	for i := range certs {
		if hello.SupportsCertificate(&certs[i]) == nil {
			return &certs[i], nil
		}
	}
	return &certs[0], nil
}

// open listens again after a restart.
func (w *webServer) open() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return net.ErrClosed
	}
	ln, err := net.Listen("tcp", w.addr)
	if err != nil {
		return err
	}
	w.start(ln)
	return nil
}

// start serves on ln; the caller holds w.mu once others can see w.
func (w *webServer) start(ln net.Listener) {
	w.srv = &http.Server{
		Handler:           w.handler,
		ReadHeaderTimeout: 10 * time.Second,
		ErrorLog:          discardLog,
		ConnState: func(c net.Conn, to http.ConnState) {
			if c, ok := c.(inboundTLS); ok && (to == http.StateIdle || to == http.StateHijacked) {
				c.in.asked.Store(false)
			}
		},
	}
	srv, cfg := w.srv, &tls.Config{GetCertificate: w.pick, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
	w.listens(true)
	go func() { _ = srv.Serve(inboundListener{ln, &w.in, cfg}) }()
}

// serve restarts the web server with another certificate. It returns at
// once; the request being answered finishes first. Restarts are applied in
// the order they are queued, even if the workers start out of order.
func (w *webServer) serve(cert tls.Certificate) { w.cycle(&cert) }

// cycle is serve; with nil the web server comes back with what it has then.
func (w *webServer) cycle(cert *tls.Certificate) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return
	}
	previous := w.restartTail
	done := make(chan struct{})
	w.restartTail = done
	w.usedMu.Lock()
	epoch := w.epoch
	w.usedMu.Unlock()
	w.restart.Add(1)
	w.pending.Add(1)
	go func() {
		defer w.restart.Done()
		defer w.pending.Add(-1)
		defer close(done)
		if previous != nil {
			<-previous
		}
		w.mu.Lock()
		old := w.srv
		w.mu.Unlock()
		wait, held := 2*time.Second, w.held.Load() > 0
		if held {
			wait = 20 * time.Millisecond
		}
		ctx, cancel := context.WithTimeout(context.Background(), wait)
		defer cancel()
		w.listens(false)
		if old.Shutdown(ctx) != nil && !held {
			_ = old.Close()
		}
		w.log.printf("web server restarting")
		select {
		case <-time.After(time.Duration(w.down.Load())):
		case <-w.quit:
			return
		}
		if cert != nil {
			w.swapQueued(*cert, epoch) // it listens, and that is noted, only after this
		}
		// Where holdPort reserves nothing, another program may have the port
		// for a moment.
		for i := 0; ; i++ {
			err := w.open()
			if err == nil {
				what := "nothing"
				if certs := *w.certs.Load(); len(certs) > 0 {
					what = describe(certs[0])
				}
				w.log.printf("web server back, serving %s", what)
				return
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if i == 50 {
				w.log.printf("web server did not come back: %v", err)
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	}()
}

func (w *webServer) close() error {
	w.mu.Lock()
	if !w.closed {
		w.closed = true
		close(w.quit)
	}
	srv := w.srv
	w.mu.Unlock()
	err := srv.Close()
	w.listens(false)
	waitBounded(&w.restart, closeWait)
	waitBounded(&w.active, closeWait)
	w.release()
	return err
}

// closeWait bounds how long Close waits for requests still being answered,
// so a fake stuck in a handler can't hang a test's cleanup.
var closeWait = 5 * time.Second

// waitBounded waits for wg, or for d to pass.
func waitBounded(wg *sync.WaitGroup, d time.Duration) {
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(d):
	}
}

// describe names a certificate for the log.
func describe(c tls.Certificate) string {
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		return "an unreadable certificate"
	}
	name := leaf.Subject.CommonName
	if len(leaf.DNSNames) > 0 {
		name = leaf.DNSNames[0]
	}
	return fmt.Sprintf("the certificate for %s (serial %s, %d in chain)", name, leaf.SerialNumber, len(c.Certificate))
}

// factoryKey is made once: every start of a mocked device would wait for it.
var factoryKey = sync.OnceValues(func() (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, 2048) })

// factoryCert is the self-signed certificate a device ships with, for the
// names and addresses in hosts.
func factoryCert(name string, hosts ...string) (tls.Certificate, error) {
	key, err := factoryKey()
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return tls.Certificate{}, err
	}
	var names []string
	var ips []net.IP
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			ips = append(ips, ip)
		} else {
			names = append(names, h)
		}
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: name + "-fake.invalid", Organization: []string{"certpush fake, factory certificate"}},
		DNSNames:     names,
		IPAddresses:  ips,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// withIssuers adds the intermediates in store that lead up from a
// certificate, for devices that build the chain they serve.
func withIssuers(c tls.Certificate, store map[string]*x509.Certificate) tls.Certificate {
	last, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		return c
	}
	out := tls.Certificate{Certificate: [][]byte{last.Raw}, PrivateKey: c.PrivateKey}
	for range store {
		if bytes.Equal(last.RawIssuer, last.RawSubject) {
			break
		}
		for _, ica := range store {
			if bytes.Equal(last.RawIssuer, ica.RawSubject) && last.CheckSignatureFrom(ica) == nil {
				last = ica
				out.Certificate = append(out.Certificate, ica.Raw)
				break
			}
		}
	}
	return out
}

// splitPEM sorts a PEM bundle into its certificates and its other blocks.
func splitPEM(data []byte) (certs, rest []*pem.Block) {
	for {
		var b *pem.Block
		if b, data = pem.Decode(data); b == nil {
			return certs, rest
		}
		if b.Type == "CERTIFICATE" {
			certs = append(certs, b)
		} else {
			rest = append(rest, b)
		}
	}
}

func encodePEM(blocks []*pem.Block) []byte {
	var out []byte
	for _, b := range blocks {
		out = append(out, pem.EncodeToMemory(b)...)
	}
	return out
}

// faults is the set of faults in effect.
type faults struct {
	mu  sync.Mutex
	now []string
}

func (f *faults) set(names []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.now = slices.Clone(names)
}

func (f *faults) on(name string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Contains(f.now, name)
}

// logger writes one line at a time; a nil writer drops them.
type logger struct {
	mu      sync.Mutex
	w       io.Writer
	stopped bool // set by Close: nothing is written after it returns
}

func (l *logger) printf(format string, args ...any) {
	if l.w == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.stopped {
		return
	}
	fmt.Fprintf(l.w, time.Now().Format("15:04:05")+" "+format+"\n", args...)
}

// stop ends the log: once it returns, nothing more is written, so the
// caller can read the buffer it gave.
func (l *logger) stop() {
	l.mu.Lock()
	l.stopped = true
	l.mu.Unlock()
}

// discardLog drops the web server's own messages: clients that don't trust
// the factory certificate make a TLS error on every handshake.
var discardLog = log.New(io.Discard, "", 0)

// cut drops the connection instead of answering.
func cut(w http.ResponseWriter) { cutAfter(w, "") }

// cutAfter also sends some of the answer first.
func cutAfter(w http.ResponseWriter, part string) {
	if h, ok := w.(http.Hijacker); ok {
		if c, _, err := h.Hijack(); err == nil {
			if part != "" {
				_, _ = fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n\r\n%s", part)
			}
			_ = c.Close()
			return
		}
	}
	panic(http.ErrAbortHandler)
}
