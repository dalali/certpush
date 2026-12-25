package fakedev

import (
	"bytes"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// lockedBuffer is a log buffer the test can read while the fake writes.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// Close waits for a request still being answered, and nothing reaches the
// log after it returns: a test reads the log right after Close.
func TestCloseWaitsForHandlersAndStopsTheLog(t *testing.T) {
	var buf lockedBuffer
	lg := &logger{w: &buf}
	started := make(chan struct{})
	h := http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		close(started)
		time.Sleep(300 * time.Millisecond)
		lg.printf("handler done")
	})
	cert, err := factoryCert("close-test")
	if err != nil {
		t.Fatal(err)
	}
	w, err := startWeb(h, cert, 0, lg)
	if err != nil {
		t.Fatal(err)
	}
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} // the fake's own certificate
	go func() {
		if resp, err := c.Get("https://" + w.addr + "/"); err == nil {
			resp.Body.Close()
		}
	}()
	<-started
	if err := w.close(); err != nil {
		t.Fatal(err)
	}
	lg.stop()
	if !strings.Contains(buf.String(), "handler done") {
		t.Fatal("close returned before the request being answered finished")
	}
	lg.printf("after close")
	if strings.Contains(buf.String(), "after close") {
		t.Fatal("the log was written after it was stopped")
	}
}

// A handler that never ends doesn't hang Close.
func TestCloseIsBounded(t *testing.T) {
	old := closeWait
	closeWait = 100 * time.Millisecond
	defer func() { closeWait = old }()
	release := make(chan struct{})
	defer close(release)
	started := make(chan struct{})
	h := http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
	})
	cert, err := factoryCert("close-test")
	if err != nil {
		t.Fatal(err)
	}
	w, err := startWeb(h, cert, 0, &logger{})
	if err != nil {
		t.Fatal(err)
	}
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	go func() {
		if resp, err := c.Get("https://" + w.addr + "/"); err == nil {
			resp.Body.Close()
		}
	}()
	<-started
	start := time.Now()
	_ = w.close()
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("close took %s", d)
	}
}

// A request that reaches the handler once close has begun is turned away
// without running the fake's handler: close's wait covers every request
// that got in.
func TestNoRequestIsAdmittedAfterClose(t *testing.T) {
	var calls int
	h := http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) { calls++ })
	cert, err := factoryCert("close-test")
	if err != nil {
		t.Fatal(err)
	}
	w, err := startWeb(h, cert, 0, &logger{})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.close(); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	w.handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if calls != 0 || rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("after close: %d calls, status %d", calls, rec.Code)
	}
}
