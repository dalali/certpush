package fakedev

import (
	"crypto/tls"
	"errors"
	"net"
	"os"
	"sync"
	"sync/atomic"
)

// inbound is a connection to a fake that tells whether something its client sent
// is still on its way. A run that was cancelled is over at once for its
// caller, and its last request or command can reach the device later than that.
type inbound struct {
	net.Conn
	read  atomic.Bool // the last Read got something, and no other has begun since
	over  atomic.Bool // Read has come to the end
	asked atomic.Bool // an HTTP request has begun, and its answer isn't over
	all   *inbounds   // the list that has it until Close, or nil
}

func (w *inbound) Read(b []byte) (int, error) {
	w.read.Store(false)
	n, err := w.Conn.Read(b)
	if n > 0 {
		w.read.Store(true)
	}
	if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) { // which net/http uses to stop a Read
		w.over.Store(true)
	}
	return n, err
}

func (w *inbound) Close() error {
	if w.all != nil {
		w.all.drop(w)
	}
	return w.Conn.Close()
}

// arriving tells whether the client sent something that isn't taken yet, or
// is gone. The checks are in the order in which a request goes on.
func (w *inbound) arriving() bool {
	return unread(w.Conn) || w.read.Load() || w.asked.Load() || w.over.Load()
}

// inbounds are the open connections of a server.
type inbounds struct {
	mu   sync.Mutex
	open map[*inbound]struct{}
}

func (s *inbounds) drop(w *inbound) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.open, w)
}

func (s *inbounds) arriving() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for w := range s.open {
		if w.arriving() {
			return true
		}
	}
	return false
}

// inboundTLS is an inbound connection with TLS. It tells when the first byte of
// a request was read. A client can hold a connection on which it has sent
// nothing, or has its last answer: there is nothing to wait for then.
type inboundTLS struct {
	*tls.Conn
	in *inbound
}

func (c inboundTLS) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.in.asked.Store(true)
	}
	return n, err
}

// inboundListener notes the connections that it accepts.
type inboundListener struct {
	net.Listener
	all *inbounds
	cfg *tls.Config
}

func (l inboundListener) Accept() (net.Conn, error) {
	nc, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	w := &inbound{Conn: nc, all: l.all}
	l.all.mu.Lock()
	defer l.all.mu.Unlock()
	if l.all.open == nil {
		l.all.open = map[*inbound]struct{}{}
	}
	l.all.open[w] = struct{}{}
	return inboundTLS{tls.Server(w, l.cfg), w}, nil // the first Read does the handshake
}
