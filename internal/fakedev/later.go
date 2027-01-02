package fakedev

import (
	"sync"
	"time"
)

// later holds the changes a fake makes on its own after a while, such as a
// job that switches the certificate when it ends. They count from the moment
// they are scheduled, so Settle waits for them and close can stop them.
type later struct {
	mu     sync.Mutex
	closed bool
	open   map[*time.Timer]struct{} // scheduled or running
	run    sync.WaitGroup           // the same ones, for close
}

// after runs f once d has passed, unless the fake is closed first. The
// function it returns takes the change back if it hasn't started.
func (l *later) after(d time.Duration, f func()) (stop func()) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return func() {}
	}
	if l.open == nil {
		l.open = map[*time.Timer]struct{}{}
	}
	l.run.Add(1)
	var t *time.Timer
	t = time.AfterFunc(d, func() {
		defer func() {
			l.mu.Lock() // also makes sure t is set
			defer l.mu.Unlock()
			l.drop(t)
		}()
		f()
	})
	l.open[t] = struct{}{}
	return func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		if t.Stop() {
			l.drop(t)
		}
	}
}

// drop ends the count for t; the caller holds l.mu.
func (l *later) drop(t *time.Timer) {
	delete(l.open, t)
	l.run.Done()
}

// busy reports whether a change is still to come or being made.
func (l *later) busy() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.open) > 0
}

// cancel takes back what hasn't started, and waits for what has.
func (l *later) cancel() {
	l.mu.Lock()
	for t := range l.open {
		if t.Stop() {
			l.drop(t)
		}
	}
	l.mu.Unlock()
	for end := time.Now().Add(closeWait); l.busy() && time.Now().Before(end); {
		time.Sleep(time.Millisecond)
	}
}

// close stops what hasn't started and waits, for a bounded time, for what
// has. Nothing can be scheduled after it.
func (l *later) close() {
	l.mu.Lock()
	l.closed = true
	for t := range l.open {
		if t.Stop() {
			l.drop(t)
		}
	}
	l.mu.Unlock()
	waitBounded(&l.run, closeWait)
}

// conns are a server's open connections.
type conns struct {
	mu     sync.Mutex
	closed bool
	open   map[*inbound]struct{}
	active sync.WaitGroup // what still runs for them
}

// add takes a new connection, or closes it and returns false once the
// server is closed. The caller calls done when it is finished with it.
func (c *conns) add(nc *inbound) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		nc.Close()
		return false
	}
	if c.open == nil {
		c.open = map[*inbound]struct{}{}
	}
	c.open[nc] = struct{}{}
	c.active.Add(1)
	return true
}

func (c *conns) done(nc *inbound) {
	nc.Close()
	c.mu.Lock()
	delete(c.open, nc)
	c.mu.Unlock()
	c.active.Done()
}

// arriving tells whether a client sent something that isn't taken yet, or is
// gone while something still runs for it.
func (c *conns) arriving() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for nc := range c.open {
		if nc.arriving() {
			return true
		}
	}
	return false
}

// close closes every connection, so that its client doesn't wait for an
// answer, and waits, for a bounded time, until nothing runs for them.
func (c *conns) close() error {
	c.mu.Lock()
	c.closed = true
	for nc := range c.open {
		nc.Close()
	}
	c.mu.Unlock()
	waitBounded(&c.active, closeWait)
	return nil
}
