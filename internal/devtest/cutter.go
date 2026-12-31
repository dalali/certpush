package devtest

import (
	"cmp"
	"errors"
	"net"
	"sync"
	"time"
)

// cutter is a TCP relay on 127.0.0.1 in front of a device. It counts the
// client's turns, a turn being what the client sends until the device
// answers, over all connections of a run, and can break the connection at
// one of them. It never looks at what goes through, so it works the same
// for HTTP, HTTPS and SSH.
type cutter struct {
	ln     net.Listener
	target string

	mu    sync.Mutex
	conns map[*relay]bool
	turns int
	plan  cut
	fired bool
	down  time.Time // new connections are refused until then
}

// cut says where to break a run, and how.
type cut struct {
	turn int // counted from 1; 0 only counts
	how  cutKind
	// away is how long new connections are refused after the break.
	away time.Duration
	// fire is called at a cutCall.
	fire func()
}

type cutKind string

const (
	cutRequest cutKind = "before the request" // the device never sees the turn
	cutHalf    cutKind = "half a request"     // the device sees its first half
	cutAnswer  cutKind = "before the answer"  // the device sees it, its answer is lost
	cutStall   cutKind = "silence"            // from this turn on nothing arrives any more, and nothing closes
	cutCall    cutKind = "call"               // nothing breaks; fire is called once the device has the turn
)

type relay struct {
	client, device net.Conn
	clientSpoke    bool // the last bytes came from the client
	loseAnswer     bool
}

// newCutter starts a relay to target on the given port, or on any port when
// that is empty.
func newCutter(target, port string) (*cutter, error) {
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", cmp.Or(port, "0")))
	if err != nil {
		return nil, err
	}
	c := &cutter{ln: ln, target: target, conns: map[*relay]bool{}}
	go c.accept()
	return c, nil
}

func (c *cutter) addr() string { return c.ln.Addr().String() }

func (c *cutter) close() {
	c.ln.Close()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.dropAll()
}

// arm sets the next break and starts the count over.
func (c *cutter) arm(p cut) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.dropAll()
	c.turns, c.plan, c.fired, c.down = 0, p, false, time.Time{}
}

// disarm ends the plan and says how many turns there were and whether the
// break came.
func (c *cutter) disarm() (turns int, fired bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	turns, fired = c.turns, c.fired
	c.dropAll()
	c.plan, c.down = cut{}, time.Time{}
	return turns, fired
}

// dropAll resets every connection. c.mu is held.
func (c *cutter) dropAll() {
	for r := range c.conns {
		for _, conn := range []net.Conn{r.client, r.device} {
			if t, ok := conn.(*net.TCPConn); ok {
				_ = t.SetLinger(0)
			}
			conn.Close()
		}
		delete(c.conns, r)
	}
}

func (c *cutter) accept() {
	for {
		conn, err := c.ln.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			time.Sleep(10 * time.Millisecond)
			continue
		}
		go c.serve(conn)
	}
}

func (c *cutter) serve(client net.Conn) {
	c.mu.Lock()
	refuse := time.Now().Before(c.down)
	c.mu.Unlock()
	if refuse {
		client.Close()
		return
	}
	device, err := net.DialTimeout("tcp", c.target, 10*time.Second)
	if err != nil {
		client.Close()
		return
	}
	r := &relay{client: client, device: device}
	c.mu.Lock()
	c.conns[r] = true
	c.mu.Unlock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.pump(r, device, client, c.fromDevice)
		_ = client.(*net.TCPConn).CloseWrite()
	}()
	c.pump(r, client, device, c.fromClient)
	_ = device.(*net.TCPConn).CloseWrite()
	<-done
	c.mu.Lock()
	delete(c.conns, r)
	c.mu.Unlock()
	client.Close()
	device.Close()
}

func (c *cutter) pump(r *relay, from, to net.Conn, pass func(*relay, []byte) (send []byte, after func())) {
	buf := make([]byte, 32<<10)
	for {
		n, err := from.Read(buf)
		if n > 0 {
			send, after := pass(r, buf[:n])
			if len(send) > 0 {
				if _, werr := to.Write(send); werr != nil {
					return
				}
			}
			if after != nil {
				after()
			}
		}
		if err != nil {
			return
		}
	}
}

// breakAll ends every connection and starts the time away.
func (c *cutter) breakAll() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.down = time.Now().Add(c.plan.away)
	c.dropAll()
}

func (c *cutter) fromClient(r *relay, b []byte) ([]byte, func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !r.clientSpoke {
		r.clientSpoke = true
		c.turns++
	}
	if c.fired && c.plan.how == cutStall {
		return nil, nil
	}
	if c.fired || c.plan.turn == 0 || c.turns != c.plan.turn {
		return b, nil
	}
	c.fired = true
	switch c.plan.how {
	case cutRequest:
		return nil, c.breakAll
	case cutHalf:
		return b[:len(b)/2], c.breakAll
	case cutAnswer:
		r.loseAnswer = true
		return b, nil
	case cutCall:
		return b, c.plan.fire
	}
	return nil, nil // cutStall
}

func (c *cutter) fromDevice(r *relay, b []byte) ([]byte, func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	r.clientSpoke = false
	if r.loseAnswer {
		return nil, c.breakAll
	}
	if c.fired && c.plan.how == cutStall {
		return nil, nil
	}
	return b, nil
}

// spread returns up to n of the turns 1 to turns, spread evenly, the last
// one included.
func spread(turns, n int) []int {
	if turns <= n {
		n = turns
	}
	var out []int
	for i := 1; i <= n; i++ {
		out = append(out, i*turns/n)
	}
	return out
}
