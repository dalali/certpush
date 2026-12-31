package devtest

import (
	"cmp"
	"errors"
	"io"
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

	mu      sync.Mutex
	conns   map[*relay]bool
	gen     int // counts the plans: a connection of an earlier one is over
	turns   int
	plan    cut
	reached bool      // the run got to the plan's turn
	broke   bool      // and something was really lost there, or fire was called
	gone    bool      // the device itself closed the connection of a cutCall
	down    time.Time // new connections are refused until then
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
	cutHalf    cutKind = "partway in a turn"  // the device sees half of the bytes that came first
	cutAnswer  cutKind = "before the answer"  // the device sees it, its answer is lost
	cutStall   cutKind = "silence"            // from this turn on nothing arrives any more, and nothing closes
	cutCall    cutKind = "call"               // nothing breaks; fire is called once the device has the turn
)

type relay struct {
	client, device net.Conn
	gen            int
	clientSpoke    bool // the last bytes came from the client
	loseAnswer     bool
	hold           chan struct{} // the answer waits until fire was called
	clientDone     bool          // the client's side has ended
	deviceDone     bool          // the device's side ended before it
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
	c.gen++
	c.turns, c.plan, c.reached, c.broke, c.gone, c.down = 0, p, false, false, false, time.Time{}
}

// passed is what a relay saw of a run.
type passed struct {
	turns   int
	reached bool // the run got to the turn of the break
	broke   bool // the break then took something from the run, or it was cancelled there
	gone    bool // the device itself closed the connection of a cutCall, so a drop proves nothing
}

// disarm ends the plan and says what came of it.
func (c *cutter) disarm() passed {
	c.mu.Lock()
	defer c.mu.Unlock()
	saw := passed{c.turns, c.reached, c.broke, c.gone}
	c.dropAll()
	c.gen++
	c.plan, c.reached, c.down = cut{}, false, time.Time{}
	return saw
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
	refuse, gen := time.Now().Before(c.down), c.gen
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
	r := &relay{client: client, device: device, gen: gen}
	c.mu.Lock()
	late := c.gen != gen
	if !late {
		c.conns[r] = true
	}
	c.mu.Unlock()
	if late { // the plan it came for ended while the device was dialled
		client.Close()
		device.Close()
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.pump(r, device, client, c.fromDevice)
		c.mu.Lock()
		r.deviceDone = !r.clientDone
		if r.deviceDone && r.hold != nil && r.gen == c.gen {
			c.gone = true
		}
		c.mu.Unlock()
		_ = client.(*net.TCPConn).CloseWrite()
	}()
	c.pump(r, client, device, c.fromClient)
	c.mu.Lock()
	r.clientDone = true
	c.mu.Unlock()
	_ = device.(*net.TCPConn).CloseWrite()
	<-done
	c.mu.Lock()
	delete(c.conns, r)
	c.mu.Unlock()
	client.Close()
	device.Close()
}

func (c *cutter) pump(r *relay, from, to net.Conn, pass func(*relay, []byte) (send []byte, after func(sent error))) {
	buf := make([]byte, 32<<10)
	for {
		n, err := from.Read(buf)
		if n > 0 {
			send, after := pass(r, buf[:n])
			var werr error
			if len(send) > 0 {
				var sent int
				if sent, werr = to.Write(send); werr == nil && sent < len(send) {
					werr = io.ErrShortWrite
				}
			}
			if after != nil {
				after(werr)
			}
			if werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// breakAll ends every connection of r's plan and starts the time away.
func (c *cutter) breakAll(r *relay) func(error) {
	return func(sent error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		if r.gen != c.gen {
			return
		}
		c.broke = sent == nil // else the connection was gone already
		c.down = time.Now().Add(c.plan.away)
		c.dropAll()
	}
}

func (c *cutter) fromClient(r *relay, b []byte) ([]byte, func(error)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if r.gen != c.gen {
		return nil, nil
	}
	if !r.clientSpoke {
		r.clientSpoke = true
		c.turns++
	}
	if c.reached && c.plan.how == cutStall {
		return nil, nil
	}
	if c.reached || c.plan.turn == 0 || c.turns != c.plan.turn {
		return b, nil
	}
	c.reached = true
	switch c.plan.how {
	case cutRequest:
		return nil, c.breakAll(r)
	case cutHalf:
		return b[:len(b)/2], c.breakAll(r)
	case cutAnswer:
		r.loseAnswer = true
		return b, nil
	case cutCall:
		fire, hold := c.plan.fire, make(chan struct{})
		r.hold = hold
		return b, func(sent error) {
			defer close(hold)
			c.mu.Lock() // so that disarm can't come between
			defer c.mu.Unlock()
			if sent == nil && r.gen == c.gen { // the device has the turn, and the run is still on
				fire()
				c.broke, c.gone = true, c.gone || r.deviceDone
			}
		}
	}
	c.broke = true // cutStall
	return nil, nil
}

func (c *cutter) fromDevice(r *relay, b []byte) ([]byte, func(error)) {
	c.mu.Lock()
	hold := r.hold
	c.mu.Unlock()
	if hold != nil {
		<-hold
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if r.gen != c.gen {
		return nil, nil
	}
	r.clientSpoke = false
	if r.loseAnswer {
		return nil, c.breakAll(r)
	}
	if c.reached && c.plan.how == cutStall {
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
