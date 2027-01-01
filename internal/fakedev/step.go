package fakedev

import (
	"bytes"
	"fmt"
	"maps"
	"net/http"
	"strings"
	"sync"
	"time"
)

// StepFault is something that goes wrong at one step of a run: one request
// to a device with a web API, or one line on a device with a command line.
type StepFault string

// What can go wrong at a step.
const (
	LostBefore StepFault = "connection lost before" // and the device does nothing
	LostAfter  StepFault = "connection lost after"  // the device does it, and the answer is lost
	Refused    StepFault = "refused"                // the device says no and does nothing
	Strange    StepFault = "strange answer after"   // the device does it, and something else answers; on a command line, another mode's prompt
	HalfAnswer StepFault = "half an answer after"   // the device does it, and the connection drops in its answer; web APIs only
	Cancelled  StepFault = "cancelled at"           // the run is cancelled while the device does it
	Meanwhile  StepFault = "another run before"     // another run comes and goes, and then the device does it
	OtherWords StepFault = "other words after"      // the device does it and says something that nobody expects; command lines only
	Thrown     StepFault = "refused and thrown out" // the device says no and goes to another mode; command lines only
)

// StepFaults are the faults that a step of this fake can have.
func (e *Fake) StepFaults() []StepFault {
	all := []StepFault{LostBefore, LostAfter, Refused, Strange, Cancelled, Meanwhile}
	if e.cli {
		return append(all, OtherWords, Thrown)
	}
	return append(all, HalfAnswer)
}

// stepping counts the steps of a run and spoils one of them.
type stepping struct {
	mu    sync.Mutex
	n     int    // steps to go, counting the one to spoil; 0 when none is left
	at    string // or the start of the name of the one to spoil
	how   StepFault
	hit   func()
	label string
}

// SpoilStep makes the n-th step from now go wrong, once. do is called at it
// when how is Cancelled or Meanwhile. n 0 takes an earlier call back.
func (e *Fake) SpoilStep(n int, how StepFault, do func()) {
	s := &e.steps
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n, s.at, s.how, s.hit, s.label = n, "", how, do, ""
}

// SpoilStepAt is SpoilStep for the next step whose name, as Spoiled gives it,
// begins with at.
func (e *Fake) SpoilStepAt(at string, how StepFault) {
	s := &e.steps
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n, s.at, s.how, s.hit, s.label = 0, at, how, nil, ""
}

// Spoiled returns the step that went wrong since the last SpoilStep, in fixed
// words without names, or "" when the run was over before it.
func (e *Fake) Spoiled() string {
	e.steps.mu.Lock()
	defer e.steps.mu.Unlock()
	return e.steps.label
}

// next counts a step and returns what goes wrong at it.
func (s *stepping) next(label func() string) StepFault {
	s.mu.Lock()
	if s.at != "" {
		defer s.mu.Unlock()
		if l := label(); strings.HasPrefix(l, s.at) {
			s.at, s.label = "", l
			return s.how
		}
		return ""
	}
	if s.n > 0 {
		s.n--
		if s.n == 0 {
			s.label = label()
			how, do := s.how, s.hit
			s.mu.Unlock()
			if how == Cancelled || how == Meanwhile {
				do()
			}
			return how
		}
	}
	s.mu.Unlock()
	return ""
}

// stepped is h with the step faults.
func (e *Fake) stepped(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// While another run comes and goes, a restart doesn't wait for this
		// request's end.
		e.web.held.Add(1)
		how := e.steps.next(func() string { return requestLabel(r) })
		for end := time.Now().Add(closeWait); how == Meanwhile && e.web.pending.Load() > 0 && time.Now().Before(end); {
			time.Sleep(time.Millisecond)
		}
		e.web.held.Add(-1)
		switch how {
		case LostBefore:
			cut(w)
			return
		case Refused:
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprint(w, "fake: refused")
			return
		case Meanwhile:
			w.Header().Set("Connection", "close") // the server may be another one since
			h.ServeHTTP(w, r)
			return
		case "", Cancelled:
			h.ServeHTTP(w, r)
			return
		}
		full := &answer{header: http.Header{}, code: http.StatusOK}
		h.ServeHTTP(full, r)
		switch how {
		case LostAfter:
			cut(w)
		case HalfAnswer:
			maps.Copy(w.Header(), full.header)
			w.Header().Set("Content-Length", fmt.Sprint(full.body.Len()+1))
			w.WriteHeader(full.code)
			_, _ = w.Write(full.body.Bytes()[:full.body.Len()/2])
			_ = http.NewResponseController(w).Flush()
			panic(http.ErrAbortHandler)
		case Strange:
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<p>fake: a page that nobody asked for</p>")
		}
	})
}

// answer keeps what a handler answers.
type answer struct {
	header http.Header
	code   int
	body   bytes.Buffer
}

func (a *answer) Header() http.Header         { return a.header }
func (a *answer) WriteHeader(code int)        { a.code = code }
func (a *answer) Write(b []byte) (int, error) { return a.body.Write(b) }

// requestLabel is a request's method and path without the names in it.
func requestLabel(r *http.Request) string {
	parts := strings.Split(r.URL.Path, "/")
	for i, p := range parts {
		if strings.ContainsAny(p, "0123456789.~% ") && p != "v1" && p != "v2" {
			parts[i] = "*"
		}
	}
	out := r.Method + " " + strings.Join(parts, "/")
	for _, k := range []string{"type", "action", "category"} {
		if v := r.URL.Query().Get(k); v != "" && !strings.ContainsAny(v, "0123456789") {
			out += " " + v
		}
	}
	return out
}

// lineLabel is a command without the names and secrets in it.
func lineLabel(prompt, l string) string {
	if strings.HasPrefix(prompt, "Password") {
		return "the password"
	}
	words := strings.Fields(l)
	for i, w := range words {
		if i == 4 || strings.ContainsAny(w, "0123456789") || w == "pkcs12" || w == "password" {
			words = words[:i]
			break
		}
	}
	return strings.Join(words, " ")
}
