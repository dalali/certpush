package fakedev

import (
	"bytes"
	"fmt"
	"maps"
	"net/http"
	"slices"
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
	HalfAnswer StepFault = "half an answer after"   // the device does it, and the connection drops in its answer; web APIs and SSH commands only
	Cancelled  StepFault = "cancelled at"           // the run is cancelled while the device does it
	PowerCut   StepFault = "power cut after"        // the device does it, and restarts with what it had saved and nothing that was still to come; the answer is lost. Only for devices that have saved state here
	Restarted  StepFault = "restart after"          // the device does it, and its web servers restart while the rest of it goes on; the answer is lost. For the other devices
	Meanwhile  StepFault = "another run before"     // another run comes and goes, and then the device does it
	OtherWords StepFault = "other words after"      // the device does it and says something that nobody expects; command lines only
	Thrown     StepFault = "refused and thrown out" // the device says no and goes to another mode; command lines only
)

// StepFaults are the faults that a step of this fake can have.
func (e *Fake) StepFaults() []StepFault {
	all := []StepFault{LostBefore, LostAfter, Refused, Strange, Cancelled, Restarted, Meanwhile}
	if _, ok := e.model.(rebooter); ok {
		all[slices.Index(all, Restarted)] = PowerCut
	}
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
		case PowerCut, Restarted:
			// A device is away for longer than an HTTP client takes to send a
			// request a second time by itself, which nobody hears of. A mocked
			// one is back too soon for that, and a client whose answer has
			// begun doesn't do it.
			conn, _, err := http.NewResponseController(w).Hijack()
			if err != nil {
				e.cutPower()
				panic(http.ErrAbortHandler)
			}
			_, _ = conn.Write([]byte("HTTP/1.1 "))
			e.cutPower()
			_ = conn.Close()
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

// stepWords are the words that a step's name can have. Everything else in a
// request or a command, such as a name, a file, an ID or a secret, is a "*"
// there, so that a test's output can't show it.
var stepWords = func() map[string]bool {
	all := map[string]bool{}
	for w := range strings.FieldsSeq(`
		Actions ApplicationService ApplicationService.GenerateCSR ApplicationService.UploadCertificate
		access actionqueue addcert addintermediate administration api auth
		ca cert cert-key-pair certificates client-ssl cluster cmdb config configure crypto
		CryptoCertificate CryptoIdentCred CryptoKey
		default delete deploy devicesettings end exit externalcacertificates
		fdm file file-transfer filestore /force global http Idcred import internalcertificates ip
		jobs jsonrpc key keypair latest length listcert local ltm
		memory mgmt monitor mypubkey name nitro no nsconfig object operational
		pager password pending pendingchanges pki profile quit readintermediate
		RestMgmt-Settings RestMgmtInterface rpc rsa running-config
		save secure-server secure-trustpoint security server shared show sonicos ssl
		ssl-cert ssl-key sslcertkey SSLServerProfile sys system systemfile
		terminal tm token transaction trust-point trustpoint
		unix-rm update uploads util v1 v2 vpn-certificate
		web WebGUI WebGUI-Settings webuicertificates write yes zeroize`) {
		all[w] = true
	}
	return all
}()

func stepWord(w string) string {
	if w == "" || stepWords[w] {
		return w
	}
	return "*"
}

// requestLabel is a request's method and path in stepWords.
func requestLabel(r *http.Request) string {
	out := "*"
	if slices.Contains([]string{"GET", "POST", "PUT", "PATCH", "DELETE"}, r.Method) {
		out = r.Method
	}
	parts := strings.Split(r.URL.Path, "/")
	if len(parts) > 12 {
		parts = append(parts[:12:12], "more") // which is no step word
	}
	for i, p := range parts {
		parts[i] = stepWord(p)
	}
	out += " " + strings.Join(parts, "/")
	for _, k := range []string{"type", "action", "category"} {
		if v := r.URL.Query().Get(k); v != "" {
			out += " " + stepWord(v)
		}
	}
	return out
}

// lineLabel is how a command begins, in stepWords.
func lineLabel(prompt, l string) string {
	if strings.HasPrefix(prompt, "Password") {
		return "the password"
	}
	words := strings.Fields(l)
	words = words[:min(len(words), 4)]
	for i, w := range words {
		if words[i] = stepWord(w); words[i] == "*" {
			words = words[:i+1]
			break
		}
	}
	return strings.Join(words, " ")
}
