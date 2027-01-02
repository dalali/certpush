// Package fakedev has the fake devices certpush's own tests run against.
//
// They are test code, not a product: unofficial, not affiliated with or
// endorsed by any vendor, and only for this repository's tests, which is
// why they are in internal/. Each covers just the certificate calls the
// provider makes, as public documentation describes them, and plays cases
// that it leaves open. Nothing in here may
// be copied from a vendor's software, a device's answers or a manual: field
// names and numeric codes are what the interface needs, every message is
// our own. A real device can behave differently, so passing here
// doesn't show how one behaves.
//
// A fake keeps state: it starts with a factory certificate, takes and
// checks new ones, applies them when the device would, restarts its web
// server and then serves the new certificate with its chain. Faults make it
// fail in the ways a device can.
package fakedev

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// Options configures a fake. The zero value is ready to use.
type Options struct {
	// Variant picks another model where Info lists some.
	Variant string
	// Faults to start with; see Info.Faults. SetFaults changes them later.
	Faults []string
	// JobTime is how long a device job (a commit, an import) takes.
	// Default 0: it is done the next time it is asked about.
	JobTime time.Duration
	// Unattended is how much longer a job takes that nobody asks about, for
	// the devices that do a job when they are asked. Default 10 s.
	Unattended time.Duration
	// RestartTime is how long the web server is down when it restarts to
	// serve a new certificate. Default 200ms.
	RestartTime time.Duration
	// Trust is a PEM bundle of the CAs that will sign its certificates, for
	// providers that insist on a server they can verify.
	Trust []byte
	// Log, when set, gets one line per request and event. Passwords, keys
	// and passphrases are left out.
	Log io.Writer
}

// Fault is a way a fake can be made to fail.
type Fault struct{ Name, Effect string }

// Info describes a fake.
type Info struct {
	// Name is the certpush provider name, for example "paloalto".
	Name string
	// Settings is the part after CERTPUSH_ in the names of its settings,
	// when it isn't the provider's name.
	Settings string
	// Variants are the other models it can play; the first is the default.
	Variants []string
	Faults   []Fault
	// Verified is set when the provider only talks to a server whose
	// certificate it can verify: the fake is then https://localhost, its
	// factory certificate has that name, and trustFile has it.
	Verified bool
	// Domain is set when the device takes only a certificate for this name.
	Domain string
}

// model is one device's behaviour behind the shared web server.
type model interface {
	http.Handler
	// env returns the CERTPUSH_* settings that point certpush at url.
	env(url string) []string
}

type entry struct {
	info Info
	new  func(*Fake) (model, error)
}

var registry = map[string]entry{}

func register(info Info, mk func(*Fake) (model, error)) { registry[info.Name] = entry{info, mk} }

// List returns every fake, sorted by name.
func List() []Info {
	out := make([]Info, 0, len(registry))
	for _, e := range registry {
		out = append(out, e.info)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Fake is a running fake device.
type Fake struct {
	info   Info
	opt    Options
	web    *webServer
	extra  []*webServer // further listeners, such as a virtual server
	shells []*conns     // the SSH servers' connections
	model  model
	log    *logger
	flt    faults
	later  later           // changes still to come
	own    tls.Certificate // served before anything was installed
	steps  stepping
	scp    func(file string, data []byte) error // takes files that are copied over SSH
	cli    bool                                 // its steps are lines on a command line, not requests

	trustFile string
	closers   []func() error // other servers, files
	hostKey   string         // the SSH server's known_hosts line

	missMu sync.Mutex
	missed []error
}

// Start runs the fake for a certpush provider name.
func Start(name string, o Options) (*Fake, error) {
	ent, ok := registry[name]
	if !ok {
		var names []string
		for _, i := range List() {
			names = append(names, i.Name)
		}
		return nil, fmt.Errorf("fakedev: no fake for %q (there is one for: %s)", name, strings.Join(names, ", "))
	}
	if o.RestartTime == 0 {
		o.RestartTime = 200 * time.Millisecond
	}
	if o.Unattended == 0 {
		o.Unattended = 10 * time.Second
	}
	if o.Variant == "" && len(ent.info.Variants) > 0 {
		o.Variant = ent.info.Variants[0]
	}
	if o.Variant != "" && !slices.Contains(ent.info.Variants, o.Variant) {
		return nil, fmt.Errorf("fakedev: %s has no variant %q (it has: %s)", name, o.Variant, strings.Join(ent.info.Variants, ", "))
	}
	e := &Fake{info: ent.info, opt: o, log: &logger{w: o.Log}}
	if err := e.SetFaults(o.Faults...); err != nil {
		return nil, err
	}
	factory, err := factoryCert(name)
	if ent.info.Verified {
		factory, err = factoryCert(name, "localhost", "127.0.0.1")
	}
	if err != nil {
		return nil, err
	}
	if ent.info.Verified || len(o.Trust) > 0 {
		if err := e.writeTrust(factory); err != nil {
			return nil, err
		}
	}
	e.own = factory
	if e.model, err = ent.new(e); err == nil {
		e.web, err = startWeb(e.stepped(e.model), factory, o.RestartTime, e.log)
	}
	if err != nil {
		_ = e.Close()
		return nil, err
	}
	return e, nil
}

// listen opens another HTTPS listener beside the management one, for
// devices whose certificate is served elsewhere.
func (e *Fake) listen(h http.Handler, cert tls.Certificate) (*webServer, error) {
	w, err := startWeb(h, cert, e.opt.RestartTime, e.log)
	if err == nil {
		e.extra = append(e.extra, w)
	}
	return w, err
}

// settleWait bounds Settle. It covers the ten seconds after which a Palo
// Alto commit takes effect when nobody asks about its job.
var settleWait = 15 * time.Second

// Settle waits for requests and commands on their way, admitted HTTP handlers,
// scheduled changes and requested restarts, so the next test step does not race
// work that survived a client cancellation.
func (e *Fake) Settle() { _ = e.SettleWithin(context.Background()) }

// SettleWithin is Settle for no longer than until ctx ends, and returns ctx's
// error then.
func (e *Fake) SettleWithin(ctx context.Context) error {
	for end := time.Now().Add(settleWait); !e.quiet(); {
		if time.Now().After(end) {
			e.log.printf("still changing or restarting after %s", settleWait)
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Millisecond):
		}
	}
	return ctx.Err()
}

// quiet looks twice, as a request can be between two of the places where busy
// looks.
func (e *Fake) quiet() bool {
	for range 2 {
		if e.busy() {
			return false
		}
	}
	return true
}

// busy checks connections before handlers, handlers before scheduled changes,
// and scheduled changes before restarts. A handler can enqueue work or request
// a restart before it returns, and a scheduled change can request a restart
// before it ends.
func (e *Fake) busy() bool {
	webs := append([]*webServer{e.web}, e.extra...)
	if slices.ContainsFunc(webs, func(w *webServer) bool { return w.in.arriving() || w.inFlight.Load() > 0 }) ||
		slices.ContainsFunc(e.shells, (*conns).arriving) {
		return true
	}
	if m, ok := e.model.(interface{ busy() bool }); ok && m.busy() {
		return true
	}
	return e.later.busy() || slices.ContainsFunc(webs, func(w *webServer) bool { return w.pending.Load() > 0 })
}

// Uses returns the leaf certificates that came into use at an address of this
// device, as host:port, in order: each time it began to listen or changed its
// certificates while it did, the one that an ordinary client got from then on.
func (e *Fake) Uses(addr string) [][]byte {
	_, port, _ := net.SplitHostPort(addr)
	for _, w := range append([]*webServer{e.web}, e.extra...) {
		if _, p, _ := net.SplitHostPort(w.addr); p == port {
			w.usedMu.Lock()
			defer w.usedMu.Unlock()
			return slices.Clone(w.used)
		}
	}
	return nil
}

// SetRestartTime changes Options.RestartTime for the restarts from now on.
func (e *Fake) SetRestartTime(d time.Duration) {
	for _, w := range append([]*webServer{e.web}, e.extra...) {
		w.down.Store(int64(d))
	}
}

// Restart restarts the device, as a power cut or its administrator would.
// Every web server goes away and comes back. A fake whose device keeps a
// running configuration apart from the saved one has a reboot method, which
// puts the saved one back first. Changes that are still to come are waited
// for, before and after.
func (e *Fake) Restart() { _ = e.RestartWithin(context.Background()) }

// RestartWithin is Restart for no longer than until ctx ends, and returns
// ctx's error then. No restart begins after that.
func (e *Fake) RestartWithin(ctx context.Context) error {
	if err := e.SettleWithin(ctx); err != nil {
		return err
	}
	e.cutPower()
	return e.SettleWithin(ctx)
}

// rebooter is a device that keeps its running state apart from the saved one.
// reboot brings the saved one back, in the web servers too.
type rebooter interface{ reboot() }

// cutPower restarts the device without waiting for anything. What a rebooter
// had planned, such as a change or a restart with another certificate, never
// comes.
func (e *Fake) cutPower() {
	webs := append([]*webServer{e.web}, e.extra...)
	if m, ok := e.model.(rebooter); ok {
		e.later.cancel()
		for _, w := range webs {
			w.forget()
			w.off() // nobody gets what reboot brings before the restart
		}
		m.reboot()
	}
	for _, w := range webs {
		w.cycle(nil)
	}
}

// recoverer is a device that a run without an answer can leave in a state
// that certpush doesn't go over by itself.
type recoverer interface {
	// asksRecovery says whether this error of certpush's asks for what
	// recover does.
	asksRecovery(refusal string) bool
	recover()
}

// CanRecover says whether Recover does something on this device. It changes
// nothing.
func (e *Fake) CanRecover() bool {
	_, ok := e.model.(recoverer)
	return ok
}

// AsksRecovery says whether err is certpush's refusal to go on before an
// administrator has done what Recover does. It changes nothing.
func (e *Fake) AsksRecovery(err error) bool {
	m, ok := e.model.(recoverer)
	return ok && err != nil && m.asksRecovery(err.Error())
}

// Recover does what certpush asks an administrator to do after a run that
// ended without an answer. ok is false for a fake that never needs it.
func (e *Fake) Recover() (ok bool) {
	_ = e.RecoverWithin(context.Background())
	return e.CanRecover()
}

// RecoverWithin is Recover unless ctx ends before the device has settled. It
// then changes nothing and returns ctx's error.
func (e *Fake) RecoverWithin(ctx context.Context) error {
	if err := e.SettleWithin(ctx); err != nil {
		return err
	}
	if m, ok := e.model.(recoverer); ok {
		m.recover()
	}
	return nil
}

// miss notes something that was asked of the fake and that it can't play.
func (e *Fake) miss(err error) {
	e.missMu.Lock()
	defer e.missMu.Unlock()
	e.missed = append(e.missed, err)
}

// Missed returns what was asked of the fake and what it can't play, such as
// a command it doesn't know. A test with any of it proves nothing.
func (e *Fake) Missed() error {
	e.missMu.Lock()
	defer e.missMu.Unlock()
	return errors.Join(e.missed...)
}

// Inventory says what is stored on the device: how many things certpush put
// there (files, certificates), and which ones are somebody else's, which
// certpush must leave alone. ok is false for a fake that doesn't tell.
func (e *Fake) Inventory() (ours int, others []string, ok bool) {
	m, ok := e.model.(interface{ inventory() (int, []string) })
	if !ok {
		return 0, nil, false
	}
	ours, others = m.inventory()
	return ours, others, true
}

// Info describes this fake.
func (e *Fake) Info() Info { return e.info }

// Addr is the host:port the fake serves HTTPS on.
func (e *Fake) Addr() string { return e.web.addr }

// SecondAddr is the host:port of its other listener, such as a virtual
// server, for the fakes that have one.
func (e *Fake) SecondAddr() string { return e.extra[0].addr }

// URL is the fake's address as a URL a client on this computer can use.
func (e *Fake) URL() string {
	if e.info.Verified {
		return "https://localhost" + e.web.addr[strings.LastIndex(e.web.addr, ":"):]
	}
	return "https://" + e.web.addr
}

// writeTrust makes the CA file for a provider that verifies the fake, or that
// needs the CA's root.
func (e *Fake) writeTrust(factory tls.Certificate) error {
	f, err := os.CreateTemp("", "certpush-fake-*.crt")
	if err != nil {
		return err
	}
	e.trustFile = f.Name()
	_, err = f.Write(append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: factory.Certificate[0]}), e.opt.Trust...))
	return errors.Join(err, f.Close())
}

// Env returns the CERTPUSH_* settings, as KEY=value, that point certpush at
// this fake.
func (e *Fake) Env() []string { return e.model.env(e.URL()) }

// SetFaults replaces the faults in effect. With no arguments it clears them.
func (e *Fake) SetFaults(names ...string) error {
	for _, n := range names {
		if !slices.ContainsFunc(e.info.Faults, func(f Fault) bool { return f.Name == n }) {
			var known []string
			for _, f := range e.info.Faults {
				known = append(known, f.Name)
			}
			return fmt.Errorf("fakedev: %s has no fault %q (it has: %s)", e.info.Name, n, strings.Join(known, ", "))
		}
	}
	e.flt.set(names)
	return nil
}

// Close stops the fake.
func (e *Fake) Close() error {
	var err error
	e.later.close()
	for _, w := range append(e.extra, e.web) {
		if w != nil {
			err = errors.Join(err, w.close())
		}
	}
	for _, c := range e.closers {
		err = errors.Join(err, c())
	}
	if e.trustFile != "" {
		_ = os.Remove(e.trustFile)
	}
	e.log.stop()
	return err
}
