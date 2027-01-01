package fakedev

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
)

// sshHost is a device that is managed with shell commands: certpush writes
// the certificate's files and restarts the services that read them. The
// commands run for real, in this computer's shell, on a folder of their own
// that stands in for the device's root. Services are stand-ins: a command
// that restarts one only notes that it was asked to, and the device then
// does what the real one documents.
type sshHost struct {
	e    *Fake
	kind hostKind
	addr string // where SSH listens
	root string
	own  tls.Certificate // served when its files can't be

	running atomic.Int32 // commands that have begun and haven't ended

	mu    sync.Mutex
	saved map[string][]byte // what a restart brings back on a volatile device
}

// hostKind is what sets one such device apart.
type hostKind struct {
	// dirs are the folders certpush's commands name, all below the root.
	dirs []string
	// files hold the certificate, and the key if it isn't in the same one.
	cert, key string
	// services are the stand-in programs, by path or, for one that is found
	// by its name, without a folder.
	services []string
	// served reads the files again and says what is served now. asked is the
	// service that was restarted, with its arguments.
	served func(h *sshHost, asked string)
	// volatile is set when a restart brings back what was saved last.
	volatile bool
}

// The faults of every sshHost.
var hostFaults = []Fault{
	{"login", "the login is refused"},
	{"lock", "the folder for the lock can't be made"},
	{"upload", "a file can't be uploaded"},
	{"write", "the disk is full: a certificate file is only written in part"},
	{"write-cut", "a certificate file is written, but the connection drops before the answer"},
	{"reload", "the web server refuses to restart"},
	{"reload-killed", "the web server restarts, but a signal ends the command that asked for it"},
	{"reload-cut", "the web server restarts, but the connection drops before the answer"},
}

const (
	hostUser = "root"
	hostLock = "/tmp/.certpush-ssh-install"
	hostOld  = ".certpush-old"
)

func newSSHHost(e *Fake, kind hostKind) (*sshHost, error) {
	root, err := os.MkdirTemp("", "certpush-fake-host-")
	if err != nil {
		return nil, err
	}
	e.closers = append(e.closers, func() error { return os.RemoveAll(root) })
	h := &sshHost{e: e, kind: kind, root: root}
	if h.own, err = factoryCert(e.info.Name + "-own"); err != nil {
		return nil, err
	}
	for _, d := range append([]string{"/tmp", "/bin"}, kind.dirs...) {
		if err := os.MkdirAll(h.path(d), 0o755); err != nil {
			return nil, err
		}
	}
	for _, s := range kind.services {
		if err := os.WriteFile(h.path(s), []byte(h.standIn(s)), 0o755); err != nil { //nolint:gosec // it has to run
			return nil, err
		}
	}
	if kind.volatile {
		// It comes with a certificate in place, and keeps the files that it
		// came with.
		key, err := x509.MarshalPKCS8PrivateKey(h.own.PrivateKey)
		if err != nil {
			return nil, err
		}
		if err := errors.Join(
			os.WriteFile(h.path(kind.cert), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: h.own.Certificate[0]}), 0o600),
			os.WriteFile(h.path(kind.key), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0o600),
		); err != nil {
			return nil, err
		}
		h.save()
	}
	h.addr, err = e.serveSSH(hostUser, nil, h.exec)
	return h, err
}

// standIn is a program that notes how it was called, and fails when a file
// of its name says so.
func (h *sshHost) standIn(name string) string {
	return fmt.Sprintf("#!/bin/sh\n[ ! -e '%s' ] || exit 1\necho \"%s $*\" >>'%s'\n",
		h.path("/refuse"), filepath.Base(name), h.path("/asked"))
}

func (h *sshHost) path(p string) string {
	if !strings.HasPrefix(p, "/") {
		p = "/bin/" + p
	}
	return h.root + p
}

// env has the login; the settings are those of certpush's SSH provider.
func (h *sshHost) env(string) []string {
	return []string{"CERTPUSH_SSH_HOST=" + h.addr, "CERTPUSH_SSH_USER=" + hostUser, "CERTPUSH_SSH_PASSWORD=" + sshPassword,
		"CERTPUSH_SSH_INSECURE_HOST_KEY=true", "CERTPUSH_SSH_HTTPS_ADDR=" + h.e.web.addr}
}

func (h *sshHost) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	fmt.Fprintf(w, "certpush %s fake\n", h.e.info.Name)
}

// step names what one of certpush's commands does, for the log and the
// faults.
func (h *sshHost) step(cmd string, stdin []byte) string {
	switch {
	case len(stdin) > 0:
		return "upload"
	case strings.Contains(cmd, "mkdir "):
		return "lock"
	case strings.Contains(cmd, hostLock+"/") && strings.Contains(cmd, "cat ") && !strings.Contains(cmd, hostOld):
		return "write"
	case slices.ContainsFunc(h.kind.services, func(s string) bool { return strings.Contains(cmd, s+" ") || strings.HasSuffix(cmd, s) }):
		return "reload"
	}
	return "other"
}

// exec runs a command. One at a time: what a service does when it restarts
// belongs to the command that asked for it.
func (h *sshHost) exec(cmd string, stdin []byte) ([]byte, uint32, error) {
	h.running.Add(1)
	defer h.running.Add(-1)
	h.mu.Lock()
	defer h.mu.Unlock()
	step := h.step(cmd, stdin)
	h.e.log.printf("command: %s", step)
	if (step == "lock" || step == "upload") && h.e.flt.on(step) {
		return []byte("fake: refused by the fault " + step + "\n"), 1, nil
	}
	if step == "reload" && h.e.flt.on("reload") {
		if err := os.WriteFile(h.path("/refuse"), nil, 0o600); err != nil {
			return nil, 1, nil
		}
		defer os.Remove(h.path("/refuse"))
	}
	var moved []string
	for _, d := range append([]string{"/tmp"}, h.kind.dirs...) {
		moved = append(moved, d+"/", h.root+d+"/")
	}
	c := exec.Command("sh", "-c", strings.NewReplacer(moved...).Replace(cmd)) //nolint:gosec // certpush's own commands, in a folder of their own
	c.Env = []string{"PATH=" + h.root + "/bin:" + os.Getenv("PATH"), "HOME=" + h.root}
	c.Stdin = bytes.NewReader(stdin)
	var out bytes.Buffer
	c.Stdout, c.Stderr = &out, &out
	status := uint32(0)
	if err := c.Run(); err != nil {
		var x *exec.ExitError
		if !errors.As(err, &x) {
			return nil, 1, nil
		}
		status = uint32(x.ExitCode()) //nolint:gosec // an exit status
	}
	if step == "write" && h.e.flt.on("write") {
		h.fill()
		return []byte("fake: no space left\n"), 1, nil
	}
	h.act()
	switch {
	case h.e.flt.on(step + "-cut"):
		return nil, 0, errDrop
	case h.e.flt.on(step + "-killed"):
		return nil, 0, errKilled
	}
	return out.Bytes(), status, nil
}

// busy makes Settle wait for a command whose client has gone away.
func (h *sshHost) busy() bool { return h.running.Load() > 0 }

// fill cuts the files of the certificate in half, as far as certpush has
// written them by now.
func (h *sshHost) fill() {
	for _, f := range []string{h.kind.key, h.kind.cert} {
		now, err := os.ReadFile(h.path(f))
		if was, _ := os.ReadFile(h.path(f + hostOld)); f == "" || err != nil || bytes.Equal(now, was) {
			continue
		}
		_ = os.WriteFile(h.path(f), now[:len(now)/2], 0o600)
	}
}

// act does what the services do that were asked to since the last time.
func (h *sshHost) act() {
	data, err := os.ReadFile(h.path("/asked"))
	if err != nil {
		return
	}
	_ = os.Remove(h.path("/asked"))
	for l := range strings.Lines(string(data)) {
		h.e.log.printf("%s", strings.TrimSpace(l))
		h.kind.served(h, strings.TrimSpace(l))
	}
}

// pair reads the certificate's files.
func (h *sshHost) pair() (tls.Certificate, error) {
	crt, err := os.ReadFile(h.path(h.kind.cert))
	if err != nil {
		return tls.Certificate{}, err
	}
	key := crt
	if h.kind.key != "" {
		if key, err = os.ReadFile(h.path(h.kind.key)); err != nil {
			return tls.Certificate{}, err
		}
	}
	return tls.X509KeyPair(crt, key)
}

// take makes the web server read the files again. One that can't use them
// serves the device's own certificate.
func (h *sshHost) take() {
	c, err := h.pair()
	if err != nil {
		c = h.own
	}
	h.e.web.serve(c)
}

// save keeps the certificate's files for the next restart.
func (h *sshHost) save() {
	h.saved = map[string][]byte{}
	for _, f := range []string{h.kind.cert, h.kind.key} {
		if data, err := os.ReadFile(h.path(f)); err == nil {
			h.saved[f] = data
		}
	}
}

// reboot forgets the lock and everything else in memory, and on a volatile
// device what wasn't saved.
func (h *sshHost) reboot() {
	h.mu.Lock()
	defer h.mu.Unlock()
	_ = os.RemoveAll(h.path(hostLock))
	if h.kind.volatile {
		for _, f := range []string{h.kind.cert, h.kind.key} {
			_ = os.Remove(h.path(f))
			_ = os.Remove(h.path(f + hostOld))
		}
		for f, data := range h.saved {
			_ = os.WriteFile(h.path(f), data, 0o600)
		}
	}
	c, err := h.pair()
	if err != nil {
		c = h.own
	}
	h.e.web.swap(c)
}

// recover is what certpush asks an administrator to do after a run that
// ended without an answer: see that nothing of it is running, put the kept
// copies back, and clear them and the lock.
func (h *sshHost) recover() {
	h.mu.Lock() // no command is running now
	defer h.mu.Unlock()
	for _, f := range []string{h.kind.cert, h.kind.key} {
		if f == "" {
			continue
		}
		if old, err := os.ReadFile(h.path(f + hostOld)); err == nil && len(old) > 0 {
			_ = os.WriteFile(h.path(f), old, 0o600)
		}
		_ = os.Remove(h.path(f + hostOld))
	}
	_ = os.RemoveAll(h.path(hostLock))
}

// inventory counts the lock, staged files and kept copies, which are all
// gone after a good run.
func (h *sshHost) inventory() (ours int, others []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	_ = filepath.WalkDir(h.root, func(p string, f fs.DirEntry, err error) error {
		p = strings.TrimPrefix(p, h.root)
		switch {
		case err != nil:
		case strings.HasPrefix(p, hostLock) || strings.HasSuffix(p, hostOld):
			ours++
		case !f.IsDir() && p != h.kind.cert && p != h.kind.key:
			others = append(others, p)
		}
		return nil
	})
	return ours, others
}

// Written from these public sources; Ubiquiti has no page on it:
//   - https://github.com/acmesh-official/acme.sh/wiki/deployhooks (the deploy hook for UniFi OS: the two files of unifi-core, and its restart)
//   - https://github.com/kchristensen/udm-le (the same, in its README)
//
// What they leave open: what is served when the files can't be read. Here
// the device then serves a certificate of its own. certpush refuses
// certificates that aren't RSA itself, so the fake has no rule on that.
//
// For ESXi:
//   - https://knowledge.broadcom.com/external/article/317244 and 341649 (rui.crt and rui.key)
//   - https://knowledge.broadcom.com/external/article/320280 and 317560 (the services to restart; rhttpproxy has port 443)
//   - https://knowledge.broadcom.com/external/article/405426 (what isn't saved with auto-backup.sh is gone after a restart)
//   - https://williamlam.com/2011/08/how-to-persist-configuration-changes-in.html (it saves the files that came with the host, not new ones)
//
// What they leave open: what is served when the files can't be read: a
// certificate of its own.
//
// For Unraid:
//   - https://docs.unraid.net/unraid-os/system-administration/secure-your-server/securing-your-connection/ (the bundle's name and folder; its certificate has to be for the server's name; one that doesn't match is deleted, and the default certificate is used)
//
// What it leaves open: when the bundle is checked (here at each reload and
// start), and that a reload is enough.
func init() {
	for name, k := range map[string]hostKind{
		"unifi": {
			dirs: []string{"/data/unifi-core/config"}, services: []string{"systemctl"},
			cert: "/data/unifi-core/config/unifi-core.crt", key: "/data/unifi-core/config/unifi-core.key",
			served: func(h *sshHost, asked string) {
				if asked == "systemctl restart unifi-core" {
					h.take()
				}
			},
		},
		"esxi": {
			dirs: []string{"/etc/vmware/ssl", "/etc/init.d", "/sbin"}, volatile: true,
			services: []string{"/etc/init.d/hostd", "/etc/init.d/rhttpproxy", "/etc/init.d/vpxa", "/sbin/auto-backup.sh"},
			cert:     "/etc/vmware/ssl/rui.crt", key: "/etc/vmware/ssl/rui.key",
			served: func(h *sshHost, asked string) {
				switch asked {
				case "rhttpproxy restart":
					h.take()
				case "auto-backup.sh":
					h.save()
				}
			},
		},
		"unraid": {
			dirs: []string{"/boot/config/ssl/certs", "/etc/rc.d"}, services: []string{"/etc/rc.d/rc.nginx"},
			cert: "/boot/config/ssl/certs/" + unraidName + "_unraid_bundle.pem",
			served: func(h *sshHost, asked string) {
				if asked != "rc.nginx reload" {
					return
				}
				h.unraidCheck()
				c, err := h.pair()
				if err != nil {
					c = h.own
				}
				h.e.web.swap(c) // a reload keeps the port open
			},
		},
	} {
		info := Info{Name: name, Settings: "SSH", Faults: hostFaults}
		if name == "unraid" {
			info.Domain = unraidName + "." + unraidTLD
		}
		register(info, func(e *Fake) (model, error) {
			h, err := newSSHHost(e, k)
			if err == nil && name == "unraid" {
				err = os.WriteFile(h.path("hostname"), []byte("#!/bin/sh\necho "+unraidName+"\n"), 0o755) //nolint:gosec // it has to run
			}
			return h, err
		})
	}
}

// unraidName and its local domain make up the name in the test scripts'
// certificates.
const (
	unraidName = "device"
	unraidTLD  = "example.com"
)

// unraidCheck deletes a bundle that isn't for this server.
func (h *sshHost) unraidCheck() {
	const name = unraidName + "." + unraidTLD
	if c, err := h.pair(); err != nil || c.Leaf.VerifyHostname(name) != nil && c.Leaf.Subject.CommonName != name {
		_ = os.Remove(h.path(h.kind.cert))
	}
}
