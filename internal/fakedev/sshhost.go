package fakedev

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"maps"
	"net/http"
	"path"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
)

// sshHost is a device that is managed with shell commands: certpush writes
// the certificate's files and restarts the services that read them. A
// hostShell runs the commands on files that are only in memory. Services are
// stand-ins: a command that restarts one does what the real one documents.
type sshHost struct {
	e    *Fake
	kind hostKind
	addr string          // where SSH listens
	own  tls.Certificate // served when its files can't be

	running atomic.Int32 // commands that have begun and haven't ended

	mu    sync.Mutex
	files *hostFiles
	saved map[string][]byte // what a restart brings back on a volatile device
}

// hostKind is what sets one such device apart.
type hostKind struct {
	// dirs are the folders that certpush's commands may use, next to /tmp.
	dirs []string
	// files hold the certificate, and the key if it isn't in the same one.
	cert, key string
	// services are the stand-ins, as a command names them.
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
	h := &sshHost{e: e, kind: kind, files: newHostFiles(append([]string{"/tmp"}, kind.dirs...))}
	var err error
	if h.own, err = factoryCert(e.info.Name + "-own"); err != nil {
		return nil, err
	}
	if kind.volatile {
		// It comes with a certificate in place, and keeps the files that it
		// came with.
		key, err := x509.MarshalPKCS8PrivateKey(h.own.PrivateKey)
		if err != nil {
			return nil, err
		}
		h.files.files[kind.cert] = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: h.own.Certificate[0]})
		h.files.files[kind.key] = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})
		h.save()
	}
	h.addr, err = e.serveSSH(hostUser, nil, h.exec)
	return h, err
}

// programs are the services' stand-ins, and the name of the host.
func (h *sshHost) programs() map[string]func([]string, io.Writer) int {
	all := map[string]func([]string, io.Writer) int{"hostname": func(_ []string, out io.Writer) int {
		fmt.Fprintln(out, hostName)
		return 0
	}}
	for _, s := range h.kind.services {
		all[s] = func(args []string, _ io.Writer) int {
			if h.e.flt.on("reload") {
				return 1
			}
			asked := strings.Join(append([]string{path.Base(s)}, args...), " ")
			h.e.log.printf("%s", asked)
			h.kind.served(h, asked)
			return 0
		}
	}
	return all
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
	out, status, err := (&hostShell{files: h.files, programs: h.programs()}).run(cmd, stdin)
	if err != nil {
		h.e.log.printf("command: %v", err)
		h.e.miss(err)
		return []byte(err.Error() + "\n"), 126, nil
	}
	if step == "write" && h.e.flt.on("write") {
		h.fill()
		return []byte("fake: no space left\n"), 1, nil
	}
	switch {
	case h.e.flt.on(step + "-cut"):
		return nil, 0, errDrop
	case h.e.flt.on(step + "-killed"):
		return nil, 0, errKilled
	}
	return out, uint32(status), nil //nolint:gosec // an exit status
}

// busy makes Settle wait for a command whose client has gone away.
func (h *sshHost) busy() bool { return h.running.Load() > 0 }

// fill cuts the files of the certificate in half, as far as certpush has
// written them by now.
func (h *sshHost) fill() {
	for _, f := range h.kind.both() {
		now, ok := h.files.files[f]
		if ok && !bytes.Equal(now, h.files.files[f+hostOld]) {
			h.files.files[f] = now[:len(now)/2]
		}
	}
}

// both are the files of the certificate: two, or the one that has it all.
func (k hostKind) both() []string {
	if k.key == "" {
		return []string{k.cert}
	}
	return []string{k.key, k.cert}
}

// pair reads the certificate's files.
func (h *sshHost) pair() (tls.Certificate, error) {
	return tls.X509KeyPair(h.files.files[h.kind.cert], h.files.files[h.kind.both()[0]])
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
	for _, f := range h.kind.both() {
		if data, ok := h.files.files[f]; ok {
			h.saved[f] = data
		}
	}
}

// reboot forgets the lock and everything else in memory, and on a volatile
// device what wasn't saved.
func (h *sshHost) reboot() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.files.removeAll(hostLock)
	if h.kind.volatile {
		for _, f := range h.kind.both() {
			delete(h.files.files, f)
			delete(h.files.files, f+hostOld)
		}
		maps.Copy(h.files.files, h.saved)
	}
	c, err := h.pair()
	if err != nil {
		c = h.own
	}
	h.e.web.swap(c)
}

// asksRecovery knows the two refusals of certpush's SSH provider that send
// an administrator to the host: a lock that is still there, and kept copies.
func (h *sshHost) asksRecovery(refusal string) bool {
	return strings.Contains(refusal, "inspect "+hostLock) || strings.Contains(refusal, "inspect the active files and recovery copies")
}

// recover is what certpush asks an administrator to do after a run that
// ended without an answer: see that nothing of it is running, put the kept
// copies back, and clear them and the lock.
func (h *sshHost) recover() {
	h.mu.Lock() // no command is running now
	defer h.mu.Unlock()
	for _, f := range h.kind.both() {
		if old := h.files.files[f+hostOld]; len(old) > 0 {
			h.files.files[f] = old
		}
		delete(h.files.files, f+hostOld)
	}
	h.files.removeAll(hostLock)
}

// inventory counts the lock, staged files and kept copies, which are all
// gone after a good run.
func (h *sshHost) inventory() (ours int, others []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for d := range h.files.dirs {
		others = append(others, h.files.under(d)...)
	}
	slices.Sort(others)
	others = slices.DeleteFunc(slices.Compact(others), func(p string) bool {
		if strings.HasPrefix(p, hostLock) || strings.HasSuffix(p, hostOld) {
			ours++
			return true
		}
		return p == h.kind.cert || p == h.kind.key
	})
	return ours, append(others, h.kind.services...)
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
			dirs: []string{"/etc/vmware/ssl"}, volatile: true,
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
			dirs: []string{"/boot/config/ssl/certs"}, services: []string{"/etc/rc.d/rc.nginx"},
			cert: "/boot/config/ssl/certs/" + hostName + "_unraid_bundle.pem",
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
			info.Domain = hostName + "." + hostTLD
		}
		register(info, func(e *Fake) (model, error) {
			return newSSHHost(e, k)
		})
	}
}

// A host's name and its local domain make up the name in the test scripts'
// certificates.
const (
	hostName = "device"
	hostTLD  = "example.com"
)

// unraidCheck deletes a bundle that isn't for this server.
func (h *sshHost) unraidCheck() {
	const name = hostName + "." + hostTLD
	if c, err := h.pair(); err != nil || c.Leaf.VerifyHostname(name) != nil && c.Leaf.Subject.CommonName != name {
		delete(h.files.files, h.kind.cert)
	}
}
