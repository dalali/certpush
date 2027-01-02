package fakedev

import (
	"bytes"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush/internal/testcert"
	"golang.org/x/crypto/ssh"
)

// hostClient is somebody at the SSH port of a mocked host.
type hostClient struct {
	t *testing.T
	e *Fake
	c *ssh.Client
}

func newHostClient(t *testing.T, name string) hostClient {
	t.Helper()
	e, err := Start(name, Options{RestartTime: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close() })
	c, err := ssh.Dial("tcp", e.model.(*sshHost).addr, &ssh.ClientConfig{User: hostUser,
		Auth: []ssh.AuthMethod{ssh.Password(sshPassword)}, HostKeyCallback: ssh.InsecureIgnoreHostKey()}) //nolint:gosec // a fake
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return hostClient{t, e, c}
}

func (h hostClient) run(cmd, stdin string) (string, error) {
	h.t.Helper()
	s, err := h.c.NewSession()
	if err != nil {
		h.t.Fatal(err)
	}
	defer s.Close()
	s.Stdin = strings.NewReader(stdin)
	out, err := s.CombinedOutput(cmd)
	h.e.Settle()
	return string(out), err
}

func (h hostClient) must(cmd, stdin string) {
	h.t.Helper()
	if out, err := h.run(cmd, stdin); err != nil {
		h.t.Fatalf("%s: %v, %s", cmd, err, out)
	}
}

// serves says whether the host serves this certificate.
func (h hostClient) serves(leaf []byte) bool {
	h.t.Helper()
	return bytes.Equal(pemOf((*h.e.web.certs.Load())[0]), leaf)
}

func TestHostsServeWhatTheirFilesHold(t *testing.T) {
	leaf, ica, key := testcert.Issued(true, hostName+"."+hostTLD)
	other, otherICA, otherKey := testcert.Issued(true, hostName+"."+hostTLD)
	reload := map[string]string{"unifi": "systemctl restart unifi-core", "esxi": "/etc/init.d/rhttpproxy restart", "unraid": "/etc/rc.d/rc.nginx reload"}
	for name, cmd := range reload {
		t.Run(name, func(t *testing.T) {
			h := newHostClient(t, name)
			kind := h.e.model.(*sshHost).kind
			put := func(leaf, ica, key []byte) {
				t.Helper()
				if kind.key == "" {
					h.must("cat > "+kind.cert, string(leaf)+string(ica)+string(key))
					return
				}
				h.must("cat > "+kind.cert, string(leaf)+string(ica))
				h.must("cat > "+kind.key, string(key))
			}
			put(leaf, ica, key)
			if h.serves(leaf) {
				t.Error("served before the web server was asked to read it")
			}
			h.must(cmd, "")
			if !h.serves(leaf) {
				t.Error("not served after the restart")
			}
			// A command for another service changes nothing.
			put(other, otherICA, otherKey)
			if name == "unifi" {
				h.must("systemctl restart another", "")
			}
			if h.serves(other) {
				t.Error("served without a restart of the web server")
			}
			// Without a save, ESXi starts with the files it came with.
			h.e.Restart()
			if got := h.serves(other); got == (name == "esxi") {
				t.Errorf("after a restart the new files are served: %t", got)
			}
			if name == "esxi" {
				put(other, otherICA, otherKey)
				h.must(cmd, "")
				h.must("/sbin/auto-backup.sh", "")
				h.must("echo x > /etc/vmware/ssl/new-file", "")
				h.e.Restart()
				if !h.serves(other) {
					t.Error("the saved files aren't served after the restart")
				}
			}
			// Files that don't fit together: its own certificate.
			put(leaf, ica, otherKey)
			h.must(cmd, "")
			if h.serves(leaf) || h.serves(other) {
				t.Error("still serves a certificate that isn't there")
			}
			if name == "unraid" {
				if out, err := h.run("cat "+kind.cert, ""); err == nil || strings.Contains(out, "BEGIN") {
					t.Error("the unusable bundle is still there")
				}
			}
		})
	}
}

func TestHostFaults(t *testing.T) {
	h := newHostClient(t, "unifi")
	ours, _, _ := h.e.Inventory()
	if ours != 0 {
		t.Errorf("%d things of certpush on a new host", ours)
	}
	const lock = "mkdir " + hostLock
	h.fault(t, "lock")
	if _, err := h.run(lock, ""); err == nil {
		t.Error("the lock was made")
	}
	h.fault(t, "upload")
	if _, err := h.run("cat > /tmp/x", "data"); err == nil {
		t.Error("the upload worked")
	}
	h.fault(t, "reload")
	if _, err := h.run("systemctl restart unifi-core", ""); err == nil {
		t.Error("the restart worked")
	}
	var signal *ssh.ExitError
	h.fault(t, "reload-killed")
	if _, err := h.run("systemctl restart unifi-core", ""); !errors.As(err, &signal) || signal.Signal() != "TERM" {
		t.Errorf("killed: %v", err)
	}
	h.fault(t)
	h.must(lock+" && echo old > /data/unifi-core/config/unifi-core.crt"+hostOld, "")
	if ours, _, _ := h.e.Inventory(); ours != 2 {
		t.Errorf("%d things of certpush, want the lock and a copy", ours)
	}
	if !h.e.Recover() {
		t.Error("no recovery")
	}
	if ours, _, _ := h.e.Inventory(); ours != 0 {
		t.Errorf("%d things of certpush after the recovery", ours)
	}
	if out, err := h.run("cat /data/unifi-core/config/unifi-core.crt", ""); out != "old\n" {
		t.Errorf("the recovery didn't put the copy back: %q, %v", out, err)
	}
	h.fault(t, "reload-cut")
	var missing *ssh.ExitMissingError
	if _, err := h.run("systemctl restart unifi-core", ""); !errors.As(err, &missing) {
		t.Errorf("cut: %v", err)
	}
}

func (h hostClient) fault(t *testing.T, names ...string) {
	t.Helper()
	if err := h.e.SetFaults(names...); err != nil {
		t.Fatal(err)
	}
}

func pemOf(c tls.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Certificate[0]})
}

// Half an answer: the command is done, its client gets the beginning of what
// it says and no exit status, and the connection is gone.
func TestHostHalfAnswer(t *testing.T) {
	for range 20 {
		h := newHostClient(t, "unraid")
		h.e.SpoilStep(1, HalfAnswer, nil)
		out, err := h.run("hostname", "")
		if missing := (*ssh.ExitMissingError)(nil); !errors.As(err, &missing) {
			t.Fatalf("got %v, want no exit status", err)
		}
		if out == "" || out == hostName+"\n" || !strings.HasPrefix(hostName+"\n", out) {
			t.Fatalf("got %q, want the beginning of %q", out, hostName)
		}
		gone := make(chan struct{})
		go func() { _ = h.c.Wait(); close(gone) }()
		select {
		case <-gone:
		case <-time.After(5 * time.Second):
			t.Fatal("the connection is still there")
		}
	}
}
