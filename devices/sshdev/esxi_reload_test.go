package sshdev

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fakeHost is a throwaway directory tree that stands in for the parts of
// an ESXi host the command touches.
type fakeHost struct {
	root   string
	bin    string // fake commands, put first on PATH
	initd  string // stands in for /etc/init.d/
	sbin   string // stands in for /sbin/
	ssl    string // stands in for /etc/vmware/ssl/
	logf   string // every fake appends one line per call here
	script string // the candidate with absolute paths rewritten
	stderr string // standard error of the last run: what certpush shows
}

const secretMarker = "SECRET-KEY-MATERIAL-MUST-NOT-LEAK"

// newFakeHost writes fake init scripts and a fake auto-backup.sh. Each fake
// records its name and arguments, prints some noise (so the test can check
// that the command hides it), and exits with the status found in
// <root>/fail-<name>, or 0 when that file is absent.
func newFakeHost(t *testing.T) *fakeHost {
	t.Helper()
	root := t.TempDir()
	h := &fakeHost{
		root:  root,
		bin:   filepath.Join(root, "bin"),
		initd: filepath.Join(root, "etc", "init.d"),
		sbin:  filepath.Join(root, "sbin"),
		ssl:   filepath.Join(root, "etc", "vmware", "ssl"),
		logf:  filepath.Join(root, "calls.log"),
	}
	for _, d := range []string{h.bin, h.initd, h.sbin, h.ssl} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	fake := func(path, name string) {
		body := "#!/bin/sh\n" +
			"echo \"" + name + " $*\" >> '" + h.logf + "'\n" +
			"echo 'noise from " + name + " " + secretMarker + "'\n" +
			"echo 'stderr noise from " + name + "' >&2\n" +
			"if [ -f '" + filepath.Join(root, "fail-"+name) + "' ]; then exit 3; fi\n" +
			"exit 0\n"
		if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, s := range []string{"hostd", "vpxa", "rhttpproxy"} {
		fake(filepath.Join(h.initd, s), s)
	}
	fake(filepath.Join(h.sbin, "auto-backup.sh"), "auto-backup.sh")
	// Also put a copy of each fake in bin, first on PATH, so a bare
	// command name would hit a fake too and never a real tool.
	for _, s := range []string{"hostd", "vpxa", "rhttpproxy", "auto-backup.sh"} {
		fake(filepath.Join(h.bin, s), s)
	}

	h.writeCerts(t, "cert-data "+secretMarker, "key-data "+secretMarker)

	// The candidate uses absolute host paths. Rewrite them to the temp
	// tree with strings.ReplaceAll so the test never touches the real
	// /etc or /sbin. Longest prefixes first.
	s := esxiReload
	s = strings.ReplaceAll(s, "/etc/vmware/ssl/", h.ssl+"/")
	s = strings.ReplaceAll(s, "/etc/init.d/", h.initd+"/")
	s = strings.ReplaceAll(s, "/sbin/", h.sbin+"/")
	h.script = s
	return h
}

func (h *fakeHost) writeCerts(t *testing.T, crt, key string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(h.ssl, "rui.crt"), []byte(crt), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.ssl, "rui.key"), []byte(key), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (h *fakeHost) failOn(t *testing.T, name string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(h.root, "fail-"+name), nil, 0o644); err != nil {
		t.Fatal(err)
	}
}

// run executes the rewritten candidate under /bin/sh and returns its
// combined output, exit status and the recorded calls.
func (h *fakeHost) run(t *testing.T) (string, int, []string) {
	t.Helper()
	cmd := exec.Command("/bin/sh", "-c", h.script)
	cmd.Env = []string{"PATH=" + h.bin + ":/usr/bin:/bin", "HOME=" + h.root}
	var stdout, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	h.stderr = stderr.String()
	out := []byte(stdout.String() + stderr.String())
	code := 0
	if err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("running candidate: %v", err)
		}
		code = ee.ExitCode()
	}
	var calls []string
	if b, err := os.ReadFile(h.logf); err == nil {
		for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			if l != "" {
				calls = append(calls, l)
			}
		}
	}
	return string(out), code, calls
}

func TestESXiReload(t *testing.T) {
	if strings.Contains(esxiReload, "\n") {
		t.Fatal("candidate must be a single line")
	}

	want := []string{
		"hostd restart",
		"rhttpproxy restart",
		"vpxa restart",
		"auto-backup.sh",
	}

	t.Run("all steps succeed", func(t *testing.T) {
		h := newFakeHost(t)
		out, code, calls := h.run(t)
		if code != 0 {
			t.Fatalf("exit status %d, want 0; output %q", code, out)
		}
		if strings.Join(calls, "|") != strings.Join(want, "|") {
			t.Fatalf("calls = %q, want %q", calls, want)
		}
		if strings.TrimSpace(out) != "esxi: services restarted, configuration saved" {
			t.Fatalf("unexpected output %q", out)
		}
		if strings.Contains(out, secretMarker) || strings.Contains(out, "noise") {
			t.Fatalf("output leaks command output: %q", out)
		}
	})

	t.Run("goes on when vpxa fails", func(t *testing.T) {
		h := newFakeHost(t)
		h.failOn(t, "vpxa")
		out, code, calls := h.run(t)
		if code != 0 || strings.Join(calls, "|") != strings.Join(want, "|") {
			t.Fatalf("exit %d, calls %q; want 0 and %q", code, calls, want)
		}
		if !strings.Contains(out, "vpxa did not restart") {
			t.Fatalf("want a note about vpxa, got %q", out)
		}
	})

	for i, step := range []string{"hostd", "rhttpproxy", "", "auto-backup.sh"} {
		if step == "" {
			continue // vpxa: above
		}
		step, i := step, i
		t.Run("fails when "+step+" fails", func(t *testing.T) {
			h := newFakeHost(t)
			h.failOn(t, step)
			out, code, calls := h.run(t)
			if code == 0 {
				t.Fatalf("exit status 0, want non-zero; output %q", out)
			}
			// Nothing after the failing step may run.
			if strings.Join(calls, "|") != strings.Join(want[:i+1], "|") {
				t.Fatalf("calls = %q, want %q", calls, want[:i+1])
			}
			if strings.Contains(out, secretMarker) || strings.Contains(out, "noise") {
				t.Fatalf("output leaks command output: %q", out)
			}
			if strings.Contains(out, "configuration saved") {
				t.Fatalf("reports success on failure: %q", out)
			}
			if !strings.Contains(h.stderr, "esxi: ") {
				t.Fatalf("the failure message must go to standard error, got %q", h.stderr)
			}
		})
	}

	t.Run("fails when key file is empty", func(t *testing.T) {
		h := newFakeHost(t)
		h.writeCerts(t, "cert-data", "")
		out, code, calls := h.run(t)
		if code == 0 {
			t.Fatalf("exit status 0, want non-zero; output %q", out)
		}
		if len(calls) != 0 {
			t.Fatalf("no service may be touched, got %q", calls)
		}
	})

	t.Run("fails when certificate file is missing", func(t *testing.T) {
		h := newFakeHost(t)
		if err := os.Remove(filepath.Join(h.ssl, "rui.crt")); err != nil {
			t.Fatal(err)
		}
		out, code, calls := h.run(t)
		if code == 0 {
			t.Fatalf("exit status 0, want non-zero; output %q", out)
		}
		if len(calls) != 0 {
			t.Fatalf("no service may be touched, got %q", calls)
		}
	})
}
