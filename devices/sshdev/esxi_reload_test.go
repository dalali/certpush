package sshdev

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// runESXiReload runs the esxi preset's reload command locally against fake
// init scripts and a fake auto-backup.sh, and returns its error and the
// order in which they ran. proxyOK and otherOK set whether rhttpproxy's and
// another service's ssl_reset succeed; backupOK sets auto-backup.sh's status.
func runESXiReload(t *testing.T, proxyOK, otherOK, backupOK bool) (error, string) {
	t.Helper()
	dir := t.TempDir()
	initDir := filepath.Join(dir, "init.d")
	if err := os.Mkdir(initDir, 0o700); err != nil {
		t.Fatal(err)
	}
	status := func(ok bool) string {
		if ok {
			return "0"
		}
		return "1"
	}
	svc := func(name string, ok bool) {
		script := "#!/bin/sh\nif [ \"$1\" = ssl_reset ]; then echo " + name + " >> \"$TRACE\"; exit " + status(ok) + "; fi\necho 'usage: ssl_reset'\n"
		if err := os.WriteFile(filepath.Join(initDir, name), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	svc("rhttpproxy", proxyOK)
	svc("vpxa", otherOK)
	// A service without ssl_reset is left alone.
	if err := os.WriteFile(filepath.Join(initDir, "ntpd"), []byte("#!/bin/sh\necho ntpd >> \"$TRACE\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(dir, "auto-backup.sh")
	if err := os.WriteFile(backup, []byte("#!/bin/sh\necho backup >> \"$TRACE\"\nexit "+status(backupOK)+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := strings.ReplaceAll(esxiReload, "/etc/init.d/*", initDir+"/*")
	cmd = strings.ReplaceAll(cmd, "/sbin/auto-backup.sh", backup)
	trace := filepath.Join(dir, "trace")
	run := exec.Command("sh", "-c", cmd)
	run.Env = append(os.Environ(), "TRACE="+trace)
	err := run.Run()
	got, _ := os.ReadFile(trace)
	return err, strings.ReplaceAll(strings.TrimSpace(string(got)), "\n", " ")
}

func TestESXiReloadStatus(t *testing.T) {
	cases := []struct {
		name                       string
		proxyOK, otherOK, backupOK bool
		wantErr                    bool
	}{
		{"all succeed", true, true, true, false},
		{"rhttpproxy fails, backup succeeds", false, true, true, true},
		{"another service fails", true, false, true, false},
		{"backup fails", true, true, false, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err, order := runESXiReload(t, c.proxyOK, c.otherOK, c.backupOK)
			if (err != nil) != c.wantErr {
				t.Fatalf("err = %v, want error: %v (ran: %s)", err, c.wantErr, order)
			}
			// ntpd is probed for ssl_reset but never reset; the backup always runs last.
			if !strings.HasSuffix(order, "backup") || !strings.Contains(order, "rhttpproxy") || !strings.Contains(order, "vpxa") {
				t.Fatalf("unexpected order %q", order)
			}
		})
	}
}
