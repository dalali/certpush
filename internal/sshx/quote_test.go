package sshx

import (
	"os/exec"
	"testing"
)

// Quote keeps a path with a single quote in it one word for sh.
func TestQuoteSingleQuote(t *testing.T) {
	for _, s := range []string{"/etc/it's.pem", "a b", "'", `x"y`, "$(id)"} {
		out, err := exec.Command("/bin/sh", "-c", "printf %s "+Quote(s)).Output()
		if err != nil || string(out) != s {
			t.Errorf("%q: sh read %q %v", s, out, err)
		}
	}
}
