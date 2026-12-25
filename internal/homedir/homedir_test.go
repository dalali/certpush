package homedir

import (
	"os"
	"os/user"
	"testing"
)

// $HOME wins; without it, as in a systemd system service, the system's
// record of the user counts.
func TestDir(t *testing.T) {
	t.Setenv("HOME", "/home/someone")
	if d, err := Dir(); err != nil || d != "/home/someone" {
		t.Fatalf("with HOME: %q %v", d, err)
	}
	os.Unsetenv("HOME") // t.Setenv above puts it back
	u, err := user.Current()
	if err != nil || u.HomeDir == "" {
		t.Skip("the system has no home folder on record for this user")
	}
	if d, err := Dir(); err != nil || d != u.HomeDir {
		t.Fatalf("without HOME: %q %v, want %q", d, err, u.HomeDir)
	}
}
