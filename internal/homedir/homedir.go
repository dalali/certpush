// Package homedir finds the home folder of the user certpush runs as.
package homedir

import (
	"os"
	"os/user"
)

// Dir returns $HOME or, when it isn't set, the home folder the system has on
// record for the user: a systemd system service without a User= line runs
// without HOME.
func Dir() (string, error) {
	home, err := os.UserHomeDir()
	if err == nil {
		return home, nil
	}
	if u, uerr := user.Current(); uerr == nil && u.HomeDir != "" {
		return u.HomeDir, nil
	}
	return "", err
}
