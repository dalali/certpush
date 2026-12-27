package sshdev

import (
	"fmt"
	"path"
)

// Validate the lexical names of every destination and of the files the
// upload and rollback use alongside it. Call this again after expanding
// destination templates. Remote symlink and hard-link aliases are not known
// from a name alone.
func validateUploadPaths(provider string, files ...string) error {
	names := make(map[string]bool, len(files)*3)
	for _, file := range files {
		if file == "" {
			continue
		}
		if clean := path.Clean(file); clean == "." || clean == "/" || clean == ".." {
			return fmt.Errorf("%s: upload destinations must be file paths", provider)
		}
		for _, suffix := range []string{"", tmpSuffix, oldSuffix} {
			name := path.Clean(file + suffix)
			if names[name] {
				return fmt.Errorf("%s: upload destinations must be distinct, without staging or backup collisions", provider)
			}
			names[name] = true
		}
	}
	return nil
}
