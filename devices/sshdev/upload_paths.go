package sshdev

import (
	"fmt"
	"path"
	"strings"
	"unicode"
)

// Validate the lexical names of every destination and of the files the
// upload and rollback use alongside it. Call this again after expanding
// destination templates. Remote symlink and hard-link aliases are not known
// from a name alone.
func validateUploadPaths(provider string, files ...string) error {
	names := make(map[string]bool, len(files)*3)
	var hasAbsolute, hasRelative bool
	for _, file := range files {
		if file == "" {
			continue
		}
		if path.IsAbs(file) {
			hasAbsolute = true
		} else {
			hasRelative = true
		}
		if hasAbsolute && hasRelative {
			return fmt.Errorf("%s: upload destinations must be all absolute or all relative", provider)
		}
		clean := path.Clean(file)
		if clean == "." || clean == "/" || clean == ".." {
			return fmt.Errorf("%s: upload destinations must be file paths", provider)
		}
		if clean == installLockDir || strings.HasPrefix(clean, installLockDir+"/") {
			return fmt.Errorf("%s: upload destination cannot use the SSH install lock directory", provider)
		}
		if strings.HasPrefix(clean, "../") {
			return fmt.Errorf("%s: relative upload destinations must stay inside the remote working directory", provider)
		}
		for _, component := range strings.Split(file, "/") {
			if component == ".." {
				return fmt.Errorf("%s: upload destinations cannot contain parent directory components", provider)
			}
		}
		if strings.IndexFunc(file, func(r rune) bool {
			return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r)
		}) >= 0 {
			return fmt.Errorf("%s: upload destinations cannot contain control characters", provider)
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
