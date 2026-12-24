package sshdev

import (
	"bytes"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"path"
	"strings"
	"unicode"

	"github.com/dalali/certpush"
)

// Eclipse Mosquitto reloads the listener's configured certfile and keyfile
// on SIGHUP. The operator must configure the listener and choose how to
// signal only their broker, and keep these paths writable, unique, free of
// symlink aliases, and readable by the broker under its service account.
// https://mosquitto.org/man/mosquitto-conf-5.html
// https://mosquitto.org/man/mosquitto-8.html
func validateMosquittoConfig(c Config) error {
	if strings.TrimSpace(c.User) == "" || strings.TrimSpace(c.ReloadCmd) == "" || strings.ContainsRune(c.ReloadCmd, 0) {
		return errors.New("mosquitto: explicit CERTPUSH_SSH_USER and targeted CERTPUSH_SSH_RELOAD_CMD are required")
	}
	if c.CombinedPath != "" || c.ChainPath != "" {
		return errors.New("mosquitto: use certfile with the full chain and a separate keyfile; combined and chain paths are not supported")
	}
	// Reserve the temporary and backup names too, so a configured target
	// cannot alias the other target's staging files.
	names := make(map[string]bool, 6)
	for _, p := range []string{c.CertPath, c.KeyPath} {
		if !path.IsAbs(p) || path.Clean(p) != p || p == "/" || strings.ContainsAny(p, "{}") || strings.IndexFunc(p, unicode.IsControl) >= 0 {
			return errors.New("mosquitto: certfile and keyfile must be fixed canonical absolute file paths")
		}
		for _, suffix := range []string{"", tmpSuffix, oldSuffix} {
			if names[p+suffix] {
				return errors.New("mosquitto: certfile and keyfile must have distinct paths and staging files")
			}
			names[p+suffix] = true
		}
	}
	return nil
}

func validateMosquittoPEM(c certpush.Certificate) error {
	full := c.FullChain()
	for rest := bytes.TrimSpace(full); len(rest) > 0; {
		const begin = "-----BEGIN CERTIFICATE-----"
		const end = "-----END CERTIFICATE-----"
		endAt := bytes.Index(rest, []byte(end))
		if !bytes.HasPrefix(rest, []byte(begin)) || endAt < len(begin) ||
			bytes.Contains(rest[len(begin):endAt], []byte("-----BEGIN ")) {
			return errors.New("mosquitto: certfile must contain only PEM certificates")
		}
		b, extra := pem.Decode(rest[:endAt+len(end)])
		if b == nil || b.Type != "CERTIFICATE" || len(extra) != 0 {
			return errors.New("mosquitto: certfile must contain only PEM certificates")
		}
		rest = bytes.TrimSpace(rest[endAt+len(end):])
	}
	if _, err := tls.X509KeyPair(full, c.KeyPEM); err != nil {
		return errors.New("mosquitto: a PEM certificate with a matching private key is required")
	}
	return nil
}
