package sshdev

import (
	"bytes"
	"crypto/tls"
	"encoding/pem"
	"fmt"
	"path"
	"strings"
	"unicode"

	"github.com/dalali/certpush"
)

func (p Preset) validateOperatorTLS(c Config) error {
	if !p.OperatorTLS {
		return nil
	}
	var missing []string
	for _, field := range [][2]string{{EnvUser, c.User}, {EnvCertPath, c.CertPath}, {EnvKeyPath, c.KeyPath}, {EnvReloadCmd, c.ReloadCmd}} {
		if strings.TrimSpace(field[1]) == "" {
			missing = append(missing, field[0])
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("%s: missing settings: %s", p.Name, strings.Join(missing, ", "))
	}
	if strings.ContainsRune(c.ReloadCmd, 0) {
		return fmt.Errorf("%s: reload command contains a NUL byte", p.Name)
	}
	if c.CombinedPath != "" || c.ChainPath != "" {
		return fmt.Errorf("%s: use a full chain in %s and a private key in %s; combined files and a separate chain path are not supported", p.Name, EnvCertPath, EnvKeyPath)
	}
	names := make(map[string]bool, 6)
	for _, file := range []string{c.CertPath, c.KeyPath} {
		if !path.IsAbs(file) || path.Clean(file) != file || file == "/" ||
			strings.ContainsAny(file, "{}") || strings.IndexFunc(file, unicode.IsControl) >= 0 {
			return fmt.Errorf("%s: certificate and key must be distinct absolute file paths without templates", p.Name)
		}
		for _, suffix := range []string{"", tmpSuffix, oldSuffix} {
			if names[file+suffix] {
				return fmt.Errorf("%s: certificate and key must be distinct absolute file paths without staging or backup collisions", p.Name)
			}
			names[file+suffix] = true
		}
	}
	return nil
}

func validateOperatorCertificate(name string, c certpush.Certificate) error {
	full := c.FullChain()
	for rest := bytes.TrimSpace(full); len(rest) > 0; {
		const begin = "-----BEGIN CERTIFICATE-----"
		const end = "-----END CERTIFICATE-----"
		i := bytes.Index(rest, []byte(end))
		if !bytes.HasPrefix(rest, []byte(begin)) || i < len(begin) ||
			bytes.Contains(rest[len(begin):i], []byte("-----BEGIN ")) {
			return fmt.Errorf("%s: certificate file must contain only PEM certificates", name)
		}
		block, extra := pem.Decode(rest[:i+len(end)])
		if block == nil || block.Type != "CERTIFICATE" || len(extra) != 0 {
			return fmt.Errorf("%s: certificate file must contain only PEM certificates", name)
		}
		rest = bytes.TrimSpace(rest[i+len(end):])
	}
	if _, err := tls.X509KeyPair(full, c.KeyPEM); err != nil {
		return fmt.Errorf("%s: a valid certificate and matching PEM private key are required", name)
	}
	return nil
}
