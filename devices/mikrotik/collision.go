package mikrotik

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dalali/certpush/internal/devmsg"
	"golang.org/x/crypto/ssh"
)

// The RouterOS 7.25.3 testing in #784 found that a newly imported
// leaf without a subject key identifier may serve another certificate
// sharing its common name, even when the other certificate has an SKI.
// Use a read-only, counted snapshot and encode common names as data,
// never as interpolated RouterOS commands.
// https://manual.mikrotik.com/docs/developer-guides/scripting/
const collisionInventoryCmd = `:local cpRows [/certificate find]; :put ("certpush-cert-count:" . [:len $cpRows]); :foreach cpID in=$cpRows do={:local cpFP [/certificate get $cpID fingerprint]; :local cpCN [/certificate get $cpID common-name]; :put ("certpush-cert:" . $cpFP . ":" . [:len $cpCN] . ":" . [:convert $cpCN from=raw to=hex])}; :put "certpush-cert-end"`

const maxCollisionInventory = 1 << 20

func checkCollisionInventory(out, commonName, fingerprint string, requireLeaf bool) error {
	bad := devmsg.Own("mikrotik: certificate collision inventory not confirmed; no further certificate changes were attempted")
	if len(out) > maxCollisionInventory {
		return bad
	}
	lines := strings.Split(strings.TrimSuffix(strings.ReplaceAll(out, "\r\n", "\n"), "\n"), "\n")
	if len(lines) < 2 || lines[len(lines)-1] != "certpush-cert-end" {
		return bad
	}
	count, ok := strings.CutPrefix(lines[0], "certpush-cert-count:")
	n, err := strconv.Atoi(count)
	if !ok || err != nil || n < 0 || n != len(lines)-2 || strconv.Itoa(n) != count {
		return bad
	}
	seen := make(map[string]bool, n)
	var collisions []string
	for _, line := range lines[1 : len(lines)-1] {
		row, ok := strings.CutPrefix(line, "certpush-cert:")
		fp, rest, sep := strings.Cut(row, ":")
		cnLen, cnHex, sep2 := strings.Cut(rest, ":")
		cn, cnErr := hex.DecodeString(cnHex)
		expectedLen, lenErr := strconv.Atoi(cnLen)
		if !ok || !sep || !sep2 || cnErr != nil || lenErr != nil || expectedLen != len(cn) || strconv.Itoa(expectedLen) != cnLen || !utf8.Valid(cn) {
			return bad
		}
		// Real RouterOS 7.25.3 testing in #784 confirmed that a valid
		// unsigned template row has an empty fingerprint and cannot
		// cause the certificate/key mix-up, even with the same CN.
		if fp == "" {
			continue
		}
		rawFP, fpErr := hex.DecodeString(fp)
		fp = strings.ToLower(fp)
		if fpErr != nil || len(rawFP) != 32 || seen[fp] {
			return bad
		}
		seen[fp] = true
		if fp == fingerprint && !strings.EqualFold(string(cn), commonName) {
			return bad
		}
		if fp != fingerprint && strings.EqualFold(string(cn), commonName) {
			collisions = append(collisions, fp)
		}
	}
	if requireLeaf && !seen[fingerprint] {
		return bad
	}
	if len(collisions) > 0 {
		// Only validated, canonical fingerprint strings enter diagnostics,
		// never raw certificate names or distinguished names.
		count := len(collisions)
		if len(collisions) > 8 {
			collisions = collisions[:8]
		}
		stage := "no certificate changes were made by this attempt"
		if requireLeaf {
			stage = "the imported certificate is retained; activation was not attempted"
		}
		// The lookup uses a verified hex fingerprint and is read-only;
		// it shows the operator the exact router name and common name
		// without including private device-provided names in a safe error.
		return devmsg.Own(fmt.Sprintf("mikrotik: new certificate lacks a subject key identifier and may conflict with %d existing certificates with the same common name (fingerprints %s); %s. To find the router certificate name and common name, run /certificate print detail where fingerprint=%q (repeat for the listed fingerprints). Inspect all references, including VPN and other services, and remove a conflicting certificate manually only if safe, or use a certificate with a subject key identifier (for example Let's Encrypt's classic profile)", count, strings.Join(collisions, ", "), stage, collisions[0]))
	}
	return nil
}

// A prospective chain member can itself introduce the same collision.
// The chain has already been validated as a sequence of X.509 certificates.
func guardChainCollision(leaf *x509.Certificate, chain []byte, fingerprint string) error {
	if len(leaf.SubjectKeyId) != 0 {
		return nil
	}
	for len(bytes.TrimSpace(chain)) != 0 {
		b, rest := pem.Decode(chain)
		if b == nil {
			return devmsg.Own("mikrotik: certificate chain collision check not confirmed")
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return devmsg.Own("mikrotik: certificate chain collision check not confirmed")
		}
		sum := sha256.Sum256(b.Bytes)
		if hex.EncodeToString(sum[:]) != fingerprint && strings.EqualFold(leaf.Subject.CommonName, c.Subject.CommonName) {
			return devmsg.Own("mikrotik: certificate without a subject key identifier shares its common name with a chain certificate")
		}
		chain = rest
	}
	return nil
}

func (d *Device) guardCollision(ctx context.Context, client *ssh.Client, leaf *x509.Certificate, fingerprint string, requireLeaf bool) error {
	if len(leaf.SubjectKeyId) != 0 {
		return nil
	}
	// A repeated CN attribute does not have a proven RouterOS mapping.
	cns := 0
	for _, name := range leaf.Subject.Names {
		if name.Type.String() == "2.5.4.3" {
			cns++
			if _, ok := name.Value.(string); !ok {
				return devmsg.Own("mikrotik: cannot establish common name for a certificate without a subject key identifier")
			}
		}
	}
	if cns > 1 || !utf8.ValidString(leaf.Subject.CommonName) {
		return devmsg.Own("mikrotik: cannot establish common name for a certificate without a subject key identifier")
	}
	out, err := readCollisionInventory(ctx, client)
	if err != nil {
		return err
	}
	return checkCollisionInventory(out, leaf.Subject.CommonName, fingerprint, requireLeaf)
}

type collisionBuffer struct {
	data     bytes.Buffer
	overflow bool
}

func (b *collisionBuffer) Write(p []byte) (int, error) {
	n := len(p)
	remaining := maxCollisionInventory - b.data.Len()
	if n > remaining {
		b.overflow = true
		p = p[:remaining]
	}
	_, _ = b.data.Write(p)
	return n, nil
}

// The collision preflight must not buffer arbitrary router output or
// wait indefinitely. Its command is read-only and not retried.
func readCollisionInventory(ctx context.Context, client *ssh.Client) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = client.Close() })
	defer stop()
	failed := func() (string, error) {
		return "", errors.Join(devmsg.Own("mikrotik: could not inspect certificate collision inventory"), ctx.Err())
	}
	if ctx.Err() != nil {
		return failed()
	}
	session, err := client.NewSession()
	if err != nil {
		return failed()
	}
	defer session.Close()
	var stdout, stderr collisionBuffer
	session.Stdout, session.Stderr = &stdout, &stderr
	if err := session.Run(collisionInventoryCmd); err != nil || stdout.overflow || stderr.overflow || stderr.data.Len() != 0 || ctx.Err() != nil {
		return failed()
	}
	return stdout.data.String(), nil
}
