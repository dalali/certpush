package certpush

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// LeafFromPEM returns the first certificate in a PEM bundle.
func LeafFromPEM(data []byte) (*x509.Certificate, error) {
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return nil, errors.New("certpush: no certificate found in PEM data")
		}
		if block.Type == "CERTIFICATE" {
			return x509.ParseCertificate(block.Bytes)
		}
	}
}

// Fingerprint returns the SHA-256 fingerprint of a certificate as hex.
func Fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return hex.EncodeToString(sum[:])
}

// Served connects to addr (host:port) and returns the leaf certificate it
// presents. The connection does not validate the chain: the point is to see
// which certificate the device is serving, not to trust it.
func Served(ctx context.Context, addr, serverName string) (*x509.Certificate, error) {
	chain, err := ServedChain(ctx, addr, serverName)
	if err != nil {
		return nil, err
	}
	return chain[0], nil
}

// ServedChain is like Served but returns every certificate the device
// presents, leaf first, so a caller can check whether a public CA issued it.
// A wildcard certificate name is not a concrete SNI hostname. When given
// one, use the dialer's normal SNI behavior for the configured address.
func ServedChain(ctx context.Context, addr, serverName string) ([]*x509.Certificate, error) {
	if strings.Contains(serverName, "*") {
		serverName = "" // TLS derives the name from addr; an IP gets no SNI.
	}
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 10 * time.Second},
		Config: &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // inspecting, not trusting
			ServerName:         serverName,
		},
	}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("certpush: connect to %s: %w", addr, err)
	}
	defer conn.Close()
	state := conn.(*tls.Conn).ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil, fmt.Errorf("certpush: %s presented no certificate", addr)
	}
	return state.PeerCertificates, nil
}

// verifySettle is how long Verify keeps checking after the device first
// serves the new certificate. Some servers reload by starting new workers
// while the old ones go on accepting connections for a few seconds (Proxmox
// VE's pveproxy does, for about five), so one good handshake doesn't mean
// every connection gets the new certificate yet.
var verifySettle = 10 * time.Second

// verifyRetry is the wait after a handshake that showed another certificate
// or failed.
var verifyRetry = 5 * time.Second

// Verify checks that addr serves the leaf certificate in certPEM. Devices
// often restart their web server after an install, so Verify retries until
// the deadline in ctx. Once the certificate shows, Verify keeps checking for
// a few more seconds and starts over if another one shows, so it doesn't
// report success while old server workers still hand out the old one; if
// ctx's deadline passes while every check since the first match matched, it
// succeeds. A cancelled ctx is always an error (context.Canceled), whatever
// was seen before: the caller stopped the check.
func Verify(ctx context.Context, addr, serverName string, certPEM []byte) error {
	want, err := LeafFromPEM(certPEM)
	if err != nil {
		return err
	}
	var lastErr error
	var since time.Time // first match of the current run of matches
	for {
		wait := verifyRetry
		got, err := Served(ctx, addr, serverName)
		if stopped := cancelled(ctx, addr); stopped != nil {
			return stopped
		}
		switch {
		case err == nil && bytes.Equal(got.Raw, want.Raw):
			if since.IsZero() {
				since = time.Now()
			}
			if time.Since(since) >= verifySettle {
				return nil
			}
			wait = time.Second
		case err != nil && ctx.Err() != nil && !since.IsZero():
			return nil // the deadline cut the last check short
		case err != nil && ctx.Err() != nil && lastErr != nil:
			return lastErr // what was seen before the deadline cut this check short
		case err == nil:
			since = time.Time{}
			lastErr = fmt.Errorf("certpush: %s serves %s (serial %s), expected %s (serial %s)",
				addr, Fingerprint(got)[:16], got.SerialNumber, Fingerprint(want)[:16], want.SerialNumber)
		default:
			since = time.Time{}
			lastErr = err
		}
		select {
		case <-ctx.Done():
			if stopped := cancelled(ctx, addr); stopped != nil {
				return stopped
			}
			if !since.IsZero() {
				return nil
			}
			return lastErr
		case <-time.After(wait):
		}
	}
}

// cancelled is the error for a check that its caller stopped, or nil while
// ctx runs or when only its deadline has passed.
func cancelled(ctx context.Context, addr string) error {
	if !errors.Is(ctx.Err(), context.Canceled) {
		return nil
	}
	return fmt.Errorf("certpush: the check of %s was stopped before it finished: %w", addr, ctx.Err())
}
