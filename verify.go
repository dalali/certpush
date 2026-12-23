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
func ServedChain(ctx context.Context, addr, serverName string) ([]*x509.Certificate, error) {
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

// Verify checks that addr serves the leaf certificate in certPEM. Devices
// often restart their web server after an install, so Verify retries until
// the deadline in ctx.
func Verify(ctx context.Context, addr, serverName string, certPEM []byte) error {
	want, err := LeafFromPEM(certPEM)
	if err != nil {
		return err
	}
	var lastErr error
	for {
		got, err := Served(ctx, addr, serverName)
		if err == nil {
			if bytes.Equal(got.Raw, want.Raw) {
				return nil
			}
			lastErr = fmt.Errorf("certpush: %s serves %s (serial %s), expected %s (serial %s)",
				addr, Fingerprint(got)[:16], got.SerialNumber, Fingerprint(want)[:16], want.SerialNumber)
		} else {
			lastErr = err
		}
		select {
		case <-ctx.Done():
			return lastErr
		case <-time.After(5 * time.Second):
		}
	}
}
