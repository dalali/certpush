package legoflow

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/gofrs/flock"
)

// ErrDeviceBusy means another run in the same state directory is working
// on the same device endpoint. Even a forced run will not take its lock.
var ErrDeviceBusy = errors.New("another renewal is already running for this device")

func lockDevice(dir, addr string) (*flock.Flock, error) {
	// Use the endpoint, not the renewal-state key: domains and CA can
	// change, but they still mutate the same device.
	if host, port, err := net.SplitHostPort(addr); err == nil {
		host = strings.ToLower(strings.TrimSuffix(host, "."))
		if ip := net.ParseIP(host); ip != nil {
			host = ip.String()
		}
		addr = net.JoinHostPort(host, canonicalLockPort(port))
	}
	locks := filepath.Join(dir, "locks")
	if err := os.MkdirAll(locks, 0o700); err != nil {
		return nil, fmt.Errorf("legoflow: prepare device lock (no certificate was ordered): %w", err)
	}
	sum := sha256.Sum256([]byte(addr))
	l := flock.New(filepath.Join(locks, hex.EncodeToString(sum[:])+".lock"))
	ok, err := l.TryLock()
	if err != nil {
		return nil, fmt.Errorf("legoflow: acquire device lock (no certificate was ordered): %w", err)
	}
	if !ok {
		return nil, fmt.Errorf("legoflow: %w (no certificate was ordered)", ErrDeviceBusy)
	}
	// Leave the empty file in place. Removing a lock file could let another
	// process lock a different inode while an existing holder still runs.
	return l, nil
}

// Canonicalize decimal TCP ports without resolving service names or altering
// a malformed port. The actual device address and renewal state stay untouched.
func canonicalLockPort(port string) string {
	if n, err := strconv.ParseUint(port, 10, 16); err == nil {
		return strconv.FormatUint(n, 10)
	}
	return port
}
