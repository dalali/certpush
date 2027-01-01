package fortigate

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/sshx"
)

var _ certpush.LoginChecker = (*Device)(nil)

// CheckLogin implements certpush.LoginChecker: it logs in over SSH and out
// again. Without an SSH login the REST API is used, and nothing is tried.
func (d *Device) CheckLogin(ctx context.Context) error {
	if d.cfg.SSH.User == "" {
		return nil
	}
	if err := sshx.CheckLogin(ctx, d.cfg.SSH); err != nil {
		return fmt.Errorf("fortigate: %w", err)
	}
	return nil
}

// connectError is a failed SSH login with its usual reason in certpush's
// own words, since an install error leaves all other text out.
type connectError struct {
	why string
	err error
}

func (e connectError) Error() string     { return e.why + ": " + e.err.Error() }
func (e connectError) SafeError() string { return e.why }
func (e connectError) Unwrap() error     { return e.err }

func explainConnect(err error) error {
	var key *knownhosts.KeyError
	switch {
	case errors.As(err, &key) && len(key.Want) == 0:
		return connectError{"the SSH host key isn't in known_hosts; log in once with ssh and compare the fingerprint, or set CERTPUSH_FORTIGATE_SSH_KNOWN_HOSTS", err}
	case errors.As(err, &key):
		return connectError{"the SSH host key has changed; find out why before replacing it in known_hosts", err}
	case strings.Contains(err.Error(), "ssh: unable to authenticate"):
		return connectError{"SSH login refused; check CERTPUSH_FORTIGATE_SSH_USER and its key or password", err}
	}
	return err
}
