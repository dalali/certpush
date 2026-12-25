package fortigate

import (
	"context"
	"fmt"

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
