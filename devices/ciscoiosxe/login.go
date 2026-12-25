package ciscoiosxe

import (
	"context"
	"fmt"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/sshx"
)

var _ certpush.LoginChecker = (*Device)(nil)

// CheckLogin implements certpush.LoginChecker: it logs in over SSH and out
// again.
func (d *Device) CheckLogin(ctx context.Context) error {
	if err := sshx.CheckLogin(ctx, d.cfg.SSH); err != nil {
		return fmt.Errorf("ciscoiosxe: %w", err)
	}
	return nil
}
