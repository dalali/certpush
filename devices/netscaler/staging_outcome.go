package netscaler

import (
	"context"
	"errors"
	"net/http"
)

// An unsuccessful staging step must not cause a server-pair update.
// Timestamp-derived names alone do not establish exclusive ownership;
// leave both confirmed and possibly staged files for inspection.
func (d *Device) stageUpload(ctx context.Context, kind, name string, data []byte) error {
	err := d.pairPost(ctx, "/systemfile", uploadPayload(name, data), http.StatusCreated)
	if err == nil {
		return nil
	}
	op := "upload " + kind + " file"
	var receipt pairReceipt
	if errors.As(err, &receipt) && receipt.verifiedRefusal {
		return pairDefiniteError{stagingStopped(ctx, op, err)}
	}
	if pairPreDispatch(err) {
		return stagingStopped(ctx, op, err)
	}
	return pairUnconfirmed(ctx, pairDiagnostic("netscaler: "+op, safePairCause(err)), nil,
		"server-pair change was not attempted; staged or possibly staged files stay; inspect the files and pair before retrying")
}

func stagingStopped(ctx context.Context, op string, err error) error {
	safe := pairDiagnostic("netscaler: "+op, safePairCause(err))
	return pairCallerStop(ctx, pairOutcomeError{message: safe.Error() + "; server-pair change was not attempted; staged files stay; inspect the files and pair before retrying", cause: safe})
}
