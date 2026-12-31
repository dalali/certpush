package ciscoftd

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"syscall"

	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/httpx"
)

// notDispatched marks the local cancellation check before a request. Only
// that check, a dial failure, or a TLS verification failure establishes a
// predispatch transport failure; an interrupted request is not such proof.
type notDispatched struct{ error }

func (e notDispatched) Unwrap() error { return e.error }

type safeRedirectRefusal struct{}

func (safeRedirectRefusal) Error() string         { return "refusing redirect to another address" }
func (safeRedirectRefusal) SafeError() string     { return "refusing redirect to another address" }
func (safeRedirectRefusal) RedirectRefused() bool { return true }

type ftdTimeout struct{}

func (ftdTimeout) Error() string   { return "timed out" }
func (ftdTimeout) Timeout() bool   { return true }
func (ftdTimeout) Temporary() bool { return false }

// safeCause deliberately projects facts instead of retaining the original
// response error, which can contain device text, URLs or certificate details.
// The HTTP status remains available, with no response body.
func safeCause(err error) error {
	if err == nil {
		return nil
	}
	var facts []error
	for _, marker := range []error{errDeploy, errLeafSettingMismatch, errTrustChainMismatch, errListUnconfirmed} {
		if errors.Is(err, marker) {
			facts = append(facts, marker)
		}
	}
	for _, marker := range []error{
		context.Canceled, context.DeadlineExceeded, os.ErrDeadlineExceeded,
		io.EOF, io.ErrUnexpectedEOF, io.ErrShortWrite, net.ErrClosed,
		syscall.ECONNRESET, syscall.ECONNREFUSED,
	} {
		if errors.Is(err, marker) {
			facts = append(facts, marker)
		}
	}
	var redirect devmsg.RedirectRefuser
	if errors.As(err, &redirect) && redirect.RedirectRefused() {
		facts = append(facts, safeRedirectRefusal{})
	}
	// Preserve the fixed local redirect-limit message, never the URL or
	// arbitrary redirect error text.
	for child := err; child != nil; child = errors.Unwrap(child) {
		if child.Error() == "stopped after 10 redirects" {
			facts = append(facts, devmsg.Own("stopped after 10 redirects"))
			break
		}
	}
	var status *httpx.StatusError
	if errors.As(err, &status) {
		facts = append(facts, &httpx.StatusError{Code: status.Code})
	}
	var untrusted *tls.CertificateVerificationError
	if errors.As(err, &untrusted) {
		facts = append(facts, &tls.CertificateVerificationError{Err: errors.New("the device's certificate was not trusted")})
	}
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "dial" {
		facts = append(facts, &net.OpError{Op: "dial", Err: errors.New("could not open the connection")})
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() && !errors.Is(err, context.DeadlineExceeded) {
		facts = append(facts, ftdTimeout{})
	}
	var notSent notDispatched
	if errors.As(err, &notSent) {
		facts = append(facts, notDispatched{devmsg.Own("request not dispatched")})
	}
	if len(facts) == 0 {
		return devmsg.Own("the FDM request did not complete")
	}
	return errors.Join(facts...)
}

// answerLost reports whether a mutation may have reached FDM despite the
// returned error. Request timeout and throttling can come from an
// intermediary, as can a redirect or server error. Do not replay them.
func answerLost(err error) bool {
	var status *httpx.StatusError
	if errors.As(err, &status) {
		return status.Code < 400 || status.Code >= 500 ||
			status.Code == http.StatusRequestTimeout || status.Code == http.StatusTooManyRequests
	}
	var notSent notDispatched
	var untrusted *tls.CertificateVerificationError
	var op *net.OpError
	return !errors.As(err, &notSent) && !errors.As(err, &untrusted) &&
		!(errors.As(err, &op) && op.Op == "dial")
}

var (
	errLeafSettingMismatch = errors.New("the web UI leaf reference does not match")
	errTrustChainMismatch  = errors.New("the web UI trust chain does not match")
	errListUnconfirmed     = errors.New("FDM list response does not establish a complete result")
)

// Preserve only the known fixed readback mismatch facts, not raw device
// text or identifiers, along with typed transport/status causes.
func readbackUnknown(op string, err, earlier error) error {
	for _, mismatch := range []error{errLeafSettingMismatch, errTrustChainMismatch} {
		if errors.Is(err, mismatch) {
			op += "; " + mismatch.Error()
		}
	}
	return devmsg.OutcomeUnknown(op, errors.Join(safeCause(earlier), safeCause(err)))
}

func mutationFailure(op, unknownOp string, err error) error {
	if answerLost(err) {
		return devmsg.OutcomeUnknown(unknownOp, safeCause(err))
	}
	return devmsg.Upload(op, safeCause(err))
}

type deploymentRefused struct {
	label string
}

func (e deploymentRefused) Error() string {
	return fmt.Sprintf("ciscoftd: %s: the deployment %s; see the last deployment in FDM's history", errDeploy, e.label)
}
func (e deploymentRefused) Unwrap() error     { return errDeploy }
func (e deploymentRefused) SafeError() string { return e.Error() }
func (e deploymentRefused) DeviceRefused()    {}
