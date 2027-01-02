package mikrotik

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

const commandBudget = 60 * time.Second
const commandOutputLimit = 1 << 20

type boundedOutput struct {
	buf      bytes.Buffer
	overflow bool
}

func (b *boundedOutput) Write(p []byte) (int, error) {
	n := len(p)
	left := commandOutputLimit - b.buf.Len()
	if left < 0 {
		left = 0
	}
	if len(p) > left {
		b.overflow = true
		p = p[:left]
	}
	_, _ = b.buf.Write(p)
	return n, nil
}

func (b *boundedOutput) String() string { return b.buf.String() }

type sshExitCode int

func (n sshExitCode) Error() string   { return fmt.Sprintf("SSH exit status %d", int(n)) }
func (n sshExitCode) ExitStatus() int { return int(n) }

type safeSSHTimeout struct{}

func (safeSSHTimeout) Error() string   { return "timed out" }
func (safeSSHTimeout) Timeout() bool   { return true }
func (safeSSHTimeout) Temporary() bool { return false }

type routerRefusal struct {
	message string
	cause   error
}

func (e routerRefusal) Error() string     { return e.message }
func (e routerRefusal) SafeError() string { return e.message }
func (e routerRefusal) Unwrap() error     { return e.cause }
func (routerRefusal) DeviceRefused()      {}

// Project only fixed typed evidence; never retain remote console, command,
// password, raw SSH protocol messages or arbitrary error trees.
func safeSSH(err error) error {
	if err == nil {
		return nil
	}
	var facts []error
	for _, marker := range []error{context.Canceled, context.DeadlineExceeded, os.ErrDeadlineExceeded, io.EOF, io.ErrUnexpectedEOF, io.ErrShortWrite, net.ErrClosed, syscall.ECONNRESET, syscall.ECONNREFUSED, syscall.EPIPE} {
		if errors.Is(err, marker) {
			facts = append(facts, marker)
		}
	}
	var exitErr devmsg.ExitStatuser
	if errors.As(err, &exitErr) && exitErr != nil {
		facts = append(facts, sshExitCode(exitErr.ExitStatus()))
	}
	var missing *ssh.ExitMissingError
	if errors.As(err, &missing) && missing != nil {
		facts = append(facts, &ssh.ExitMissingError{})
	}
	var channel *ssh.OpenChannelError
	if errors.As(err, &channel) && channel != nil {
		facts = append(facts, &ssh.OpenChannelError{Reason: channel.Reason, Message: "could not open the SSH command channel"})
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() && !errors.Is(err, context.DeadlineExceeded) {
		facts = append(facts, safeSSHTimeout{})
	}
	if len(facts) == 0 {
		return devmsg.Own("SSH command or transfer did not complete")
	}
	return errors.Join(facts...)
}

// safeSSHConnect is used only before any remote command is dispatched.
// Report fixed host-trust, authentication and reachability facts without
// keeping the underlying addresses, paths, keys or SSH error text.
func safeSSHConnect(err error) error {
	if err == nil {
		return nil
	}
	var revoked *knownhosts.RevokedError
	if errors.As(err, &revoked) {
		return devmsg.Own("SSH host key is revoked; verify the router's identity before connecting")
	}
	var key *knownhosts.KeyError
	if errors.As(err, &key) && key != nil {
		if len(key.Want) == 0 {
			return devmsg.Own("SSH host key is unknown in known_hosts; verify the router's identity before adding it")
		}
		return devmsg.Own("SSH host key has changed; verify the router's identity before updating known_hosts")
	}
	// x/crypto/ssh returns an untyped, locally constructed exhaustion
	// error from clientAuthenticate. Match the complete fixed shape and
	// only the authentication methods configured here, not router text.
	for cause := err; cause != nil; cause = errors.Unwrap(cause) {
		if errors.Unwrap(cause) != nil {
			continue
		}
		methods, ok := strings.CutPrefix(cause.Error(), "ssh: unable to authenticate, attempted methods [")
		if !ok {
			continue
		}
		methods, ok = strings.CutSuffix(methods, "], no supported methods remain")
		if !ok || methods == "" {
			continue
		}
		valid := true
		for _, method := range strings.Fields(methods) {
			switch method {
			case "none", "password", "publickey", "keyboard-interactive":
			default:
				valid = false
			}
		}
		if valid {
			return devmsg.Own("SSH login refused (unable to authenticate); check user and credentials")
		}
	}
	var dial *net.OpError
	if errors.As(err, &dial) && dial != nil && dial.Op == "dial" {
		return errors.Join(devmsg.Own("router could not be reached over SSH"), safeSSH(err))
	}
	return safeSSH(err)
}

func mutationUnknown(step string, ctx context.Context, cause error) error {
	return devmsg.OutcomeUnknown("mikrotik: "+step, errors.Join(safeSSH(cause), ctx.Err()))
}

func (d *Device) run(ctx context.Context, client *ssh.Client, cmd, step string, write bool) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	commandCtx, cancel := context.WithTimeout(ctx, commandBudget)
	defer cancel()
	stop := context.AfterFunc(commandCtx, func() { _ = client.Close() })
	defer stop()
	s, err := client.NewSession()
	if err != nil {
		return "", devmsg.Upload("mikrotik: "+step, errors.Join(safeSSH(err), commandCtx.Err()))
	}
	defer s.Close()
	if err := commandCtx.Err(); err != nil {
		return "", err
	}
	var stdout, stderr boundedOutput
	s.Stdout = &stdout
	s.Stderr = &stderr
	problem := func(cause error) (string, error) {
		if write {
			return stdout.String(), mutationUnknown(step, commandCtx, cause)
		}
		return stdout.String(), devmsg.Upload("mikrotik: "+step, errors.Join(safeSSH(cause), commandCtx.Err()))
	}
	// Once the channel request is sent, its loss does not establish that
	// RouterOS never accepted/executed the command.
	if err = s.Start(cmd); err != nil {
		return problem(err)
	}
	err = s.Wait()
	if err != nil || stdout.overflow || stderr.overflow {
		return problem(err)
	}
	out := stdout.String()
	diagnostic := out + "\n" + stderr.String()
	if write {
		counts, valid := parseImportCounters(diagnostic)
		if !valid {
			if step == "import certificate chain" {
				return out, mutationUnknown("ambiguous certificate chain import count", commandCtx, nil)
			}
			return problem(nil)
		}
		isImport := strings.HasPrefix(cmd, "/certificate import ")
		if !isImport && len(counts) > 0 {
			return problem(nil)
		}
		hasPositive := counts["certificates-imported"] > 0 || counts["private-keys-imported"] > 0
		for _, k := range []string{"decryption-failures", "keys-with-no-certificate"} {
			if n := counts[k]; n > 0 {
				message := fmt.Sprintf("certificate import failed (%s: %d)", k, n)
				certs, certsKnown := counts["certificates-imported"]
				keys, keysKnown := counts["private-keys-imported"]
				if hasPositive || !certsKnown || !keysKnown || certs != 0 || keys != 0 {
					return out, mutationUnknown(message, commandCtx, nil)
				}
				return out, routerRefusal{message: "mikrotik: " + message}
			}
		}
		if bad, preExecution := consoleFailure(diagnostic); bad {
			certs, certKnown := counts["certificates-imported"]
			keys, keyKnown := counts["private-keys-imported"]
			completeZero := isImport && certKnown && keyKnown && certs == 0 && keys == 0
			if (preExecution || completeZero) && !hasPositive {
				return out, routerRefusal{message: "mikrotik: " + step + " was refused by the RouterOS console"}
			}
			return problem(nil)
		}
	} else if bad, _ := consoleFailure(diagnostic); bad {
		return out, devmsg.Own("mikrotik: " + step + " was refused by the RouterOS console")
	}
	// Nonempty stderr is not a complete positive mutation receipt; known
	// syntactic refusals were already distinguished above.
	if strings.TrimSpace(stderr.String()) != "" {
		return problem(nil)
	}
	return out, nil
}

// Recognized counters must be complete standalone lines, unique and
// nonnegative. A case-variant alias or duplicate is ambiguous.
func parseImportCounters(out string) (map[string]int, bool) {
	seen := map[string]int{}
	for _, line := range strings.Split(out, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			trim := strings.ToLower(strings.TrimSpace(line))
			for _, field := range []string{"certificates-imported", "private-keys-imported", "files-imported", "decryption-failures", "keys-with-no-certificate"} {
				if strings.HasPrefix(trim, field) {
					return nil, false
				}
			}
			continue
		}
		lower := strings.ToLower(strings.TrimSpace(key))
		switch lower {
		case "certificates-imported", "private-keys-imported", "files-imported", "decryption-failures", "keys-with-no-certificate":
			if _, exists := seen[lower]; exists || key != lower {
				return nil, false
			}
			digits := strings.TrimSpace(value)
			if digits == "" {
				return nil, false
			}
			for _, c := range digits {
				if c < '0' || c > '9' {
					return nil, false
				}
			}
			n, e := strconv.Atoi(digits)
			if e != nil || n < 0 {
				return nil, false
			}
			seen[lower] = n
		}
	}
	return seen, true
}
func importCount(out, field string) (int, bool) {
	counters, valid := parseImportCounters(out)
	n, known := counters[field]
	return n, valid && known
}
func knownConsolePrefix(line, marker string) bool {
	return line == marker || strings.HasPrefix(line, marker+" ") || strings.HasPrefix(line, marker+":") || strings.HasPrefix(line, marker+" (")
}
func consoleFailure(out string) (bad, preExecution bool) {
	preExecution = true
	for _, line := range strings.Split(out, "\n") {
		line = strings.ToLower(strings.TrimSpace(line))
		for _, marker := range []string{"bad command name", "expected end of command", "syntax error"} {
			if knownConsolePrefix(line, marker) {
				bad = true
				break
			}
		}
		if strings.HasPrefix(line, "failure:") || knownConsolePrefix(line, "input does not match any value") || knownConsolePrefix(line, "no such item") || knownConsolePrefix(line, "invalid value") {
			bad = true
			preExecution = false
		}
	}
	return bad, bad && preExecution
}

func unknownBeforePublication(ctx context.Context, step string, cause error) error {
	// Preserve already-typed unknown (without claiming any later action),
	// and project secondary refusal facts as non-authoritative when a
	// previous service may already be active.
	if errors.Is(cause, certpush.ErrOutcomeUnknown) {
		return cause
	}
	return mutationUnknown(step, ctx, cause)
}

func explicitRefusal(e error) bool {
	var refusal interface{ DeviceRefused() }
	return e != nil && !errors.Is(e, certpush.ErrOutcomeUnknown) && errors.As(e, &refusal)
}
