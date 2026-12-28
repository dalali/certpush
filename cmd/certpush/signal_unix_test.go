//go:build unix

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

func TestSecondInterruptTerminatesAfterFirstCancels(t *testing.T) {
	const fixture = "CERTPUSH_TEST_SIGNAL_CHILD"
	const ready, canceled = "signal handler ready", "run context canceled"
	if os.Getenv(fixture) == "1" {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		stopOnSignal(cancel)
		fmt.Fprintln(os.Stdout, ready)
		<-ctx.Done()
		fmt.Fprintln(os.Stdout, canceled)
		// Model a step that cannot stop with the run context. The parent
		// keeps this pipe open until it has witnessed process termination.
		_, _ = io.Copy(io.Discard, os.Stdin)
		t.Fatal("fixture unblocked without a terminating signal")
	}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestSecondInterruptTerminatesAfterFirstCancels$")
	cmd.Env = append(os.Environ(), fixture+"=1")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waited := false
	defer func() {
		if !waited {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	lines := make(chan string, 2)
	go func() {
		defer close(lines)
		scan := bufio.NewScanner(out)
		for scan.Scan() {
			select {
			case lines <- scan.Text():
			case <-ctx.Done():
				return
			}
		}
	}()
	expect := func(want string) {
		t.Helper()
		select {
		case got := <-lines:
			if got != want {
				t.Fatalf("signal fixture: got %q, want %q", got, want)
			}
		case <-ctx.Done():
			t.Fatalf("signal fixture did not report %q: %v", want, ctx.Err())
		}
	}
	interrupt := func() {
		t.Helper()
		if err := cmd.Process.Signal(os.Interrupt); err != nil {
			t.Fatal(err)
		}
	}
	expect(ready)
	interrupt()
	expect(canceled)
	interrupt()
	err = cmd.Wait()
	waited = true
	var exit *exec.ExitError
	if ctx.Err() != nil || !errors.As(err, &exit) {
		t.Fatalf("second interrupt did not terminate the fixture: %v", err)
	}
	status, ok := exit.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGINT {
		t.Fatalf("fixture did not exit by SIGINT: %v", err)
	}
}
