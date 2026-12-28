package legoflow

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"testing"
	"time"
)

type pausedLoginDevice struct {
	fakeUploader
	entered chan struct{}
	resume  chan struct{}
}

func (d *pausedLoginDevice) CheckLogin(ctx context.Context) error {
	close(d.entered)
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-d.resume:
		return nil
	}
}

func TestRunKeepsOneRenewalPerDevice(t *testing.T) {
	h := newHarness(t, func() []byte { return nil })
	target := &pausedLoginDevice{
		fakeUploader: fakeUploader{fakeDev: fakeDev{"ssh", "web.example.test:443"}},
		entered:      make(chan struct{}),
		resume:       make(chan struct{}),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	o := h.opts()
	o.Force, o.Verify = true, false
	done := make(chan struct{})
	var firstErr error
	go func() {
		defer close(done)
		_, firstErr = Run(ctx, target, o)
	}()
	defer func() {
		cancel()
		<-done
	}()
	select {
	case <-target.entered:
	case <-ctx.Done():
		t.Fatal("first renewal did not reach the offline login preflight")
	}
	competitor := &fakeUploader{fakeDev: fakeDev{"ssh", "WEB.example.test.:0443"}}
	otherOptions := o
	otherOptions.Domains = []string{"other.example.test"}
	otherOptions.CADirURL = "https://ca.example.test/directory"
	_, err := Run(ctx, competitor, otherOptions)
	if !errors.Is(err, ErrDeviceBusy) || len(h.acme.orders) != 0 || competitor.installs != 0 {
		t.Fatalf("same-device contender did not stop before issuance or installation: %v", err)
	}
	other := &fakeUploader{fakeDev: fakeDev{"ssh", "another.example.test:443"}}
	if res, err := Run(ctx, other, o); err != nil || !res.Renewed || other.installs != 1 {
		t.Fatalf("independent device could not renew: %v", err)
	}
	close(target.resume)
	<-done
	if firstErr != nil || len(h.acme.orders) != 2 || target.installs != 1 {
		t.Fatalf("first renewal did not finish exactly once: %v", firstErr)
	}
}

// The lock is held by a child test process, not just another goroutine. An
// abrupt exit must free it without anyone deleting the lock file.
func TestDeviceLockReleasesOnHolderExit(t *testing.T) {
	const addr = "child.example.test:443"
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestDeviceLockChild$")
	child.Env = append(os.Environ(), "CERTPUSH_TEST_LOCK_DIR="+dir)
	out, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	waited := false
	defer func() {
		if !waited {
			_ = child.Process.Kill()
			_ = child.Wait()
		}
	}()
	if ready, err := bufio.NewReader(out).ReadString('\n'); ready != "locked\n" || err != nil {
		t.Fatalf("child did not acquire the lock: %v", err)
	}
	if _, err := lockDevice(dir, addr); !errors.Is(err, ErrDeviceBusy) {
		t.Fatalf("lock did not coordinate across processes: %v", err)
	}
	if err := child.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = child.Wait()
	waited = true
	lock, err := lockDevice(dir, addr)
	if err != nil {
		t.Fatalf("the next process could not take the lock after exit: %v", err)
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestDeviceLockChild(t *testing.T) {
	dir := os.Getenv("CERTPUSH_TEST_LOCK_DIR")
	if dir == "" {
		t.Skip("only used by TestDeviceLockReleasesOnHolderExit")
	}
	lock, err := lockDevice(dir, "child.example.test:443")
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	fmt.Println("locked")
	// Parent stops the child; the timeout leaves no orphan if it disappears.
	time.Sleep(10 * time.Second)
}

func TestCanonicalLockPort(t *testing.T) {
	for input, want := range map[string]string{
		"443": "443", "00443": "443", "00000": "0", "065535": "65535",
		"065536": "065536", "+0443": "+0443", "-0443": "-0443", " 443": " 443",
		"https": "https", "0x1bb": "0x1bb", "": "",
	} {
		if got := canonicalLockPort(input); got != want {
			t.Errorf("canonicalLockPort(%q) = %q, want %q", input, got, want)
		}
	}
}
