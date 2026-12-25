package legoflow

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/go-acme/lego/v4/certcrypto"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// noLinks makes linkFile fail as on a file system without hard links.
func noLinks(t *testing.T) {
	t.Helper()
	old := linkFile
	t.Cleanup(func() { linkFile = old })
	linkFile = func(string, string) error { return &os.LinkError{Op: "link", Err: syscall.EPERM} }
}

// fullKey reports whether the file at path is a whole, parsable key.
func fullKey(path string) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	b, _ := pem.Decode(data)
	if b == nil {
		return false
	}
	_, err = x509.ParseECPrivateKey(b.Bytes)
	return err == nil
}

// TestKeyChild is the process the interrupt test kills: it saves account
// keys without hard links, one folder after another, until it is killed.
func TestKeyChild(t *testing.T) {
	dir := os.Getenv("LEGOFLOW_KEY_CHILD")
	if dir == "" {
		t.Skip("only run as a child of TestKeyWithoutLinksSurvivesKill")
	}
	noLinks(t)
	for i := 0; ; i++ {
		if _, err := accountKey(filepath.Join(dir, fmt.Sprint(i)), "ops"+"@example.com"); err != nil {
			t.Fatal(err)
		}
	}
}

// Without hard links, a run killed at any point leaves either no key or a
// whole one at the final path, and the next run gets a whole key.
func TestKeyWithoutLinksSurvivesKill(t *testing.T) {
	if testing.Short() {
		t.Skip("kills child processes")
	}
	noLinks(t)
	oldStale := staleLock
	staleLock = 10 * time.Millisecond
	t.Cleanup(func() { staleLock = oldStale })
	for round := 0; round < 25; round++ {
		dir := t.TempDir()
		cmd := exec.Command(os.Args[0], "-test.run=^TestKeyChild$")
		cmd.Env = append(os.Environ(), "LEGOFLOW_KEY_CHILD="+dir)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Duration(30+rand.Intn(120)) * time.Millisecond)
		cmd.Process.Kill()
		cmd.Wait()
		entries, _ := os.ReadDir(dir)
		last := ""
		for _, e := range entries {
			sub := filepath.Join(dir, e.Name())
			path := filepath.Join(sub, "accounts", "ops"+"@example.com.key")
			if _, err := os.Lstat(path); err == nil && !fullKey(path) {
				t.Fatalf("round %d: %s holds part of a key after the kill", round, path)
			}
			if _, err := os.Lstat(path); err != nil {
				last = sub
			}
		}
		if last == "" {
			continue // the kill came between two keys
		}
		time.Sleep(15 * time.Millisecond) // a lock left behind is stale by now
		path := filepath.Join(last, "accounts", "ops"+"@example.com.key")
		if _, err := accountKey(last, "ops"+"@example.com"); err != nil {
			t.Fatalf("round %d: the run after the kill: %v", round, err)
		}
		if !fullKey(path) {
			t.Fatalf("round %d: no whole key after the next run", round)
		}
	}
}

// A lock left behind by a crash, with no key, is taken over once it's stale,
// and the run that takes it over saves its key and removes the lock.
func TestStaleKeyLockIsTakenOver(t *testing.T) {
	noLinks(t)
	oldStale := staleLock
	staleLock = 50 * time.Millisecond
	t.Cleanup(func() { staleLock = oldStale })
	dir := t.TempDir()
	path := filepath.Join(dir, "accounts", "ops"+"@example.com.key")
	os.MkdirAll(filepath.Dir(path), 0o700)
	if err := os.WriteFile(path+".lock", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Minute)
	os.Chtimes(path+".lock", old, old)
	if _, err := accountKey(dir, "ops"+"@example.com"); err != nil {
		t.Fatal(err)
	}
	if !fullKey(path) {
		t.Fatal("no whole key saved")
	}
	if _, err := os.Stat(path + ".lock"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("lock still there: %v", err)
	}
}

// While another run holds a fresh lock, a run waits and then uses that
// run's key; it never writes its own over it.
func TestKeyLockHolderWins(t *testing.T) {
	noLinks(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "accounts", "ops"+"@example.com.key")
	first, err := accountKey(t.TempDir(), "ops"+"@example.com")
	if err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Dir(path), 0o700)
	os.WriteFile(path+".lock", nil, 0o600)
	go func() {
		time.Sleep(200 * time.Millisecond)
		src := filepath.Join(filepath.Dir(path), "src")
		os.WriteFile(src, certcrypto.PEMEncode(first), 0o600)
		os.Rename(src, path)
		os.Remove(path + ".lock")
	}()
	got, err := accountKey(dir, "ops"+"@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(got) != fmt.Sprint(first) {
		t.Fatal("the waiting run didn't use the lock holder's key")
	}
}

// Two runs sharing a state folder check it at the same time without
// tripping over each other's probe file.
func TestCheckWritableTwoRunsAtOnce(t *testing.T) {
	dir := t.TempDir()
	s := &state{dir: dir, key: "web.example.test"}
	errs := make(chan error, 40)
	for i := 0; i < 40; i++ {
		go func() { errs <- s.checkWritable() }()
	}
	for i := 0; i < 40; i++ {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	left, _ := filepath.Glob(filepath.Join(dir, "issued", "*"))
	if len(left) != 0 {
		t.Fatalf("probe files left: %v", left)
	}
}
