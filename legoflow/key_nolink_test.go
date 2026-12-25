package legoflow

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"github.com/go-acme/lego/v4/certcrypto"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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
	oldWait := lockWait
	lockWait = 10 * time.Millisecond
	t.Cleanup(func() { lockWait = oldWait })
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
		path := filepath.Join(last, "accounts", "ops"+"@example.com.key")
		if _, err := os.Stat(path + ".lock"); err == nil {
			// Killed while it held the lock: the next run reports the lock
			// and writes nothing; once it's removed, a run saves a key.
			if _, err := accountKey(last, "ops"+"@example.com"); err == nil || !strings.Contains(err.Error(), "remove it and run again") {
				t.Fatalf("round %d: a left lock: %v", round, err)
			}
			if _, err := os.Lstat(path); err == nil {
				t.Fatalf("round %d: a key was saved past a lock", round)
			}
			os.Remove(path + ".lock")
		}
		if _, err := accountKey(last, "ops"+"@example.com"); err != nil {
			t.Fatalf("round %d: the run after the kill: %v", round, err)
		}
		if !fullKey(path) {
			t.Fatalf("round %d: no whole key after the next run", round)
		}
	}
}

// A lock left behind, with no key, is never taken over: the run waits, then
// says which file to remove, and writes no key.
func TestLeftKeyLockIsReported(t *testing.T) {
	noLinks(t)
	oldWait := lockWait
	lockWait = 50 * time.Millisecond
	t.Cleanup(func() { lockWait = oldWait })
	dir := t.TempDir()
	path := filepath.Join(dir, "accounts", "ops"+"@example.com.key")
	os.MkdirAll(filepath.Dir(path), 0o700)
	if err := os.WriteFile(path+".lock", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	os.Chtimes(path+".lock", old, old)
	_, err := accountKey(dir, "ops"+"@example.com")
	if err == nil || !strings.Contains(err.Error(), path+".lock") || !strings.Contains(err.Error(), "remove it and run again") {
		t.Fatalf("got %v", err)
	}
	if _, err := os.Lstat(path); err == nil {
		t.Fatal("a key was saved past the lock")
	}
	if _, err := os.Stat(path + ".lock"); err != nil {
		t.Fatalf("the lock was removed: %v", err)
	}
	os.Remove(path + ".lock")
	if _, err := accountKey(dir, "ops"+"@example.com"); err != nil || !fullKey(path) {
		t.Fatalf("after the lock is removed: %v", err)
	}
}

// A holder that is alive but slower than any age limit keeps its lock: the
// waiting run uses the holder's key and saves none of its own.
func TestSlowKeyLockHolderKeepsTheLock(t *testing.T) {
	noLinks(t)
	oldWait := lockWait
	lockWait = 5 * time.Second
	t.Cleanup(func() { lockWait = oldWait })
	dir := t.TempDir()
	path := filepath.Join(dir, "accounts", "ops"+"@example.com.key")
	first, err := accountKey(t.TempDir(), "ops"+"@example.com")
	if err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Dir(path), 0o700)
	os.WriteFile(path+".lock", nil, 0o600)
	old := time.Now().Add(-time.Hour) // an old lock file, held all along
	os.Chtimes(path+".lock", old, old)
	go func() {
		time.Sleep(time.Second)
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
		t.Fatal("the waiting run took the lock over and used a key of its own")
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
