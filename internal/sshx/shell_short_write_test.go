package sshx

import (
	"errors"
	"io"
	"testing"
	"time"
)

type shortLineWriter struct{}

func (shortLineWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }
func (shortLineWriter) Close() error                { return nil }
func TestShellShortLineWritesFail(t *testing.T) {
	sh := &Shell{w: shortLineWriter{}}
	if _, e := sh.Command("fixture", time.Second); !errors.Is(e, io.ErrShortWrite) {
		t.Fatalf("short command not stopped: %v", e)
	}
	if e := sh.Send("fixture"); !errors.Is(e, io.ErrShortWrite) {
		t.Fatalf("short send not stopped: %v", e)
	}
}
