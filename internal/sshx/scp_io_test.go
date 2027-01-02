package sshx

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

type scpFixtureWriter struct {
	writes, closes     int
	shortAt, failAt    int
	closeErr, writeErr error
}

func (w *scpFixtureWriter) Write(p []byte) (int, error) {
	w.writes++
	if w.writes == w.failAt {
		if w.writeErr != nil {
			return 0, w.writeErr
		}
		return 0, errors.New("fixture-private-write")
	}
	if w.writes == w.shortAt {
		return len(p) - 1, nil
	}
	return len(p), nil
}
func (w *scpFixtureWriter) Close() error {
	w.closes++
	return w.closeErr
}

func TestSCPDownloadWriteCloseWaitBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name                              string
		shortAt, failAt                   int
		closeErr, waitErr                 error
		wantWrites, wantCloses, wantWaits int
	}{
		{name: "initial ACK short", shortAt: 1, wantWrites: 1},
		{name: "header ACK short", shortAt: 2, wantWrites: 2},
		{name: "final ACK short", shortAt: 3, wantWrites: 3},
		{name: "final ACK error", failAt: 3, wantWrites: 3},
		{name: "close failed", closeErr: io.ErrClosedPipe, wantWrites: 3, wantCloses: 1},
		{name: "wait failed", waitErr: &ssh.ExitMissingError{}, wantWrites: 3, wantCloses: 1, wantWaits: 1},
		{name: "complete", wantWrites: 3, wantCloses: 1, wantWaits: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := &scpFixtureWriter{shortAt: tc.shortAt, failAt: tc.failAt, closeErr: tc.closeErr}
			waits := 0
			data, err := scpDownload(w, bufio.NewReader(strings.NewReader("C0644 3 fixture.pem\nabc\x00")), "fixture.pem", func() error { waits++; return tc.waitErr })
			success := tc.name == "complete"
			if success {
				if err != nil || string(data) != "abc" {
					t.Fatal("complete exchange not accepted")
				}
			} else if err == nil || data != nil {
				t.Fatal("failed exchange returned file data")
			}
			if tc.shortAt != 0 && !errors.Is(err, io.ErrShortWrite) {
				t.Fatal("short write marker lost")
			}
			if tc.closeErr != nil && !errors.Is(err, tc.closeErr) {
				t.Fatal("close failure marker lost")
			}
			if w.writes != tc.wantWrites || w.closes != tc.wantCloses || waits != tc.wantWaits {
				t.Fatal("unexpected write/close/wait after failure")
			}
			checkSCPSafe(t, err)
		})
	}
}

func TestSCPUploadWriteCloseWaitBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name                              string
		shortAt, failAt                   int
		closeErr, waitErr                 error
		wantWrites, wantCloses, wantWaits int
	}{
		{name: "header short", shortAt: 1, wantWrites: 1},
		{name: "payload short", shortAt: 2, wantWrites: 2},
		{name: "payload error", failAt: 2, wantWrites: 2},
		{name: "close failed", closeErr: io.ErrClosedPipe, wantWrites: 2, wantCloses: 1},
		{name: "wait failed", waitErr: &ssh.ExitMissingError{}, wantWrites: 2, wantCloses: 1, wantWaits: 1},
		{name: "complete", wantWrites: 2, wantCloses: 1, wantWaits: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := &scpFixtureWriter{shortAt: tc.shortAt, failAt: tc.failAt, closeErr: tc.closeErr}
			waits := 0
			err := scpUpload(w, bufio.NewReader(strings.NewReader("\x00\x00\x00")), "fixture.pem", []byte("abc"), 0600, func() error { waits++; return tc.waitErr })
			if (err == nil) != (tc.name == "complete") {
				t.Fatal("wrong transfer disposition")
			}
			if tc.shortAt != 0 && !errors.Is(err, io.ErrShortWrite) {
				t.Fatal("short write marker lost")
			}
			if tc.closeErr != nil && !errors.Is(err, tc.closeErr) {
				t.Fatal("close failure marker lost")
			}
			if w.writes != tc.wantWrites || w.closes != tc.wantCloses || waits != tc.wantWaits {
				t.Fatal("unexpected write/close/wait after failure")
			}
			checkSCPSafe(t, err)
		})
	}
}

func TestSCPRefusalLineBounded(t *testing.T) {
	for _, text := range []string{
		"\x01" + strings.Repeat("fixture-private", 1000) + "\n",
		"\x02" + strings.Repeat("fixture-private", 1000),
	} {
		src := strings.NewReader(text)
		err := scpAck(bufio.NewReaderSize(src, 16))
		if err == nil || src.Len() < len(text)-maxSCPLine-16-1 {
			t.Fatal("refusal read beyond the bounded line")
		}
		checkSCPSafe(t, err)
	}
}

// Once every required protocol write and receipt is complete, an immediate
// peer channel close can make the local SSH CloseWrite return raw EOF.
// The independent exit status still has to confirm success.
func TestSCPCompletedCloseEOFRequiresSuccessfulExit(t *testing.T) {
	for _, direction := range []string{"upload", "download"} {
		for _, tc := range []struct {
			name              string
			closeErr, waitErr error
			wantWait          bool
			success           bool
		}{
			{name: "raw EOF and zero exit", closeErr: io.EOF, wantWait: true, success: true},
			{name: "raw EOF and missing exit", closeErr: io.EOF, waitErr: &ssh.ExitMissingError{}, wantWait: true},
			{name: "raw EOF and failed exit", closeErr: io.EOF, waitErr: errors.New("fixture-private-exit"), wantWait: true},
			{name: "joined EOF and failure", closeErr: errors.Join(io.EOF, io.ErrClosedPipe)},
			{name: "wrapped EOF", closeErr: fmt.Errorf("fixture-private-close: %w", io.EOF)},
			{name: "non-EOF close", closeErr: io.ErrClosedPipe},
		} {
			t.Run(direction+"/"+tc.name, func(t *testing.T) {
				w := &scpFixtureWriter{closeErr: tc.closeErr}
				waits := 0
				wait := func() error { waits++; return tc.waitErr }
				var err error
				if direction == "upload" {
					err = scpUpload(w, bufio.NewReader(strings.NewReader("\x00\x00\x00")), "fixture.pem", []byte("abc"), 0600, wait)
				} else {
					var data []byte
					data, err = scpDownload(w, bufio.NewReader(strings.NewReader("C0644 3 fixture.pem\nabc\x00")), "fixture.pem", wait)
					if tc.success && string(data) != "abc" || !tc.success && data != nil {
						t.Fatal("unexpected file data")
					}
				}
				if (err == nil) != tc.success || (waits == 1) != tc.wantWait || waits > 1 || w.closes != 1 {
					t.Fatalf("wrong close/exit disposition: %v, waits=%d", err, waits)
				}
				if !tc.success && errors.Is(tc.closeErr, io.EOF) && !errors.Is(err, io.EOF) {
					t.Fatal("EOF marker lost from failed transfer")
				}
				if _, ok := tc.waitErr.(*ssh.ExitMissingError); ok {
					var missing *ssh.ExitMissingError
					if !errors.As(err, &missing) {
						t.Fatal("missing exit marker lost")
					}
				}
				checkSCPSafe(t, err)
			})
		}
	}
}

// EOF during a required protocol write or receipt is not EOF from the
// completed session's stdin close. Even a hypothetical zero Wait result
// cannot override a missing acknowledgement or failed/short final write.
func TestSCPProtocolFailureCannotReachCompletedClose(t *testing.T) {
	for _, direction := range []string{"upload", "download"} {
		for _, stage := range []string{"final write EOF", "final write short", "missing final receipt", "invalid final receipt"} {
			t.Run(direction+"/"+stage, func(t *testing.T) {
				w := &scpFixtureWriter{closeErr: io.EOF}
				lastWrite := 2
				receipt := "\x00\x00\x00"
				if direction == "download" {
					lastWrite = 3
					receipt = "C0644 3 fixture.pem\nabc\x00"
				}
				switch stage {
				case "final write EOF":
					w.failAt, w.writeErr = lastWrite, io.EOF
				case "final write short":
					w.shortAt = lastWrite
				case "missing final receipt":
					receipt = receipt[:len(receipt)-1]
				case "invalid final receipt":
					receipt = receipt[:len(receipt)-1] + "\x03"
				}
				waits := 0
				wait := func() error { waits++; return nil }
				var err error
				if direction == "upload" {
					err = scpUpload(w, bufio.NewReader(strings.NewReader(receipt)), "fixture.pem", []byte("abc"), 0600, wait)
				} else {
					var data []byte
					data, err = scpDownload(w, bufio.NewReader(strings.NewReader(receipt)), "fixture.pem", wait)
					if data != nil {
						t.Fatal("unconfirmed file returned")
					}
				}
				if err == nil || waits != 0 || w.closes != 0 {
					t.Fatalf("incomplete protocol reached completed close: %v", err)
				}
				if strings.HasSuffix(stage, "EOF") && !errors.Is(err, io.EOF) {
					t.Fatal("write EOF marker lost")
				}
				if strings.HasSuffix(stage, "short") && !errors.Is(err, io.ErrShortWrite) {
					t.Fatal("short write marker lost")
				}
				checkSCPSafe(t, err)
			})
		}
	}
}
