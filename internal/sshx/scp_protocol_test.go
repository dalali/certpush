package sshx

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
	"golang.org/x/crypto/ssh"
)

func scpTestClient(t *testing.T, srv *sshxtest.Server) *ssh.Client {
	t.Helper()
	c, err := Dial(t.Context(), Config{Host: srv.Addr, User: "admin", Password: "pw", InsecureHostKey: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func checkSCPSafe(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	if strings.Contains(err.Error(), "fixture-private") || strings.Contains(devmsg.Safe(err), "fixture-private") {
		t.Fatal("raw SCP or SSH text leaked")
	}
	switch e := err.(type) {
	case interface{ Unwrap() []error }:
		for _, child := range e.Unwrap() {
			checkSCPSafe(t, child)
		}
	case interface{ Unwrap() error }:
		checkSCPSafe(t, e.Unwrap())
	}
}

func TestSCPRemotePathBoundary(t *testing.T) {
	srv := sshxtest.Start(t)
	var calls atomic.Int32
	srv.SCPExec = func(string, ssh.Channel) { calls.Add(1) }
	c := scpTestClient(t, srv)
	for _, file := range []string{
		"", "-", "-r", "--", "../unsafe", "./unsafe", "/root/../unsafe", "/root/./unsafe",
		"/root/-option", "root//file", "//root/file", "/root/", "/", "bootflash:", "-bootflash:file",
		"bootflash:../file", "bootflash:-file", "bootflash:other:file", "/root:part/file", "file;fixture-private",
		"file with space", "file\tother", "file\nother", "file\rother", "file\x00other", "file\x7f",
		"file'quoted", "file\"quoted", "file\\escaped", "file$(fixture-private)", "file`fixture-private`",
		"file|other", "file&other", "file>other", "file*wildcard", "file?wildcard", "~file", "fileé",
		strings.Repeat("a", 4097),
	} {
		if err := SCPUpload(c, file, []byte("synthetic"), 0600); err == nil {
			t.Fatal("unsafe upload path accepted")
		} else {
			checkSCPSafe(t, err)
		}
		if data, err := SCPDownload(c, file); data != nil || err == nil {
			t.Fatal("unsafe download path accepted")
		} else {
			checkSCPSafe(t, err)
		}
	}
	if calls.Load() != 0 {
		t.Fatalf("unsafe paths started %d SCP commands", calls.Load())
	}
}

func TestSCPExistingCallerPaths(t *testing.T) {
	srv := sshxtest.Start(t)
	c := scpTestClient(t, srv)
	for _, file := range []string{
		"bootflash:certpush-20270511-ABCD.p12",
		"flash-1:certpush-20270511-ABCD.p12",
		"certpush-20270511-ABCD.crt",
		"/data/certs/certpush-0123456789abcdef0123456789abcdef/key.pem",
		"/watched/.certpush-0123456789abcdef0123456789abcdef.tmp",
		"relative/dir/file.pem",
		"/-safe/-nested/.fixture.pem",
		"relative/-nested/fixture.pem",
	} {
		data := []byte("synthetic")
		if err := SCPUpload(c, file, data, 0600); err != nil {
			t.Fatal(err)
		}
		if stored, ok := srv.File(file); !ok || !bytes.Equal(stored, data) {
			t.Fatal("safe caller path lost or changed")
		}
		got, err := SCPDownload(c, file)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("safe download failed: %v", err)
		}
	}
}

func fakeSCPStatus(ch ssh.Channel, status uint32) {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], status)
	_, _ = ch.SendRequest("exit-status", false, b[:])
}

func TestSCPDownloadProtocolBoundary(t *testing.T) {
	for _, tc := range []struct {
		name, header, payload string
		status                int
		success, ack          bool
	}{
		{name: "valid basename", header: "C0644 3 fixture.pem\n", payload: "abc\x00", success: true, ack: true},
		{name: "valid exact path", header: "C0600 3 /certs/fixture.pem\n", payload: "abc\x00", success: true, ack: true},
		{name: "empty file", header: "C0644 0 fixture.pem\n", payload: "\x00", success: true, ack: true},
		{name: "wrong filename", header: "C0644 3 fixture-private.pem\n", payload: "abc\x00"},
		{name: "wrong parent", header: "C0644 3 /other/fixture.pem\n", payload: "abc\x00"},
		{name: "traversal", header: "C0644 3 ../fixture.pem\n", payload: "abc\x00"},
		{name: "invalid mode", header: "C0684 3 fixture.pem\n", payload: "abc\x00"},
		{name: "short mode", header: "C644 3 fixture.pem\n", payload: "abc\x00"},
		{name: "extra field", header: "C0644 3 fixture.pem fixture-private\n", payload: "abc\x00"},
		{name: "signed size", header: "C0644 +3 fixture.pem\n", payload: "abc\x00"},
		{name: "negative size", header: "C0644 -1 fixture.pem\n", payload: "abc\x00"},
		{name: "oversized file", header: "C0644 1048577 fixture.pem\n", payload: "abc\x00"},
		{name: "overlong line", header: "C0644 3 fixture.pem" + strings.Repeat(" ", 1024) + "\n", payload: "abc\x00"},
		{name: "unterminated overlong", header: "C0644 3 fixture.pem" + strings.Repeat(" ", 1024)},
		{name: "non-SCP header", header: "X0644 3 fixture-private.pem\n"},
		{name: "refusal", header: "\x01fixture-private\n"},
		{name: "oversized refusal", header: "\x02" + strings.Repeat("fixture-private", 100) + "\n"},
		{name: "incomplete refusal", header: "\x01fixture-private"},
		{name: "short data", header: "C0644 3 fixture.pem\n", payload: "ab", ack: true},
		{name: "missing file ACK", header: "C0644 3 fixture.pem\n", payload: "abc", ack: true},
		{name: "invalid file ACK", header: "C0644 3 fixture.pem\n", payload: "abc\x03fixture-private\n", ack: true},
		{name: "nonzero exit after file ACK", header: "C0644 3 fixture.pem\n", payload: "abc\x00", status: 7, ack: true},
		{name: "missing exit after file ACK", header: "C0644 3 fixture.pem\n", payload: "abc\x00", status: -1, ack: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := sshxtest.Start(t)
			var accepted atomic.Bool
			srv.SCPExec = func(cmd string, ch ssh.Channel) {
				if cmd != "scp -f /certs/fixture.pem" {
					t.Error("unexpected command")
					return
				}
				var ack [1]byte
				if _, err := io.ReadFull(ch, ack[:]); err != nil || ack[0] != 0 {
					return
				}
				if _, err := io.WriteString(ch, tc.header); err != nil {
					return
				}
				if tc.payload == "" {
					return
				}
				if _, err := io.ReadFull(ch, ack[:]); err != nil || ack[0] != 0 {
					return
				}
				accepted.Store(true)
				_, _ = io.WriteString(ch, tc.payload)
				if !strings.HasSuffix(tc.payload, "\x00") {
					return
				}
				if _, err := io.ReadFull(ch, ack[:]); err != nil || ack[0] != 0 {
					return
				}
				_, _ = io.ReadAll(ch)
				if tc.status >= 0 {
					fakeSCPStatus(ch, uint32(tc.status))
				}
			}
			c := scpTestClient(t, srv)
			data, err := SCPDownload(c, "/certs/fixture.pem")
			if tc.success {
				want := "abc"
				if tc.name == "empty file" {
					want = ""
				}
				if err != nil || string(data) != want {
					t.Fatalf("valid transfer failed: %v", err)
				}
			} else if err == nil || data != nil {
				t.Fatal("incomplete or malformed download returned data")
			}
			if accepted.Load() != tc.ack {
				t.Fatal("unexpected header acknowledgement")
			}
			checkSCPSafe(t, err)
			if tc.status > 0 {
				var code devmsg.ExitStatuser
				if !errors.As(err, &code) || code.ExitStatus() != tc.status {
					t.Fatal("lost exit status")
				}
			}
			if tc.status < 0 {
				var missing *ssh.ExitMissingError
				if !errors.As(err, &missing) {
					t.Fatal("lost missing-exit marker")
				}
			}
		})
	}
}

func TestSCPUploadReplyBoundary(t *testing.T) {
	for _, tc := range []struct{ name, reply string }{
		{"explicit refusal", "\x01fixture-private\n"},
		{"oversized refusal", "\x02" + strings.Repeat("fixture-private", 100) + "\n"},
		{"unterminated refusal", "\x01fixture-private"},
		{"invalid ACK", "\x03fixture-private\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := sshxtest.Start(t)
			srv.SCPExec = func(cmd string, ch ssh.Channel) {
				_, _ = io.WriteString(ch, tc.reply)
			}
			c := scpTestClient(t, srv)
			if err := SCPUpload(c, "fixture.pem", []byte("synthetic"), 0600); err == nil {
				t.Fatal("invalid reply accepted")
			} else {
				checkSCPSafe(t, err)
			}
		})
	}
}

func TestSCPUploadHeaderKeepsApplianceToken(t *testing.T) {
	srv := sshxtest.Start(t)
	srv.SCPExec = func(cmd string, ch ssh.Channel) {
		if cmd != "scp -t bootflash:fixture.p12" {
			t.Error("appliance command token changed")
		}
		_, _ = ch.Write([]byte{0})
		expected := "C0600 3 bootflash:fixture.p12\n"
		hdr := make([]byte, len(expected))
		if _, err := io.ReadFull(ch, hdr); err != nil || string(hdr) != expected {
			t.Error("appliance header basename changed")
			return
		}
		_, _ = ch.Write([]byte{0})
		var data [4]byte
		if _, err := io.ReadFull(ch, data[:]); err != nil || string(data[:]) != "abc\x00" {
			t.Error("upload payload changed")
			return
		}
		_, _ = ch.Write([]byte{0})
		_, _ = io.ReadAll(ch)
		fakeSCPStatus(ch, 0)
	}
	c := scpTestClient(t, srv)
	if err := SCPUpload(c, "bootflash:fixture.p12", []byte("abc"), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestSCPUploadExitBoundary(t *testing.T) {
	for _, kind := range []string{"nonzero", "signal", "missing"} {
		t.Run(kind, func(t *testing.T) {
			srv := sshxtest.Start(t)
			srv.SCPExec = func(_ string, ch ssh.Channel) {
				_, _ = ch.Write([]byte{0})
				hdr := make([]byte, len("C0600 3 fixture.pem\n"))
				if _, err := io.ReadFull(ch, hdr); err != nil {
					return
				}
				_, _ = ch.Write([]byte{0})
				var data [4]byte
				if _, err := io.ReadFull(ch, data[:]); err != nil {
					return
				}
				_, _ = ch.Write([]byte{0})
				_, _ = io.ReadAll(ch)
				switch kind {
				case "nonzero":
					fakeSCPStatus(ch, 7)
				case "signal":
					_, _ = ch.SendRequest("exit-signal", false, ssh.Marshal(struct {
						Signal            string
						CoreDump          bool
						Message, Language string
					}{"TERM", false, "fixture-private-response", "en"}))
				}
			}
			c := scpTestClient(t, srv)
			err := SCPUpload(c, "fixture.pem", []byte("abc"), 0600)
			if err == nil {
				t.Fatal("final ACK without a successful exit was accepted")
			}
			checkSCPSafe(t, err)
			if kind == "missing" {
				var missing *ssh.ExitMissingError
				if !errors.As(err, &missing) {
					t.Fatal("lost missing exit classification")
				}
			} else {
				var status devmsg.ExitStatuser
				if !errors.As(err, &status) || (kind == "nonzero" && status.ExitStatus() != 7) {
					t.Fatal("lost numeric exit classification")
				}
				var raw *ssh.ExitError
				if errors.As(err, &raw) {
					t.Fatal("raw SSH exit error retained")
				}
			}
		})
	}
}

func TestSCPChannelErrorSafe(t *testing.T) {
	err := safeSCPError(&ssh.OpenChannelError{Reason: ssh.Prohibited, Message: "fixture-private-response"})
	var channel *ssh.OpenChannelError
	if !errors.As(err, &channel) || channel.Reason != ssh.Prohibited {
		t.Fatal("lost predispatch channel classification")
	}
	checkSCPSafe(t, err)
}

// The source or sink closes its SSH channel immediately once the final SCP
// acknowledgement has been exchanged and its exit status sent; it does not
// wait for an additional client EOF packet.
func TestSCPCompletedPeerChannelClose(t *testing.T) {
	for _, direction := range []string{"upload", "download"} {
		for _, status := range []int{-1, 0, 7} {
			t.Run(fmt.Sprintf("%s/status=%d", direction, status), func(t *testing.T) {
				srv := sshxtest.Start(t)
				srv.SCPExec = func(cmd string, ch ssh.Channel) {
					var b [1]byte
					if direction == "upload" {
						if cmd != "scp -t fixture.pem" {
							t.Error("wrong upload command")
							return
						}
						_, _ = ch.Write([]byte{0})
						r := bufio.NewReader(ch)
						hdr, err := r.ReadString('\n')
						if err != nil || hdr != "C0600 3 fixture.pem\n" {
							t.Error("wrong header")
							return
						}
						_, _ = ch.Write([]byte{0})
						var data [4]byte
						if _, err := io.ReadFull(r, data[:]); err != nil || string(data[:]) != "abc\x00" {
							t.Error("wrong payload")
							return
						}
						_, _ = ch.Write([]byte{0})
					} else {
						if cmd != "scp -f fixture.pem" {
							t.Error("wrong download command")
							return
						}
						if _, err := io.ReadFull(ch, b[:]); err != nil || b[0] != 0 {
							return
						}
						_, _ = io.WriteString(ch, "C0600 3 fixture.pem\n")
						if _, err := io.ReadFull(ch, b[:]); err != nil || b[0] != 0 {
							return
						}
						_, _ = io.WriteString(ch, "abc\x00")
						if _, err := io.ReadFull(ch, b[:]); err != nil || b[0] != 0 {
							return
						}
					}
					if status >= 0 {
						fakeSCPStatus(ch, uint32(status))
					}
				}
				c := scpTestClient(t, srv)
				var err error
				if direction == "upload" {
					err = SCPUpload(c, "fixture.pem", []byte("abc"), 0600)
				} else {
					var data []byte
					data, err = SCPDownload(c, "fixture.pem")
					if status == 0 && string(data) != "abc" || status != 0 && data != nil {
						t.Fatal("wrong file data")
					}
				}
				if (err == nil) != (status == 0) {
					t.Fatalf("wrong peer-close result: %v", err)
				}
				if status < 0 {
					var missing *ssh.ExitMissingError
					if !errors.As(err, &missing) {
						t.Fatal("missing exit marker lost")
					}
				}
				if status > 0 {
					var code devmsg.ExitStatuser
					if !errors.As(err, &code) || code.ExitStatus() != status {
						t.Fatal("nonzero exit status lost")
					}
				}
				checkSCPSafe(t, err)
			})
		}
	}
}
