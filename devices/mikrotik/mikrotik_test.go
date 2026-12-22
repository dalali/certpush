package mikrotik

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/sshx"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
)

func TestInstall(t *testing.T) {
	srv := sshxtest.Start(t)
	d, err := New(Config{SSH: sshx.Config{Host: srv.Addr, User: "admin", Password: "pw", InsecureHostKey: true}, APISSL: true,
		now: func() time.Time { return time.Date(2027, 2, 10, 0, 0, 0, 0, time.UTC) }})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: []byte("C\n"), KeyPEM: []byte("K\n")}); err != nil {
		t.Fatal(err)
	}
	if b, _ := srv.File("certpush-20270210-000000.key"); string(b) != "K\n" {
		t.Fatalf("key upload %q", b)
	}
	var cmds []string
	for _, e := range srv.Execs() {
		cmds = append(cmds, e.Cmd)
	}
	want := []string{
		`/certificate import file-name=certpush-20270210-000000.crt passphrase="" name=certpush-20270210-000000`,
		`/certificate import file-name=certpush-20270210-000000.key passphrase=""`,
		`/ip service set www-ssl certificate=certpush-20270210-000000`,
		`/ip service set api-ssl certificate=certpush-20270210-000000`,
		`/file remove [find where name="certpush-20270210-000000.crt" or name="certpush-20270210-000000.key"]`,
		`/certificate remove [find where name~"^certpush-" and !(name~"^certpush-20270210-000000")]`,
	}
	if strings.Join(cmds, "\n") != strings.Join(want, "\n") {
		t.Fatalf("commands:\n%s", strings.Join(cmds, "\n"))
	}
}

func TestFailureOutput(t *testing.T) {
	srv := sshxtest.Start(t)
	srv.OnExec = func(cmd, _ string) (string, uint32) {
		if strings.Contains(cmd, "import") {
			return "failure: no such file\n", 0
		}
		return "", 0
	}
	d, _ := New(Config{SSH: sshx.Config{Host: srv.Addr, User: "admin", Password: "pw", InsecureHostKey: true}})
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: []byte("C"), KeyPEM: []byte("K")}); err == nil {
		t.Fatal("expected failure")
	}
}
