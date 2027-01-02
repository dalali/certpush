package sshdev

import (
	"context"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
	"github.com/dalali/certpush/internal/testcert"
)

func TestUntrustedHostnameRefusedBeforePathUse(t *testing.T) {
	const marker = "fixture-private-remote-text"
	cert, key := testcert.SelfSigned("site.example.test")
	for _, tc := range []struct{ name, reply string }{
		{"traversal", "../" + marker + "\n"},
		{"absolute", "/fixture/" + marker + "\n"},
		{"multiple lines", "tower\n" + marker + "\n"},
		{"control", "tower\x00" + marker + "\n"},
		{"whitespace", "tower " + marker + "\n"},
		{"embedded carriage return", "tower\r" + marker + "\n"},
		{"bare carriage return", marker + "\r"},
		{"leading option", "-" + marker + "\n"},
		{"leading dot", "." + marker + "\n"},
		{"double dot", "tower.." + marker + "\n"},
		{"trailing dot", marker + ".\n"},
		{"shell metacharacter", marker + ";other\n"},
		{"unicode", marker + "é\n"},
		{"oversized line", marker + strings.Repeat("a", 4096) + "\n"},
		{"empty", "\n"},
	} {
		for _, preOrder := range []bool{false, true} {
			name := "install"
			if preOrder {
				name = "pre-order"
			}
			t.Run(tc.name+"/"+name, func(t *testing.T) {
				srv := sshxtest.Start(t)
				srv.OnExec = func(cmd, _ string) (string, uint32) {
					if strings.HasPrefix(cmd, "hostname ") {
						return tc.reply, 0
					}
					return "", 0
				}
				d, err := New(Config{Host: srv.Addr, User: "admin", Password: "pw", InsecureHostKey: true,
					CombinedPath: "/fixture/{hostname}.pem", ReloadCmd: "fixture reload"})
				if err != nil {
					t.Fatal(err)
				}
				if preOrder {
					err = d.CheckBeforeOrder(t.Context(), []string{"site.example.test"})
				} else {
					err = d.Install(t.Context(), certpush.Certificate{CertPEM: cert, KeyPEM: key})
				}
				if err == nil || !strings.Contains(err.Error(), "host name") {
					t.Errorf("unsafe remote hostname did not fail safely: %v", err)
				}
				if err != nil {
					assertSSHErrorTreeSafe(t, err, marker)
				}
				cmds := srv.Execs()
				want := 1
				if preOrder {
					want = 2
				}
				if len(cmds) != want || !strings.HasPrefix(cmds[len(cmds)-1].Cmd, "hostname ") {
					t.Errorf("unexpected path access/reload after invalid hostname: %d commands", len(cmds))
				}
			})
		}
	}
}

func TestHostnameTemplatesExpandAllDestinationsAndKeepCase(t *testing.T) {
	const hostname = "Tower_Lab.Example"
	const domain = "site.example.test"
	srv := sshxtest.Start(t)
	srv.OnExec = func(cmd, _ string) (string, uint32) {
		if strings.HasPrefix(cmd, "hostname ") {
			return hostname + "\r\n", 0
		}
		return "", 0
	}
	cfg := Config{Host: srv.Addr, User: "admin", Password: "pw", InsecureHostKey: true,
		CertPath: "/fixture/{hostname}-{domain}.crt", KeyPath: "/fixture/{hostname}.key",
		ChainPath: "/fixture/{hostname}.chain", CombinedPath: "/fixture/{hostname}.pem", EmptyChain: true,
		ReloadCmd: "fixture reload"}
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.CheckBeforeOrder(t.Context(), []string{domain}); err != nil {
		t.Fatal(err)
	}
	pre := srv.Execs()
	last := pre[len(pre)-1].Cmd
	for _, suffix := range []string{"-" + domain + ".crt", ".key", ".chain", ".pem"} {
		if !strings.Contains(last, "/fixture/"+hostname+suffix+oldSuffix) {
			t.Errorf("pre-order omitted an expanded recovery path: %q", suffix)
		}
	}
	if strings.Contains(last, "{hostname}") || strings.Contains(last, "{domain}") {
		t.Error("pre-order used unresolved templates")
	}
	cert, key := testcert.SelfSigned(domain)
	if err := d.Install(t.Context(), certpush.Certificate{CertPEM: cert, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	files := remoteFiles(t, srv.Execs())
	for _, suffix := range []string{"-" + domain + ".crt", ".key", ".chain", ".pem"} {
		if _, ok := files["/fixture/"+hostname+suffix]; !ok {
			t.Errorf("install omitted expanded destination %q", suffix)
		}
	}
	for name := range files {
		if strings.Contains(name, "{hostname}") || strings.Contains(name, "{domain}") {
			t.Fatal("install wrote a literal template")
		}
	}
}

func TestHostnameTemplateCollisionInSeparatePaths(t *testing.T) {
	srv := sshxtest.Start(t)
	srv.OnExec = func(cmd, _ string) (string, uint32) {
		if strings.HasPrefix(cmd, "hostname ") {
			return "Tower\n", 0
		}
		return "", 0
	}
	d, err := New(Config{Host: srv.Addr, User: "admin", Password: "pw", InsecureHostKey: true,
		CertPath: "/fixture/Tower.pem", KeyPath: "/fixture/{hostname}.pem", ReloadCmd: "fixture reload"})
	if err != nil {
		t.Fatal(err)
	}
	cert, key := testcert.SelfSigned("site.example.test")
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: cert, KeyPEM: key}); err == nil || !strings.Contains(err.Error(), "staging or backup collisions") {
		t.Fatalf("resolved separate path collision was accepted: %v", err)
	}
	if execs := srv.Execs(); len(execs) != 1 || !strings.HasPrefix(execs[0].Cmd, "hostname ") {
		t.Fatal("resolved separate path collision allowed another operation")
	}
}

func TestHostnameProvenanceInSeparatePaths(t *testing.T) {
	const name = "fixture-private-remote-host"
	h := startShellHost(t)
	h.write(t, name+".crt"+oldSuffix, "old fixture")
	ordinary := h.srv.OnExec
	h.srv.OnExec = func(cmd, stdin string) (string, uint32) {
		if strings.HasPrefix(cmd, "hostname ") {
			return name + "\n", 0
		}
		return ordinary(cmd, stdin)
	}
	d, err := New(Config{Host: h.srv.Addr, User: "admin", Password: "pw", InsecureHostKey: true,
		CertPath: h.path("{hostname}.crt"), KeyPath: h.path("{hostname}.key"), ReloadCmd: "fixture reload"})
	if err != nil {
		t.Fatal(err)
	}
	err = d.CheckBeforeOrder(t.Context(), []string{"site.example.test"})
	if err == nil || !strings.Contains(err.Error(), "recovery copies already present") {
		t.Fatalf("pre-order ignored existing hostname-derived recovery file: %v", err)
	}
	assertSSHErrorTreeSafe(t, err, name)
	err = d.Install(t.Context(), newPair)
	if err == nil || !strings.Contains(err.Error(), "recovery copies already present") {
		t.Fatalf("install ignored existing hostname-derived recovery file: %v", err)
	}
	assertSSHErrorTreeSafe(t, err, name)
	if h.read(t, name+".crt"+oldSuffix) != "old fixture" {
		t.Fatal("existing hostname-derived recovery copy was changed")
	}
}

func TestStaticTraversalAndControlDestinationsRejected(t *testing.T) {
	for _, file := range []string{"/fixture/a/../key", "fixture/a/../key", "/fixture/key\nother", "/fixture/key\x00", "/fixture/key\u202eother"} {
		peer := "fixture/cert"
		if strings.HasPrefix(file, "/") {
			peer = "/fixture/cert"
		}
		if _, err := New(Config{Host: "fixture.example.test", User: "admin", CertPath: peer, KeyPath: file}); err == nil {
			t.Error("unsafe configured upload destination accepted")
		}
	}
}

func TestHostnameResponseLengthAndLineEnding(t *testing.T) {
	bound := strings.Repeat("a", maxHostnameLength)
	for _, tc := range []struct {
		reply, want string
	}{
		{"Tower_Lab", "Tower_Lab"},
		{"Tower_Lab\n", "Tower_Lab"},
		{"Tower_Lab\r\n", "Tower_Lab"},
		{bound + "\r\n", bound},
		{bound + "a\n", ""},
		{"Tower\n\n", ""},
		{" Tower\n", ""},
		{"Tower\r", ""},
	} {
		got, err := usablePathHostname(tc.reply)
		if got != tc.want || (err == nil) != (tc.want != "") {
			t.Fatalf("unexpected response validation: length=%d valid=%t", len(tc.reply), err == nil)
		}
	}
}

func TestHostnameNonzeroExitRefusesWithoutRawReply(t *testing.T) {
	const marker = "fixture-private-hostname"
	srv := sshxtest.Start(t)
	srv.OnExec = func(cmd, _ string) (string, uint32) { return marker + "\n", 17 }
	d, err := New(Config{Host: srv.Addr, User: "admin", Password: "pw", InsecureHostKey: true,
		CombinedPath: "/fixture/{hostname}.pem", ReloadCmd: "fixture reload"})
	if err != nil {
		t.Fatal(err)
	}
	err = d.Install(t.Context(), newPair)
	if err == nil || !strings.Contains(err.Error(), "read host name") || !strings.Contains(err.Error(), "17") {
		t.Fatalf("host name refusal lost safe status: %v", err)
	}
	assertSSHErrorTreeSafe(t, err, marker)
	if execs := srv.Execs(); len(execs) != 1 || !strings.HasPrefix(execs[0].Cmd, "hostname ") {
		t.Fatal("nonzero host name response allowed another operation")
	}
}
