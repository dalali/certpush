package sshdev

import (
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
	"github.com/dalali/certpush/internal/testcert"
)

func TestRejectOverlappingUploadPaths(t *testing.T) {
	for _, tc := range []struct {
		name, cert, key, combined, chain string
	}{
		{name: "duplicate", cert: "/fixture/cert", key: "/fixture/cert"},
		{name: "staging", cert: "/fixture/cert", key: "/fixture/cert.certpush-new"},
		{name: "backup", cert: "/fixture/cert", key: "/fixture/cert.certpush-old"},
		{name: "equivalent", cert: "/fixture/cert", key: "/fixture/./cert"},
		{name: "chain", combined: "/fixture/bundle", chain: "/fixture/bundle.certpush-old"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := New(Config{Host: "fixture.example.test", User: "fixture",
				CertPath: tc.cert, KeyPath: tc.key, CombinedPath: tc.combined, ChainPath: tc.chain})
			if err == nil || !strings.Contains(err.Error(), "staging or backup collisions") {
				t.Fatalf("configuration did not refuse overlapping paths: %v", err)
			}
		})
	}
}

func TestResolvedUploadCollisionSendsNoWrites(t *testing.T) {
	for _, tc := range []struct {
		name, cert, key, combined string
		reads                     int
	}{
		{name: "certificate domain", cert: "/fixture/{domain}.pem", key: "/fixture/device.example.test.pem", reads: 0},
		{name: "combined hostname", cert: "/fixture/device.pem", key: "/fixture/key", combined: "/fixture/{hostname}.pem", reads: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := sshxtest.Start(t)
			srv.OnExec = func(cmd, _ string) (string, uint32) {
				if strings.HasPrefix(cmd, "hostname ") {
					return "device\n", 0
				}
				return "", 0
			}
			dev, err := New(Config{Host: srv.Addr, User: "admin", Password: "pw", InsecureHostKey: true,
				CertPath: tc.cert, KeyPath: tc.key, CombinedPath: tc.combined, ReloadCmd: "fixture reload"})
			if err != nil {
				t.Fatal(err)
			}
			cert, key := testcert.SelfSigned("device.example.test")
			err = dev.Install(t.Context(), certpush.Certificate{CertPEM: cert, KeyPEM: key})
			if err == nil || !strings.Contains(err.Error(), "staging or backup collisions") {
				t.Fatalf("resolved collision did not stop install: %v", err)
			}
			execs := srv.Execs()
			if len(execs) != tc.reads || (len(execs) == 1 && !strings.HasPrefix(execs[0].Cmd, "hostname ")) {
				t.Fatal("there was a write, cleanup or reload after validation failed")
			}
		})
	}
}

func TestUploadPathModes(t *testing.T) {
	for _, tc := range []struct {
		name, cert, key, want string
	}{
		{name: "relative", cert: "fixture/cert", key: "fixture/key"},
		{name: "absolute", cert: "/fixture/cert", key: "/fixture/key"},
		{name: "mixed", cert: "/fixture/cert", key: "fixture/key", want: "all absolute or all relative"},
		{name: "relative escape", cert: "fixture/../../cert", key: "fixture/key", want: "stay inside the remote working directory"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := New(Config{Host: "fixture.example.test", User: "fixture", Password: "pw", InsecureHostKey: true,
				CertPath: tc.cert, KeyPath: tc.key})
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("expected %q, got %v", tc.want, err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestResolvedMixedUploadPathsSendNoWrites(t *testing.T) {
	srv := sshxtest.Start(t)
	srv.OnExec = func(string, string) (string, uint32) { return "/fixture/device\n", 0 }
	dev, err := New(Config{Host: srv.Addr, User: "admin", Password: "pw", InsecureHostKey: true,
		CertPath: "cert.pem", KeyPath: "key.pem", CombinedPath: "{hostname}.pem", ReloadCmd: "fixture reload"})
	if err != nil {
		t.Fatal(err)
	}
	cert, key := testcert.SelfSigned("device.example.test")
	err = dev.Install(t.Context(), certpush.Certificate{CertPEM: cert, KeyPEM: key})
	if err == nil || !strings.Contains(err.Error(), "read host name: invalid path component") {
		t.Fatalf("absolute remote host name accepted: %v", err)
	}
	if execs := srv.Execs(); len(execs) != 1 || !strings.HasPrefix(execs[0].Cmd, "hostname ") {
		t.Fatal("there was a write, cleanup or reload after validation failed")
	}
}
