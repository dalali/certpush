package sshdev

import (
	"context"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
	"github.com/dalali/certpush/internal/testcert"
)

func TestQNAPPresetReplacesFilesBeforeRestart(t *testing.T) {
	// QNAP FAQ "How to replace SSL certificate manually on SSH console?":
	// stunnel.pem contains the cert and key, uca.pem the intermediate;
	// then restart Qthttpd, thttpd, and stunnel.
	const bundle = "/etc/stunnel/stunnel.pem"
	const chain = "/etc/stunnel/uca.pem"
	const restart = "/etc/init.d/Qthttpd.sh restart; /etc/init.d/thttpd.sh restart; /etc/init.d/stunnel.sh restart"
	leaf, key := testcert.SelfSigned("qnap.example.test")
	inter, _ := testcert.SelfSigned("QNAP fake intermediate")
	for _, tc := range []struct {
		name string
		exit uint32
	}{
		{name: "restart succeeds"},
		{name: "stunnel restart fails", exit: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearSSHEnv(t)
			srv := sshxtest.Start(t)
			srv.OnExec = func(cmd, _ string) (string, uint32) {
				if cmd == restart {
					return "", tc.exit
				}
				return "", 0
			}
			t.Setenv(EnvHost, srv.Addr)
			t.Setenv(EnvPassword, "pw")
			t.Setenv(EnvInsecureHostKey, "true")
			cfg, err := PresetConfigFromEnv("qnap")
			if err != nil {
				t.Fatal(err)
			}
			d, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, ChainPEM: inter, KeyPEM: key})
			if tc.exit == 0 {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), "ssh: reload:") {
				t.Fatalf("QNAP restart status was not surfaced: %v", err)
			}
			calls := withoutCopyRemoval(srv.Execs())
			if len(calls) == 0 || calls[len(calls)-1].Cmd != restart {
				t.Fatalf("expected the documented QNAP restart after installation: %v", calls)
			}
			out := remoteFiles(t, calls[:len(calls)-1])
			if !strings.HasPrefix(out[bundle], string(leaf)) || !strings.HasSuffix(out[bundle], string(key)) {
				t.Fatal("stunnel.pem must put the certificate before the private key")
			}
			if out[chain] != string(inter) {
				t.Fatal("uca.pem must contain the intermediate")
			}
		})
	}
}
