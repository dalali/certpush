package sshdev

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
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
	restart := qnapReload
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

// Only a failed stunnel restart fails the command: stunnel serves the
// certificate. A failed Qthttpd or thttpd restart is accepted.
func TestQNAPOnlyTheStunnelRestartCounts(t *testing.T) {
	for name, fail := range map[string]string{"Qthttpd": "/etc/init.d/Qthttpd.sh", "thttpd": "/etc/init.d/thttpd.sh", "stunnel": "/etc/init.d/stunnel.sh", "none": ""} {
		t.Run(name, func(t *testing.T) {
			h := startShellHost(t)
			h.write(t, "cert.pem", "OLD\n")
			var swap []string
			for _, s := range []string{"/etc/init.d/Qthttpd.sh", "/etc/init.d/thttpd.sh", "/etc/init.d/stunnel.sh"} {
				run := "true"
				if s == fail {
					run = "{ echo 'fake: restart failed' >&2; false; }"
				}
				swap = append(swap, s+" restart", run)
			}
			d := presetOnHost(t, h, "qnap", swap...)
			err := d.Install(context.Background(), newPair)
			switch fail {
			case "":
				if err != nil {
					t.Fatal(err)
				}
			case "/etc/init.d/stunnel.sh":
				if err == nil || !strings.Contains(h.printed(), "qnap: the stunnel restart failed") {
					t.Fatalf("got %v; the command printed:\n%s", err, h.printed())
				}
			default:
				if err != nil || !strings.Contains(h.printed(), "restart failed; going on") {
					t.Fatalf("got %v; the command printed:\n%s", err, h.printed())
				}
			}
		})
	}
}

// Pi-hole's reload checks the HTTPS listener after the first restart and
// again after the second; when it never shows, the command fails.
func TestPiholeChecksTheListenerAfterBothRestarts(t *testing.T) {
	for name, tc := range map[string]struct {
		after int // the restart after which the listener shows; 0: never
		ok    bool
	}{"first": {1, true}, "second": {2, true}, "never": {0, false}} {
		t.Run(name, func(t *testing.T) {
			h := startShellHost(t)
			bin := h.path("bin")
			if err := os.Mkdir(bin, 0o700); err != nil {
				t.Fatal(err)
			}
			restarts := h.path("restarts")
			ss := "#!/bin/sh\nn=$(wc -l < " + restarts + " 2>/dev/null || echo 0)\n" +
				"[ " + fmt.Sprint(tc.after) + " -gt 0 ] && [ \"$n\" -ge " + fmt.Sprint(tc.after) + " ] && echo 'LISTEN 0 0 0.0.0.0:8443 0.0.0.0:*'\nexit 0\n"
			if err := os.WriteFile(filepath.Join(bin, "ss"), []byte(ss), 0o700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
			d := presetOnHost(t, h, "pihole", "chown pihole:pihole", "true", "systemctl restart pihole-FTL", "echo r >> "+restarts, "sleep 1", "true")
			d.cfg.HTTPSPort = "8443"
			cmd, err := fillPaths(Presets["pihole"].ReloadCmd, d.cfg)
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range [][2]string{{"chown pihole:pihole", "true"}, {"systemctl restart pihole-FTL", "echo r >> " + restarts}, {"sleep 1", "true"}} {
				cmd = strings.ReplaceAll(cmd, s[0], s[1])
			}
			d.cfg.ReloadCmd = cmd
			err = d.Install(context.Background(), newPair)
			if tc.ok != (err == nil) {
				t.Fatalf("got %v; the command printed:\n%s", err, h.printed())
			}
			if !tc.ok && !strings.Contains(h.printed(), "IPv4 port 8443") {
				t.Fatalf("the command printed:\n%s", h.printed())
			}
		})
	}
}

// The listener check of the pihole preset, built from settings as a user
// sets them: the port of CERTPUSH_SSH_HTTPS_ADDR counts, a listener on one
// IPv4 address counts, and with CERTPUSH_SSH_HTTPS_ADDR set a missing
// listener is accepted (that address may be a proxy).
func TestPiholeListenerFromSettings(t *testing.T) {
	for name, tc := range map[string]struct {
		addr, listen string
		ok           bool
		note         string
	}{
		"another port":       {"pi.lan:8443", "LISTEN 0 0 0.0.0.0:8443 0.0.0.0:*", true, ""},
		"one address":        {"", "LISTEN 0 0 192.168.1.5:443 0.0.0.0:*", true, ""},
		"any address":        {"", "LISTEN 0 0 *:443 *:*", true, ""},
		"another port only":  {"", "LISTEN 0 0 0.0.0.0:8443 0.0.0.0:*", false, "IPv4 port 443"},
		"IPv6 only":          {"", "LISTEN 0 0 [::]:443 [::]:*", false, "IPv4 port 443"},
		"proxy in front":     {"pi.lan:443", "", true, "the served certificate is checked instead"},
		"wrong port, no fit": {"pi.lan:8443", "LISTEN 0 0 0.0.0.0:443 0.0.0.0:*", true, "the served certificate is checked instead"},
	} {
		t.Run(name, func(t *testing.T) {
			h := startShellHost(t)
			bin := h.path("bin")
			if err := os.Mkdir(bin, 0o700); err != nil {
				t.Fatal(err)
			}
			ss := "#!/bin/sh\necho '" + tc.listen + "'\nexit 0\n"
			if err := os.WriteFile(filepath.Join(bin, "ss"), []byte(ss), 0o700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
			t.Setenv(EnvHost, h.srv.Addr)
			t.Setenv(EnvHTTPSAddr, tc.addr)
			t.Setenv(EnvCombinedPath, h.path("tls.pem"))
			t.Setenv(EnvUser, "admin")
			t.Setenv(EnvPassword, "pw")
			t.Setenv(EnvInsecureHostKey, "true")
			c, err := PresetConfigFromEnv("pihole")
			if err != nil {
				t.Fatal(err)
			}
			c.ReloadCmd = strings.NewReplacer("chown pihole:pihole", "true", "systemctl restart pihole-FTL", "true", "sleep 1", "true").Replace(c.ReloadCmd)
			d, err := New(c)
			if err != nil {
				t.Fatal(err)
			}
			err = d.Install(context.Background(), newPair)
			if tc.ok != (err == nil) || !strings.Contains(h.printed(), tc.note) {
				t.Fatalf("got %v; the command printed:\n%s", err, h.printed())
			}
		})
	}
}

// QNAP's SSH FAQ identifies uca.pem as the intermediate-certificate file:
// https://www.qnap.com/en/how-to/faq/article/how-to-replace-ssl-certificate-manually-on-ssh-console
// Renewing without intermediates must not leave the preceding chain behind.
// This tests certpush's file transaction with a synthetic shell, not firmware.
func TestQNAPLeafOnlyRenewalClearsChainBeforeRestart(t *testing.T) {
	leaf, key := testcert.SelfSigned("qnap.example.test")
	renewed, renewedKey := testcert.SelfSigned("qnap.example.test")
	inter, _ := testcert.SelfSigned("fixture intermediate")
	nextInter, _ := testcert.SelfSigned("fixture next intermediate")
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprint("restart fails=", fail), func(t *testing.T) {
			h := startShellHost(t)
			clearSSHEnv(t)
			t.Setenv(EnvHost, h.srv.Addr)
			t.Setenv(EnvPassword, "pw")
			t.Setenv(EnvInsecureHostKey, "true")
			t.Setenv(EnvCombinedPath, h.path("stunnel.pem"))
			t.Setenv(EnvChainPath, h.path("uca.pem"))
			cfg, err := PresetConfigFromEnv("qnap")
			if err != nil {
				t.Fatal(err)
			}
			// The first restart snapshots the actual chain file before any
			// restart takes place; the last can fail on demand.
			cfg.ReloadCmd = strings.NewReplacer(
				"/etc/init.d/Qthttpd.sh restart", "cp "+shellQuote(h.path("uca.pem"))+" "+shellQuote(h.path("at-restart")),
				"/etc/init.d/thttpd.sh restart", "true",
				"/etc/init.d/stunnel.sh restart", "test ! -e "+shellQuote(h.path("fail")),
			).Replace(cfg.ReloadCmd)
			d, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if err = d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, ChainPEM: inter, KeyPEM: key}); err != nil {
				t.Fatal(err)
			}
			if h.read(t, "uca.pem") != string(inter) || h.read(t, "at-restart") != string(inter) {
				t.Fatal("initial intermediate was not installed before restart")
			}
			oldBundle := h.read(t, "stunnel.pem")
			if fail {
				h.write(t, "fail", "fixture")
			}
			err = d.Install(t.Context(), certpush.Certificate{CertPEM: renewed, KeyPEM: renewedKey})
			if h.read(t, "at-restart") != "" {
				t.Fatal("stale intermediate remained at restart")
			}
			if fail {
				if err == nil || !strings.Contains(err.Error(), "old files put back") ||
					h.read(t, "uca.pem") != string(inter) || h.read(t, "stunnel.pem") != oldBundle {
					t.Fatalf("failed reload did not restore the previous bundle and chain: %v", err)
				}
			} else {
				if err != nil || h.read(t, "uca.pem") != "" ||
					!strings.HasPrefix(h.read(t, "stunnel.pem"), string(renewed)) ||
					!strings.HasSuffix(h.read(t, "stunnel.pem"), string(renewedKey)) {
					t.Fatalf("leaf-only renewal was not installed: %v", err)
				}
				if err = d.Install(t.Context(), certpush.Certificate{CertPEM: leaf, ChainPEM: nextInter, KeyPEM: key}); err != nil {
					t.Fatal(err)
				}
				if h.read(t, "uca.pem") != string(nextInter) || h.read(t, "at-restart") != string(nextInter) {
					t.Fatal("subsequent nonempty chain was not installed before restart")
				}
			}
			if len(h.leftovers(t)) != 0 {
				t.Fatal("unexpected recovery copies after completed transaction")
			}
		})
	}
}
