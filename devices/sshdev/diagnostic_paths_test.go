package sshdev

import (
	"strings"
	"testing"
)

func TestInstallDiagnosticPathProvenance(t *testing.T) {
	for _, tc := range []struct {
		name, want string
		refuse     func(string) bool
	}{
		{"upload cleanup", "removing the temporary files was not confirmed", func(cmd string) bool {
			return strings.Contains(cmd, tmpSuffix) && (strings.HasPrefix(cmd, "umask 077 && cat > ") || strings.HasPrefix(cmd, "rm -f "))
		}},
		{"backup check", "recovery copies, if any, were preserved", func(cmd string) bool {
			return strings.HasPrefix(cmd, "for f in ")
		}},
		{"rollback", "putting the old files back was not confirmed", func(cmd string) bool {
			return cmd == "fixture-reload" || strings.HasPrefix(cmd, "(r=0;")
		}},
		{"rollback cleanup", "removing the copies of the old files was not confirmed", func(cmd string) bool {
			return cmd == "fixture-reload" || strings.HasPrefix(cmd, "rm -f ") && strings.Contains(cmd, oldSuffix)
		}},
		{"post-install cleanup", "removing the copies of the old files was not confirmed", func(cmd string) bool {
			return strings.HasPrefix(cmd, "rm -f ") && strings.Contains(cmd, oldSuffix)
		}},
	} {
		for _, mode := range []struct {
			name, file string
			expanded   bool
		}{
			{"remote hostname", "{hostname}.pem", true},
			{"configured path", "fixture-path-note.pem", false},
		} {
			t.Run(tc.name+"/"+mode.name, func(t *testing.T) {
				const leafname = "fixture-path-note"
				h := startShellHost(t)
				h.write(t, leafname+".pem", "fixture old bundle")
				ordinary := h.srv.OnExec
				h.srv.OnExec = func(cmd, stdin string) (string, uint32) {
					switch {
					case strings.HasPrefix(cmd, "hostname "):
						return leafname + "\n", 0
					case tc.refuse(cmd):
						return "fixture refusal", 1
					case cmd == "fixture-reload":
						return "", 0
					default:
						return ordinary(cmd, stdin)
					}
				}
				d, err := New(Config{Host: h.srv.Addr, User: "admin", Password: "pw", InsecureHostKey: true,
					CombinedPath: h.path(mode.file), ReloadCmd: "fixture-reload"})
				if err != nil {
					t.Fatal(err)
				}
				err = d.Install(t.Context(), newPair)
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("wanted the expected install-stage diagnostic, got %v", err)
				}
				if containsResolved := strings.Contains(err.Error(), leafname); containsResolved == mode.expanded {
					t.Fatal("diagnostic did not respect path provenance")
				}
				for _, step := range h.srv.Execs() {
					if strings.Contains(step.Cmd, h.path(leafname+".pem")) {
						return
					}
				}
				t.Fatal("install did not send the resolved path to the shell")
			})
		}
	}
}
