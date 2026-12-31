package mikrotik

import (
	"slices"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/sshx/sshxtest"
)

// Synthetic mismatches on the two RouterOS management service bindings:
// https://manual.mikrotik.com/docs/getting-started/securing-your-router/
func TestServiceReadbackMismatchStopsFurtherWrites(t *testing.T) {
	const wwwSet = "/ip service set www-ssl certificate="
	const apiSet = "/ip service set api-ssl certificate="
	const wwwRead = `:put [/ip service get [find where name="www-ssl"] certificate]`
	const apiRead = `:put [/ip service get [find where name="api-ssl"] certificate]`
	for _, tc := range []struct {
		name, reject string
		want         []string
	}{
		{"www-ssl", wwwRead, []string{wwwSet + stamp, wwwRead}},
		{"api-ssl", apiRead, []string{wwwSet + stamp, wwwRead, apiSet + stamp, apiRead}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := sshxtest.Start(t)
			router(s, func(cmd string) (string, bool) {
				return "fixture-old-certificate\n", cmd == tc.reject
			})
			d := newDev(t, s, true)
			err := d.Install(t.Context(), certpush.Certificate{CertPEM: []byte(leafPEM), KeyPEM: []byte(keyPEM)})
			if err == nil || !strings.Contains(err.Error(), tc.name+" still uses certificate") {
				t.Fatal("expected the failed service readback to stop the install")
			}
			stage := testStage(t, s)
			var observed []string
			var cleaned bool
			for _, e := range s.Execs() {
				switch {
				case strings.HasPrefix(e.Cmd, "/ip service set "), strings.HasPrefix(e.Cmd, ":put [/ip service get"):
					observed = append(observed, e.Cmd)
				case strings.Contains(e.Cmd, "/certificate remove"):
					t.Fatal("must not retire prior certificates after a readback mismatch")
				case e.Cmd == stagingCleanupCmd([]string{stage + ".crt", stage + ".key"}):
					cleaned = true
				}
			}
			want := append([]string{}, tc.want...)
			for i := range want {
				want[i] = strings.ReplaceAll(want[i], stamp, stage)
			}
			if !slices.Equal(observed, want) || !cleaned {
				t.Fatal("expected no additional service updates and staging files to be removed")
			}
		})
	}
}
