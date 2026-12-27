package ciscoasa

import (
	"slices"
	"strings"
	"testing"
)

// Use synthetic markers for the ASA system configuration's context declarations.
// https://www.cisco.com/c/en/us/td/docs/security/asa/asa916/configuration/general/asa-916-general-config/ha-contexts.pdf#page=21
func TestMulticontextPreflightDoesNotWrite(t *testing.T) {
	for _, tc := range []struct{ name, config string }{
		{"first configuration line", "context fixture\n"},
		{"after a configuration line", "hostname fixture\ncontext fixture\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newASA(t)
			original := a.srv.OnLine
			a.srv.OnLine = func(line string) string {
				if line == "show running-config" {
					return tc.config
				}
				return original(line)
			}
			d := dev(t, a, nil)
			err := d.Install(t.Context(), certificate(t))
			if err == nil || !strings.Contains(err.Error(), "multiple context mode") {
				t.Fatal("expected an explicit unsupported-context error")
			}
			var commands []string
			for _, line := range a.cmds() {
				if strings.TrimSpace(line) != "" {
					commands = append(commands, line)
				}
			}
			if !slices.Equal(commands, []string{"terminal pager 0", "show running-config"}) {
				t.Fatal("the context check must stop before all certificate or configuration writes")
			}
		})
	}
}
