package ciscoiosxe

import (
	"slices"
	"strings"
	"testing"
)

// IOS XE publishes a CLI status field for the HTTPS listener. This
// synthetic fixture varies only the case of its availability value.
// https://www.cisco.com/c/en/us/support/docs/switches/catalyst-9300-series-switches/223258-install-web-admin-certificates-on.html
func TestInstallDisablesPaginationAndAcceptsStatusCasing(t *testing.T) {
	x := newIOS(t)
	const status = "show ip http server secure status"
	base := x.srv.OnLine
	x.srv.OnLine = func(line string) string {
		reply := base(line)
		if line == status {
			return strings.ReplaceAll(reply, "status: Enabled", "status: enabled")
		}
		return reply
	}
	if err := dev(t, x, nil).Install(t.Context(), certificate(t)); err != nil {
		t.Fatal(err)
	}
	lines := x.srv.Lines()
	pagination, inspection := slices.Index(lines, "terminal length 0"), slices.Index(lines, status)
	if pagination < 0 || inspection < 0 || pagination >= inspection {
		t.Fatal("CLI pagination must be disabled before reading HTTPS status")
	}
}
