package devices

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/dalali/certpush"
)

func TestListHasEveryProvider(t *testing.T) {
	names := map[string]bool{}
	for _, i := range List() {
		names[i.Name] = true
		if len(i.EnvVars) == 0 || i.Summary == "" {
			t.Errorf("%s is missing docs", i.Name)
		}
		switch i.Status {
		case Supported, PartiallyTested, TestedPerDocs:
		default:
			t.Errorf("%s has no status (%q)", i.Name, i.Status)
		}
	}
	for _, n := range []string{"redfish", "idrac", "ilo", "xcc", "supermicro", "proxmox", "ssh",
		"synology", "vcenter", "fortigate", "pfsense", "opnsense", "apc", "truenas", "paloalto", "netscaler", "bigip", "mikrotik",
		"unifi", "esxi", "qnap", "unraid", "openwrt", "cockpit", "pihole", "webmin",
		"ciscoasa", "ciscoiosxe", "ciscoftd", "sonicwall", "netapp", "eaton", "adguardhome", "proxmoxbackup", "npm", "haproxy", "fritzbox", "kemp", "pmg", "omv", "ilo4", "apisix", "onepanel", "kong", "xcpng", "shelly", "jetkvm", "raritan", "caddy", "portainer", "avi", "datapower", "fortimanager", "imperva", "traefik"} {
		if !names[n] {
			t.Errorf("missing %s", n)
		}
	}
}

func TestNewFromEnv(t *testing.T) {
	t.Setenv("CERTPUSH_REDFISH_URL", "https://bmc01.example.com")
	t.Setenv("CERTPUSH_REDFISH_USERNAME", "root")
	t.Setenv("CERTPUSH_REDFISH_PASSWORD", "x")
	d, err := NewFromEnv("ilo")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := d.(certpush.CSRDevice); !ok || d.Name() != "ilo" || d.Address() != "bmc01.example.com:443" {
		t.Fatalf("unexpected device %s %s", d.Name(), d.Address())
	}
	if _, err := NewFromEnv("toaster"); err == nil || !strings.Contains(err.Error(), "unknown device") {
		t.Fatal("expected unknown device error")
	}
}

func TestNewFromEnvILO4(t *testing.T) {
	t.Setenv("CERTPUSH_ILO4_URL", "https://ilo46.example.com")
	t.Setenv("CERTPUSH_ILO4_USERNAME", "Administrator")
	t.Setenv("CERTPUSH_ILO4_PASSWORD", "x")
	d, err := NewFromEnv("ilo4")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := d.(certpush.CSRDevice); !ok || d.Name() != "ilo4" || d.Address() != "ilo46.example.com:443" {
		t.Fatalf("unexpected device %s %s", d.Name(), d.Address())
	}
}

// TestREADMEStatus keeps the README's tables and the registry in step: every
// provider has one row, with its status in the last column.
func TestREADMEStatus(t *testing.T) {
	readme, err := os.ReadFile("../README.md")
	if err != nil {
		t.Fatal(err)
	}
	_, list, ok := strings.Cut(string(readme), "\n## Supported devices\n")
	if !ok {
		t.Fatal("the README has no list of supported devices")
	}
	list, _, _ = strings.Cut(list, "\n## ")
	got := map[string]string{}
	for _, row := range regexp.MustCompile("(?m)^\\| .+? \\| `(\\w+)` \\| .* \\| ([^|]+) \\|$").FindAllStringSubmatch(list, -1) {
		if _, ok := got[row[1]]; ok {
			t.Errorf("%s has two rows in the README", row[1])
		}
		got[row[1]] = row[2]
	}
	cells := map[string]string{Supported: "Supported", PartiallyTested: "Supported*", TestedPerDocs: "Tested per the documentation"}
	for _, i := range List() {
		if want := cells[i.Status]; got[i.Name] != want {
			t.Errorf("%s: the README says %q, the registry %q", i.Name, got[i.Name], want)
		}
		delete(got, i.Name)
	}
	for name := range got {
		t.Errorf("%s is in the README but isn't a provider", name)
	}
}
