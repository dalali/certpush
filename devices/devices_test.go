package devices

import (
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
		case RealSoftware, PartlyReal, DocsChecked, PartlyDocs, CommunityTested:
		default:
			t.Errorf("%s has no test level (%q)", i.Name, i.Status)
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

func TestTestLevels(t *testing.T) {
	want := map[string]string{"ssh": RealSoftware, "cockpit": RealSoftware, "pihole": RealSoftware, "mikrotik": RealSoftware, "opnsense": RealSoftware, "openwrt": RealSoftware, "proxmox": RealSoftware, "redfish": RealSoftware,
		"unifi": DocsChecked, "haproxy": RealSoftware, "dataplane": RealSoftware, "netscaler": DocsChecked, "fortigate": DocsChecked, "pmg": RealSoftware, "omv": RealSoftware, "truenas": RealSoftware, "esxi": PartlyDocs, "sonicwall": PartlyDocs, "eaton": PartlyDocs, "idrac": DocsChecked, "ilo4": CommunityTested, "apisix": RealSoftware, "onepanel": RealSoftware, "kong": RealSoftware, "xcpng": RealSoftware, "shelly": DocsChecked, "jetkvm": DocsChecked, "raritan": DocsChecked, "caddy": RealSoftware, "portainer": RealSoftware, "bigip": RealSoftware}
	for _, i := range List() {
		if w, ok := want[i.Name]; ok && i.Status != w {
			t.Errorf("%s: level %q, want %q", i.Name, i.Status, w)
		}
	}
}
