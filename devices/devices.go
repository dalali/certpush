// Package devices is the provider registry: it builds a device by name from
// CERTPUSH_* environment variables, the way lego builds DNS providers by name.
package devices

import (
	"fmt"
	"sort"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/devices/proxmox"
	"github.com/dalali/certpush/devices/redfish"
	"github.com/dalali/certpush/devices/sshdev"
)

// Info describes a provider for listings and docs.
type Info struct {
	Name    string
	Kind    string // "csr" or "upload"
	Summary string
	Status  string // "tested" or "untested on hardware"
	EnvVars []string
}

var redfishEnv = []string{redfish.EnvURL, redfish.EnvUsername, redfish.EnvPassword, redfish.EnvInsecure + " (optional)", redfish.EnvCertCollection + " (optional)", redfish.EnvCertURI + " (optional)"}

var registry = map[string]struct {
	info Info
	new  func() (certpush.Device, error)
}{
	"redfish":    {Info{"redfish", "csr", "Any BMC with the DMTF Redfish CertificateService", "untested on hardware", redfishEnv}, redfishFor("")},
	"idrac":      {Info{"idrac", "csr", "Dell iDRAC9 and iDRAC10 through Redfish", "untested on hardware", redfishEnv}, redfishFor("idrac")},
	"ilo":        {Info{"ilo", "csr", "HPE iLO through the standard Redfish CertificateService (firmware support varies)", "untested on hardware", redfishEnv}, redfishFor("ilo")},
	"xcc":        {Info{"xcc", "csr", "Lenovo XClarity Controller (XCC, XCC2, XCC3) through Redfish", "untested on hardware", redfishEnv}, redfishFor("xcc")},
	"supermicro": {Info{"supermicro", "csr", "Supermicro X10/H11 and later BMCs through Redfish", "untested on hardware", redfishEnv}, redfishFor("supermicro")},
	"proxmox": {Info{"proxmox", "upload", "Proxmox VE node custom certificate through the API", "untested on hardware",
		[]string{proxmox.EnvURL, proxmox.EnvNode, proxmox.EnvTokenID, proxmox.EnvTokenSecret, proxmox.EnvInsecure + " (optional)"}},
		func() (certpush.Device, error) {
			c, err := proxmox.ConfigFromEnv()
			if err != nil {
				return nil, err
			}
			return proxmox.New(c)
		}},
	"ssh": {Info{"ssh", "upload", "Any host with SSH: write cert and key, run a reload command", "untested on real hosts (unit-tested against a fake SSH server)",
		[]string{sshdev.EnvHost, sshdev.EnvUser, sshdev.EnvKeyFile + " or " + sshdev.EnvPassword, sshdev.EnvCertPath, sshdev.EnvKeyPath, sshdev.EnvReloadCmd + " (optional)", sshdev.EnvKnownHosts + " (optional)", sshdev.EnvInsecureHostKey + " (optional)", sshdev.EnvHTTPSAddr + " (optional)"}},
		func() (certpush.Device, error) {
			c, err := sshdev.ConfigFromEnv()
			if err != nil {
				return nil, err
			}
			return sshdev.New(c)
		}},
}

func redfishFor(vendor string) func() (certpush.Device, error) {
	return func() (certpush.Device, error) {
		c, err := redfish.ConfigFromEnv()
		if err != nil {
			return nil, err
		}
		c.Vendor = vendor
		return redfish.New(c)
	}
}

// NewFromEnv builds the named device from its environment variables.
func NewFromEnv(name string) (certpush.Device, error) {
	p, ok := registry[name]
	if !ok {
		return nil, fmt.Errorf("unknown device %q; run 'certpush devices' for the list", name)
	}
	return p.new()
}

// List returns every provider, sorted by name.
func List() []Info {
	out := make([]Info, 0, len(registry))
	for _, p := range registry {
		out = append(out, p.info)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
