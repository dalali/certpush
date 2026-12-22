// Package devices is the provider registry: it builds a device by name from
// CERTPUSH_* environment variables, the way lego builds DNS providers by name.
package devices

import (
	"fmt"
	"sort"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/devices/apcnmc"
	"github.com/dalali/certpush/devices/bigip"
	"github.com/dalali/certpush/devices/fortigate"
	"github.com/dalali/certpush/devices/mikrotik"
	"github.com/dalali/certpush/devices/netscaler"
	"github.com/dalali/certpush/devices/opnsense"
	"github.com/dalali/certpush/devices/paloalto"
	"github.com/dalali/certpush/devices/pfsense"
	"github.com/dalali/certpush/devices/proxmox"
	"github.com/dalali/certpush/devices/redfish"
	"github.com/dalali/certpush/devices/sshdev"
	"github.com/dalali/certpush/devices/synology"
	"github.com/dalali/certpush/devices/truenas"
	"github.com/dalali/certpush/devices/vcenter"
)

// Status values. Nothing has been run against real hardware yet.
const (
	// FakeTested means unit tests run the provider against a fake device
	// that follows the vendor's documented API; no real device yet.
	FakeTested = "tested against a fake device, untested on hardware"
)

// Info describes a provider for listings and docs.
type Info struct {
	Name    string
	Kind    string // "csr" or "upload"
	Summary string
	Status  string
	EnvVars []string
}

type entry struct {
	info Info
	new  func() (certpush.Device, error)
}

var redfishEnv = []string{redfish.EnvURL, redfish.EnvUsername, redfish.EnvPassword, redfish.EnvInsecure + " (optional)", redfish.EnvCertCollection + " (optional)", redfish.EnvCertURI + " (optional)"}

var sshEnv = []string{sshdev.EnvHost, sshdev.EnvUser, sshdev.EnvKeyFile + " or " + sshdev.EnvPassword, sshdev.EnvCertPath, sshdev.EnvKeyPath, sshdev.EnvReloadCmd + " (optional)", sshdev.EnvKnownHosts + " (optional)", sshdev.EnvInsecureHostKey + " (optional)", sshdev.EnvHTTPSAddr + " (optional)"}

func build[C any, D certpush.Device](from func() (C, error), mk func(C) (D, error)) func() (certpush.Device, error) {
	return func() (certpush.Device, error) {
		c, err := from()
		if err != nil {
			return nil, err
		}
		return mk(c)
	}
}

var registry = map[string]entry{
	"redfish":    {Info{"redfish", "csr", "Any BMC with the DMTF Redfish CertificateService", FakeTested, redfishEnv}, redfishFor("")},
	"idrac":      {Info{"idrac", "csr", "Dell iDRAC9 and iDRAC10 through Redfish", FakeTested, redfishEnv}, redfishFor("idrac")},
	"ilo":        {Info{"ilo", "csr", "HPE iLO through the standard Redfish CertificateService (firmware support varies)", FakeTested, redfishEnv}, redfishFor("ilo")},
	"xcc":        {Info{"xcc", "csr", "Lenovo XClarity Controller (XCC, XCC2, XCC3) through Redfish", FakeTested, redfishEnv}, redfishFor("xcc")},
	"supermicro": {Info{"supermicro", "csr", "Supermicro X10/H11 and later BMCs through Redfish", FakeTested, redfishEnv}, redfishFor("supermicro")},
	"proxmox": {Info{"proxmox", "upload", "Proxmox VE node custom certificate through the API", FakeTested,
		[]string{proxmox.EnvURL, proxmox.EnvNode, proxmox.EnvTokenID, proxmox.EnvTokenSecret, proxmox.EnvInsecure + " (optional)"}},
		build(proxmox.ConfigFromEnv, proxmox.New)},
	"ssh": {Info{"ssh", "upload", "Any host with SSH: write cert and key, run a reload command", FakeTested, sshEnv},
		build(sshdev.ConfigFromEnv, sshdev.New)},
	"synology": {Info{"synology", "upload", "Synology DSM 7 through the DSM web API", FakeTested, synology.EnvVars},
		build(synology.ConfigFromEnv, synology.New)},
	"vcenter": {Info{"vcenter", "upload", "VMware vCenter Server 7.0 U2+ machine SSL certificate through the REST API", FakeTested, vcenter.EnvVars},
		build(vcenter.ConfigFromEnv, vcenter.New)},
	"fortigate": {Info{"fortigate", "upload", "Fortinet FortiGate admin GUI (and optionally SSL VPN) through the FortiOS REST API", FakeTested, fortigate.EnvVars},
		build(fortigate.ConfigFromEnv, fortigate.New)},
	"pfsense": {Info{"pfsense", "upload", "pfSense web configurator through the pfSense-pkg-RESTAPI package (v2)", FakeTested, pfsense.EnvVars},
		build(pfsense.ConfigFromEnv, pfsense.New)},
	"opnsense": {Info{"opnsense", "upload", "OPNsense 24.7+ web GUI through the Trust API (select the certificate once in the GUI)", FakeTested, opnsense.EnvVars},
		build(opnsense.ConfigFromEnv, opnsense.New)},
	"apc": {Info{"apc", "csr", "APC Network Management Card 3 over SSH (card makes the CSR; NMC2 not covered)", FakeTested, apcnmc.EnvVars},
		build(apcnmc.ConfigFromEnv, apcnmc.New)},
	"truenas": {Info{"truenas", "upload", "TrueNAS SCALE / CORE web UI through the REST API v2.0", FakeTested, truenas.EnvVars},
		build(truenas.ConfigFromEnv, truenas.New)},
	"paloalto": {Info{"paloalto", "upload", "Palo Alto Networks PAN-OS firewalls and Panorama through the XML API", FakeTested, paloalto.EnvVars},
		build(paloalto.ConfigFromEnv, paloalto.New)},
	"netscaler": {Info{"netscaler", "upload", "NetScaler ADC (Citrix ADC) certificate-key pairs through the NITRO API", FakeTested, netscaler.EnvVars},
		build(netscaler.ConfigFromEnv, netscaler.New)},
	"bigip": {Info{"bigip", "upload", "F5 BIG-IP SSL objects and client SSL profile through iControl REST", FakeTested, bigip.EnvVars},
		build(bigip.ConfigFromEnv, bigip.New)},
	"mikrotik": {Info{"mikrotik", "upload", "MikroTik RouterOS 7 www-ssl (and api-ssl) over SSH", FakeTested, mikrotik.EnvVars},
		build(mikrotik.ConfigFromEnv, mikrotik.New)},
}

func init() {
	for _, name := range sshdev.PresetNames() {
		p := sshdev.Presets[name]
		name := name
		registry[name] = entry{
			Info{name, "upload", p.Summary + " (" + p.Describe() + ")", FakeTested,
				[]string{sshdev.EnvHost, sshdev.EnvKeyFile + " or " + sshdev.EnvPassword, sshdev.EnvUser + " (optional, default " + p.User + ")",
					sshdev.EnvKnownHosts + " (optional)", sshdev.EnvInsecureHostKey + " (optional)", "other CERTPUSH_SSH_* to override paths"}},
			build(func() (sshdev.Config, error) { return sshdev.PresetConfigFromEnv(name) }, sshdev.New),
		}
	}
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
