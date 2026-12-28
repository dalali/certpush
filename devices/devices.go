// Package devices is the provider registry: it builds a device by name from
// CERTPUSH_* environment variables, the way lego builds DNS providers by name.
package devices

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/devices/adguardhome"
	"github.com/dalali/certpush/devices/apcnmc"
	"github.com/dalali/certpush/devices/apisix"
	"github.com/dalali/certpush/devices/arubacx"
	"github.com/dalali/certpush/devices/avi"
	"github.com/dalali/certpush/devices/bigip"
	"github.com/dalali/certpush/devices/caddy"
	"github.com/dalali/certpush/devices/ciscoasa"
	"github.com/dalali/certpush/devices/ciscoftd"
	"github.com/dalali/certpush/devices/ciscoiosxe"
	"github.com/dalali/certpush/devices/dataplane"
	"github.com/dalali/certpush/devices/datapower"
	"github.com/dalali/certpush/devices/eaton"
	"github.com/dalali/certpush/devices/fortigate"
	"github.com/dalali/certpush/devices/fortimanager"
	"github.com/dalali/certpush/devices/fritzbox"
	"github.com/dalali/certpush/devices/ilo4"
	"github.com/dalali/certpush/devices/imperva"
	"github.com/dalali/certpush/devices/jetkvm"
	"github.com/dalali/certpush/devices/kemp"
	"github.com/dalali/certpush/devices/kong"
	"github.com/dalali/certpush/devices/mikrotik"
	"github.com/dalali/certpush/devices/netapp"
	"github.com/dalali/certpush/devices/netscaler"
	"github.com/dalali/certpush/devices/npm"
	"github.com/dalali/certpush/devices/ome"
	"github.com/dalali/certpush/devices/omv"
	"github.com/dalali/certpush/devices/onepanel"
	"github.com/dalali/certpush/devices/oneview"
	"github.com/dalali/certpush/devices/opnsense"
	"github.com/dalali/certpush/devices/paloalto"
	"github.com/dalali/certpush/devices/pdm"
	"github.com/dalali/certpush/devices/pfsense"
	"github.com/dalali/certpush/devices/pmg"
	"github.com/dalali/certpush/devices/portainer"
	"github.com/dalali/certpush/devices/proxmox"
	"github.com/dalali/certpush/devices/raritan"
	"github.com/dalali/certpush/devices/redfish"
	"github.com/dalali/certpush/devices/shelly"
	"github.com/dalali/certpush/devices/sonicwall"
	"github.com/dalali/certpush/devices/sshdev"
	"github.com/dalali/certpush/devices/synology"
	"github.com/dalali/certpush/devices/traefik"
	"github.com/dalali/certpush/devices/truenas"
	"github.com/dalali/certpush/devices/vcenter"
	"github.com/dalali/certpush/devices/xcpng"
)

// Test levels, from strongest to weakest. See VALIDATION.md for how each
// provider was checked.
const (
	// RealSoftware means certpush installed a certificate on the real
	// software in a test run and the device then served it.
	RealSoftware = "verified on real software"
	// PartlyReal means part of the flow ran on the real software and the rest
	// was checked against the vendor's documentation.
	PartlyReal = "partly verified on real software, rest checked against official docs"
	// DocsChecked means every call was checked against the vendor's official
	// documentation and known-working open-source tools, and tests run it
	// against a fake device that replays the documented requests and
	// replies. It has not run on a real device.
	DocsChecked = "checked against official docs, not yet run on a real device"
	// PartlyDocs means the vendor documents only part of the flow; the rest
	// follows open-source tools known to work on the device. Not yet run on a
	// real device.
	PartlyDocs = "checked against official docs where they exist and working community tools for the rest, not yet run on a real device"
	// CommunityTested means a community member reported running the provider
	// on a real device; it doesn't run in certpush's own CI.
	CommunityTested = "tested on a real device by a community member, not in certpush's CI"
	// FakeTested is kept for API compatibility; no provider uses it now.
	FakeTested = DocsChecked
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

var redfishEnv = []string{redfish.EnvURL, redfish.EnvUsername, redfish.EnvPassword, redfish.EnvInsecure + " (optional)", redfish.EnvCertCollection + " (optional)", redfish.EnvCertURI + " (optional)", redfish.EnvReset + " (optional)"}

var sshEnv = []string{sshdev.EnvHost, sshdev.EnvUser, sshdev.EnvKeyFile + " or " + sshdev.EnvPassword, sshdev.EnvCertPath, sshdev.EnvKeyPath, sshdev.EnvReloadCmd + " (optional)", sshdev.EnvKnownHosts + " (optional)", sshdev.EnvInsecureHostKey + " (optional)", sshdev.EnvHTTPSAddr + " (optional)", sshdev.EnvOperationTimeout + " (optional, default 5m)", sshdev.EnvCombinedPath + " (optional, key and chain in one file)", sshdev.EnvChainPath + " (optional, intermediates alone)"}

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
	"redfish": {Info{"redfish", "csr", "Any BMC with the DMTF Redfish CertificateService", RealSoftware, redfishEnv}, redfishFor("")},
	"idrac":   {Info{"idrac", "csr", "Dell iDRAC8, iDRAC9 and iDRAC10 through Redfish (resets older firmware after import)", DocsChecked, redfishEnv}, redfishFor("idrac")},
	"ilo":     {Info{"ilo", "csr", "HPE iLO 5, 6 and 7 through the HpeHttpsCert Redfish resource (CN-only CSR; iLO resets after import)", DocsChecked, redfishEnv}, redfishFor("ilo")},
	"ilo4": {Info{"ilo4", "csr", "HPE iLO 4 (Gen8/Gen9) web certificate through RIBCL (one exact-name certificate per iLO 4; leaf only, no intermediate; the device resets after import)", CommunityTested, ilo4.EnvVars},
		build(ilo4.ConfigFromEnv, ilo4.New)},
	"xcc":        {Info{"xcc", "csr", "Lenovo XClarity Controller (XCC, XCC2, XCC3) through Redfish", DocsChecked, redfishEnv}, redfishFor("xcc")},
	"supermicro": {Info{"supermicro", "csr", "Supermicro X10/H11 and later BMCs through Redfish", DocsChecked, redfishEnv}, redfishFor("supermicro")},
	"proxmox": {Info{"proxmox", "upload", "Proxmox VE node custom certificate through the API", RealSoftware,
		[]string{proxmox.EnvURL, proxmox.EnvNode, proxmox.EnvTokenID, proxmox.EnvTokenSecret, proxmox.EnvInsecure + " (optional)"}},
		build(proxmox.ConfigFromEnv, proxmox.New)},
	"proxmoxbackup": {Info{"proxmoxbackup", "upload", "Proxmox Backup Server custom certificate through the API", RealSoftware,
		[]string{proxmox.EnvPBSURL, proxmox.EnvPBSTokenID, proxmox.EnvPBSTokenSecret, proxmox.EnvPBSNode + " (optional, default localhost)", proxmox.EnvPBSInsecure + " (optional)"}},
		build(proxmox.PBSConfigFromEnv, proxmox.New)},
	"ssh": {Info{"ssh", "upload", "Any host with SSH: write cert and key, run a reload command", RealSoftware, sshEnv},
		build(sshdev.ConfigFromEnv, sshdev.New)},
	"synology": {Info{"synology", "upload", "Synology DSM 7 through the DSM web API", DocsChecked, synology.EnvVars},
		build(synology.ConfigFromEnv, synology.New)},
	"vcenter": {Info{"vcenter", "upload", "VMware vCenter Server 7.0 U2+ machine SSL certificate through the REST API", DocsChecked, vcenter.EnvVars},
		build(vcenter.ConfigFromEnv, vcenter.New)},
	"fortigate": {Info{"fortigate", "upload", "Fortinet FortiGate admin GUI (and optionally SSL VPN) through FortiOS's CLI over SSH or the REST API", DocsChecked, fortigate.EnvVars},
		build(fortigate.ConfigFromEnv, fortigate.New)},
	"pfsense": {Info{"pfsense", "upload", "pfSense web configurator through the pfSense-pkg-RESTAPI package (v2)", RealSoftware, pfsense.EnvVars},
		build(pfsense.ConfigFromEnv, pfsense.New)},
	"opnsense": {Info{"opnsense", "upload", "OPNsense 24.7+ web GUI through the Trust API (select the certificate once in the GUI)", RealSoftware, opnsense.EnvVars},
		build(opnsense.ConfigFromEnv, opnsense.New)},
	"apc": {Info{"apc", "csr", "APC Network Management Card 3 over SSH (card makes the CSR; NMC2 not covered)", DocsChecked, apcnmc.EnvVars},
		build(apcnmc.ConfigFromEnv, apcnmc.New)},
	"truenas": {Info{"truenas", "upload", "TrueNAS SCALE / CORE web UI through the JSON-RPC WebSocket API (REST v2.0 on releases before 25.04)", RealSoftware, truenas.EnvVars},
		build(truenas.ConfigFromEnv, truenas.New)},
	"paloalto": {Info{"paloalto", "upload", "Palo Alto Networks PAN-OS firewalls and Panorama through the XML API", DocsChecked, paloalto.EnvVars},
		build(paloalto.ConfigFromEnv, paloalto.New)},
	"netscaler": {Info{"netscaler", "upload", "NetScaler ADC (Citrix ADC) certificate-key pairs through the NITRO API", DocsChecked, netscaler.EnvVars},
		build(netscaler.ConfigFromEnv, netscaler.New)},
	"bigip": {Info{"bigip", "upload", "F5 BIG-IP SSL objects and client SSL profile through iControl REST", RealSoftware, bigip.EnvVars},
		build(bigip.ConfigFromEnv, bigip.New)},
	"ciscoasa": {Info{"ciscoasa", "upload", "Cisco ASA (ASDM and Secure Client / AnyConnect) over SSH: PKCS #12 trustpoint import, ssl trust-point, write memory", DocsChecked, ciscoasa.EnvVars},
		build(ciscoasa.ConfigFromEnv, ciscoasa.New)},
	"arubacx": {Info{"arubacx", "upload", "HPE Aruba Networking CX switches (AOS-CX) HTTPS server over SSH: terminal import, crypto pki application https-server", DocsChecked, arubacx.EnvVars},
		build(arubacx.ConfigFromEnv, arubacx.New)},
	"ciscoiosxe": {Info{"ciscoiosxe", "upload", "Cisco IOS XE HTTPS server (Catalyst 9000, 9800 WLC, ISR/C8000) over SSH: PKCS #12 import, ip http secure-trustpoint", DocsChecked, ciscoiosxe.EnvVars},
		build(ciscoiosxe.ConfigFromEnv, ciscoiosxe.New)},
	"ciscoftd": {Info{"ciscoftd", "upload", "Cisco Firepower Threat Defense managed by FDM: web server certificate through the FDM REST API, then deploy", DocsChecked, ciscoftd.EnvVars},
		build(ciscoftd.ConfigFromEnv, ciscoftd.New)},
	"sonicwall": {Info{"sonicwall", "upload", "SonicWall SonicOS 7 HTTPS management certificate through the SonicOS API", PartlyDocs, sonicwall.EnvVars},
		build(sonicwall.ConfigFromEnv, sonicwall.New)},
	"netapp": {Info{"netapp", "upload", "NetApp ONTAP 9.8+ cluster (or SVM) management HTTPS through the ONTAP REST API", DocsChecked, netapp.EnvVars},
		build(netapp.ConfigFromEnv, netapp.New)},
	"ome": {Info{"ome", "csr", "Dell OpenManage Enterprise appliance web certificate through its REST API (appliance makes the CSR; uploads the leaf only)", DocsChecked, ome.EnvVars},
		build(ome.ConfigFromEnv, ome.New)},
	"pdm": {Info{"pdm", "upload", "Proxmox Datacenter Manager web and API certificate through its API, with an API token", RealSoftware, pdm.EnvVars},
		build(pdm.ConfigFromEnv, pdm.New)},
	"oneview": {Info{"oneview", "csr", "HPE OneView appliance web certificate through its REST API (appliance makes the CSR; web services restart after import)", DocsChecked, oneview.EnvVars},
		build(oneview.ConfigFromEnv, oneview.New)},
	"eaton": {Info{"eaton", "csr", "Eaton Gigabit Network Card (Network-M2) web certificate through its REST API (card makes the CSR)", PartlyDocs, eaton.EnvVars},
		build(eaton.ConfigFromEnv, eaton.New)},
	"mikrotik": {Info{"mikrotik", "upload", "MikroTik RouterOS 7 www-ssl (and api-ssl) over SSH", RealSoftware, mikrotik.EnvVars},
		build(mikrotik.ConfigFromEnv, mikrotik.New)},
	"adguardhome": {Info{"adguardhome", "upload", "AdGuard Home encryption settings (HTTPS, DNS-over-TLS and DNS-over-QUIC) through its HTTP API", RealSoftware, adguardhome.EnvVars},
		build(adguardhome.ConfigFromEnv, adguardhome.New)},
	"npm": {Info{"npm", "upload", "Nginx Proxy Manager custom certificate through its API, reloading nginx through a host that uses it", RealSoftware, npm.EnvVars},
		build(npm.ConfigFromEnv, npm.New)},
	"fritzbox": {Info{"fritzbox", "upload", "AVM FRITZ!Box web interface certificate (RSA keys only) through its login and certificate import", PartlyDocs, fritzbox.EnvVars},
		build(fritzbox.ConfigFromEnv, fritzbox.New)},
	"kemp": {Info{"kemp", "upload", "Progress Kemp LoadMaster: replaces a named certificate (and its intermediates) through the RESTful API, so the virtual services that use it pick it up", PartlyDocs, kemp.EnvVars},
		build(kemp.ConfigFromEnv, kemp.New)},
	"pmg": {Info{"pmg", "upload", "Proxmox Mail Gateway custom certificate (web interface and, optionally, SMTP TLS) through its API", RealSoftware, pmg.EnvVars},
		build(pmg.ConfigFromEnv, pmg.New)},
	"dataplane": {Info{"dataplane", "upload", "HAProxy Data Plane API v3 (HTTPS): replaces a .pem in its certificate storage and reloads HAProxy; the frontend must already use that file", RealSoftware, dataplane.EnvVars},
		build(dataplane.ConfigFromEnv, dataplane.New)},
	"avi": {Info{"avi", "upload", "VMware Avi Load Balancer controller portal certificate through its REST API (one portal certificate; intermediates as pre-existing CA objects)", DocsChecked, avi.EnvVars},
		build(avi.ConfigFromEnv, avi.New)},
	"datapower": {Info{"datapower", "upload", "IBM DataPower Gateway web management certificate in a dedicated TLS server profile, through the REST management interface", DocsChecked, datapower.EnvVars},
		build(datapower.ConfigFromEnv, datapower.New)},
	"fortimanager": {Info{"fortimanager", "upload", "Fortinet FortiManager HTTPS and web service certificate through its JSON-RPC API", DocsChecked, fortimanager.EnvVars},
		build(fortimanager.ConfigFromEnv, fortimanager.New)},
	"imperva": {Info{"imperva", "upload", "Imperva Cloud WAF: one existing site's custom certificate through the API (API ID and key)", DocsChecked, imperva.EnvVars},
		build(imperva.ConfigFromEnv, imperva.New)},
	"omv": {Info{"omv", "upload", "openmediavault 7 and 8 web interface certificate through its JSON-RPC API (adds it, switches HTTPS to it, applies the changes, removes the old one)", RealSoftware, omv.EnvVars},
		build(omv.ConfigFromEnv, omv.New)},
	"apisix": {Info{"apisix", "upload", "Apache APISIX gateway TLS (data plane): puts the chain, key and SNIs on one SSL resource through the Admin API", RealSoftware, apisix.EnvVars},
		build(apisix.ConfigFromEnv, apisix.New)},
	"kong": {Info{"kong", "upload", "Kong Gateway TLS (data plane, DB-backed): one certpush-tagged certificate with its SNIs through the Admin API, never rebinding names another certificate owns", RealSoftware, kong.EnvVars},
		build(kong.ConfigFromEnv, kong.New)},
	"caddy": {Info{"caddy", "upload", "Caddy site TLS (data plane): loads the certificate and key through the admin API as one tagged load_pem entry, keeping the rest of the config", RealSoftware, caddy.EnvVars},
		build(caddy.ConfigFromEnv, caddy.New)},
	"traefik": {Info{"traefik", "upload", "Traefik's file provider (data plane): over SSH, writes the chain and key to a new folder and swaps in one managed dynamic YAML that Traefik already watches, with no restart", RealSoftware, traefik.EnvVars},
		build(traefik.ConfigFromEnv, traefik.New)},
	"portainer": {Info{"portainer", "upload", "Portainer Server's own web interface certificate through its API (PUT /api/ssl)", RealSoftware, portainer.EnvVars},
		build(portainer.ConfigFromEnv, portainer.New)},
	"onepanel": {Info{"onepanel", "upload", "A website hosted on 1Panel v2 (not the panel itself): pastes the certificate into the site's HTTPS settings through the API, keeping its other HTTPS settings", RealSoftware, onepanel.EnvVars},
		build(onepanel.ConfigFromEnv, onepanel.New)},
	"xcpng": {Info{"xcpng", "upload", "XCP-ng and Citrix Hypervisor 8.2+ host certificate through XAPI's JSON-RPC (host.install_server_certificate), one host of a pool by UUID; RSA keys only", RealSoftware, xcpng.EnvVars},
		build(xcpng.ConfigFromEnv, xcpng.New)},
	"shelly": {Info{"shelly", "upload", "Shelly Gen2+ devices (firmware 2.0+) web server certificate through the RPC API (Shelly.PutHTTPServerCert and PutHTTPServerKey), then a reboot", DocsChecked, shelly.EnvVars},
		build(shelly.ConfigFromEnv, shelly.New)},
	"jetkvm": {Info{"jetkvm", "upload", "JetKVM (Classic firmware 0.5.12+) web interface certificate through its Admin-token API, without a restart", DocsChecked, jetkvm.EnvVars},
		build(jetkvm.ConfigFromEnv, jetkvm.New)},
	"raritan": {Info{"raritan", "upload", "Raritan / Legrand PDUs and other Xerus devices: stages the certificate and key, then installs the pending pair through the JSON-RPC API", DocsChecked, raritan.EnvVars},
		build(raritan.ConfigFromEnv, raritan.New)},
}

// presetLevel is the test level of each SSH preset.
var presetLevel = map[string]string{
	"gitea":   RealSoftware,
	"forgejo": RealSoftware,
	"cockpit": RealSoftware,
	"pihole":  RealSoftware,
	"haproxy": RealSoftware,
	"webmin":  RealSoftware,
	"openwrt": RealSoftware,
	"unifi":   DocsChecked,
	"esxi":    PartlyDocs,
	"qnap":    DocsChecked,
	"unraid":  DocsChecked,
	"gitlab":  RealSoftware,
	"mailcow": RealSoftware,
	"vyos":    RealSoftware,

	"grafana": RealSoftware,

	"mosquitto": RealSoftware,

	"keycloak":      RealSoftware,
	"homeassistant": RealSoftware,
	"rabbitmq":      RealSoftware,
}

func init() {
	for _, name := range sshdev.PresetNames() {
		p := sshdev.Presets[name]
		name := name
		registry[name] = entry{
			Info{name, "upload", p.Summary + " (" + p.Describe() + ")", presetLevel[name],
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

// InsecureManagementTLSSettings returns the enabled management TLS
// opt-outs declared by the selected provider. It deliberately does not
// report SSH host-key settings or variables belonging to other providers.
// Call it after NewFromEnv has validated the settings.
func InsecureManagementTLSSettings(name string) []string {
	entry, ok := registry[name]
	if !ok {
		return nil
	}
	var out []string
	for _, description := range entry.info.EnvVars {
		setting, _, _ := strings.Cut(description, " ")
		if !strings.HasSuffix(setting, "_INSECURE") {
			continue
		}
		if enabled, err := strconv.ParseBool(os.Getenv(setting)); err == nil && enabled {
			out = append(out, setting)
		}
	}
	return out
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
