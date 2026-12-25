package devices

import (
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/devices/adguardhome"
	"github.com/dalali/certpush/devices/eaton"
	"github.com/dalali/certpush/devices/fritzbox"
	"github.com/dalali/certpush/devices/netscaler"
	"github.com/dalali/certpush/devices/npm"
	"github.com/dalali/certpush/devices/omv"
	"github.com/dalali/certpush/devices/opnsense"
	"github.com/dalali/certpush/devices/pmg"
	"github.com/dalali/certpush/devices/proxmox"
	"github.com/dalali/certpush/devices/redfish"
	"github.com/dalali/certpush/devices/synology"
)

// Devices that always serve their API over HTTPS refuse an http:// URL,
// since the login and the key would cross the network unencrypted.
func TestPlainHTTPRefusedWhereDevicesHaveHTTPS(t *testing.T) {
	const plain = "http://device.example.test"
	cases := map[string]func() (certpush.Device, error){
		"redfish": func() (certpush.Device, error) { return redfish.New(redfish.Config{BaseURL: plain}) },
		"idrac":   func() (certpush.Device, error) { return redfish.New(redfish.Config{BaseURL: plain, Vendor: "idrac"}) },
		"ilo":     func() (certpush.Device, error) { return redfish.New(redfish.Config{BaseURL: plain, Vendor: "ilo"}) },
		"xcc":     func() (certpush.Device, error) { return redfish.New(redfish.Config{BaseURL: plain, Vendor: "xcc"}) },
		"supermicro": func() (certpush.Device, error) {
			return redfish.New(redfish.Config{BaseURL: plain, Vendor: "supermicro"})
		},
		"proxmox": func() (certpush.Device, error) { return proxmox.New(proxmox.Config{BaseURL: plain, Node: "pve"}) },
		"proxmoxbackup": func() (certpush.Device, error) {
			return proxmox.New(proxmox.Config{BaseURL: plain, Node: "pbs", Product: "pbs"})
		},
		"pmg":       func() (certpush.Device, error) { return pmg.New(pmg.Config{BaseURL: plain}) },
		"opnsense":  func() (certpush.Device, error) { return opnsense.New(opnsense.Config{BaseURL: plain}) },
		"synology":  func() (certpush.Device, error) { return synology.New(synology.Config{BaseURL: plain}) },
		"netscaler": func() (certpush.Device, error) { return netscaler.New(netscaler.Config{BaseURL: plain}) },
		"fritzbox":  func() (certpush.Device, error) { return fritzbox.New(fritzbox.Config{BaseURL: plain}) },
		"eaton":     func() (certpush.Device, error) { return eaton.New(eaton.Config{BaseURL: plain}) },
	}
	for name, mk := range cases {
		if _, err := mk(); err == nil || !strings.Contains(err.Error(), "use an https:// URL") {
			t.Errorf("%s: got %v", name, err)
		}
	}
	// These often start without HTTPS, so http:// stays allowed.
	allowed := map[string]func() (certpush.Device, error){
		"adguardhome": func() (certpush.Device, error) {
			return adguardhome.New(adguardhome.Config{BaseURL: plain, Username: "u", Password: "p"})
		},
		"npm": func() (certpush.Device, error) {
			return npm.New(npm.Config{BaseURL: plain, Email: "u@example.test", Password: "p"})
		},
		"omv": func() (certpush.Device, error) {
			return omv.New(omv.Config{BaseURL: plain, Username: "u", Password: "p"})
		},
	}
	for name, mk := range allowed {
		if _, err := mk(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
