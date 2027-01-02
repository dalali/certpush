package redfish

import (
	"context"
	"strconv"
	"strings"
)

// idracQuirks says how an iDRAC needs to be driven, from the Model and
// FirmwareVersion of its manager resource, following Dell's
// iDRAC-Redfish-Scripting GenerateCsrREDFISH.py and ReplaceCertificateREDFISH.py:
//
//   - iDRAC8, and iDRAC9 up to 5.00.00, take CertificateCollection and
//     CertificateUri as plain strings instead of {"@odata.id": ...}.
//   - iDRAC9 from 5.10.10 serves a new certificate without a reset;
//     iDRAC8 and older iDRAC9 need one.
type idracQuirks struct {
	stringLinks bool
	needsReset  bool
}

// An error reading the manager is returned so that callers can decide what a
// failed read means for them. Model evidence suffices for iDRAC8 quirks;
// version-dependent iDRAC9 quirks cannot be inferred without firmware.
func (d *Device) idracQuirks(ctx context.Context) (idracQuirks, error) {
	mgr, err := d.manager(ctx)
	if err != nil {
		return idracQuirks{}, err
	}
	ver := parseVersion(mgr.FirmwareVersion)
	switch idracGeneration(mgr.Model, ver) {
	case 8:
		return idracQuirks{stringLinks: true, needsReset: true}, nil
	case 9:
		if ver == nil {
			// Preserve the existing defaults when the model alone does
			// not establish the required link or reset behavior.
			return idracQuirks{}, nil
		}
		return idracQuirks{
			stringLinks: compareVersion(ver, []int{5, 0, 0, 0}) <= 0,
			needsReset:  compareVersion(ver, []int{5, 10, 10, 0}) < 0,
		}, nil
	}
	return idracQuirks{}, nil
}

// idracGeneration reads the generation from the manager Model ("14G
// Monolithic" is iDRAC9), as Dell's scripts do, or from the firmware major
// version when the model doesn't say (iDRAC8 2.x, iDRAC9 3.x to 7.x,
// iDRAC10 1.x).
func idracGeneration(model string, ver []int) int {
	switch {
	case strings.Contains(model, "12G") || strings.Contains(model, "13G"):
		return 8
	case strings.Contains(model, "14G") || strings.Contains(model, "15G") || strings.Contains(model, "16G"):
		return 9
	case strings.Contains(model, "17G"):
		return 10
	}
	if len(ver) == 0 {
		return 0
	}
	switch {
	case ver[0] == 2:
		return 8
	case ver[0] >= 3 && ver[0] <= 7:
		return 9
	}
	return 10
}

func parseVersion(s string) []int {
	if s == "" {
		return nil
	}
	var out []int
	for _, p := range strings.Split(s, ".") {
		// A sign is accepted by Atoi but is not a version component.
		if p == "" || strings.ContainsAny(p, "+-") {
			return nil
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil
		}
		out = append(out, n)
	}
	return out
}

func compareVersion(a, b []int) int {
	for i := 0; i < len(a) || i < len(b); i++ {
		var x, y int
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}
