package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/dalali/certpush/devices"
)

func warnInsecureManagementTLS(w io.Writer, name string) {
	if settings := devices.InsecureManagementTLSSettings(name); len(settings) != 0 {
		fmt.Fprintf(w, "Warning: %s configures management TLS to skip identity checks. Use a certificate or CA the client trusts, then remove the setting from scheduled jobs and verify the management connection.\n", strings.Join(settings, ", "))
	}
}
