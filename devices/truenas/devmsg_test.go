package truenas

import (
	"encoding/json"
	"strings"
	"testing"
)

// An RPC error that echoes key material gets none of it into the error.
func TestRPCErrorShortensDeviceText(t *testing.T) {
	for _, raw := range []string{
		`{"code":22,"message":"bad","data":{"reason":"rejected -----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----"}}`,
		`{"code":22,"message":"rejected -----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----"}`,
	} {
		var e rpcError
		if err := json.Unmarshal([]byte(raw), &e); err != nil {
			t.Fatal(err)
		}
		got := e.Error()
		if strings.Contains(got, "MIIE") || strings.Contains(got, "\n") || !strings.Contains(got, "rejected [PEM removed]") {
			t.Errorf("got %q", got)
		}
	}
}
