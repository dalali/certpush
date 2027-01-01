package redfish

import (
	"encoding/json"
	"strings"
)

// A response that resembles a Certificate resource is not proof of a
// definite refusal. Preserve uncertainty on refusal status even if the
// receipt cannot be confirmed on a non-2xx response. This classifier
// cannot acknowledge a successful mutation.
func certificateResourceEvidence(raw []byte) bool {
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil || obj == nil {
		return false
	}
	for key, value := range obj {
		switch strings.ToLower(key) {
		case "certificatestring":
			return true
		case "@odata.type":
			var typ string
			if json.Unmarshal(value, &typ) == nil && strings.HasPrefix(strings.ToLower(strings.TrimSpace(typ)), "#certificate.") {
				return true
			}
		case "@odata.id":
			var uri string
			if json.Unmarshal(value, &uri) == nil && strings.Contains(uri, "/Certificates/") {
				return true
			}
		}
	}
	return false
}
