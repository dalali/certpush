package vcenter

import "encoding/json"

func jsonString(data []byte, out *string) error { return json.Unmarshal(data, out) }
