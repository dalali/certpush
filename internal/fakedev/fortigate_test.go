package fakedev

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/dalali/certpush/internal/testcert"
)

func TestFortiGateAnswers(t *testing.T) {
	c := newRestClient(t, "fortigate", Options{})
	leaf, ica, key := testcert.Issued(true, "fw.example.com")
	_, _, other := testcert.Issued(true, "fw.example.com")
	b64 := base64.StdEncoding.EncodeToString
	add := func(name string, key []byte) (int, string) {
		return c.call("POST", fgtImport, map[string]string{"type": "regular", "scope": "global", "certname": name, "file_content": b64(leaf), "key_file_content": b64(key)})
	}
	ca := func(p []byte) (int, string) {
		return c.call("POST", fgtCA, map[string]string{"import_method": "file", "scope": "global", "file_content": b64(p)})
	}
	use := func(name string) (int, string) {
		return c.call("PUT", "/api/v2/cmdb/system/global", map[string]string{"admin-server-cert": name})
	}
	c.want("no token", 401, "")(add("a", key))
	c.header.Set("Authorization", "Bearer "+fgtToken)
	c.want("not JSON", 500, `"error":-1`)(c.call("POST", fgtImport, "{"))
	c.want("wrong key", 500, `"error":-1`)(add("a", other))
	c.want("long name", 500, `"error":-1`)(add(strings.Repeat("a", 36), key))
	c.want("import", 200, "success")(add("a", key))
	c.want("same name", 500, `"error":-1`)(add("a", key))
	c.want("broken CA", 500, `"error":-1`)(ca([]byte("x")))
	c.want("CA", 200, "success")(ca(ica))
	c.want("CA again", 500, `"error":-328`)(ca(ica))
	c.want("use a missing one", 500, `"error":-1`)(use("x"))
	c.want("list", 200, `[{"name":"a"},{"name":"factory"}]`)(c.call("GET", fgtLocal, nil))
	c.want("delete one in use", 500, `"error":-1`)(c.call("DELETE", fgtLocal+"/factory", nil))
	c.want("delete", 200, "success")(c.call("DELETE", fgtLocal+"/a", nil))
	c.want("unknown path", 404, "")(c.call("GET", "/api/v2/monitor/system/status", nil))
	c.want("import again", 200, "success")(add("a", key))
	c.want("use it", 200, "success")(use("a"))
}
