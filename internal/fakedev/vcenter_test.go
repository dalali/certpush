package fakedev

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/dalali/certpush/internal/testcert"
)

func TestVCenterAnswers(t *testing.T) {
	c := newRestClient(t, "vcenter", Options{})
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte(vcUser+":"+vcPassword))
	c.want("no login", 401, "login refused")(c.call("POST", "/api/session", nil))
	c.want("no session", 401, "no such session")(c.call("PUT", vcTLS, "{}"))
	_, id := c.call("POST", "/api/session", nil, "Authorization", basic)
	c.header.Set("vmware-api-session-id", strings.Trim(strings.TrimSpace(id), `"`))

	leaf, ica, key := testcert.Issued(true, "vc.example.com")
	ec, ecICA, ecKey := testcert.Issued(false, "vc.example.com")
	put := func(cert, key, root []byte) (int, string) {
		return c.call("PUT", vcTLS, map[string]string{"cert": string(cert), "key": string(key), "root_cert": string(root)})
	}
	c.want("not JSON", 400, "not readable JSON")(c.call("PUT", vcTLS, "{"))
	c.want("no certificate", 400, "one certificate")(put(nil, key, ica))
	c.want("chain in cert", 400, "one certificate")(put(append(leaf, ica...), key, nil))
	c.want("wrong key", 400, "another certificate")(put(leaf, ecKey, ica))
	c.want("ECDSA", 400, "only RSA")(put(ec, ecKey, ecICA))
	c.want("unknown issuer", 400, "isn't trusted")(put(leaf, key, nil))
	c.want("another issuer", 400, "isn't trusted")(put(leaf, key, ecICA))
	c.want("unknown path", 404, "unknown path")(c.call("GET", "/api/vcenter/vm", nil))
	c.want("replace", 204, "")(put(leaf, key, ica))
}
