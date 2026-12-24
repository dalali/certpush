package fakedev

import (
	"testing"

	"github.com/dalali/certpush/internal/testcert"
)

func TestFortiManagerAnswers(t *testing.T) {
	c := newRestClient(t, "fortimanager", Options{})
	leaf, ica, key := testcert.Issued(false, "fmg.example.com")
	_, _, other := testcert.Issued(false, "fmg.example.com")
	rpc := func(method, path string, data map[string]string) (int, string) {
		return c.call("POST", "/jsonrpc", map[string]any{"id": 7, "method": method, "params": []any{map[string]any{"url": path, "data": data}}})
	}
	add := func(name string, cert, key []byte) (int, string) {
		return rpc("add", fmgCerts, map[string]string{"name": name, "certificate": string(cert), "private-key": string(key)})
	}
	c.want("no token", 200, "token refused")(add("a", leaf, key))
	c.header.Set("Authorization", "Bearer "+fmgToken)
	c.want("not JSON", 400, "")(c.call("POST", "/jsonrpc", "{"))
	c.want("another path", 404, "")(c.call("POST", "/api", "{}"))
	c.want("no name", 200, "name is missing")(add("", leaf, key))
	c.want("wrong key", 200, "not one certificate")(add("a", leaf, other))
	c.want("a chain", 200, "not one certificate")(add("a", append(leaf, ica...), key))
	c.want("add", 200, `"code":0`)(add("a", leaf, key))
	c.want("the id comes back", 200, `"id":7`)(add("b", leaf, key))
	c.want("same name", 200, "in use")(add("a", leaf, key))
	c.want("use a missing one", 200, "no such certificate")(rpc("set", fmgAdmin, map[string]string{"admin_server_cert": "x"}))
	c.want("unknown method", 200, "unknown method")(rpc("get", fmgAdmin, nil))
	c.want("use it", 200, `"code":0`)(rpc("set", fmgAdmin, map[string]string{"admin_server_cert": "a"}))
}
