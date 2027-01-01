package fakedev

import (
	"strings"
	"testing"

	"github.com/dalali/certpush/internal/testcert"
)

func TestJetKVMAnswers(t *testing.T) {
	c := newRestClient(t, "jetkvm", Options{})
	leaf, ica, key := testcert.Issued(true, "localhost")
	type m = map[string]any
	call := func(method string, state m) m {
		return m{"jsonrpc": "2.0", "id": 7, "method": method, "params": m{"state": state}}
	}
	set := call("setTLSState", m{"mode": "custom", "certificate": string(leaf) + string(ica), "privateKey": string(key)})
	c.want("another path", 404, "")(c.call("GET", "/", nil))
	c.want("no token", 401, `"code":-32001`)(c.call("POST", "/api/rpc", set))
	c.header.Set("Authorization", "Bearer "+kvmView)
	c.want("a token that may look", 403, `"code":-32002`)(c.call("POST", "/api/rpc", set))
	c.header.Set("Authorization", "Bearer "+kvmAdmin)
	c.want("no request", 400, `"code":-32700`)(c.call("POST", "/api/rpc", "x"))
	c.want("several requests", 400, `"code":-32700`)(c.call("POST", "/api/rpc", []m{set}))
	c.want("unknown method", 200, `"code":-32601`)(c.call("POST", "/api/rpc", call("setNothing", nil)))
	c.want("no certificate", 200, `"code":-32603`)(c.call("POST", "/api/rpc", call("setTLSState", m{"mode": "custom"})))
	c.want("mode before", 200, `"mode":"self-signed"`)(c.call("POST", "/api/rpc", call("getTLSState", nil)))
	code, body := c.call("POST", "/api/rpc", set)
	c.want("set", 200, `"result":null`)(code, body)
	if !strings.Contains(body, `"id":7`) {
		t.Errorf("the answer is for another request: %s", body)
	}
	c.want("mode after", 200, `"mode":"custom"`)(c.call("POST", "/api/rpc", call("getTLSState", nil)))
	if _, _, ok := c.e.Inventory(); ok {
		t.Error("it has one place for a certificate and nothing to count")
	}
}
