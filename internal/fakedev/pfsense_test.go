package fakedev

import (
	"testing"

	"github.com/dalali/certpush/internal/testcert"
)

func TestPfSenseAnswers(t *testing.T) {
	c := newRestClient(t, "pfsense", Options{})
	const api = "/api/v2/system/"
	c.want("no key", 401, "key refused")(c.call("GET", api+"certificates", nil))
	c.header.Set("X-API-Key", pfKey)
	leaf, _, key := testcert.Issued(true, "www.example.com")
	_, _, other := testcert.Issued(true, "www.example.com")
	type m = map[string]any
	c.want("list", 200, `"refid":"fake0"`)(c.call("GET", api+"certificates", nil))
	c.want("not JSON", 400, "JSON")(c.call("POST", api+"certificate", "x"))
	c.want("no description", 400, "description")(c.call("POST", api+"certificate", m{"crt": string(leaf), "prv": string(key)}))
	c.want("wrong key", 400, "with its key")(c.call("POST", api+"certificate", m{"descr": "a", "crt": string(leaf), "prv": string(other)}))
	c.want("create", 200, `"id":1,"refid":"fake1"`)(c.call("POST", api+"certificate", m{"descr": "a", "crt": string(leaf), "prv": string(key)}))
	c.want("change", 200, `"descr":"b"`)(c.call("PATCH", api+"certificate", m{"id": 1, "descr": "b", "crt": string(leaf), "prv": string(key)}))
	c.want("change a missing one", 404, "no such")(c.call("PATCH", api+"certificate", m{"id": 7, "descr": "b"}))
	c.want("unknown reference", 500, "can't use")(c.call("PATCH", api+"webgui/settings", m{"sslcertref": "x"}))
	c.want("unknown path", 404, "unknown path")(c.call("GET", api+"x", nil))
	c.want("select", 200, `"sslcertref":"fake1"`)(c.call("PATCH", api+"webgui/settings", m{"sslcertref": "fake1"}))
}
