package fakedev

import (
	"encoding/base64"
	"slices"
	"testing"

	"github.com/dalali/certpush/internal/testcert"
)

func TestNetScalerAnswers(t *testing.T) {
	c := newRestClient(t, "netscaler", Options{})
	const api = "/nitro/v1/config/"
	type m = map[string]any
	pair := func(kv ...string) m {
		in := m{}
		for i := 0; i < len(kv); i += 2 {
			in[kv[i]] = kv[i+1]
		}
		return m{"sslcertkey": in}
	}
	file := func(name string, data []byte) m {
		return m{"systemfile": m{"filename": name, "filelocation": nsDir, "fileencoding": "BASE64",
			"filecontent": base64.StdEncoding.EncodeToString(data)}}
	}
	leaf, ica, key := testcert.Issued(true, "www.example.com")
	_, _, other := testcert.Issued(true, "www.example.com")

	c.want("no login", 401, `"errorcode":354`)(c.call("GET", api+"sslcertkey", nil))
	c.header.Set("X-NITRO-USER", nsUser)
	c.header.Set("X-NITRO-PASS", nsPassword)
	for name, data := range map[string][]byte{"a.crt": leaf, "a.key": key, "other.key": other, "ca.crt": ica, "text": []byte("x")} {
		c.want("upload", 201, `"errorcode":0`)(c.call("POST", api+"systemfile", file(name, data)))
	}
	c.want("upload again", 599, `"errorcode":273`)(c.call("POST", api+"systemfile", file("a.crt", leaf)))
	c.want("upload elsewhere", 599, `"errorcode":278`)(c.call("POST", api+"systemfile", file("../a.crt", leaf)))
	c.want("files", 200, `"filename":"other.key"`)(c.call("GET", api+"systemfile?args=filelocation:"+nsDir, nil))
	c.want("files of no directory", 400, "nothing to read")(c.call("GET", api+"systemfile", nil))

	add := api + "sslcertkey"
	c.want("no name", 599, `"errorcode":278`)(c.call("POST", add, pair("cert", "a.crt")))
	c.want("no file", 599, `"errorcode":258`)(c.call("POST", add, pair("certkey", "a", "cert", "b.crt")))
	c.want("no key file", 599, `"errorcode":258`)(c.call("POST", add, pair("certkey", "a", "cert", "a.crt", "key", "b.key")))
	c.want("not a certificate", 599, `"errorcode":1536`)(c.call("POST", add, pair("certkey", "a", "cert", "text")))
	c.want("not a key", 599, `"errorcode":1537`)(c.call("POST", add, pair("certkey", "a", "cert", "a.crt", "key", "text")))
	c.want("another key", 599, `"errorcode":1538`)(c.call("POST", add, pair("certkey", "a", "cert", "a.crt", "key", "other.key")))
	c.want("add", 201, `"errorcode":0`)(c.call("POST", add, pair("certkey", "a", "cert", nsDir+"/a.crt", "key", "a.key")))
	c.want("add again", 599, `"errorcode":273`)(c.call("POST", add, pair("certkey", "a", "cert", "a.crt", "key", "a.key")))
	c.want("the same under another name", 599, "another pair")(c.call("POST", add, pair("certkey", "b", "cert", "a.crt", "key", "a.key")))
	c.want("add the issuer", 201, `"errorcode":0`)(c.call("POST", add, pair("certkey", "ca", "cert", "ca.crt")))

	c.want("link nothing", 599, `"errorcode":1540`)(c.call("POST", add+"?action=link", pair("certkey", "b", "linkcertkeyname", "ca")))
	c.want("link to nothing", 599, `"errorcode":1540`)(c.call("POST", add+"?action=link", pair("certkey", "a", "linkcertkeyname", "b")))
	c.want("link to itself", 599, `"errorcode":1543`)(c.call("POST", add+"?action=link", pair("certkey", "a", "linkcertkeyname", "a")))
	c.want("link to another issuer", 599, `"errorcode":1548`)(c.call("POST", add+"?action=link", pair("certkey", nsPair, "linkcertkeyname", "ca")))
	c.want("unlink what isn't linked", 599, `"errorcode":1545`)(c.call("POST", add+"?action=unlink", pair("certkey", "a")))
	c.want("link", 200, `"errorcode":0`)(c.call("POST", add+"?action=link", pair("certkey", "a", "linkcertkeyname", "ca")))
	c.want("link again", 599, `"errorcode":1597`)(c.call("POST", add+"?action=link", pair("certkey", "a", "linkcertkeyname", "ca")))
	c.want("read", 200, `"linkcertkeyname":"ca"`)(c.call("GET", add+"/a", nil))
	c.want("read nothing", 599, `"errorcode":1540`)(c.call("GET", add+"/b", nil))

	c.want("another name", 599, "another name")(c.call("POST", add+"?action=update", pair("certkey", nsPair, "cert", "a.crt", "key", "a.key")))
	any := pair("certkey", nsPair, "cert", "a.crt", "key", "a.key")
	any["sslcertkey"].(m)["nodomaincheck"] = true
	c.want("update", 200, `"errorcode":0`)(c.call("POST", add+"?action=update", any))
	c.want("unknown command", 400, "not a command")(c.call("POST", add+"?action=clear", pair("certkey", "a")))
	c.want("PUT", 400, "not a request")(c.call("PUT", add, pair("certkey", "a")))
	c.want("delete nothing", 599, `"errorcode":258`)(c.call("DELETE", api+"systemfile/b?args=filelocation:"+nsDir, nil))
	c.want("delete", 200, `"errorcode":0`)(c.call("DELETE", api+"systemfile/other.key?args=filelocation:"+nsDir, nil))

	// Nothing was saved, so a restart takes all pairs back, but not the files.
	c.e.Restart()
	c.want("gone after the restart", 599, `"errorcode":1540`)(c.call("GET", add+"/a", nil))
	c.want("as it was", 200, `"cert":"www.crt"`)(c.call("GET", add+"/"+nsPair, nil))
	if _, others, ok := c.e.Inventory(); !ok || !slices.Contains(others, "file a.crt") || !slices.Contains(others, "pair intranet") {
		t.Errorf("inventory: %v", others)
	}
	// A saved pair needs its files.
	c.want("delete a file in use", 200, `"errorcode":0`)(c.call("DELETE", api+"systemfile/www.key?args=filelocation:"+nsDir, nil))
	c.e.Restart()
	c.want("the pair without its key", 599, `"errorcode":1540`)(c.call("GET", add+"/"+nsPair, nil))
}
