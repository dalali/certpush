package fakedev

import (
	"encoding/base64"
	"testing"

	"github.com/dalali/certpush/internal/testcert"
)

func TestDataPowerAnswers(t *testing.T) {
	c := newRestClient(t, "datapower", Options{})
	const config, files = "/mgmt/config/default/", "/mgmt/filestore/default/cert"
	c.want("no login", 401, "login refused")(c.call("GET", config+"WebGUI/WebGUI-Settings", nil))
	c.header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(dpUser+":"+dpPassword)))
	leaf, ica, key := testcert.Issued(true, "www.example.com")
	_, _, other := testcert.Issued(true, "www.example.com")
	type m = map[string]any
	for name, b := range map[string][]byte{"leaf": leaf, "ica": ica, "key": key, "other": other} {
		c.want("file", 201, `"`+name+`":"fake: made"`)(c.call("POST", files, m{"file": m{"name": name, "content": b}}))
	}
	c.want("file again", 409, "file exists")(c.call("POST", files, m{"file": m{"name": "leaf", "content": leaf}}))
	c.want("empty file", 400, "needs a name")(c.call("POST", files, m{"file": m{"name": "x"}}))
	c.want("not JSON", 400, "JSON")(c.call("POST", files, "x"))
	obj := func(kind, name, file string) (int, string) {
		return c.call("POST", config+kind, m{kind: m{"name": name, "Filename": "cert:///" + file}})
	}
	c.want("key as certificate", 400, "not one readable")(obj("CryptoCertificate", "l", "key"))
	c.want("missing file", 400, "not one readable")(obj("CryptoKey", "k", "missing"))
	c.want("certificate", 201, `"l":"fake: made"`)(obj("CryptoCertificate", "l", "leaf"))
	c.want("certificate again", 400, "object exists")(obj("CryptoCertificate", "l", "leaf"))
	c.want("intermediate", 201, "")(obj("CryptoCertificate", "i", "ica"))
	c.want("key", 201, "")(obj("CryptoKey", "k", "key"))
	c.want("other key", 201, "")(obj("CryptoKey", "o", "other"))
	c.want("unknown kind", 400, "unknown kind")(obj("CryptoNone", "o", "other"))
	cred := func(name, key, ca string) (int, string) {
		return c.call("POST", config+"CryptoIdentCred", m{"CryptoIdentCred": m{"name": name, "Key": key, "Certificate": "l", "CA": []m{{"value": ca}}}})
	}
	c.want("wrong key", 400, "another certificate")(cred("c", "o", "i"))
	c.want("missing CA", 400, "no such CA")(cred("c", "k", "x"))
	c.want("credentials", 201, "")(cred("c", "k", "i"))
	const prop = config + "SSLServerProfile/" + dpProfile + "/Idcred"
	c.want("unknown credentials", 400, "can't use")(c.call("PUT", prop, m{"Idcred": "x"}))
	c.want("choose", 200, "changed")(c.call("PUT", prop, m{"Idcred": "c"}))
	c.want("read", 200, `"value":"c"`)(c.call("GET", prop, nil))
	c.want("list", 200, `"file":[{`)(c.call("GET", files, nil))
	c.want("read object", 200, `"Filename":"cert:///leaf"`)(c.call("GET", config+"CryptoCertificate/l", nil))
	c.want("no such object", 404, "no such object")(c.call("GET", config+"CryptoCertificate/x", nil))
	c.want("change an object", 404, "unknown request")(c.call("PUT", config+"CryptoCertificate/l", m{}))
	c.want("object in use", 409, "in use")(c.call("DELETE", config+"CryptoIdentCred/c", nil))
	c.want("certificate in use", 409, "in use")(c.call("DELETE", config+"CryptoCertificate/i", nil))
	c.want("file in use", 409, "in use")(c.call("DELETE", files+"/leaf", nil))
	c.want("choose the first again", 200, "changed")(c.call("PUT", prop, m{"Idcred": "theirs"}))
	for _, gone := range []string{config + "CryptoIdentCred/c", config + "CryptoCertificate/i", files + "/ica"} {
		c.want("delete", 200, "gone")(c.call("DELETE", gone, nil))
		c.want("deleted", 404, "")(c.call("DELETE", gone, nil))
	}
	c.want("unknown action", 400, "unknown action")(c.call("POST", "/mgmt/actionqueue/default", m{"Reboot": 1}))
	c.want("unknown path", 404, "unknown path")(c.call("GET", config+"CryptoKey", nil))
}
