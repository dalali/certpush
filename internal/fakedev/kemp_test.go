package fakedev

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/dalali/certpush/internal/testcert"
)

func TestKempAnswers(t *testing.T) {
	c := newRestClient(t, "kemp", Options{})
	leaf, ica, key := testcert.Issued(true, "www.example.com")
	_, _, other := testcert.Issued(true, "www.example.com")
	both := string(key) + string(leaf)
	c.want("no login", 401, "")(c.call("POST", "/access/addcert?cert=a", both))
	c.want("key in the query", 200, "ok")(c.call("POST", "/access/addcert?cert=a&apikey="+kempKey, both))
	c.header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(kempUser+":"+kempPassword)))
	c.want("same name", 422, "already exists")(c.call("POST", "/access/addcert?cert=a", both))
	c.want("replace", 200, "ok")(c.call("POST", "/access/addcert?cert=a&replace=1", both))
	c.want("no name", 422, "name is missing")(c.call("POST", "/access/addcert", both))
	c.want("no key", 422, "not a certificate with its key")(c.call("POST", "/access/addcert?cert=b", string(leaf)))
	c.want("wrong key", 422, "not a certificate with its key")(c.call("POST", "/access/addcert?cert=b", string(other)+string(leaf)))
	c.want("intermediate", 200, "ok")(c.call("POST", "/access/addintermediate?cert=ica", string(ica)))
	c.want("intermediate again", 422, "already exists")(c.call("POST", "/access/addintermediate?cert=ica&replace=1", string(ica)))
	c.want("intermediate's name", 422, "1 to 32 letters")(c.call("POST", "/access/addintermediate?cert=www-ca1", string(ica)))
	c.want("intermediate's long name", 422, "1 to 32 letters")(c.call("POST", "/access/addintermediate?cert="+strings.Repeat("a", 33), string(ica)))
	c.want("broken intermediate", 422, "not a readable")(c.call("POST", "/access/addintermediate?cert=b", "x"))
	c.want("reads it back", 200, strings.TrimSpace(string(ica)))(c.call("GET", "/access/readintermediate?cert=ica", nil))
	c.want("reads an unknown one", 422, "no such intermediate")(c.call("GET", "/access/readintermediate?cert=b", nil))
	c.want("list", 200, "<cert><name>a</name><type>fake</type></cert><cert><name>www</name>")(c.call("GET", "/access/listcert", nil))
	c.want("replace nothing", 422, "to replace")(c.call("POST", "/access/addcert?cert=b&replace=1", both))
	c.want("POST a list", 422, "the method is GET")(c.call("POST", "/access/listcert", nil))
	c.want("GET", 422, "the method is POST")(c.call("GET", "/access/addcert?cert=a", nil))
	c.want("POST", 422, "the method is GET")(c.call("POST", "/access/readintermediate?cert=ica", nil))
	c.want("unknown command", 422, "unknown command listvs")(c.call("POST", "/access/listvs", nil))
}
