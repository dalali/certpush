package fakedev

import (
	"encoding/json"
	"testing"

	"github.com/dalali/certpush/internal/testcert"
)

func TestOneViewAnswers(t *testing.T) {
	c := newRestClient(t, "oneview", Options{})
	c.want("no API version", 400, "8200")(c.call("POST", ovLogin, nil))
	c.header.Set("X-API-Version", "8200")
	c.want("wrong login", 401, "login refused")(c.call("POST", ovLogin, map[string]string{"userName": ovUser, "password": "x"}))
	c.want("no session", 401, "no such session")(c.call("PUT", ovCert, "{}"))
	c.want("not JSON", 400, "not readable JSON")(c.call("POST", ovLogin, "{"))
	field := func(body, name string) string {
		t.Helper()
		var m map[string]string
		if json.Unmarshal([]byte(body), &m) != nil || m[name] == "" {
			t.Fatalf("no %s in %s", name, body)
		}
		return m[name]
	}
	_, body := c.call("POST", ovLogin, map[string]string{"userName": ovUser, "password": ovPassword})
	c.header.Set("Auth", field(body, "sessionID"))

	csr := ovCert + "/certificaterequest"
	c.want("no name", 400, "commonName")(c.call("POST", csr, map[string]string{}))
	_, body = c.call("POST", csr, map[string]string{"commonName": "ov.example.com", "alternativeName": "ov.example.com,192.0.2.7"})
	leaf, err := testcert.SignCSR([]byte(field(body, "base64Data")))
	if err != nil {
		t.Fatal(err)
	}
	c.want("no certificate", 400, "not a readable certificate")(c.call("PUT", ovCert, map[string]string{"base64Data": "x"}))
	task := func(cert []byte) string {
		t.Helper()
		code, body := c.call("PUT", ovCert, map[string]string{"base64Data": string(cert)})
		if code != 202 {
			t.Fatal(code, body)
		}
		return field(body, "uri")
	}
	other, _, _ := testcert.Issued(true, "ov.example.com")
	c.want("another key", 200, `"taskState":"Error"`)(c.call("GET", task(other), nil))
	c.want("no such task", 404, "no such task")(c.call("GET", "/rest/tasks/x", nil))
	c.want("unknown path", 404, "unknown path")(c.call("GET", "/rest/version", nil))
	c.want("import", 200, `"taskState":"Completed"`)(c.call("GET", task(append(leaf, testcert.CSRCA()...)), nil))
}
