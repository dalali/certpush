package fakedev

import (
	"encoding/base64"
	"testing"

	"github.com/dalali/certpush/internal/testcert"
)

func TestOMEAnswers(t *testing.T) {
	c := newRestClient(t, "ome", Options{})
	const csr, up = omeActions + "GenerateCSR", omeActions + "UploadCertificate"
	c.want("no login", 401, "login refused")(c.call("POST", csr, nil))
	c.header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(omeUser+":"+omePassword)))
	c.want("key size", 400, "2048 or 4096")(c.call("POST", csr, map[string]string{"DistinguishedName": "a", "KeySize": "1024"}))
	c.want("five names", 400, "four")(c.call("POST", csr, map[string]string{"DistinguishedName": "a", "KeySize": "2048", "San": "a,b,c,d,e"}))
	leaf, ica, _ := testcert.Issued(true, "www.example.com")
	octets := []string{"Content-Type", "application/octet-stream"}
	c.want("no request yet", 400, "last signing request")(c.call("POST", up, string(leaf), octets...))
	in := map[string]string{"DistinguishedName": "www.example.com", "KeySize": "2048", "San": "www.example.com,192.0.2.1", "BusinessName": "Example"}
	_, req := c.call("POST", csr, in)
	c.want("another key", 400, "last signing request")(c.call("POST", up, string(leaf), octets...))
	signed, err := testcert.SignCSR([]byte(req))
	if err != nil {
		t.Fatal(err)
	}
	c.want("a bundle", 400, "one certificate")(c.call("POST", up, string(signed)+string(ica), octets...))
	c.want("as JSON", 400, "octet stream")(c.call("POST", up, string(signed), "Content-Type", "application/json"))
	c.want("GET", 404, "unknown path")(c.call("GET", csr, nil))
	c.want("upload", 200, "")(c.call("POST", up, string(signed), octets...))
}
