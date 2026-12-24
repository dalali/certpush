package fakedev

import (
	"bytes"
	"encoding/base64"
	"mime/multipart"
	"testing"

	"github.com/dalali/certpush/internal/testcert"
)

func TestSonicWallAnswers(t *testing.T) {
	c := newRestClient(t, "sonicwall", Options{})
	c.want("no login", 401, "E_UNAUTHORIZED")(c.call("GET", "/api/sonicos/config/pending", nil))
	c.header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(swUser+":"+swPassword)))
	c.want("no session", 401, "E_UNAUTHORIZED")(c.call("GET", "/api/sonicos/config/pending", nil))
	c.want("not JSON", 406, "not acceptable")(c.call("POST", "/api/sonicos/auth", nil, "Accept", "text/html"))
	c.want("log in", 200, `"success":true`)(c.call("POST", "/api/sonicos/auth", `{"override":false}`))
	c.want("nothing pending", 200, "{}")(c.call("GET", "/api/sonicos/config/pending", nil))
	c.want("factory certificate", 200, "use-self-signed")(c.call("GET", "/api/sonicos/administration/global", nil))

	form := func(parts ...string) (string, string) {
		var b bytes.Buffer
		mw := multipart.NewWriter(&b)
		for i := 0; i < len(parts); i += 2 {
			w, _ := mw.CreateFormField(parts[i])
			_, _ = w.Write([]byte(parts[i+1]))
		}
		mw.Close()
		return b.String(), mw.FormDataContentType()
	}
	leaf, _, _ := testcert.Issued(true, "fw01.example.com")
	body, ct := form("file", string(leaf))
	c.want("PEM instead of PKCS #12", 200, "not a PKCS #12 file")(c.call("PUT", swImport+"a/password/p", body, "Content-Type", ct))
	c.want("no password", 404, "E_NOT_FOUND")(c.call("PUT", swImport+"a", body, "Content-Type", ct))
	body, ct = form("other", "x")
	c.want("wrong form", 200, "not the form or file")(c.call("PUT", swImport+"a/password/p", body, "Content-Type", ct))
	c.want("no form", 406, "not acceptable")(c.call("PUT", swImport+"a/password/p", "x"))

	c.want("unknown certificate", 200, "E_NOT_FOUND")(c.call("PUT", "/api/sonicos/administration/global", swGlobal("nope")))
	c.want("another setting", 400, "E_SYNTAX")(c.call("PUT", "/api/sonicos/administration/global", map[string]any{"administration": map[string]any{}}))
	c.want("broken JSON", 400, "not readable JSON")(c.call("PUT", "/api/sonicos/administration/global", "{"))
	c.want("unknown path", 404, "E_NOT_FOUND")(c.call("GET", "/api/sonicos/version", nil))
	c.want("commit nothing", 200, `"restart_required":"NONE"`)(c.call("POST", "/api/sonicos/config/pending", nil))

	// Uncommitted changes go when the session ends.
	s := c.e.model.(*sonicWall)
	s.mu.Lock()
	s.certs["a"], _ = factoryCert("a")
	s.mu.Unlock()
	c.want("choose", 200, `"pending_config":true`)(c.call("PUT", "/api/sonicos/administration/global", swGlobal("a")))
	c.want("pending", 200, `"name":"a"`)(c.call("GET", "/api/sonicos/config/pending", nil))
	c.want("log out", 200, `"success":true`)(c.call("DELETE", "/api/sonicos/auth", nil))
	c.want("log in again", 200, `"success":true`)(c.call("POST", "/api/sonicos/auth", nil))
	c.want("nothing pending again", 200, "{}")(c.call("GET", "/api/sonicos/config/pending", nil))
}
