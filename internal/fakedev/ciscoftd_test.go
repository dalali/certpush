package fakedev

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/dalali/certpush/internal/testcert"
)

func TestFTDAnswers(t *testing.T) {
	c := newRestClient(t, "ciscoftd", Options{})
	const api = "/api/fdm/latest"
	leaf, ica, key := testcert.Issued(true, "www.example.com")
	_, _, other := testcert.Issued(true, "www.example.com")
	login := map[string]string{"grant_type": "password", "username": ftdUser, "password": ftdPassword}
	c.want("no token", 401, "no valid token")(c.call("GET", api+"/object/internalcertificates", nil))
	c.want("wrong grant", 400, "login refused")(c.call("POST", api+"/fdm/token", map[string]string{"grant_type": "x"}))
	_, body := c.call("POST", api+"/fdm/token", login)
	var tok struct {
		T string `json:"access_token"`
	}
	if json.Unmarshal([]byte(body), &tok) != nil || tok.T == "" {
		t.Fatalf("no token: %s", body)
	}
	c.header.Set("Authorization", "Bearer "+tok.T)
	c.want("other version", 404, "unknown path")(c.call("GET", "/api/fdm/v1/object/internalcertificates", nil))
	c.want("unknown path", 404, "unknown path")(c.call("GET", api+"/x/y/z", nil))

	cert := map[string]string{"name": "a", "type": "internalcertificate", "certType": "UPLOAD", "cert": string(leaf), "privateKey": string(other)}
	c.want("wrong key", 422, "its own unencrypted key")(c.call("POST", api+"/object/internalcertificates", cert))
	cert["privateKey"] = string(key)
	c.want("wrong type", 422, "are needed")(c.call("POST", api+"/object/externalcacertificates", cert))
	c.want("upload", 200, `"id":"o2"`)(c.call("POST", api+"/object/internalcertificates", cert))
	c.want("same name", 422, "name in use")(c.call("POST", api+"/object/internalcertificates", cert))
	c.want("CA", 200, `"id":"o3"`)(c.call("POST", api+"/object/externalcacertificates",
		map[string]string{"name": "ca", "type": "externalcacertificate", "cert": string(ica)}))
	c.want("staged", 200, `"count":2`)(c.call("GET", api+"/operational/pendingchanges", nil))
	c.want("second page", 200, `"items":[{"entityId":"o3"`)(c.call("GET", api+"/operational/pendingchanges?offset=1", nil))

	set := map[string]any{"version": "0", "type": "webuicertificate", "certificate": map[string]string{"id": "o2"}}
	web := api + "/devicesettings/default/webuicertificates/web"
	c.want("old version", 422, "latest version")(c.call("PUT", web, set))
	set["version"] = "1"
	set["trustChain"] = []any{map[string]string{"id": "o2"}}
	c.want("leaf as CA", 422, "no such CA")(c.call("PUT", web, set))
	set["trustChain"] = []any{map[string]string{"id": "o3"}}
	c.want("choose", 200, `"version":"2"`)(c.call("PUT", web, set))
	c.want("delete in use", 422, "in use")(c.call("DELETE", api+"/object/internalcertificates/o2", nil))
	c.want("delete the built-in one", 422, "built in")(c.call("DELETE", api+"/object/internalcertificates/builtin", nil))
	c.want("delete a missing one", 404, "no such object")(c.call("DELETE", api+"/object/internalcertificates/o9", nil))
	c.want("unknown job", 404, "no such job")(c.call("GET", api+"/operational/deploy/job9", nil))
	c.want("log out", 200, "")(c.call("POST", api+"/fdm/token", map[string]string{"grant_type": "revoke_token", "token_to_revoke": tok.T}))
	c.want("after logging out", 401, "no valid token")(c.call("GET", web, nil))
}

// With one deployment at a time, the next one has to wait for the real end of
// the one before it, however long that takes.
func TestFTDOneDeploymentAtATime(t *testing.T) {
	const api, job = "/api/fdm/latest", 10 * time.Millisecond
	for _, fault := range []string{"commit-hangs", "commit-held", "commit", ""} {
		faults := []string{"one-at-a-time"}
		if fault != "" {
			faults = append(faults, fault)
		}
		c := newRestClient(t, "ciscoftd", Options{JobTime: job, Faults: faults})
		_, body := c.call("POST", api+"/fdm/token", map[string]string{"grant_type": "password", "username": ftdUser, "password": ftdPassword})
		var tok struct {
			T string `json:"access_token"`
		}
		if json.Unmarshal([]byte(body), &tok) != nil {
			t.Fatalf("no token: %s", body)
		}
		c.header.Set("Authorization", "Bearer "+tok.T)
		deploy := func(status int) {
			t.Helper()
			c.want(fault+": deploy", status, "")(c.call("POST", api+"/operational/deploy", nil))
		}
		deploy(200)
		time.Sleep(5 * job)
		switch fault {
		case "commit-hangs":
			c.want("still running", 200, "DEPLOYING")(c.call("GET", api+"/operational/deploy/job1", nil))
			deploy(400)
		case "commit-held":
			deploy(400)
			if err := c.e.SetFaults("one-at-a-time"); err != nil {
				t.Fatal(err)
			}
			c.e.Settle()
			deploy(200)
		default:
			c.e.Settle()
			deploy(200)
		}
	}
}
