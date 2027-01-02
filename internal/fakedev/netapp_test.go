package fakedev

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush/internal/testcert"
)

func TestNetAppAnswers(t *testing.T) {
	const certs = "/api/security/certificates"
	c := newRestClient(t, "netapp", Options{})
	c.want("no login", 401, "6691623")(c.call("GET", "/api/cluster", nil))
	c.header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(ontapUser+":"+ontapPassword)))
	c.want("version", 200, `"major":18`)(c.call("GET", "/api/cluster?fields=version", nil))
	c.want("SVM", 200, `"num_records":1`)(c.call("GET", "/api/svm/svms?name=svm1", nil))
	c.want("no such SVM", 200, `"num_records":0`)(c.call("GET", "/api/svm/svms?name=x", nil))
	c.want("unknown path", 404, "unknown path")(c.call("GET", "/api/storage/volumes", nil))

	leaf, ica, key := testcert.Issued(true, "cl1.example.com")
	_, _, other := testcert.Issued(true, "cl1.example.com")
	body := func(change ...any) map[string]any {
		b := map[string]any{"type": "server", "name": "a", "public_certificate": string(leaf), "private_key": string(key), "intermediate_certificates": []string{string(ica)}}
		for i := 0; i < len(change); i += 2 {
			b[change[i].(string)] = change[i+1]
		}
		return b
	}
	c.want("another type", 400, "3735622")(c.call("POST", certs, body("type", "server_ca")))
	c.want("no key", 400, "3735693")(c.call("POST", certs, body("private_key", "")))
	c.want("broken certificate", 400, "52559975")(c.call("POST", certs, body("public_certificate", "x")))
	c.want("broken intermediate", 400, "52559975")(c.call("POST", certs, body("intermediate_certificates", []string{"x"})))
	c.want("broken key", 400, "52560123")(c.call("POST", certs, body("private_key", "x")))
	c.want("wrong key", 400, "52559976")(c.call("POST", certs, body("private_key", string(other))))
	c.want("no such SVM", 400, "svm.name")(c.call("POST", certs, body("svm", map[string]string{"name": "x"})))
	c.want("not JSON", 400, "262179")(c.call("POST", certs, "{"))
	c.want("install", 201, `"name":"a"`)(c.call("POST", certs+"?return_records=true", body()))
	c.want("same name", 409, "name in use")(c.call("POST", certs, body()))
	c.want("same name on the SVM", 201, `"num_records":1`)(c.call("POST", certs, body("svm", map[string]string{"name": "svm1"})))
	c.want("list by pattern and scope", 200, `"num_records":1`)(c.call("GET", certs+"?name=a*&scope=cluster&type=server", nil))
	c.want("list by SVM", 200, `"num_records":2`)(c.call("GET", certs+"?svm.name=svm1", nil))
	c.want("client certificates", 200, `"num_records":0`)(c.call("GET", certs+"?type=client", nil))

	c.want("unknown certificate", 400, "9830489")(c.call("PATCH", "/api/cluster/web", map[string]any{"certificate": map[string]string{"uuid": "x"}}))
	n := c.e.model.(*netApp)
	n.mu.Lock()
	used := n.inUse["cluster"]
	n.mu.Unlock()
	c.want("delete one in use", 409, "52560272")(c.call("DELETE", certs+"/"+used, nil))
	c.want("delete a missing one", 404, "not there")(c.call("DELETE", certs+"/x", nil))
	c.want("unknown job", 404, "not there")(c.call("GET", "/api/cluster/jobs/x", nil))
	c.want("switch", 202, "/api/cluster/jobs/")(c.call("PATCH", "/api/cluster/web", map[string]any{"certificate": map[string]string{"name": "a"}}))

	// 9.9 has no /cluster/web; the certificate is a field of the cluster.
	old := newRestClient(t, "netapp", Options{Variant: "9.9"})
	old.header = c.header
	old.want("9.9 web path", 404, "unknown path")(old.call("GET", "/api/cluster/web", nil))
	old.want("9.9 cluster field", 200, `"certificate":`)(old.call("GET", "/api/cluster", nil))
}

// The setting names the new certificate while the web server still has the old
// one, until its restart. Deleting the old one counts as deleting what is
// served then, and no longer after the restart.
func TestNetAppDeletesWhatIsServed(t *testing.T) {
	for _, soon := range []bool{true, false} {
		var log bytes.Buffer
		c := newRestClient(t, "netapp", Options{Log: &log, Faults: []string{"deletes-any"}, RestartTime: 300 * time.Millisecond})
		c.header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(ontapUser+":"+ontapPassword)))
		ids := map[string]string{}
		for _, name := range []string{"old", "new"} {
			leaf, ica, key := testcert.Issued(true, "cl1.example.com")
			_, body := c.call("POST", "/api/security/certificates?return_records=true", map[string]any{"type": "server", "name": name,
				"public_certificate": string(leaf), "private_key": string(key), "intermediate_certificates": []string{string(ica)}})
			var out struct{ Records []struct{ UUID string } }
			if json.Unmarshal([]byte(body), &out) != nil || len(out.Records) != 1 {
				t.Fatalf("no certificate: %s", body)
			}
			ids[name] = out.Records[0].UUID
		}
		n := c.e.model.(*netApp)
		choose := func(name string) {
			c.want("switch", 202, "")(c.call("PATCH", "/api/cluster/web", map[string]any{"certificate": map[string]string{"name": name}}))
			for used := ""; used != ids[name]; time.Sleep(time.Millisecond) {
				n.mu.Lock()
				used = n.inUse["cluster"]
				n.mu.Unlock()
			}
		}
		choose("old")
		c.e.Settle()
		// The model's own call: over HTTPS the server would be away.
		del := func(name string) {
			n.mu.Lock()
			defer n.mu.Unlock()
			n.remove(&answer{header: map[string][]string{}}, ids[name])
		}
		choose("new")
		if !soon {
			c.e.Settle()
		}
		del("old")
		c.e.Settle()
		c.e.Close() // nothing writes to the log any more
		if got := strings.Contains(log.String(), "deleted the certificate that is served"); got != soon {
			t.Errorf("before the restart %v: counts as served: %v", soon, got)
		}
	}
}
