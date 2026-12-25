package fakedev

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush/internal/testcert"
)

// restClient calls a fake's JSON API the way the vendor's docs do.
type restClient struct {
	t      *testing.T
	e      *Fake
	http   *http.Client
	header http.Header
}

func newRestClient(t *testing.T, name string, o Options) restClient {
	t.Helper()
	o.RestartTime = 10 * time.Millisecond
	e, err := Start(name, o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close() })
	return restClient{t, e, &http.Client{Timeout: 10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DisableKeepAlives: true}}, http.Header{}} //nolint:gosec // factory certificate
}

// call sends body (a string as it is, anything else as JSON) and returns
// the status and the answer's text.
func (c restClient) call(method, path string, body any, header ...string) (int, string) {
	c.t.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		rd = strings.NewReader(b)
	default:
		j, _ := json.Marshal(b)
		rd = bytes.NewReader(j)
	}
	req, err := http.NewRequest(method, c.e.URL()+path, rd)
	if err != nil {
		c.t.Fatal(err)
	}
	req.Header = c.header.Clone()
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	resp, err := c.http.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// want checks one answer.
func (c restClient) want(what string, code int, text string) func(int, string) {
	return func(gotCode int, got string) {
		c.t.Helper()
		if gotCode != code || !strings.Contains(got, text) {
			c.t.Errorf("%s: want HTTP %d with %q, got HTTP %d %s", what, code, text, gotCode, got)
		}
	}
}

func TestBigIPAnswers(t *testing.T) {
	c := newRestClient(t, "bigip", Options{})
	c.want("no login", 401, "login refused")(c.call("GET", "/mgmt/tm/sys/file/ssl-key/~Common~default.key", nil))
	r, _ := http.NewRequest("GET", "/", nil)
	r.SetBasicAuth(f5User, f5Password)
	c.header = r.Header

	const files, prof = "/mgmt/tm/sys/file", "/mgmt/tm/ltm/profile/client-ssl/~Common~www-clientssl"
	src := func(n string) string { return "file:" + f5Downloads + n }
	put := func(name string, data []byte) {
		t.Helper()
		rng := "0-" + jsonOf(len(data)-1) + "/" + jsonOf(len(data))
		c.want("upload "+name, 200, `"remainingByteCount":0`)(c.call("POST", "/mgmt/shared/file-transfer/uploads/"+name, string(data), "Content-Range", rng))
	}
	leaf, ica, key := testcert.Issued(true, "www.example.com")
	leaf2, _, key2 := testcert.Issued(false, "www.example.com")
	put("a.crt", leaf)
	put("a.key", key)
	put("ec.crt", leaf2)
	put("ec.key", key2)
	put("ica.crt", ica)
	put("junk", []byte("junk"))

	c.want("wrong range", 400, "Content-Range")(c.call("POST", "/mgmt/shared/file-transfer/uploads/x", "abc", "Content-Range", "0-3/4"))
	c.want("chunk out of order", 400, "out of order")(c.call("POST", "/mgmt/shared/file-transfer/uploads/x", "abc", "Content-Range", "5-7/8"))
	c.want("chunk 1 of 2", 200, `"remainingByteCount":3`)(c.call("POST", "/mgmt/shared/file-transfer/uploads/two", "abc", "Content-Range", "0-2/6"))
	c.want("chunk 2 of 2", 200, `"remainingByteCount":0`)(c.call("POST", "/mgmt/shared/file-transfer/uploads/two", "def", "Content-Range", "3-5/6"))

	c.want("factory key", 200, `"keyType":"rsa-private"`)(c.call("GET", files+"/ssl-key/~Common~default.key", nil))
	c.want("missing file", 404, "there is no ")(c.call("GET", files+"/ssl-cert/~Common~nope.crt", nil))
	c.want("create", 200, `"fullPath":"/Common/a.crt"`)(c.call("POST", files+"/ssl-cert", map[string]string{"name": "a.crt", "partition": "Common", "sourcePath": src("a.crt")}))
	c.want("create again", 409, "there already is")(c.call("POST", files+"/ssl-cert", map[string]string{"name": "a.crt", "sourcePath": src("a.crt")}))
	c.want("create without a name", 400, "name is missing")(c.call("POST", files+"/ssl-cert", map[string]string{"sourcePath": src("a.crt")}))
	c.want("modify a missing one", 404, "there is no ")(c.call("PATCH", files+"/ssl-key/~Common~a.key", map[string]string{"sourcePath": src("a.key")}))
	c.want("file not uploaded", 400, "not uploaded")(c.call("POST", files+"/ssl-key", map[string]string{"name": "b", "sourcePath": src("b")}))
	c.want("not a certificate", 400, "not a readable PEM certificate")(c.call("POST", files+"/ssl-cert", map[string]string{"name": "b", "sourcePath": src("junk")}))
	c.want("not a key", 400, "not a readable PEM private key")(c.call("POST", files+"/ssl-key", map[string]string{"name": "b", "sourcePath": src("junk")}))
	c.want("create a key", 200, `"keyType":"rsa-private"`)(c.call("POST", files+"/ssl-key", map[string]string{"name": "a.key", "sourcePath": src("a.key")}))

	chain := func(e ...map[string]any) map[string]any { return map[string]any{"certKeyChain": e} }
	c.want("unknown profile", 404, "no profile /Common/x")(c.call("PATCH", "/mgmt/tm/ltm/profile/client-ssl/x", chain()))
	c.want("empty profile", 400, "needs a certificate and key")(c.call("PATCH", prof, map[string]any{"certKeyChain": []any{}}))
	c.want("missing key", 400, "isn't there")(c.call("PATCH", prof, chain(map[string]any{"name": "a", "cert": "/Common/a.crt", "key": "/Common/nope"})))
	c.want("a link sent back", 400, "is a link")(c.call("PATCH", prof, chain(map[string]any{"name": "a", "cert": "/Common/a.crt", "key": "/Common/a.key", "keyReference": map[string]string{"link": "x"}})))
	c.want("wrong pair", 400, "belongs to another certificate")(c.call("PATCH", prof, chain(map[string]any{"name": "a", "cert": "/Common/a.crt", "key": "/Common/default.key"})))
	c.want("two of a type", 400, "same key type")(c.call("PATCH", prof, chain(map[string]any{"name": "a", "cert": "/Common/a.crt", "key": "/Common/a.key"}, map[string]any{"name": "b", "cert": "/Common/default.crt", "key": "/Common/default.key"})))
	c.want("right pair", 200, "certReference")(c.call("PATCH", prof, chain(map[string]any{"name": "a", "cert": "/Common/a.crt", "key": "/Common/a.key"})))

	// In use now: replacing one half alone is refused, both in one
	// transaction is not.
	c.want("half a pair", 400, "belongs to another certificate")(c.call("PATCH", files+"/ssl-key/~Common~a.key", map[string]string{"sourcePath": src("ec.key")}))
	c.want("no such transaction", 404, "no transaction")(c.call("PATCH", files+"/ssl-key/~Common~a.key", map[string]string{"sourcePath": src("ec.key")}, "X-F5-REST-Coordination-Id", "7"))
	_, body := c.call("POST", "/mgmt/tm/transaction", map[string]string{})
	var tx struct {
		TransID json.Number `json:"transId"`
	}
	if json.Unmarshal([]byte(body), &tx) != nil || tx.TransID == "" {
		t.Fatal(body)
	}
	id := tx.TransID.String()
	for obj, f := range map[string]string{"ssl-key/~Common~a.key": "ec.key", "ssl-cert/~Common~a.crt": "ec.crt"} {
		c.want("queue "+f, 200, `"method":"PATCH"`)(c.call("PATCH", files+"/"+obj, map[string]string{"sourcePath": src(f)}, "X-F5-REST-Coordination-Id", id))
	}
	c.want("queued, not done", 200, `"keyType":"rsa-private"`)(c.call("GET", files+"/ssl-key/~Common~a.key", nil))
	c.want("commit with the header", 400, "from inside itself")(c.call("PATCH", "/mgmt/tm/transaction/"+id, map[string]string{"state": "VALIDATING"}, "X-F5-REST-Coordination-Id", id))
	c.want("commit", 200, `"state":"COMPLETED"`)(c.call("PATCH", "/mgmt/tm/transaction/"+id, map[string]string{"state": "VALIDATING"}))
	c.want("done", 200, `"keyType":"ec-private"`)(c.call("GET", files+"/ssl-key/~Common~a.key", nil))
	c.want("commit twice", 404, "no transaction")(c.call("PATCH", "/mgmt/tm/transaction/"+id, map[string]string{"state": "VALIDATING"}))

	c.want("remove an upload", 200, "unix-rm")(c.call("POST", "/mgmt/tm/util/unix-rm", map[string]string{"command": "run", "utilCmdArgs": f5Downloads + "a.key"}))
	c.want("removed", 400, "not uploaded")(c.call("POST", files+"/ssl-key", map[string]string{"name": "c", "sourcePath": src("a.key")}))
	c.want("save", 200, "savestate")(c.call("POST", "/mgmt/tm/sys/config", map[string]string{"command": "save"}))
	c.want("anything else", 404, "unknown path")(c.call("GET", "/mgmt/tm/sys/version", nil))
	c.want("broken JSON", 400, "not readable JSON")(c.call("POST", files+"/ssl-key", "{"))
}

func jsonOf(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// An RSA and an ECDSA pair in one profile: each client gets one it can use.
func TestBigIPServesBothKeyTypes(t *testing.T) {
	c := newRestClient(t, "bigip", Options{})
	b := c.e.model.(*bigIP)
	leaf, ica, key := testcert.Issued(false, "www.example.com")
	b.mu.Lock()
	s := b.state.clone()
	s.files["ssl-cert/Common/ec.crt"], s.files["ssl-key/Common/ec.key"] = f5File{data: append(leaf, ica...)}, f5File{key, "ec-private"}
	s.chain = append(s.chain, map[string]any{"name": "ec", "cert": "/Common/ec.crt", "key": "/Common/ec.key"})
	if err := s.check(); err != nil {
		t.Fatal(err)
	}
	b.use(s)
	b.mu.Unlock()
	for suite, want := range map[uint16]int{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256: 1, tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256: 2} {
		conn, err := tls.Dial("tcp", b.vs.addr, &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{suite}}) //nolint:gosec // looking, not trusting
		if err != nil {
			t.Fatal(err)
		}
		if n := len(conn.ConnectionState().PeerCertificates); n != want {
			t.Errorf("suite %x: %d certificates, want %d", suite, n, want)
		}
		conn.Close()
	}
}

// The two commit faults drop the connection: one after the commit is
// applied, the other before anything is done. Afterwards an applied
// transaction is gone (404), as after any commit here, and one not taken is
// still open (STARTED).
func TestBigIPCommitConnectionFaults(t *testing.T) {
	for fault, want := range map[string]struct {
		code  int
		state string
		key   int
	}{"commit-answer-lost": {404, "no transaction", 200}, "commit-not-taken": {200, `"state":"STARTED"`, 404}} {
		t.Run(fault, func(t *testing.T) {
			c := newRestClient(t, "bigip", Options{Faults: []string{fault}})
			r, _ := http.NewRequest("GET", "/", nil)
			r.SetBasicAuth(f5User, f5Password)
			c.header = r.Header
			leaf, _, key := testcert.Issued(true, "www.example.com")
			for name, data := range map[string][]byte{"n.crt": leaf, "n.key": key} {
				rng := "0-" + jsonOf(len(data)-1) + "/" + jsonOf(len(data))
				c.want("upload "+name, 200, `"remainingByteCount":0`)(c.call("POST", "/mgmt/shared/file-transfer/uploads/"+name, string(data), "Content-Range", rng))
			}
			_, body := c.call("POST", "/mgmt/tm/transaction", map[string]string{})
			var tx struct {
				TransID json.Number `json:"transId"`
			}
			if json.Unmarshal([]byte(body), &tx) != nil || tx.TransID == "" {
				t.Fatal(body)
			}
			id := tx.TransID.String()
			for kind, name := range map[string]string{"ssl-cert": "n.crt", "ssl-key": "n.key"} {
				c.want("queue "+name, 200, `"method":"POST"`)(c.call("POST", "/mgmt/tm/sys/file/"+kind, map[string]string{"name": name, "partition": "Common", "sourcePath": "file:" + f5Downloads + name}, "X-F5-REST-Coordination-Id", id))
			}
			req, _ := http.NewRequest("PATCH", c.e.URL()+"/mgmt/tm/transaction/"+id, strings.NewReader(`{"state":"VALIDATING"}`))
			req.Header = c.header.Clone()
			if resp, err := c.http.Do(req); err == nil {
				resp.Body.Close()
				t.Fatalf("the commit was answered, HTTP %d", resp.StatusCode)
			}
			c.want("state afterwards", want.code, want.state)(c.call("GET", "/mgmt/tm/transaction/"+id, nil))
			c.want("the key", want.key, "")(c.call("GET", "/mgmt/tm/sys/file/ssl-key/~Common~n.key", nil))
		})
	}
}
