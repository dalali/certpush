package netapp

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

// fakeONTAP replays the request and response shapes documented in the ONTAP
// REST API reference:
//   - POST /api/security/certificates answers 201 with num_records/records
//     when return_records=true, and errors as {"error":{"message","code"}}
//     (https://docs.netapp.com/us-en/ontap-restapi/ontap/post-security-certificates.html)
//   - GET /api/security/certificates filters by scope, svm.name, type and
//     name (security_certificates_endpoint_overview.html)
//   - PATCH /api/cluster/web and /api/svm/svms/{uuid}/web answer 202 with a
//     job link, and ONTAP restarts the web services
//     (patch-cluster-web.html, View_and_update_cluster_web_configurations.pdf)
//   - GET /api/cluster/jobs/{uuid} reports state running/success/failure
//     (View_and_manage_cluster_jobs.pdf)
type fakeONTAP struct {
	mu        sync.Mutex
	t         *testing.T
	major     int
	certs     []certRecord // installed server certificates
	inUse     string       // uuid of the web services certificate
	svmInUse  string
	posts     []map[string]any
	patches   []string
	deleted   []string
	events    []string
	jobPolls  int
	jobFail   bool
	dropPatch bool
	postErr   string
	next      int
	// deleteJob makes DELETE answer with job "job-del", which never ends.
	deleteJob bool
	// patchCode refuses the switch with this HTTP status and patchBody
	// (default: ONTAP's error 6).
	patchCode int
	patchBody string
	// keepsDeleted accepts a DELETE without removing the certificate;
	// jobHidden makes the delete's job unreadable (HTTP 403).
	keepsDeleted, jobHidden bool
	// lostSwitch accepts the switch but doesn't make it, and answers reads of
	// the setting with "not authorized" for this long after it.
	lostSwitch time.Duration
	switched   time.Time
	// hideWeb refuses to show which certificate the web services use.
	hideWeb bool
	// afterDeleteList replaces the synthetic collection response after deletion.
	afterDeleteList string
}

func (f *fakeONTAP) handler(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Basic "+base64.StdEncoding.EncodeToString([]byte("admin:pw")) {
		w.WriteHeader(401)
		_, _ = w.Write([]byte(`{"error":{"message":"fake: not allowed","code":"6"}}`))
		return
	}
	q := r.URL.Query()
	switch {
	case r.Method == "GET" && r.URL.Path == "/api/cluster" && q.Get("fields") == "version":
		fmt.Fprintf(w, `{"version":{"full":"NetApp Release 9.%d.1: Mon Jan 01 00:00:00 UTC 2026","generation":9,"major":%d,"minor":1}}`, f.major, f.major)
	case r.Method == "GET" && r.URL.Path == "/api/svm/svms":
		if q.Get("name") == "vs1" {
			_, _ = w.Write([]byte(`{"records":[{"uuid":"svm-uuid-1","name":"vs1"}],"num_records":1}`))
			return
		}
		_, _ = w.Write([]byte(`{"records":[],"num_records":0}`))
	case r.Method == "GET" && r.URL.Path == "/api/security/certificates":
		if q.Get("type") != "server" || (q.Get("scope") != "cluster" && q.Get("svm.name") == "") {
			f.t.Errorf("certificate query without type/scope: %v", q)
		}
		if len(f.deleted) != 0 && f.afterDeleteList != "" {
			_, _ = w.Write([]byte(f.afterDeleteList))
			return
		}
		recs := []certRecord{}
		for _, c := range f.certs {
			if n := q.Get("name"); n != "" {
				if strings.HasSuffix(n, "*") {
					if !strings.HasPrefix(c.Name, strings.TrimSuffix(n, "*")) {
						continue
					}
				} else if c.Name != n {
					continue
				}
			}
			recs = append(recs, c)
		}
		_ = json.NewEncoder(w).Encode(certList{Records: recs, NumRecords: len(recs)})
	case r.Method == "POST" && r.URL.Path == "/api/security/certificates":
		var b map[string]any
		_ = json.NewDecoder(r.Body).Decode(&b)
		f.posts = append(f.posts, b)
		if f.postErr != "" {
			w.WriteHeader(400)
			_, _ = w.Write([]byte(f.postErr))
			return
		}
		if q.Get("return_records") != "true" {
			f.t.Errorf("POST without return_records=true")
		}
		f.next++
		rec := certRecord{UUID: fmt.Sprintf("new-uuid-%d", f.next), Name: b["name"].(string), Type: "server",
			PublicCertificate: b["public_certificate"].(string)}
		f.certs = append(f.certs, rec)
		f.events = append(f.events, "install "+rec.UUID)
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(map[string]any{"num_records": 1, "records": []any{map[string]any{"uuid": rec.UUID, "name": rec.Name, "type": "server"}}})
	case r.Method == "PATCH" && (r.URL.Path == "/api/cluster/web" || r.URL.Path == "/api/cluster" ||
		r.URL.Path == "/api/svm/svms/svm-uuid-1/web" || r.URL.Path == "/api/svm/svms/svm-uuid-1"):
		var b struct {
			Certificate ref `json:"certificate"`
		}
		_ = json.NewDecoder(r.Body).Decode(&b)
		f.patches = append(f.patches, r.URL.Path)
		if f.patchCode != 0 {
			w.WriteHeader(f.patchCode)
			b := f.patchBody
			if b == "" {
				b = `{"error":{"message":"fake: no switch","code":"6"}}`
			}
			_, _ = w.Write([]byte(b))
			return
		}
		f.switched = time.Now()
		if f.lostSwitch > 0 {
			w.WriteHeader(202)
			_, _ = w.Write([]byte(`{"job":{"uuid":"job-1"}}`))
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/svm/") {
			f.svmInUse = b.Certificate.UUID
		} else {
			f.inUse = b.Certificate.UUID
		}
		f.events = append(f.events, "switch "+b.Certificate.UUID)
		if f.dropPatch {
			// ONTAP restarts its web services; the connection can drop.
			hj, _ := w.(http.Hijacker)
			conn, _, _ := hj.Hijack()
			_ = conn.Close()
			return
		}
		w.WriteHeader(202)
		_, _ = w.Write([]byte(`{"job":{"uuid":"job-1","_links":{"self":{"href":"/api/cluster/jobs/job-1"}}}}`))
	case r.Method == "GET" && r.URL.Path == "/api/cluster/jobs/job-1":
		f.jobPolls++
		switch {
		case f.jobPolls == 1:
			_, _ = w.Write([]byte(`{"uuid":"job-1","state":"running","message":"","code":0}`))
		case f.jobFail:
			_, _ = w.Write([]byte(`{"uuid":"job-1","state":"failure","message":"fake: web service restart failed","code":9830406}`))
		default:
			_, _ = w.Write([]byte(`{"uuid":"job-1","state":"success","message":"fake: done","code":0}`))
		}
	case r.Method == "GET" && (r.URL.Path == "/api/cluster/web" || r.URL.Path == "/api/cluster"):
		if !f.switched.IsZero() && time.Since(f.switched) < f.lostSwitch {
			w.WriteHeader(403)
			_, _ = w.Write([]byte(`{"error":{"message":"fake: no reading now","code":"6"}}`))
			return
		}
		if f.hideWeb {
			w.WriteHeader(403)
			return
		}
		if f.jobFail {
			_, _ = w.Write([]byte(`{"certificate":{"uuid":"` + "old-certpush" + `","name":"x"}}`))
			return
		}
		fmt.Fprintf(w, `{"certificate":{"uuid":%q,"name":"x"}}`, f.inUse)
	case r.Method == "GET" && (r.URL.Path == "/api/svm/svms/svm-uuid-1/web" || r.URL.Path == "/api/svm/svms/svm-uuid-1"):
		fmt.Fprintf(w, `{"certificate":{"uuid":%q}}`, f.svmInUse)
	case r.Method == "DELETE" && strings.HasPrefix(r.URL.Path, "/api/security/certificates/"):
		id := strings.TrimPrefix(r.URL.Path, "/api/security/certificates/")
		if id == f.inUse || id == f.svmInUse {
			w.WriteHeader(400)
			_, _ = w.Write([]byte(`{"error":{"message":"fake: certificate in use","code":"3735645"}}`))
			return
		}
		f.deleted = append(f.deleted, id)
		f.events = append(f.events, "delete "+id)
		if !f.keepsDeleted {
			f.certs = slices.DeleteFunc(f.certs, func(c certRecord) bool { return c.UUID == id })
		}
		if f.deleteJob {
			w.WriteHeader(202)
			_, _ = w.Write([]byte(`{"job":{"uuid":"job-del","_links":{"self":{"href":"/api/cluster/jobs/job-del"}}}}`))
			return
		}
		_, _ = w.Write([]byte(`{}`))
	case r.Method == "GET" && r.URL.Path == "/api/cluster/jobs/job-del":
		if f.jobHidden {
			w.WriteHeader(403)
			return
		}
		_, _ = w.Write([]byte(`{"uuid":"job-del","state":"running","message":"","code":0}`))
	default:
		f.t.Errorf("unexpected %s %s", r.Method, r.URL.String())
		w.WriteHeader(404)
		_, _ = w.Write([]byte(`{"error":{"message":"fake: not found","code":"4"}}`))
	}
}

func newFake(t *testing.T, f *fakeONTAP, svm string) *Device {
	t.Helper()
	f.t = t
	srv := httptest.NewTLSServer(http.HandlerFunc(f.handler))
	t.Cleanup(srv.Close)
	verify := ""
	if svm != "" {
		verify = "svm.example.com"
	}
	d, err := New(Config{BaseURL: srv.URL, Username: "admin", Password: "pw", SVM: svm, VerifyAddr: verify, Cleanup: true, Insecure: true,
		JobTimeout: 10 * time.Second, pollEvery: time.Millisecond,
		now: func() time.Time { return time.Date(2027, 1, 1, 2, 3, 4, 0, time.UTC) }})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestFirstInstallCluster(t *testing.T) {
	oldPEM, _ := testcert.SelfSigned("old.example.com")
	f := &fakeONTAP{major: 13, inUse: "old-certpush", certs: []certRecord{
		{UUID: "factory", Name: "cluster1_17A2B", Type: "server", PublicCertificate: "x"},
		{UUID: "old-certpush", Name: "certpush-20261001-000000", Type: "server", PublicCertificate: string(oldPEM)},
	}}
	d := newFake(t, f, "")
	leaf, key := testcert.SelfSigned("cluster1.example.com")
	ica, _ := testcert.SelfSigned("Intermediate")
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, ChainPEM: ica, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	if len(f.posts) != 1 {
		t.Fatalf("posts %v", f.posts)
	}
	b := f.posts[0]
	if b["type"] != "server" || b["name"] != "certpush-20270101-020304" || b["common_name"] != "cluster1.example.com" ||
		b["public_certificate"] != string(leaf) || b["svm"] != nil {
		t.Fatalf("install body %v", b)
	}
	// The key goes as PKCS #8 ("BEGIN PRIVATE KEY"), as the POST
	// /security/certificates example shows; testcert writes SEC 1.
	kb, _ := pem.Decode([]byte(fmt.Sprint(b["private_key"])))
	ob, _ := pem.Decode(key)
	if kb == nil || kb.Type != "PRIVATE KEY" {
		t.Fatalf("private key sent as %.40q", b["private_key"])
	}
	k8, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	k1, err1 := x509.ParseECPrivateKey(ob.Bytes)
	if err != nil || err1 != nil || !k1.Equal(k8) {
		t.Fatalf("key changed in conversion: %v %v", err, err1)
	}
	if ic, _ := b["intermediate_certificates"].([]any); len(ic) != 1 || ic[0] != string(ica) {
		t.Fatalf("intermediates %v", b["intermediate_certificates"])
	}
	if len(f.patches) != 1 || f.patches[0] != "/api/cluster/web" || f.inUse != "new-uuid-1" {
		t.Fatalf("patches %v in use %s", f.patches, f.inUse)
	}
	// Only the older certpush certificate goes, and only after the switch.
	want := []string{"install new-uuid-1", "switch new-uuid-1", "delete old-certpush"}
	if strings.Join(f.events, ",") != strings.Join(want, ",") {
		t.Fatalf("events %v", f.events)
	}
}

func TestRerunSameCertificateIsNoOp(t *testing.T) {
	leaf, key := testcert.SelfSigned("cluster1.example.com")
	f := &fakeONTAP{major: 12, inUse: "cur", certs: []certRecord{
		{UUID: "cur", Name: "certpush-20270101-000000", Type: "server", PublicCertificate: string(leaf)},
	}}
	d := newFake(t, f, "")
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	if len(f.posts) != 0 || len(f.patches) != 0 || len(f.deleted) != 0 {
		t.Fatalf("posts %d patches %v deleted %v", len(f.posts), f.patches, f.deleted)
	}
}

func TestRenewalReplacesPreviousCertpushCert(t *testing.T) {
	prev, _ := testcert.SelfSigned("cluster1.example.com")
	f := &fakeONTAP{major: 15, inUse: "prev", certs: []certRecord{
		{UUID: "prev", Name: "certpush-20261101-000000", Type: "server", PublicCertificate: string(prev)},
	}}
	d := newFake(t, f, "")
	leaf, key := testcert.SelfSigned("cluster1.example.com")
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	if f.inUse != "new-uuid-1" || len(f.deleted) != 1 || f.deleted[0] != "prev" {
		t.Fatalf("in use %s deleted %v", f.inUse, f.deleted)
	}
}

func TestLegacyClusterSwitchKeepsUnrelatedCertificates(t *testing.T) {
	for _, release := range []int{8, 9} {
		t.Run(fmt.Sprintf("ONTAP 9.%d", release), func(t *testing.T) {
			// NetApp ONTAP 9.9.1 REST API "Update the cluster
			// configuration": the legacy PATCH /api/cluster certificate field.
			f := &fakeONTAP{major: release, inUse: "old", certs: []certRecord{
				{UUID: "old", Name: "certpush-20261101-000000", Type: "server"},
				{UUID: "unrelated", Name: "manual-20261101-000000", Type: "server"},
				{UUID: "similar", Name: "certpushother-20261101-000000", Type: "server"},
			}}
			d := newFake(t, f, "")
			leaf, key := testcert.SelfSigned("cluster.example.test")
			if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err != nil {
				t.Fatal(err)
			}
			if len(f.patches) != 1 || f.patches[0] != "/api/cluster" || f.inUse != "new-uuid-1" {
				t.Fatalf("legacy cluster switch: paths=%v, active=%s", f.patches, f.inUse)
			}
			if len(f.deleted) != 1 || f.deleted[0] != "old" {
				t.Fatalf("cleanup should retain unrelated certificates: deleted=%v", f.deleted)
			}
		})
	}
}

func TestCleanupRetainsNewerSamePrefixCertificate(t *testing.T) {
	f := &fakeONTAP{major: 15, inUse: "old", certs: []certRecord{
		{UUID: "old", Name: "certpush-20261101-000000", Type: "server"},
		{UUID: "newer", Name: "certpush-20270201-000000", Type: "server"},
	}}
	d := newFake(t, f, "")
	leaf, key := testcert.SelfSigned("cluster.example.test")
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	if len(f.deleted) != 1 || f.deleted[0] != "old" {
		t.Fatalf("cleanup did not retain the newer matching certificate: deleted=%v", f.deleted)
	}
}

func TestMismatchedKeyError(t *testing.T) {
	// ONTAP's documented error code 52559976: the key doesn't belong to the
	// certificate.
	f := &fakeONTAP{major: 13, inUse: "factory",
		postErr: `{"error":{"message":"fake: key and certificate differ","code":"52559976","target":"private_key"}}`}
	d := newFake(t, f, "")
	leaf, _ := testcert.SelfSigned("cluster1.example.com")
	_, otherKey := testcert.SelfSigned("other")
	err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: otherKey})
	if err == nil || !strings.Contains(err.Error(), "52559976") {
		t.Fatalf("got %v", err)
	}
	if len(f.patches) != 0 || len(f.deleted) != 0 {
		t.Fatalf("switched or deleted after a failed install: %v %v", f.patches, f.deleted)
	}
}

func TestJobFailureKeepsOldCertificate(t *testing.T) {
	// ONTAP's documented error code 9830406: the web services couldn't be
	// set up again.
	f := &fakeONTAP{major: 13, inUse: "old-certpush", jobFail: true, certs: []certRecord{
		{UUID: "old-certpush", Name: "certpush-20261001-000000", Type: "server", PublicCertificate: "x"},
	}}
	d := newFake(t, f, "")
	leaf, key := testcert.SelfSigned("cluster1.example.com")
	err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key})
	if err == nil || !strings.Contains(err.Error(), "9830406") {
		t.Fatalf("got %v", err)
	}
	if len(f.deleted) != 0 {
		t.Fatalf("deleted %v after a failed switch", f.deleted)
	}
}

func TestDroppedConnectionDuringRestart(t *testing.T) {
	f := &fakeONTAP{major: 11, inUse: "factory", dropPatch: true}
	d := newFake(t, f, "")
	leaf, key := testcert.SelfSigned("cluster1.example.com")
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	if f.inUse != "new-uuid-1" {
		t.Fatalf("in use %s", f.inUse)
	}
}

func TestSVMOnONTAP99UsesLegacyField(t *testing.T) {
	f := &fakeONTAP{major: 9, inUse: "factory", svmInUse: "svmold"}
	d := newFake(t, f, "vs1")
	leaf, key := testcert.SelfSigned("vs1.example.com")
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	if svm, _ := f.posts[0]["svm"].(map[string]any); svm["name"] != "vs1" {
		t.Fatalf("svm %v", f.posts[0]["svm"])
	}
	if len(f.patches) != 1 || f.patches[0] != "/api/svm/svms/svm-uuid-1" || f.svmInUse != "new-uuid-1" || f.inUse != "factory" {
		t.Fatalf("patches %v svm %s cluster %s", f.patches, f.svmInUse, f.inUse)
	}
}

func TestSVMOnONTAP914UsesWebEndpoint(t *testing.T) {
	f := &fakeONTAP{major: 14, inUse: "factory"}
	d := newFake(t, f, "vs1")
	leaf, key := testcert.SelfSigned("vs1.example.com")
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	if len(f.patches) != 1 || f.patches[0] != "/api/svm/svms/svm-uuid-1/web" {
		t.Fatalf("patches %v", f.patches)
	}
}

func TestOldONTAPRefused(t *testing.T) {
	f := &fakeONTAP{major: 7}
	d := newFake(t, f, "")
	leaf, key := testcert.SelfSigned("cluster1.example.com")
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}); err == nil || len(f.posts) != 0 {
		t.Fatalf("got %v, posts %d", err, len(f.posts))
	}
}

func TestMissingKey(t *testing.T) {
	d, _ := New(Config{BaseURL: "https://c", Username: "u", Password: "p"})
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: []byte("x")}); err == nil {
		t.Fatal("expected error")
	}
}

func TestKeyFormats(t *testing.T) {
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	pkcs1 := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rk)})
	got, err := pkcs8PEM(pkcs1)
	if err != nil || !strings.HasPrefix(got, "-----BEGIN PRIVATE KEY-----") {
		t.Fatalf("PKCS #1 key gave %.40q, %v", got, err)
	}
	if _, err := pkcs8PEM([]byte("-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n")); err == nil {
		t.Fatal("encrypted key accepted")
	}
}

// A cleanup delete whose job never finishes must not hold up Install past
// JobTimeout.
func TestCleanupJobThatNeverEndsTimesOut(t *testing.T) {
	prev, _ := testcert.SelfSigned("cluster1.example.com")
	f := &fakeONTAP{major: 15, inUse: "prev", deleteJob: true, certs: []certRecord{
		{UUID: "prev", Name: "certpush-20261101-000000", Type: "server", PublicCertificate: string(prev)},
	}}
	d := newFake(t, f, "")
	d.cfg.JobTimeout = 50 * time.Millisecond
	leaf, key := testcert.SelfSigned("cluster1.example.com")
	done := make(chan error, 1)
	go func() { done <- d.Install(context.Background(), certpush.Certificate{CertPEM: leaf, KeyPEM: key}) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Install still waiting for the cleanup job")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.inUse != "new-uuid-1" || len(f.deleted) != 1 {
		t.Fatalf("in use %s deleted %v", f.inUse, f.deleted)
	}
}

func TestWaitJobTimeout(t *testing.T) {
	f := &fakeONTAP{major: 15}
	d := newFake(t, f, "")
	d.cfg.JobTimeout = 20 * time.Millisecond
	err := d.waitJob(context.Background(), &jobLink{UUID: "job-del"})
	if err == nil || !strings.Contains(err.Error(), "job job-del not finished after 20ms") {
		t.Fatalf("got %v", err)
	}
}
