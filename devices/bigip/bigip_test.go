package bigip

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

func TestInstallObjectsProfileSave(t *testing.T) {
	uploads := map[string]string{}
	var installs []string
	var profile map[string][]map[string]string
	saved := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, _ := r.BasicAuth(); u != "admin" || p != "pw" {
			w.WriteHeader(401)
			return
		}
		switch {
		case strings.HasPrefix(r.URL.Path, "/mgmt/shared/file-transfer/uploads/"):
			b, _ := io.ReadAll(r.Body)
			if r.Header.Get("Content-Range") != "0-"+itoa(len(b)-1)+"/"+itoa(len(b)) {
				w.WriteHeader(400)
				return
			}
			uploads[strings.TrimPrefix(r.URL.Path, "/mgmt/shared/file-transfer/uploads/")] = string(b)
		case r.URL.Path == "/mgmt/tm/sys/crypto/cert" || r.URL.Path == "/mgmt/tm/sys/crypto/key":
			var b map[string]string
			_ = json.NewDecoder(r.Body).Decode(&b)
			installs = append(installs, b["command"]+" "+b["name"]+" "+b["from-local-file"])
		case r.Method == http.MethodPatch && r.URL.Path == "/mgmt/tm/ltm/profile/client-ssl/~Common~www-clientssl":
			_ = json.NewDecoder(r.Body).Decode(&profile)
		case r.URL.Path == "/mgmt/tm/sys/config":
			saved = true
		default:
			w.WriteHeader(404)
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	leaf, key := testcert.SelfSigned("www.example.com")
	inter, _ := testcert.SelfSigned("Fake Intermediate")
	d, _ := New(Config{BaseURL: srv.URL, Username: "admin", Password: "pw", Profile: "/Common/www-clientssl", Save: true, Insecure: true})
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: append(leaf, inter...), KeyPEM: key}); err != nil {
		t.Fatal(err)
	}
	if len(uploads) != 3 || uploads["certpush.key"] != string(key) {
		t.Fatalf("uploads %v", len(uploads))
	}
	want := "install certpush.key /var/config/rest/downloads/certpush.key|install certpush.crt /var/config/rest/downloads/certpush.crt|install certpush-chain.crt /var/config/rest/downloads/certpush-chain.crt"
	if strings.Join(installs, "|") != want {
		t.Fatalf("installs %v", installs)
	}
	ckc := profile["certKeyChain"][0]
	if ckc["cert"] != "/Common/certpush.crt" || ckc["chain"] != "/Common/certpush-chain.crt" || !saved {
		t.Fatalf("profile %v saved %v", profile, saved)
	}
}

func TestTildePath(t *testing.T) {
	if tildePath("/Common/a") != "~Common~a" || tildePath("b") != "~Common~b" {
		t.Fatal("tilde path")
	}
}

func itoa(i int) string {
	b, _ := json.Marshal(i)
	return string(b)
}
