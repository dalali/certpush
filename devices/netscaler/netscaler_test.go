package netscaler

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
)

func fake(t *testing.T, exists bool) (*httptest.Server, *[]string, map[string]string) {
	var calls []string
	files := map[string]string{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-NITRO-USER") != "nsroot" || r.Header.Get("X-NITRO-PASS") != "pw" {
			w.WriteHeader(401)
			return
		}
		calls = append(calls, r.Method+" "+r.URL.RequestURI())
		switch {
		case r.URL.Path == "/nitro/v1/config/systemfile":
			var b struct{ Systemfile map[string]string }
			_ = json.NewDecoder(r.Body).Decode(&b)
			data, _ := base64.StdEncoding.DecodeString(b.Systemfile["filecontent"])
			files[b.Systemfile["filelocation"]+"/"+b.Systemfile["filename"]] = string(data)
			w.WriteHeader(201)
		case r.Method == http.MethodGet && r.URL.Path == "/nitro/v1/config/sslcertkey/web":
			if !exists {
				w.WriteHeader(599)
				_, _ = w.Write([]byte(`{"errorcode":1540,"message":"Certificate does not exist"}`))
				return
			}
			_, _ = w.Write([]byte(`{"sslcertkey":[{"certkey":"web"}]}`))
		case r.URL.Path == "/nitro/v1/config/sslcertkey", r.URL.Path == "/nitro/v1/config/nsconfig":
			w.WriteHeader(200)
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &calls, files
}

func TestUpdateExisting(t *testing.T) {
	srv, calls, files := fake(t, true)
	d, _ := New(Config{BaseURL: srv.URL, Username: "nsroot", Password: "pw", CertKey: "web", Save: true, Insecure: true,
		now: func() time.Time { return time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC) }})
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: []byte("C\n"), ChainPEM: []byte("I\n"), KeyPEM: []byte("K\n")}); err != nil {
		t.Fatal(err)
	}
	if files["/nsconfig/ssl/web-20270301-000000.crt"] != "C\nI\n" || files["/nsconfig/ssl/web-20270301-000000.key"] != "K\n" {
		t.Fatalf("files %v", files)
	}
	all := strings.Join(*calls, "|")
	if !strings.Contains(all, "POST /nitro/v1/config/sslcertkey?action=update") || !strings.HasSuffix(all, "POST /nitro/v1/config/nsconfig?action=save") {
		t.Fatalf("calls %v", *calls)
	}
}

func TestCreateWhenMissing(t *testing.T) {
	srv, calls, _ := fake(t, false)
	d, _ := New(Config{BaseURL: srv.URL, Username: "nsroot", Password: "pw", CertKey: "web", Insecure: true})
	if err := d.Install(context.Background(), certpush.Certificate{CertPEM: []byte("C\n"), KeyPEM: []byte("K\n")}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(*calls, "|"), "POST /nitro/v1/config/sslcertkey|") && (*calls)[len(*calls)-1] != "POST /nitro/v1/config/sslcertkey" {
		t.Fatalf("calls %v", *calls)
	}
	if d.Address() != strings.TrimPrefix(srv.URL, "https://") {
		t.Fatal(d.Address())
	}
}
