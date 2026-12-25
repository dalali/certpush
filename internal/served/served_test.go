package served

import (
	"context"
	"encoding/pem"
	"errors"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush/internal/testcert"
)

func TestWithin(t *testing.T) {
	srv := httptest.NewTLSServer(nil)
	defer srv.Close()
	base, _ := url.Parse(srv.URL)
	mine := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	other, _ := testcert.SelfSigned("other.example.com")
	failed := errors.New("answer lost")
	if err := Within(context.Background(), 10*time.Second, base, mine, failed); err != nil {
		t.Fatal(err)
	}
	err := Within(context.Background(), 100*time.Millisecond, base, other, failed)
	if !errors.Is(err, failed) || !strings.Contains(err.Error(), "isn't served") {
		t.Fatal(err)
	}
	if err := Within(context.Background(), time.Second, base, []byte("x"), failed); !errors.Is(err, failed) {
		t.Fatal(err)
	}
}
