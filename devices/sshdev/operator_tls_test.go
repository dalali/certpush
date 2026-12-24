package sshdev

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/testcert"
)

func TestOperatorTLSPresetsUseSameLocalPolicy(t *testing.T) {
	leaf, intermediate, key := testcert.Issued(false, "service.example.test")
	for _, name := range []string{"gitea", "forgejo", "grafana"} {
		t.Run(name, func(t *testing.T) {
			c := Config{Preset: name, Host: "fixture.example.test", User: "operator",
				Password: "synthetic-fixture", CertPath: "/srv/fixture/fullchain.pem",
				KeyPath: "/srv/fixture/key.pem", ReloadCmd: "fixture-reload"}
			d, err := New(c)
			if err != nil {
				t.Fatal(err)
			}
			pair := certpush.Certificate{CertPEM: leaf, ChainPEM: intermediate, KeyPEM: key}
			if err := validateOperatorCertificate(name, pair); err != nil {
				t.Fatal(err)
			}
			malformed := pair
			malformed.ChainPEM = append(append([]byte{}, intermediate...), key...)
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			err = d.Install(ctx, malformed)
			if err == nil || errors.Is(err, ctx.Err()) || !strings.Contains(err.Error(), "only PEM certificates") {
				t.Fatal("preset did not reject non-certificate PEM before transport")
			}
			c.ReloadCmd = ""
			if _, err := New(c); err == nil || !strings.Contains(err.Error(), EnvReloadCmd) {
				t.Fatal("preset did not require explicit reload")
			}
		})
	}
}
