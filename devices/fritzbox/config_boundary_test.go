package fritzbox

import "testing"

func TestManagementOriginMustBeHTTPS(t *testing.T) {
	for _, tc := range []struct {
		name, url string
	}{
		{"relative URL", "/management"},
		{"plain HTTP", "http://router.example.test:8080"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, err := New(Config{BaseURL: tc.url, Password: "fixture-password"})
			if d != nil || err == nil {
				t.Fatal("expected invalid management origin to fail before a device is constructed")
			}
		})
	}
}

func TestConfiguredVerificationAddressIsIndependentOfManagementOrigin(t *testing.T) {
	for k, v := range map[string]string{
		"URL":        "https://router.example.test:8443",
		"USERNAME":   "",
		"PASSWORD":   "fixture-password",
		"HTTPS_ADDR": "[2001:db8::10]:9443",
		"INSECURE":   "false",
	} {
		t.Setenv("CERTPUSH_FRITZBOX_"+k, v)
	}
	cfg, err := ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if d.Name() != "fritzbox" || d.base.Host != "router.example.test:8443" || d.Address() != "[2001:db8::10]:9443" {
		t.Fatal("configured verification address must not change the management URL")
	}
	t.Setenv("CERTPUSH_FRITZBOX_INSECURE", "not-a-boolean")
	if _, err := ConfigFromEnv(); err == nil {
		t.Fatal("invalid TLS configuration must not be accepted")
	}
}
