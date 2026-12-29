package sshx

import "testing"

func TestSSHAddressBracketedIPv6(t *testing.T) {
	for _, tc := range []struct{ input, addr, host string }{
		{"[2001:db8::1]", "[2001:db8::1]:22", "2001:db8::1"},
		{"[fe80::1%test0]", "[fe80::1%test0]:22", "fe80::1%test0"},
		{"[2001:db8::1]:2222", "[2001:db8::1]:2222", "2001:db8::1"},
		{"2001:db8::1", "[2001:db8::1]:22", "2001:db8::1"},
		{"fixture.example.test", "fixture.example.test:22", "fixture.example.test"},
		{"192.0.2.1", "192.0.2.1:22", "192.0.2.1"},
	} {
		cfg := Config{Host: tc.input}
		if cfg.Addr() != tc.addr || cfg.Hostname() != tc.host {
			t.Errorf("%q: got address %q and host %q", tc.input, cfg.Addr(), cfg.Hostname())
		}
	}
	for _, input := range []string{"[[::1]]", "[::1", "::1]", "[192.0.2.1]", "[fixture.example.test]", " https://[::1]", "[fe80::1%test a]", "[fe80::1%test/a]", "[::1]:22"} {
		if got := UnbracketIPv6Host(input); got != input {
			t.Errorf("changed non-host-only IPv6 input %q to %q", input, got)
		}
	}
}
