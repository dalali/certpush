package fakedev

import (
	"bytes"
	"strings"
	"testing"
)

// Whatever a request holds, in its path, query, method or fields, the log
// names only requests that the fake knows.
func TestLogHasFixedWordsOnly(t *testing.T) {
	const marker = "fixture-private"
	type m = map[string]any
	for _, tt := range []struct {
		name  string
		login [][2]string
		calls []struct {
			method, path string
			body         any
		}
		want string
	}{
		{
			name:  "netscaler",
			login: [][2]string{{"X-NITRO-USER", nsUser}, {"X-NITRO-PASS", nsPassword}},
			calls: []struct {
				method, path string
				body         any
			}{
				{"GET", "/" + marker, nil},
				{"GET", "/nitro/v1/config/" + marker, nil},
				{"GET", "/nitro/v1/config/sslcertkey/" + marker + "?args=" + marker, nil},
				{"POST", "/nitro/v1/config/sslcertkey?action=" + marker, m{"sslcertkey": m{"certkey": marker}}},
				{"DELETE", "/nitro/v1/config/systemfile/" + marker + "?args=" + marker, nil},
				{"FIXTURE-PRIVATE", "/nitro/v1/config/sslcertkey", nil},
			},
			want: "GET sslcertkey",
		},
		{
			name:  "jetkvm",
			login: [][2]string{{"Authorization", "Bearer " + kvmAdmin}},
			calls: []struct {
				method, path string
				body         any
			}{
				{"GET", "/" + marker + "?" + marker, nil},
				{"FIXTURE-PRIVATE", "/api/rpc", nil},
				{"POST", "/api/rpc?" + marker, m{"jsonrpc": "2.0", "id": marker, "method": marker, "params": m{marker: marker}}},
				{"POST", "/api/rpc", m{"jsonrpc": "2.0", "id": 1, "method": "getTLSState", "params": m{marker: marker}}},
			},
			want: "method getTLSState",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var log bytes.Buffer
			c := newRestClient(t, tt.name, Options{Log: &log})
			for _, in := range []bool{false, true} { // refused logins are logged too
				for _, h := range tt.login {
					if in {
						c.header.Set(h[0], h[1])
					} else {
						c.header.Set(h[0], marker)
					}
				}
				for _, call := range tt.calls {
					c.call(call.method, call.path, call.body)
				}
			}
			c.e.Close()
			got := log.String()
			if strings.Contains(strings.ToLower(got), marker) {
				t.Error("the log has words of a request")
			}
			if !strings.Contains(got, tt.want) {
				t.Errorf("the log doesn't have %q", tt.want)
			}
		})
	}
}
