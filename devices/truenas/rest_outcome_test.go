package truenas

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dalali/certpush"
)

func TestRESTMutationOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name, step             string
		status                 int
		body, media            string
		lose, unknown, success bool
	}{
		{"create lost reply", "create", 0, "", "", true, true, false},
		{"create redirect", "create", 307, "", "", false, true, false},
		{"create gateway", "create", 502, "", "", false, true, false},
		{"create timeout", "create", 408, "", "", false, true, false},
		{"create definite refusal", "create", 401, "", "", false, false, false},
		{"create contradictory refusal", "create", 403, `{"success":true}`, "application/json", false, true, false},
		{"create malformed refusal", "create", 403, `{"error":`, "application/json", false, true, false},
		{"create malformed reply", "create", 200, `{"job":`, "application/json", false, true, false},
		{"create missing job ID", "create", 200, `{}`, "application/json", false, true, false},
		{"create zero job ID", "create", 200, `0`, "application/json", false, true, false},
		{"job poll refused", "poll", 403, "", "", false, true, false},
		{"job contradictory terminal", "poll", 200, `[{"id":42,"state":"SUCCESS","error":"fixture-secret"}]`, "application/json", false, true, false},
		{"binding lost reply", "update", 0, "", "", true, true, false},
		{"binding error envelope", "update", 200, `{"error":"fixture-secret"}`, "application/json", false, true, false},
		{"binding wrong ID", "update", 200, `{"ui_certificate":99}`, "application/json", false, true, false},
		{"binding unexpected 202", "update", 202, `{}`, "application/json", false, true, false},
		{"binding accepted empty", "update", 200, "", "", false, false, true},
		{"binding accepted exact", "update", 200, `{"ui_certificate":7}`, "application/json", false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			counts := map[string]int{}
			name := ""
			transport := jobPollTransport(func(r *http.Request) (*http.Response, error) {
				var step string
				switch r.Method + " " + r.URL.Path {
				case "POST /api/v2.0/certificate":
					step = "create"
					var arg struct{ Name string }
					if json.NewDecoder(r.Body).Decode(&arg) != nil || arg.Name == "" {
						t.Fatal("missing attempt name")
					}
					name = arg.Name
				case "GET /api/v2.0/core/get_jobs":
					step = "poll"
				case "GET /api/v2.0/certificate":
					step = "lookup"
					if r.URL.Query().Get("name") != name {
						t.Fatal("wrong lookup name")
					}
				case "PUT /api/v2.0/system/general":
					step = "update"
				case "GET /api/v2.0/system/general/ui_restart":
					step = "restart"
				default:
					t.Fatal("unexpected REST request")
				}
				counts[step]++
				status, body, media := 200, "", ""
				switch step {
				case "create":
					body = "42"
				case "poll":
					body = `[{"id":42,"state":"SUCCESS"}]`
				case "lookup":
					b, _ := json.Marshal([]map[string]any{{"id": 7, "name": name}})
					body = string(b)
				case "update":
					body = `{}`
				}
				if step == tc.step {
					if tc.lose {
						return nil, errors.Join(io.EOF, errors.New("fixture-secret"))
					}
					status, body, media = tc.status, tc.body, tc.media
				}
				header := http.Header{"Content-Type": []string{media}}
				if status == 307 {
					header.Set("Location", r.URL.String())
				}
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: header, ContentLength: int64(len(body))}, nil
			})
			d, e := New(Config{BaseURL: "https://fixture.example.test", APIKey: "fixture", API: APIREST, HTTPClient: &http.Client{Transport: transport}, JobTimeout: time.Second, pollEvery: time.Millisecond})
			if e != nil {
				t.Fatal(e)
			}
			e = d.Install(t.Context(), wsCert)
			if (e == nil) != tc.success || errors.Is(e, certpush.ErrOutcomeUnknown) != tc.unknown {
				t.Fatalf("wrong outcome: %v", e)
			}
			if e != nil && strings.Contains(e.Error(), "fixture-secret") {
				t.Fatal("raw device response leaked")
			}
			if counts[tc.step] != 1 || counts["create"] != 1 || counts["update"] > 1 || (!tc.success && counts["restart"] != 0) {
				t.Fatalf("unexpected mutation count: %v", counts)
			}
			if tc.lose && !errors.Is(e, io.EOF) {
				t.Fatal("lost cause not retained")
			}
		})
	}
}
