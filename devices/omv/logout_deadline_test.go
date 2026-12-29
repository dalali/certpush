package omv

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
)

type logoutTestTransport func(*http.Request) (*http.Response, error)

func (f logoutTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestCanceledConfigReadStillUsesBoundedLogout(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	const session = "fixture-session"
	var calls []string
	client := &http.Client{Transport: logoutTestTransport(func(r *http.Request) (*http.Response, error) {
		defer r.Body.Close()
		var req struct{ Service, Method string }
		if r.URL.Path != "/rpc.php" || r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&req) != nil {
			t.Fatal("unexpected RPC request")
		}
		call := req.Service + "." + req.Method
		calls = append(calls, call)
		switch call {
		case "Session.login":
			header := http.Header{}
			header.Add("Set-Cookie", "session="+session+"; Path=/; Secure")
			return &http.Response{StatusCode: 200, Header: header, Body: io.NopCloser(strings.NewReader(`{"response":{"authenticated":true},"error":null}`))}, nil
		case "WebGui.getSettings":
			cancel()
			return nil, r.Context().Err()
		case "Session.logout":
			deadline, ok := r.Context().Deadline()
			left := time.Until(deadline)
			if !ok || left <= 0 || left > 5*time.Second || r.Context().Err() != nil {
				t.Fatal("logout lacks its own live bounded context")
			}
			cookie, err := r.Cookie("session")
			if err != nil || cookie.Value != session {
				t.Fatal("logout did not retain the established session")
			}
			return nil, context.DeadlineExceeded
		default:
			t.Fatal("unexpected RPC action")
			return nil, errors.New("unexpected RPC action")
		}
	})}
	d, err := New(Config{BaseURL: "https://fixture.example.test", Username: "fixture", Password: "fixture", HTTPClient: client})
	if err != nil {
		t.Fatal(err)
	}
	err = d.Install(ctx, cert())
	if !errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("logout changed original result: %v", err)
	}
	if !reflect.DeepEqual(calls, []string{"Session.login", "WebGui.getSettings", "Session.logout"}) {
		t.Fatal("unexpected RPC sequence")
	}
}
