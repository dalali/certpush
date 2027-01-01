package fakedev

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
)

// The JetKVM fake's fixed settings: an API token for each role.
const (
	kvmAdmin   = "certpush-fake-admin-token"
	kvmControl = "certpush-fake-control-token"
	kvmView    = "certpush-fake-view-token"
)

// The numbers of JSON-RPC and the ones that JetKVM's API adds.
const (
	rpcNotARequest = -32700
	rpcNoMethod    = -32601
	rpcFailed      = -32603
	kvmNoToken     = -32001
	kvmOtherRole   = -32002
	kvmAPIOff      = -32004
)

// Written from these public documents:
//   - https://github.com/jetkvm/kvm/blob/release/0.5.12/API.md (one request in each call; the token's three roles; 401, 403 and the error numbers; a method that fails or doesn't exist still answers 200)
//   - https://www.jsonrpc.org/specification
//
// What they leave open, and what this fake does:
//   - What setTLSState checks: here the certificate and its key must fit
//     together, and anything else is a method that failed.
//   - When a new certificate is served: here for the next connection, with
//     no restart. It stays after one.
//   - How large a certificate may be: here 256 KB.
//   - The words of errors: this fake's own.
func init() {
	register(Info{
		Name:     "jetkvm",
		Verified: true,
		Faults: []Fault{
			{"login", "the token is unknown or has expired (HTTP 401)"},
			{"api-off", "API access is switched off (HTTP 403)"},
			{"import", "setting the certificate fails"},
			{"import-cut", "the certificate is set, but the connection drops before the answer"},
			{"import-not-taken", "the connection drops before the certificate is set"},
			{"busy", "the web server answers HTTP 503 and sets nothing"},
			{"old-firmware", "the method doesn't exist"},
			{"garbled", "the certificate is set, but the answer isn't JSON"},
		},
	}, newJetKVM)
}

type jetKVM struct {
	e *Fake

	mu   sync.Mutex
	mode string
}

func newJetKVM(e *Fake) (model, error) { return &jetKVM{e: e, mode: "self-signed"}, nil }

func (k *jetKVM) env(url string) []string {
	return []string{"CERTPUSH_JETKVM_URL=" + url, "CERTPUSH_JETKVM_ADMIN_TOKEN=" + kvmAdmin,
		"CERTPUSH_JETKVM_CA_FILE=" + k.e.trustFile}
}

func (k *jetKVM) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	var id json.RawMessage = []byte("null")
	answer := func(status int, field string, v any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": id, field: v})
	}
	fail := func(status, code int, msg string) {
		answer(status, "error", map[string]any{"code": code, "message": "fake: " + msg})
	}
	if r.URL.Path != "/api/rpc" || r.Method != http.MethodPost {
		k.e.log.printf("%s %s", r.Method, r.URL.Path)
		http.NotFound(w, r)
		return
	}
	token := r.Header.Get("Authorization")
	admin := token == "Bearer "+kvmAdmin
	switch {
	case k.e.flt.on("api-off"):
		fail(http.StatusForbidden, kvmAPIOff, "API access is off")
		return
	case k.e.flt.on("login") || !admin && token != "Bearer "+kvmControl && token != "Bearer "+kvmView:
		fail(http.StatusUnauthorized, kvmNoToken, "no such token")
		return
	case k.e.flt.on("busy"):
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	var call struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Method  string          `json:"method"`
		Params  struct {
			State struct {
				Mode        string `json:"mode"`
				Certificate string `json:"certificate"`
				PrivateKey  string `json:"privateKey"`
			} `json:"state"`
		} `json:"params"`
	}
	if err != nil || json.Unmarshal(data, &call) != nil || call.JSONRPC != "2.0" || call.Method == "" {
		fail(http.StatusBadRequest, rpcNotARequest, "not one request")
		return
	}
	if len(call.ID) > 0 {
		id = call.ID
	}
	k.e.log.printf("POST %s method=%s", r.URL.Path, call.Method)
	k.mu.Lock()
	defer k.mu.Unlock()
	switch {
	case k.e.flt.on("old-firmware") || call.Method != "getTLSState" && call.Method != "setTLSState":
		fail(http.StatusOK, rpcNoMethod, "no such method")
		return
	case !admin:
		fail(http.StatusForbidden, kvmOtherRole, "this needs an admin's token")
		return
	case call.Method == "getTLSState":
		answer(http.StatusOK, "result", map[string]any{"mode": k.mode})
		return
	case k.e.flt.on("import-not-taken"):
		cut(w)
		return
	}
	st := call.Params.State
	pair, err := tls.X509KeyPair([]byte(st.Certificate), []byte(st.PrivateKey))
	if k.e.flt.on("import") || st.Mode != "custom" || err != nil || len(st.Certificate) > 256<<10 {
		fail(http.StatusOK, rpcFailed, "the certificate isn't taken")
		return
	}
	k.mode = st.Mode
	k.e.web.swap(pair)
	switch {
	case k.e.flt.on("import-cut"):
		cut(w)
	case k.e.flt.on("garbled"):
		fmt.Fprint(w, "fake: done")
	default:
		answer(http.StatusOK, "result", nil)
	}
}
