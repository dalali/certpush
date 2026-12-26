package fakedev

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The BIG-IP fake's fixed settings.
const (
	f5User      = "admin"
	f5Password  = "certpush-fake"
	f5Profile   = "/Common/www-clientssl"
	f5Downloads = "/var/config/rest/downloads/"
	f5Chunk     = 1 << 20
)

// Written from these public documents:
//   - https://cdn.f5.com/websites/devcentral.f5.com/downloads/icontrol-rest-api-user-guide-15-1-0.pdf (error answers, PATCH, the X-F5-REST-Coordination-Id header, the transaction states)
//   - https://clouddocs.f5.com/training/community/automation/html/class01/module1/lab6.html (transactions, their 120 seconds)
//   - https://clouddocs.f5.com/api/icontrol-rest/APIRef_tm_sys_file_ssl-cert.html
//   - https://clouddocs.f5.com/cli/tmsh-reference/latest/modules/sys/sys_file_ssl-key.html
//   - https://community.f5.com/t/demystifying-icontrol-rest-part-5-transferring-files/67977 (uploads, Content-Range, the 1 MB chunk limit)
//   - https://community.f5.com/discussions/technicalforum/rotate-ssl-cert-and-encrypted-key-with-icontrol-rest-api/256667 (a key and certificate that do not match are refused)
//
// What F5's iControl REST user guide shows, in its transactions chapter: a
// new transaction reads STARTED; a commit is a PATCH with state VALIDATING;
// a transaction ends COMPLETED or FAILED, the latter rolled back. The lab
// page gives COMPLETED and the 120 seconds. Where the
// documents are silent, this fake makes its own choices:
//   - An open transaction keeps reading STARTED until it is committed (this
//     fake's own choice: the user guide shows STARTED for a new one).
//   - By default a commit answers once it is over (this fake's own choice):
//     HTTP 200 with state COMPLETED, or HTTP 400 with the first error, and
//     nothing changed.
//     The uploaded files are read at commit time, so a missing one is such
//     an error. Afterwards the transaction is gone and reads 404 (this fake's
//     own choice).
//   - How long a commit takes (this fake's own choice): with Options.JobTime
//     set, or the commit-hangs and import-later faults, the commit answers
//     VALIDATING and the transaction ends, COMPLETED or FAILED as in the user guide,
//     when its state is read after JobTime. Only then are the uploaded files
//     read, so they must still be there. Such a transaction stays readable
//     with its end state.
//   - The upload-answer-lost fault drops the connection after a partial
//     staging write. This is a synthetic transport failure, not an API reply.
//   - The commit-answer-lost and commit-not-taken faults are network events,
//     not device behaviour: the connection drops after the commit is applied
//     at once (even with JobTime set), or before anything is done.
//   - The words of errors: this fake's own.
//   - Transactions don't expire here; on a BIG-IP they do after 120 seconds.
func init() {
	register(Info{
		Name: "bigip",
		Faults: []Fault{
			{"login", "the user name and password are refused (HTTP 401)"},
			{"upload", "file uploads fail (HTTP 500)"},
			{"upload-answer-lost", "the connection drops after part of a file is staged"},
			{"import", "committing a transaction fails and changes nothing"},
			{"import-later", "a committed transaction is taken, then ends FAILED and changes nothing"},
			{"commit-hangs", "a committed transaction stays VALIDATING and never ends"},
			{"commit-answer-lost", "a commit is applied (COMPLETED), but the connection drops before the answer"},
			{"commit-not-taken", "a commit's connection drops before anything is applied, so the transaction stays open"},
			{"profile", "changing the client SSL profile is refused"},
			{"save", "saving the configuration fails"},
		},
	}, newBigIP)
}

// f5File is an SSL key or certificate file object.
type f5File struct {
	data []byte
	kind string // key type in BIG-IP's words, "rsa-private" or "ec-private"
}

// f5State is the configuration a transaction changes all at once.
type f5State struct {
	files map[string]f5File // "ssl-key/Common/name" -> object
	chain []map[string]any  // the client SSL profile's certKeyChain
}

func (s f5State) clone() f5State {
	c := f5State{files: maps.Clone(s.files)}
	for _, e := range s.chain {
		c.chain = append(c.chain, maps.Clone(e))
	}
	return c
}

type f5Op struct {
	method, path string
	body         map[string]any
}

type bigIP struct {
	e  *Fake
	vs *webServer // the virtual server

	mu      sync.Mutex
	state   f5State
	uploads map[string][]byte
	txs     map[int64][]f5Op
	done    map[int64]*f5Commit // committed transactions
	nextTx  int64
}

// f5Commit is a committed transaction that ends later.
type f5Commit struct {
	ops         []f5Op
	at          time.Time // when it may end
	hangs, fail bool
	state       string // VALIDATING until it ends
	reason      string
}

// f5Error is an iControl REST error answer.
type f5Error struct {
	code int
	msg  string
}

func newBigIP(e *Fake) (model, error) {
	first, err := factoryCert("bigip-virtual-server")
	if err != nil {
		return nil, err
	}
	key, err := x509.MarshalPKCS8PrivateKey(first.PrivateKey)
	if err != nil {
		return nil, err
	}
	b := &bigIP{e: e, uploads: map[string][]byte{}, txs: map[int64][]f5Op{}, done: map[int64]*f5Commit{}, nextTx: 1700000000}
	b.state = f5State{
		files: map[string]f5File{
			"ssl-cert/Common/default.crt": {data: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: first.Certificate[0]})},
			"ssl-key/Common/default.key":  {data: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), kind: "rsa-private"},
		},
		chain: []map[string]any{{"name": "default", "cert": "/Common/default.crt", "key": "/Common/default.key", "ocspStapling": "disabled"}},
	}
	b.vs, err = e.listen(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintln(w, "certpush BIG-IP fake: virtual server using "+f5Profile)
	}), first)
	return b, err
}

func (b *bigIP) env(url string) []string {
	return []string{"CERTPUSH_BIGIP_URL=" + url, "CERTPUSH_BIGIP_USERNAME=" + f5User, "CERTPUSH_BIGIP_PASSWORD=" + f5Password,
		"CERTPUSH_BIGIP_PROFILE=" + f5Profile, "CERTPUSH_BIGIP_VERIFY_ADDR=" + b.vs.addr, "CERTPUSH_BIGIP_INSECURE=true"}
}

func (b *bigIP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=UTF-8")
	txID := r.Header.Get("X-F5-REST-Coordination-Id")
	note := ""
	if txID != "" {
		note = " in transaction " + strconv.Quote(txID)
	}
	b.e.log.printf("%s %s%s", r.Method, r.URL.EscapedPath(), note)
	user, pass, _ := r.BasicAuth()
	if user != f5User || pass != f5Password || b.e.flt.on("login") {
		f5Fail(w, f5Error{401, "fake: login refused"})
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if name, ok := strings.CutPrefix(r.URL.Path, "/mgmt/shared/file-transfer/uploads/"); ok && r.Method == http.MethodPost {
		b.upload(w, r, name)
		return
	}
	var body map[string]any
	data, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if len(data) > 0 && json.Unmarshal(data, &body) != nil {
		f5Fail(w, f5Error{400, "fake: not readable JSON"})
		return
	}
	op := f5Op{r.Method, r.URL.Path, body}
	switch {
	case r.URL.Path == "/mgmt/tm/transaction" || strings.HasPrefix(r.URL.Path, "/mgmt/tm/transaction/"):
		b.transaction(w, op, txID)
	case r.URL.Path == "/mgmt/tm/util/unix-rm" && r.Method == http.MethodPost:
		f, _ := body["utilCmdArgs"].(string)
		if name, ok := strings.CutPrefix(f, f5Downloads); ok {
			delete(b.uploads, name)
		}
		f5Write(w, map[string]any{"kind": "tm:util:unix-rm:runstate", "command": "run", "utilCmdArgs": f})
	case r.URL.Path == "/mgmt/tm/sys/config" && r.Method == http.MethodPost:
		if b.e.flt.on("save") {
			f5Fail(w, f5Error{500, "fake: not saved"})
			return
		}
		f5Write(w, map[string]any{"kind": "tm:sys:config:savestate", "command": body["command"]})
	case txID != "" && r.Method != http.MethodGet:
		id, _ := strconv.ParseInt(txID, 10, 64)
		if _, ok := b.txs[id]; !ok {
			f5Fail(w, f5Error{404, "fake: no transaction " + txID})
			return
		}
		b.txs[id] = append(b.txs[id], op)
		f5Write(w, map[string]any{"method": op.method, "evalOrder": len(b.txs[id])})
	case r.Method == http.MethodGet:
		b.get(w, r.URL.Path)
	default:
		next := b.state.clone()
		if err := b.apply(&next, op); err != nil {
			f5Fail(w, *err)
			return
		}
		if err := next.check(); err != nil {
			f5Fail(w, *err)
			return
		}
		b.use(next)
		b.get(w, f5Path(op))
	}
}

func f5Fail(w http.ResponseWriter, e f5Error) {
	w.WriteHeader(e.code)
	_ = json.NewEncoder(w).Encode(map[string]any{"code": e.code, "message": e.msg, "errorStack": []string{}, "apiError": 3})
}

func f5Write(w http.ResponseWriter, v any) { _ = json.NewEncoder(w).Encode(v) }

// upload takes a file in chunks of at most 1 MB.
func (b *bigIP) upload(w http.ResponseWriter, r *http.Request, name string) {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, f5Chunk))
	if err != nil {
		f5Fail(w, f5Error{400, "fake: Chunk is larger than 1 MB."})
		return
	}
	var from, to, size int
	if n, _ := fmt.Sscanf(r.Header.Get("Content-Range"), "%d-%d/%d", &from, &to, &size); n != 3 || to-from+1 != len(data) || to >= size {
		f5Fail(w, f5Error{400, "fake: Content-Range does not match the data sent."})
		return
	}
	if b.e.flt.on("upload-answer-lost") {
		b.uploads[name] = append([]byte(nil), data[:len(data)/2]...)
		cut(w)
		return
	}
	if b.e.flt.on("upload") {
		// A failed upload may still leave part of the file behind.
		b.uploads[name] = data[:len(data)/2]
		f5Fail(w, f5Error{500, "fake: file not saved"})
		return
	}
	if from != 0 && from != len(b.uploads[name]) {
		f5Fail(w, f5Error{400, "fake: Chunk is out of order."})
		return
	}
	b.uploads[name] = append(b.uploads[name][:from:from], data...)
	f5Write(w, map[string]any{"remainingByteCount": size - to - 1, "totalByteCount": size, "localFilePath": f5Downloads + name})
}

func (b *bigIP) transaction(w http.ResponseWriter, op f5Op, header string) {
	if op.path == "/mgmt/tm/transaction" && op.method == http.MethodPost {
		b.nextTx++
		b.txs[b.nextTx] = nil
		f5Write(w, map[string]any{"transId": b.nextTx, "state": "STARTED", "timeoutSeconds": 120, "asyncExecution": false, "validateOnly": false, "kind": "tm:transactionstate"})
		return
	}
	id, _ := strconv.ParseInt(path.Base(op.path), 10, 64)
	if c, ok := b.done[id]; ok {
		if op.method != http.MethodGet {
			f5Fail(w, f5Error{400, fmt.Sprintf("fake: transaction %d is already committed", id)})
			return
		}
		b.end(c)
		a := map[string]any{"transId": id, "state": c.state, "kind": "tm:transactionstate"}
		if c.reason != "" {
			a["failureReason"] = c.reason
		}
		f5Write(w, a)
		return
	}
	ops, ok := b.txs[id]
	if !ok {
		f5Fail(w, f5Error{404, fmt.Sprintf("fake: no transaction %s", path.Base(op.path))})
		return
	}
	switch {
	case op.method == http.MethodGet:
		f5Write(w, map[string]any{"transId": id, "state": "STARTED"})
	case op.method != http.MethodPatch || op.body["state"] != "VALIDATING":
		f5Fail(w, f5Error{400, "fake: This fake only knows PATCH with state VALIDATING."})
	case header != "":
		f5Fail(w, f5Error{400, fmt.Sprintf("fake: transaction %d can't be committed from inside itself", id)})
	case b.e.flt.on("commit-not-taken"):
		// Dropped before anything is done: the transaction stays open.
		cut(w)
	case !b.e.flt.on("commit-answer-lost") && (b.e.opt.JobTime > 0 || b.e.flt.on("commit-hangs") || b.e.flt.on("import-later")):
		// Taken now, done later: see the notes at the top.
		delete(b.txs, id)
		b.done[id] = &f5Commit{ops: ops, at: time.Now().Add(b.e.opt.JobTime), hangs: b.e.flt.on("commit-hangs"), fail: b.e.flt.on("import-later"), state: "VALIDATING"}
		f5Write(w, map[string]any{"transId": id, "state": "VALIDATING", "kind": "tm:transactionstate"})
	default:
		delete(b.txs, id)
		var refuse *f5Error
		if b.e.flt.on("import") {
			refuse = &f5Error{400, "fake: refused by the import fault"}
		}
		if err := b.commit(ops, refuse); err != nil {
			f5Fail(w, f5Error{400, "fake: nothing changed: " + err.msg})
			return
		}
		if b.e.flt.on("commit-answer-lost") {
			// Applied, then dropped before the answer.
			cut(w)
			return
		}
		f5Write(w, map[string]any{"transId": id, "state": "COMPLETED", "kind": "tm:transactionstate"})
	}
}

// commit applies a transaction's operations all at once, or none of them.
// refuse, when set, is the error for a transaction that would otherwise
// have gone through.
func (b *bigIP) commit(ops []f5Op, refuse *f5Error) *f5Error {
	next := b.state.clone()
	for _, o := range ops {
		if err := b.apply(&next, o); err != nil {
			return err
		}
	}
	if err := next.check(); err != nil {
		return err
	}
	if refuse != nil {
		return refuse
	}
	b.use(next)
	return nil
}

// end finishes a committed transaction once its time has come.
func (b *bigIP) end(c *f5Commit) {
	if c.state != "VALIDATING" || c.hangs || time.Now().Before(c.at) {
		return
	}
	var refuse *f5Error
	if c.fail {
		refuse = &f5Error{400, "fake: refused by the import-later fault"}
	}
	if err := b.commit(c.ops, refuse); err != nil {
		c.state, c.reason = "FAILED", "fake: nothing changed: "+err.msg
		return
	}
	c.state = "COMPLETED"
}

// f5Name turns the last part of a URL (~Common~name, or name) into a full
// path, /Common/name.
func f5Name(s string) string {
	if strings.HasPrefix(s, "~") {
		return strings.ReplaceAll(s, "~", "/")
	}
	return "/Common/" + s
}

// f5Path is where the object an operation made or changed can be read.
func f5Path(op f5Op) string {
	if name, ok := op.body["name"].(string); ok && op.method == http.MethodPost {
		return op.path + "/~Common~" + name
	}
	return op.path
}

// apply makes one change to s.
func (b *bigIP) apply(s *f5State, op f5Op) *f5Error {
	const fileBase, profBase = "/mgmt/tm/sys/file/", "/mgmt/tm/ltm/profile/client-ssl/"
	if rest, ok := strings.CutPrefix(op.path, fileBase); ok {
		kind, name, named := strings.Cut(rest, "/")
		if kind != "ssl-key" && kind != "ssl-cert" {
			return &f5Error{404, "fake: unknown path " + op.path}
		}
		what := kind
		var full string
		switch {
		case op.method == http.MethodPost && !named:
			n, _ := op.body["name"].(string)
			if n == "" {
				return &f5Error{400, "fake: name is missing"}
			}
			full = "/Common/" + n
			if _, dup := s.files[kind+full]; dup {
				return &f5Error{409, fmt.Sprintf("fake: there already is a %s %s", what, full)}
			}
		case op.method == http.MethodPatch && named:
			full = f5Name(name)
			if _, have := s.files[kind+full]; !have {
				return &f5Error{404, fmt.Sprintf("fake: there is no %s %s", what, full)}
			}
		default:
			return &f5Error{400, "fake: This fake only creates (POST) and modifies (PATCH) file objects."}
		}
		src, _ := op.body["sourcePath"].(string)
		u, err := url.Parse(src)
		if err != nil || u.Scheme != "file" || !strings.HasPrefix(u.Path, f5Downloads) {
			return &f5Error{400, "fake: This fake only takes a sourcePath of file:" + f5Downloads + "<name>."}
		}
		data, have := b.uploads[strings.TrimPrefix(u.Path, f5Downloads)]
		if !have {
			return &f5Error{400, "fake: not uploaded: " + u.Path}
		}
		f, ferr := f5Read(kind, data)
		if ferr != nil {
			return ferr
		}
		s.files[kind+full] = f
		return nil
	}
	if name, ok := strings.CutPrefix(op.path, profBase); ok && op.method == http.MethodPatch {
		if f5Name(name) != f5Profile {
			return &f5Error{404, fmt.Sprintf("fake: there is no profile %s", f5Name(name))}
		}
		if b.e.flt.on("profile") {
			return &f5Error{403, "fake: refused by the profile fault"}
		}
		list, ok := op.body["certKeyChain"].([]any)
		if !ok {
			return &f5Error{400, "fake: This fake only changes certKeyChain."}
		}
		s.chain = nil
		for _, v := range list {
			e, _ := v.(map[string]any)
			for k := range e {
				if strings.HasSuffix(k, "Reference") {
					return &f5Error{400, fmt.Sprintf("fake: %q is a link, not a setting", k)}
				}
			}
			s.chain = append(s.chain, maps.Clone(e))
		}
		return nil
	}
	return &f5Error{404, "fake: unknown path " + op.path}
}

// f5Read checks an uploaded key or certificate.
func f5Read(kind string, data []byte) (f5File, *f5Error) {
	certs, rest := splitPEM(data)
	if kind == "ssl-cert" {
		for _, c := range certs {
			if _, err := x509.ParseCertificate(c.Bytes); err != nil {
				certs = nil
				break
			}
		}
		if len(certs) == 0 {
			return f5File{}, &f5Error{400, "fake: The file is not a readable PEM certificate."}
		}
		return f5File{data: slices.Clone(data)}, nil
	}
	i := slices.IndexFunc(rest, func(b *pem.Block) bool { return strings.HasSuffix(b.Type, "PRIVATE KEY") })
	if i < 0 {
		return f5File{}, &f5Error{400, "fake: The file is not a readable PEM private key."}
	}
	k := rest[i].Bytes
	if _, err := x509.ParsePKCS1PrivateKey(k); err == nil {
		return f5File{slices.Clone(data), "rsa-private"}, nil
	}
	if _, err := x509.ParseECPrivateKey(k); err == nil {
		return f5File{slices.Clone(data), "ec-private"}, nil
	}
	p8, err := x509.ParsePKCS8PrivateKey(k)
	if err != nil {
		return f5File{}, &f5Error{400, "fake: The file is not a readable, unencrypted PEM private key."}
	}
	typ := fmt.Sprintf("%T", p8)
	switch typ {
	case "*rsa.PrivateKey":
		typ = "rsa-private"
	case "*ecdsa.PrivateKey":
		typ = "ec-private"
	default:
		return f5File{}, &f5Error{400, "fake: Unsupported key type."}
	}
	return f5File{slices.Clone(data), typ}, nil
}

// certs builds what the virtual server serves from the profile.
func (s f5State) certs() ([]tls.Certificate, *f5Error) {
	var out []tls.Certificate
	types := map[string]bool{}
	for _, e := range s.chain {
		str := func(k string) string { v, _ := e[k].(string); return v }
		cert, ok := s.files["ssl-cert"+str("cert")]
		if !ok {
			return nil, &f5Error{400, fmt.Sprintf("fake: the profile needs %s, which isn't there", str("cert"))}
		}
		key, ok := s.files["ssl-key"+str("key")]
		if !ok {
			return nil, &f5Error{400, fmt.Sprintf("fake: the profile needs %s, which isn't there", str("key"))}
		}
		bundle := slices.Clone(cert.data)
		if c := str("chain"); c != "" && c != "none" {
			chain, ok := s.files["ssl-cert"+c]
			if !ok {
				return nil, &f5Error{400, fmt.Sprintf("fake: the profile needs %s, which isn't there", c)}
			}
			bundle = append(append(bundle, '\n'), chain.data...)
		}
		pair, err := tls.X509KeyPair(bundle, key.data)
		if err != nil {
			return nil, &f5Error{400, fmt.Sprintf("fake: in profile %s, key %s belongs to another certificate than %s", f5Profile, str("key"), str("cert"))}
		}
		if types[key.kind] {
			return nil, &f5Error{400, fmt.Sprintf("fake: Profile %s has two certificates with the same key type (%s).", f5Profile, key.kind)}
		}
		types[key.kind] = true
		out = append(out, pair)
	}
	if len(out) == 0 {
		return nil, &f5Error{400, fmt.Sprintf("fake: Profile %s needs a certificate and key.", f5Profile)}
	}
	return out, nil
}

func (s f5State) check() *f5Error {
	_, err := s.certs()
	return err
}

// use makes s the running configuration; new connections to the virtual
// server get its certificates.
func (b *bigIP) use(s f5State) {
	b.state = s
	if certs, err := s.certs(); err == nil {
		b.vs.swap(certs...)
		b.e.log.printf("virtual server serves %s", describe(certs[0]))
	}
}

func (b *bigIP) get(w http.ResponseWriter, p string) {
	if name, ok := strings.CutPrefix(p, "/mgmt/tm/ltm/profile/client-ssl/"); ok && f5Name(name) == f5Profile {
		var chain []map[string]any
		for _, e := range b.state.chain {
			e = maps.Clone(e)
			for k, kind := range map[string]string{"cert": "ssl-cert", "key": "ssl-key", "chain": "ssl-cert"} {
				if v, ok := e[k].(string); ok {
					e[k+"Reference"] = map[string]string{"link": "https://localhost/mgmt/tm/sys/file/" + kind + "/" + strings.ReplaceAll(v, "/", "~")}
				}
			}
			chain = append(chain, e)
		}
		f5Write(w, map[string]any{"kind": "tm:ltm:profile:client-ssl:client-sslstate", "name": path.Base(f5Profile), "fullPath": f5Profile, "certKeyChain": chain})
		return
	}
	if rest, ok := strings.CutPrefix(p, "/mgmt/tm/sys/file/"); ok {
		kind, name, _ := strings.Cut(rest, "/")
		if f, ok := b.state.files[kind+f5Name(name)]; ok {
			a := map[string]any{"kind": "tm:sys:file:" + kind + ":" + kind + "state", "name": path.Base(f5Name(name)), "partition": "Common", "fullPath": f5Name(name)}
			if f.kind != "" {
				a["keyType"] = f.kind
			}
			f5Write(w, a)
			return
		}
		f5Fail(w, f5Error{404, fmt.Sprintf("fake: there is no file %s", f5Name(name))})
		return
	}
	f5Fail(w, f5Error{404, "fake: unknown path " + p})
}
