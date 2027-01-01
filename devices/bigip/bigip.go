// Package bigip installs a certificate on an F5 BIG-IP through iControl
// REST: it uploads the certificate, key and chain, creates or replaces the
// SSL key and certificate objects with the same names in one iControl REST
// transaction, optionally points a client SSL profile at them, and saves
// the configuration.
//
// The transaction matters on renewal: replacing an in-use key on its own
// fails with error 01070317 (key and certificate don't match, F5 KB
// K37982927), so the key and certificate must change together, as F5's own
// bigip_ssl_key_cert Ansible module and Terraform provider do.
//
// A transaction counts as applied only when the device reports COMPLETED.
// When a commit reply is lost or the run is canceled during commit or polling,
// certpush reads the transaction state again. While the run is active, it
// waits for a pending transaction within a time limit. FAILED means the
// transaction was not applied; a transaction that is still pending or whose
// final state cannot be confirmed may still take effect. In that case,
// Install leaves the uploaded files for the device, stops before changing
// the profile or saving, and reports the unconfirmed outcome. Each install
// uses its own upload names so concurrent installs do not share files.
// Once the transaction is complete, a failed or interrupted profile update
// or save is a partial install, not a refusal of the whole install.
package bigip

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
	"github.com/dalali/certpush/internal/envcfg"
	"github.com/dalali/certpush/internal/httpx"
)

// Config holds the settings for one BIG-IP.
type Config struct {
	// BaseURL is the management address, for example https://bigip01.example.com.
	BaseURL  string
	Username string
	Password string
	// ObjectName names the SSL objects: <name>.crt, <name>.key, <name>-chain.crt.
	// Default "certpush".
	ObjectName string
	// Profile, when set, is the client SSL profile (for example
	// "/Common/www-clientssl") to point at them. Only the profile's entry
	// with the same key type (RSA or ECDSA) is replaced; other entries stay.
	Profile string
	// VerifyAddr is the virtual server address (host:port) for 'verify'.
	VerifyAddr string
	// Save saves the configuration afterwards. ConfigFromEnv defaults it to
	// true; callers of New must set it, since false leaves the change unsaved
	// and lost on reboot.
	Save       bool
	Insecure   bool
	HTTPClient *http.Client

	// commitWait bounds the wait for a committed transaction to end, and
	// pollEvery is the pause between reads of its state. Tests shorten them.
	commitWait, pollEvery time.Duration
	// cleanupWait bounds all removal requests together. Tests shorten it.
	cleanupWait time.Duration
}

// EnvVars lists the settings for 'certpush devices'.
var EnvVars = []string{"CERTPUSH_BIGIP_URL", "CERTPUSH_BIGIP_USERNAME", "CERTPUSH_BIGIP_PASSWORD",
	"CERTPUSH_BIGIP_OBJECT_NAME (optional, default certpush)", "CERTPUSH_BIGIP_PROFILE (optional, client SSL profile)",
	"CERTPUSH_BIGIP_VERIFY_ADDR (optional, virtual server host:port)", "CERTPUSH_BIGIP_SAVE (optional, default true)",
	"CERTPUSH_BIGIP_INSECURE (optional)"}

// ConfigFromEnv reads the CERTPUSH_BIGIP_* variables.
func ConfigFromEnv() (Config, error) {
	r := envcfg.New("bigip", "BIGIP")
	c := Config{
		BaseURL:    r.Str("URL", true),
		Username:   r.Str("USERNAME", true),
		Password:   r.Str("PASSWORD", true),
		ObjectName: r.Default("OBJECT_NAME", "certpush"),
		Profile:    r.Str("PROFILE", false),
		VerifyAddr: r.Str("VERIFY_ADDR", false),
		Save:       r.Bool("SAVE", true),
		Insecure:   r.Bool("INSECURE", false),
	}
	return c, r.Err()
}

// Device is a BIG-IP.
type Device struct {
	cfg    Config
	base   *url.URL
	client *http.Client

	// note is what Note says about the last Install; noteMu guards it,
	// since Note may be read while another Install runs.
	noteMu sync.Mutex
	note   string
}

// Note says what is left to do after an install that worked: uploaded
// copies of the files, the private key among them, that may still be in the
// REST downloads folder. Fixed words and certpush's own file names only.
func (d *Device) Note() string {
	d.noteMu.Lock()
	defer d.noteMu.Unlock()
	return d.note
}

// leftNote is the note for uploaded copies whose removal wasn't confirmed.
func leftNote(left []string) string {
	if len(left) == 0 {
		return ""
	}
	return "bigip: the certificate is installed, but removing its uploaded copies wasn't confirmed; they may still be on the device and hold the private key: remove " +
		strings.Join(left, ", ") + " (for example with `rm` in the BIG-IP shell); certpush's own copies only, nothing else in that folder"
}

var _ certpush.Uploader = (*Device)(nil)

// New returns a BIG-IP device.
func New(cfg Config) (*Device, error) {
	u, err := httpx.ParseBase("bigip", cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	if cfg.ObjectName == "" {
		cfg.ObjectName = "certpush"
	}
	if cfg.commitWait <= 0 {
		// A BIG-IP drops a transaction it hasn't finished within 120
		// seconds, so a little longer than that is enough.
		cfg.commitWait = 150 * time.Second
	}
	if cfg.pollEvery <= 0 {
		cfg.pollEvery = time.Second
	}
	client := cfg.HTTPClient
	if client == nil {
		client = httpx.Client(cfg.Insecure)
	} else {
		// A caller's own client gets the same rule on redirects.
		client = httpx.SameHostRedirects(client)
	}
	return &Device{cfg: cfg, base: u, client: client}, nil
}

// Name implements certpush.Device.
func (d *Device) Name() string { return "bigip" }

// Address implements certpush.Device.
func (d *Device) Address() string {
	if d.cfg.VerifyAddr != "" {
		if _, _, err := net.SplitHostPort(d.cfg.VerifyAddr); err == nil {
			return d.cfg.VerifyAddr
		}
		return net.JoinHostPort(d.cfg.VerifyAddr, "443")
	}
	return httpx.HostPort(d.base, "443")
}

func (d *Device) api(ctx context.Context, method, path string, body any) error {
	return d.call(ctx, method, path, "", body, nil)
}

// call sends one iControl REST request; transID, when set, queues it in
// that transaction.
func (d *Device) call(ctx context.Context, method, path, transID string, body, out any) error {
	req, _ := http.NewRequest(method, "http://x", nil)
	req.SetBasicAuth(d.cfg.Username, d.cfg.Password)
	h := map[string]string{"Authorization": req.Header.Get("Authorization")}
	if transID != "" {
		h["X-F5-REST-Coordination-Id"] = transID
	}
	return httpx.JSON(ctx, d.client, method, d.base.String()+path, h, body, out)
}

const downloads = "/var/config/rest/downloads/"

// object is one SSL key or certificate file object in /Common.
type object struct {
	kind string // "ssl-key" or "ssl-cert"
	name string
	data []byte
	// file is this install's own name for the uploaded copy; see
	// uploadName.
	file string
}

func (d *Device) exists(ctx context.Context, o object) (bool, error) {
	err := d.api(ctx, http.MethodGet, "/mgmt/tm/sys/file/"+o.kind+"/"+tildePath(o.name), nil)
	var se *httpx.StatusError
	if errors.As(err, &se) && se.Code == http.StatusNotFound {
		return false, nil
	}
	return err == nil, err
}

// errUnconfirmed marks an install whose transaction was committed but not
// seen to end: the device may still apply it, or may have done so already.
// Preserve the existing diagnostic while exposing the shared outcome classification.
var errUnconfirmed = withCause(errors.New("outcome unconfirmed"), certpush.ErrOutcomeUnknown)

// stateRead bounds the one extra read of a transaction's state after its
// commit answer was lost or the run was cancelled.
const stateRead = 10 * time.Second

// runSuffix returns 8 hex digits of its own for each install, so the files
// two installs upload at the same time never share a name.
func runSuffix() (string, error) {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// uploadName puts suffix before the extension: certpush.key becomes
// certpush-<suffix>.key.
func uploadName(name, suffix string) string {
	if i := strings.LastIndex(name, "."); i > 0 {
		return name[:i] + "-" + suffix + name[i:]
	}
	return name + "-" + suffix
}

// replaceObjects uploads the files and creates or replaces all objects in one
// transaction, so an in-use key and certificate change together. It returns
// nil only once the device reports the transaction COMPLETED and the run's
// context is still alive.
//
// *left gets the uploaded copies whose removal wasn't confirmed after it
// worked; it is this install's own, not shared with another.
func (d *Device) replaceObjects(ctx context.Context, objs []object, left *[]string) (err error) {
	suffix, err := runSuffix()
	if err != nil {
		return fmt.Errorf("make upload names: %w", err)
	}
	for i := range objs {
		objs[i].file = uploadName(objs[i].name, suffix)
	}
	have := make([]bool, len(objs))
	// Remove whatever was uploaded, even when a later step fails, so the
	// private key isn't left in the downloads folder. The one exception is a
	// commit whose end wasn't seen: the device may still be reading them.
	var uploaded []object
	keep := false
	defer func() {
		if keep {
			return
		}
		notRemoved := d.removeUploads(ctx, uploaded)
		switch {
		case len(notRemoved) == 0:
		case err != nil:
			err = fmt.Errorf("%w; removing the uploaded files wasn't confirmed either: remove %s", err, strings.Join(notRemoved, ", "))
		default:
			*left = notRemoved // the install worked: Note says what to remove
		}
	}()
	for i, o := range objs {
		// Counted before the call: a failed upload may still have written
		// part of the file.
		uploaded = append(uploaded, o)
		if err := d.upload(ctx, o.file, o.data); err != nil {
			return devmsg.Upload("upload "+o.name, err)
		}
		ok, err := d.exists(ctx, o)
		if err != nil {
			return fmt.Errorf("look up %s %s: %w", o.kind, o.name, err)
		}
		have[i] = ok
	}
	var tx struct {
		TransID json.Number `json:"transId"`
	}
	if err := d.call(ctx, http.MethodPost, "/mgmt/tm/transaction", "", map[string]any{}, &tx); err != nil {
		return fmt.Errorf("start transaction: %w", err)
	}
	id := tx.TransID.String()
	if id == "" {
		return fmt.Errorf("start transaction: no transId in the answer")
	}
	for i, o := range objs {
		src := "file://" + downloads + o.file
		var err error
		if have[i] {
			err = d.call(ctx, http.MethodPatch, "/mgmt/tm/sys/file/"+o.kind+"/"+tildePath(o.name), id, map[string]string{"sourcePath": src}, nil)
		} else {
			err = d.call(ctx, http.MethodPost, "/mgmt/tm/sys/file/"+o.kind, id, map[string]string{"name": o.name, "partition": "Common", "sourcePath": src}, nil)
		}
		if err != nil {
			return fmt.Errorf("queue %s %s: %w", o.kind, o.name, err)
		}
	}
	// The commit answers once the work is over, COMPLETED, or with HTTP 400
	// for a transaction that can't be applied. The wait below is only a
	// safety net for a device that answers before the end.
	var res txState
	if err := d.call(ctx, http.MethodPatch, "/mgmt/tm/transaction/"+id, "", map[string]string{"state": "VALIDATING"}, &res); err != nil {
		var se *httpx.StatusError
		if errors.As(err, &se) && validationRefusal(se) {
			// The device turned the commit down; nothing was applied. Only
			// iControl REST's own 400 says so; any other answer (a lapsed
			// login, a timeout, a conflict, a 400 from something in between)
			// may come after the work began, so it is read back.
			return fmt.Errorf("commit transaction %s: %w", id, err)
		}
		// No answer, a dropped connection, a server error or a cancel: it
		// may have been taken all the same, so ask the device.
		return d.settle(ctx, id, "commit transaction: "+err.Error(), err, uploaded, &keep)
	}
	res, err = d.wait(ctx, id, res)
	switch {
	case err != nil && ctx.Err() != nil:
		return d.settle(ctx, id, err.Error(), err, uploaded, &keep)
	case err != nil:
		keep = true
		return unconfirmed(ctx, id, err.Error(), uploaded, err)
	case res.State == "COMPLETED":
		return d.completed(ctx, id)
	case res.State == "FAILED":
		return fmt.Errorf("transaction %s failed: %s", id, devmsg.Short(res.FailureReason))
	default:
		keep = true
		return unconfirmed(ctx, id, fmt.Sprintf("unknown state %q", devmsg.Short(res.State)), uploaded, nil)
	}
}

// completed is the end of a transaction the device reported COMPLETED. The
// new objects are in place; if the run was cancelled meanwhile, the profile
// change and the save that would follow don't happen, and the error says
// so.
func (d *Device) completed(ctx context.Context, id string) error {
	if ctx.Err() == nil {
		return nil
	}
	var skipped []string
	if d.cfg.Profile != "" {
		skipped = append(skipped, "the client SSL profile was not changed")
	}
	if d.cfg.Save {
		skipped = append(skipped, "the configuration was not saved")
	}
	rest := "nothing else was left to do"
	if len(skipped) > 0 {
		rest = strings.Join(skipped, " and ")
	}
	cause := ctx.Err()
	if len(skipped) > 0 {
		return devmsg.OutcomeUnknown("bigip: transaction completed, so the new key and certificate objects are in place, but the run was cancelled, so "+rest+"; inspect the running and saved configuration before retrying", cause)
	}
	return fmt.Errorf("transaction %s completed, so the new key and certificate objects are in place, but the run was cancelled, so %s: %w",
		id, rest, cause)
}

// settle reads the state of transaction id once more, with a short context
// of its own, after its commit answer was lost or the run was cancelled
// while committing or waiting. why and cause say what happened. It sets
// *keep when the uploaded files must stay for the device.
//
// COMPLETED means applied. FAILED means nothing was applied, and the
// uploads go; the error says whether their removal was confirmed. After a
// lost answer, STARTED, VALIDATING and UPDATING (an open transaction, as F5's
// forum shows one before its commit,
// https://community.f5.com/discussions/technicalforum/adding-actions-to-icontrolrest-transaction/159973)
// mean the commit may still be on its way, so the state is read as wait
// does until it ends; a cancelled run doesn't wait. Anything else, a failed
// read, a state that doesn't end in time and a 404 included (certpush can't
// tell then), is unconfirmed, and the files stay.
func (d *Device) settle(ctx context.Context, id, why string, cause error, uploaded []object, keep *bool) error {
	var now txState
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), stateRead)
	err := d.call(rctx, http.MethodGet, "/mgmt/tm/transaction/"+id, "", nil, &now)
	cancel()
	open := func(s string) bool { return s == "STARTED" || s == "VALIDATING" || s == "UPDATING" }
	if err == nil && open(now.State) && ctx.Err() == nil {
		// The answer was lost, not the run: wait for the end, as after a
		// commit answered VALIDATING.
		now, err = d.wait(ctx, id, now)
		if err != nil {
			*keep = true
			return unconfirmed(ctx, id, why+"; then "+err.Error(), uploaded, cause)
		}
	}
	switch {
	case err != nil:
		*keep = true
		return unconfirmed(ctx, id, why+"; reading its state again failed: "+err.Error(), uploaded, cause)
	case now.State == "COMPLETED":
		return d.completed(ctx, id)
	case now.State == "FAILED":
		*keep = true // removed here, so the error can say how that went
		if left := d.removeUploads(ctx, uploaded); len(left) > 0 {
			return fmt.Errorf("transaction %s was not applied (%s; it now reads FAILED), so nothing changed on the device, but removing the uploaded files wasn't confirmed: remove %s: %w",
				id, why, strings.Join(left, ", "), cause)
		}
		return fmt.Errorf("transaction %s was not applied (%s; it now reads FAILED), so nothing changed on the device, and the uploaded files were removed: %w",
			id, why, cause)
	default:
		*keep = true
		return unconfirmed(ctx, id, why+fmt.Sprintf("; it now reads %q", devmsg.Short(now.State)), uploaded, cause)
	}
}

// unconfirmed is the error for a committed transaction whose end certpush
// didn't see. The uploaded files are left where they are, because the
// device may still read them, and the error says so. cause, when set, is
// wrapped too. A caller cancellation can race with a lost reply and be
// absent from the transport error, or occur during the state read. Preserve
// it alongside the actual cause without changing the diagnostic.
func unconfirmed(ctx context.Context, id, why string, uploaded []object, cause error) error {
	var names []string
	for _, o := range uploaded {
		names = append(names, downloads+o.file)
	}
	left := "and once the transaction has ended remove " + strings.Join(names, ", ")
	if len(names) == 0 {
		left = "the uploaded files were already removed"
	}
	outcome := withCause(errUnconfirmed, cause)
	if err := ctx.Err(); err != nil && !errors.Is(outcome, err) {
		outcome = withCause(outcome, err)
	}
	return fmt.Errorf("transaction %s was committed, but certpush could not confirm that it completed (%s), so the profile was not changed "+
		"and the configuration not saved; check the SSL objects on the device, %s: %w",
		id, why, left, outcome)
}

// withCause is err that also unwraps to cause, whose text is already in the
// message around it.
func withCause(err, cause error) error {
	if cause == nil {
		return err
	}
	return &causeErr{err, cause}
}

type causeErr struct{ err, cause error }

func (e *causeErr) Error() string   { return e.err.Error() }
func (e *causeErr) Unwrap() []error { return []error{e.err, e.cause} }

// txState is the part of a transaction's answer certpush reads.
type txState struct {
	State         string `json:"state"`
	FailureReason string `json:"failureReason"`
}

// wait reads the state of committed transaction id until it ends, for at
// most commitWait. A commit can be answered COMPLETED once it has ended (as
// F5's forum thread on transactions shows,
// https://community.f5.com/discussions/technicalforum/adding-actions-to-icontrolrest-transaction/159973),
// so this is a safety net for one that answers sooner, as F5's user guide
// allows: STARTED, VALIDATING and UPDATING mean not yet, and so does a
// commit answer without a state. Any other state ends the wait and is
// returned as it is, for the caller to treat as unconfirmed.
func (d *Device) wait(ctx context.Context, id string, res txState) (txState, error) {
	waiting, cancel := context.WithTimeout(ctx, d.cfg.commitWait)
	defer cancel()
	late := func() error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("still %s after %s", cmp.Or(res.State, "without a state"), d.cfg.commitWait)
	}
	for first := true; ; first = false {
		switch res.State {
		case "STARTED", "VALIDATING", "UPDATING":
			// UPDATING is an open transaction: after a lost commit answer
			// the commit may still be on its way, so it isn't an end.
		case "":
			if !first {
				return res, nil
			}
		default:
			return res, nil
		}
		select {
		case <-waiting.Done():
			return res, late()
		case <-time.After(d.cfg.pollEvery):
		}
		var now txState
		if err := d.call(waiting, http.MethodGet, "/mgmt/tm/transaction/"+id, "", nil, &now); err != nil {
			if waiting.Err() != nil {
				return res, late()
			}
			return res, fmt.Errorf("read its state: %w", err)
		}
		res = now
	}
}

// validationRefusal reports whether a commit's error answer is iControl
// REST's own refusal: HTTP 400 with its error body, which carries the same
// code and an errorStack (F5's iControl REST user guide). A 400 without that
// body may come from a proxy or a load balancer in front of the device.
func validationRefusal(se *httpx.StatusError) bool {
	if se.Code != http.StatusBadRequest {
		return false
	}
	var body struct {
		Code       int               `json:"code"`
		ErrorStack []json.RawMessage `json:"errorStack"`
	}
	return json.Unmarshal([]byte(se.Body), &body) == nil && body.Code == http.StatusBadRequest && body.ErrorStack != nil
}

// leftSuffix is the part of an error that names uploaded copies whose
// removal wasn't confirmed, or "".
func leftSuffix(left []string) string {
	if len(left) == 0 {
		return ""
	}
	return "; also, removing the uploaded copies wasn't confirmed, and they hold the private key: remove " + strings.Join(left, ", ")
}

// removeUploads makes a best effort to delete uploaded copies, including
// after cancellation. One budget covers all files; failed and unattempted
// removals are reported alike because neither was confirmed.
func (d *Device) removeUploads(ctx context.Context, objs []object) []string {
	budget := d.cfg.cleanupWait
	if budget <= 0 {
		budget = 10 * time.Second
	}
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), budget)
	defer cancel()
	var left []string
	for _, o := range objs {
		file := downloads + o.file
		if cleanup.Err() != nil ||
			d.api(cleanup, http.MethodPost, "/mgmt/tm/util/unix-rm", map[string]string{"command": "run", "utilCmdArgs": file}) != nil {
			left = append(left, file)
		}
	}
	return left
}

func (d *Device) upload(ctx context.Context, name string, data []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.base.String()+"/mgmt/shared/file-transfer/uploads/"+url.PathEscape(name), bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.SetBasicAuth(d.cfg.Username, d.cfg.Password)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Content-Range", fmt.Sprintf("0-%d/%d", len(data)-1, len(data)))
	_, err = httpx.Do(d.client, req)
	return err
}

// Install installs the certificate, key and chain and updates the profile.
func (d *Device) Install(ctx context.Context, cert certpush.Certificate) error {
	if len(cert.KeyPEM) == 0 {
		return fmt.Errorf("bigip: a private key is required")
	}
	d.setNote("")
	// Validate the leaf as it will be split for upload, but only from
	// CertPEM: a separate chain cannot substitute for a missing leaf.
	inputLeaf, _ := certpush.SplitLeaf(cert.CertPEM)
	if _, err := tls.X509KeyPair(inputLeaf, cert.KeyPEM); err != nil {
		return fmt.Errorf("bigip: a matching PEM certificate and private key are required")
	}
	leaf, chain := certpush.SplitLeaf(cert.FullChain())
	n := d.cfg.ObjectName
	if d.cfg.Profile != "" {
		keyType, err := certKeyType(leaf)
		if err != nil {
			return fmt.Errorf("bigip: %w", err)
		}
		entries, err := d.readClientProfile(ctx)
		if err != nil {
			return fmt.Errorf("bigip: %w", err)
		}
		if err := d.checkNamedSlot(ctx, entries, n, keyType); err != nil {
			return fmt.Errorf("bigip: %w", err)
		}
	}
	objs := []object{{kind: "ssl-key", name: n + ".key", data: cert.KeyPEM}, {kind: "ssl-cert", name: n + ".crt", data: leaf}}
	if len(chain) > 0 {
		objs = append(objs, object{kind: "ssl-cert", name: n + "-chain.crt", data: chain})
	}
	var left []string
	if err := d.replaceObjects(ctx, objs, &left); err != nil {
		return fmt.Errorf("bigip: %w", err)
	}
	if d.cfg.Profile != "" {
		if err := d.updateProfile(ctx, n, leaf, len(chain) > 0); err != nil {
			return postCommitFailure(ctx, "update profile", err, left)
		}
	}
	if d.cfg.Save {
		if err := d.postCommitWrite(ctx, http.MethodPost, "/mgmt/tm/sys/config", map[string]string{"command": "save"}); err != nil {
			return postCommitFailure(ctx, "save configuration", err, left)
		}
	}
	d.setNote(leftNote(left))
	return nil
}

// setNote publishes the note for the install that just ended.
func (d *Device) setNote(n string) {
	d.noteMu.Lock()
	d.note = n
	d.noteMu.Unlock()
}

func (d *Device) clientProfilePath() string {
	return "/mgmt/tm/ltm/profile/client-ssl/" + url.PathEscape(tildePath(d.cfg.Profile))
}

func (d *Device) readClientProfile(ctx context.Context) ([]map[string]any, error) {
	var prof struct {
		CertKeyChain []map[string]any `json:"certKeyChain"`
	}
	if err := d.profileRead(ctx, d.clientProfilePath(), &prof); err != nil {
		return nil, devmsg.Upload("read profile", err)
	}
	if prof.CertKeyChain == nil {
		return nil, devmsg.Own("client SSL profile receipt omitted certKeyChain")
	}
	for _, entry := range prof.CertKeyChain {
		if entry == nil {
			return nil, devmsg.Own("client SSL profile receipt included an invalid entry")
		}
	}
	return prof.CertKeyChain, nil
}

func usesNamedObjects(entry map[string]any, n string) bool {
	return entry["key"] == "/Common/"+n+".key" || entry["cert"] == "/Common/"+n+".crt"
}

// checkNamedSlot detects a key-type collision before overwriting stable
// objects that the configured profile already references. BIG-IP permits
// only one certificate/key chain per key type in a Client SSL profile:
// https://techdocs.f5.com/kb/en-us/products/big-ip_ltm/manuals/product/bigip-ssl-administration-12-1-0/4.html
func (d *Device) checkNamedSlot(ctx context.Context, entries []map[string]any, n, incoming string) error {
	if !slices.ContainsFunc(entries, func(entry map[string]any) bool { return usesNamedObjects(entry, n) }) {
		return nil
	}
	for _, entry := range entries {
		if usesNamedObjects(entry, n) {
			continue
		}
		key, _ := entry["key"].(string)
		if key == "" {
			if cert, _ := entry["cert"].(string); cert != "" {
				return fmt.Errorf("cannot confirm the key type of another profile entry")
			}
			continue
		}
		kt, err := d.keyType(ctx, key)
		if err != nil {
			return devmsg.Upload("cannot confirm the key type of another profile entry", err)
		}
		if kt == incoming {
			return fmt.Errorf("the profile already has another entry with key type %s; use that entry's object name or a distinct name, rather than overwriting the named objects", incoming)
		}
	}
	return nil
}

// updateProfile points the client SSL profile at the new objects. A profile
// can hold one certificate and key per key type (RSA, ECDSA, DSA), so only
// the entry already using these objects, or else the one with the same key
// type, is replaced; the others, and every other setting of the replaced
// entry, are kept. Without such an entry the new one is added.
func (d *Device) updateProfile(ctx context.Context, n string, leafPEM []byte, withChain bool) error {
	newType, err := certKeyType(leafPEM)
	if err != nil {
		return err
	}
	profile, err := d.readClientProfile(ctx)
	if err != nil {
		return err
	}
	if err := d.checkNamedSlot(ctx, profile, n, newType); err != nil {
		return err
	}
	certPath, keyPath, chainPath := "/Common/"+n+".crt", "/Common/"+n+".key", "/Common/"+n+"-chain.crt"
	point := func(e map[string]any) {
		e["cert"], e["key"] = certPath, keyPath
		if withChain {
			e["chain"] = chainPath
		} else {
			delete(e, "chain")
		}
		delete(e, "passphrase") // the new key has none
	}
	entries := make([]map[string]any, 0, len(profile)+1)
	target := -1
	for i, e := range profile {
		// Links from the GET answer aren't settings; leave them out.
		for k := range e {
			if strings.HasSuffix(k, "Reference") {
				delete(e, k)
			}
		}
		entries = append(entries, e)
		if usesNamedObjects(e, n) {
			target = i
		}
	}
	if target < 0 {
		for i, e := range entries {
			key, _ := e["key"].(string)
			if key == "" {
				continue
			}
			kt, err := d.keyType(ctx, key)
			if err != nil {
				return fmt.Errorf("can't tell the key type of %s, so leaving the profile as it is: %w", key, err)
			}
			if kt == newType {
				target = i
				break
			}
		}
	}
	if target >= 0 {
		point(entries[target])
	} else {
		name := "default"
		if len(entries) > 0 {
			name = n
		}
		e := map[string]any{"name": name}
		point(e)
		entries = append(entries, e)
	}
	return d.postCommitWrite(ctx, http.MethodPatch, d.clientProfilePath(), map[string]any{"certKeyChain": entries})
}

// keyType returns "rsa", "ec" or "dsa" for a key object in BIG-IP, from its
// keyType field ("rsa-private", "ec-private" and so on).
func (d *Device) keyType(ctx context.Context, fullPath string) (string, error) {
	var k struct {
		KeyType string `json:"keyType"`
	}
	if err := d.profileRead(ctx, "/mgmt/tm/sys/file/ssl-key/"+url.PathEscape(tildePath(fullPath)), &k); err != nil {
		return "", err
	}
	kt, _, _ := strings.Cut(strings.ToLower(k.KeyType), "-")
	if kt == "" {
		return "", fmt.Errorf("no keyType for %s", fullPath)
	}
	return kt, nil
}

// certKeyType returns the key type of a PEM certificate in BIG-IP's terms.
func certKeyType(leafPEM []byte) (string, error) {
	c, err := certpush.LeafFromPEM(leafPEM)
	if err != nil {
		return "", err
	}
	switch c.PublicKey.(type) {
	case *rsa.PublicKey:
		return "rsa", nil
	case *ecdsa.PublicKey:
		return "ec", nil
	default:
		return "", fmt.Errorf("unsupported key type %T", c.PublicKey)
	}
}

// tildePath turns /Common/name into ~Common~name, the form iControl REST uses
// in URLs.
func tildePath(p string) string {
	if len(p) > 0 && p[0] == '/' {
		out := []byte(p)
		for i := range out {
			if out[i] == '/' {
				out[i] = '~'
			}
		}
		return string(out)
	}
	return "~Common~" + p
}
