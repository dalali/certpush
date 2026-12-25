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
// A committed transaction counts only once the device reports it
// COMPLETED. If that isn't seen in time, Install stops before the profile
// and the save, leaves the uploaded files for the device, and says that the
// outcome is unconfirmed.
package bigip

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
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
var errUnconfirmed = errors.New("outcome unconfirmed")

// replaceObjects uploads the files and creates or replaces all objects in one
// transaction, so an in-use key and certificate change together. It returns
// nil only once the device reports the transaction COMPLETED.
func (d *Device) replaceObjects(ctx context.Context, objs []object) error {
	have := make([]bool, len(objs))
	// Remove whatever was uploaded, even when a later step fails, so the
	// private key isn't left in the downloads folder. The one exception is a
	// commit whose end wasn't seen: the device may still be reading them.
	var uploaded []object
	keep := false
	defer func() {
		if !keep {
			d.removeUploads(context.WithoutCancel(ctx), uploaded)
		}
	}()
	for i, o := range objs {
		// Counted before the call: a failed upload may still have written
		// part of the file.
		uploaded = append(uploaded, o)
		if err := d.upload(ctx, o.name, o.data); err != nil {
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
		src := "file://" + downloads + o.name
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
	var res txState
	if err := d.call(ctx, http.MethodPatch, "/mgmt/tm/transaction/"+id, "", map[string]string{"state": "VALIDATING"}, &res); err != nil {
		var se *httpx.StatusError
		if errors.As(err, &se) && se.Code >= 400 && se.Code < 500 {
			// The device turned the commit down; nothing was applied.
			return fmt.Errorf("commit transaction %s: %w", id, err)
		}
		// No answer, or a server error: it may have been taken all the same.
		keep = true
		return unconfirmed(id, "commit transaction: "+err.Error(), uploaded)
	}
	res, err := d.wait(ctx, id, res)
	switch {
	case err != nil:
		keep = true
		return unconfirmed(id, err.Error(), uploaded)
	case res.State == "COMPLETED":
		return nil
	case res.State == "FAILED":
		return fmt.Errorf("transaction %s failed: %s", id, devmsg.Short(res.FailureReason))
	default:
		keep = true
		return unconfirmed(id, fmt.Sprintf("unknown state %q", devmsg.Short(res.State)), uploaded)
	}
}

// unconfirmed is the error for a committed transaction whose end certpush
// didn't see. The uploaded files are left where they are, because the
// device may still read them, and the error says so.
func unconfirmed(id, why string, uploaded []object) error {
	var names []string
	for _, o := range uploaded {
		names = append(names, downloads+o.name)
	}
	return fmt.Errorf("transaction %s was committed, but certpush could not confirm that it completed (%s), so the profile was not changed "+
		"and the configuration not saved; check the SSL objects on the device, and once the transaction has ended remove %s: %w",
		id, why, strings.Join(names, ", "), errUnconfirmed)
}

// txState is the part of a transaction's answer certpush reads.
type txState struct {
	State         string `json:"state"`
	FailureReason string `json:"failureReason"`
}

// wait reads the state of committed transaction id until it ends, for at
// most commitWait. F5's transaction lab separates handing a commit in from
// its end (COMPLETED or FAILED): STARTED and VALIDATING mean not yet, and so
// does a commit answer without a state. Any other state ends the wait and is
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
		case "STARTED", "VALIDATING":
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

// removeUploads deletes the uploaded copies (the key above all) from the
// REST downloads folder, as F5's Ansible module does. Best effort.
func (d *Device) removeUploads(ctx context.Context, objs []object) {
	for _, o := range objs {
		_ = d.api(ctx, http.MethodPost, "/mgmt/tm/util/unix-rm", map[string]string{"command": "run", "utilCmdArgs": downloads + o.name})
	}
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
	leaf, chain := certpush.SplitLeaf(cert.FullChain())
	n := d.cfg.ObjectName
	objs := []object{{"ssl-key", n + ".key", cert.KeyPEM}, {"ssl-cert", n + ".crt", leaf}}
	if len(chain) > 0 {
		objs = append(objs, object{"ssl-cert", n + "-chain.crt", chain})
	}
	if err := d.replaceObjects(ctx, objs); err != nil {
		return fmt.Errorf("bigip: %w", err)
	}
	if d.cfg.Profile != "" {
		if err := d.updateProfile(ctx, n, leaf, len(chain) > 0); err != nil {
			return fmt.Errorf("bigip: update profile %s: %w", d.cfg.Profile, err)
		}
	}
	if d.cfg.Save {
		if err := d.api(ctx, http.MethodPost, "/mgmt/tm/sys/config", map[string]string{"command": "save"}); err != nil {
			return fmt.Errorf("bigip: save configuration: %w", err)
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
	path := "/mgmt/tm/ltm/profile/client-ssl/" + url.PathEscape(tildePath(d.cfg.Profile))
	var prof struct {
		CertKeyChain []map[string]any `json:"certKeyChain"`
	}
	if err := d.call(ctx, http.MethodGet, path, "", nil, &prof); err != nil {
		return fmt.Errorf("read profile: %w", err)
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
	entries := make([]map[string]any, 0, len(prof.CertKeyChain)+1)
	target := -1
	for i, e := range prof.CertKeyChain {
		// Links from the GET answer aren't settings; leave them out.
		for k := range e {
			if strings.HasSuffix(k, "Reference") {
				delete(e, k)
			}
		}
		entries = append(entries, e)
		if e["key"] == keyPath || e["cert"] == certPath {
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
	return d.api(ctx, http.MethodPatch, path, map[string]any{"certKeyChain": entries})
}

// keyType returns "rsa", "ec" or "dsa" for a key object in BIG-IP, from its
// keyType field ("rsa-private", "ec-private" and so on).
func (d *Device) keyType(ctx context.Context, fullPath string) (string, error) {
	var k struct {
		KeyType string `json:"keyType"`
	}
	if err := d.call(ctx, http.MethodGet, "/mgmt/tm/sys/file/ssl-key/"+url.PathEscape(tildePath(fullPath)), "", nil, &k); err != nil {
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
