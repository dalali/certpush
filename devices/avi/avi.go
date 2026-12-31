// Package avi rotates the HTTPS certificate of a VMware Avi controller's
// own portal, not a virtual service. It supports one portal certificate and
// never creates CA objects or changes the controller trust store.
package avi

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/envcfg"
	"github.com/dalali/certpush/internal/httpx"
)

const (
	systemPath = "/api/systemconfiguration"
	certsPath  = "/api/sslkeyandcertificate"
)

var uuidPattern = regexp.MustCompile(`^sslkeyandcertificate-[a-fA-F0-9]{8}(-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}$`)

type Config struct {
	BaseURL, Username, Password, CAFile, APIVersion string
	// CAUUIDs are existing intermediates, nearest the leaf first.
	CAUUIDs []string
	// AllowPortalChange is required because pinned/API clients may lose
	// connectivity after a portal rotation. Use exclusive maintenance.
	AllowPortalChange bool
}

var EnvVars = []string{"CERTPUSH_AVI_URL", "CERTPUSH_AVI_USERNAME", "CERTPUSH_AVI_PASSWORD",
	"CERTPUSH_AVI_CA_FILE (optional)", "CERTPUSH_AVI_API_VERSION (32.1.3 or later)",
	"CERTPUSH_AVI_CA_UUIDS (comma-separated pre-existing intermediate UUIDs, optional)",
	"CERTPUSH_AVI_ALLOW_PORTAL_CHANGE (required; plan for pinned clients)"}

func ConfigFromEnv() (Config, error) {
	r := envcfg.New("avi", "AVI")
	c := Config{BaseURL: r.Str("URL", true), Username: r.Str("USERNAME", true), Password: r.Str("PASSWORD", true), CAFile: r.Str("CA_FILE", false), APIVersion: r.Str("API_VERSION", true), AllowPortalChange: r.Bool("ALLOW_PORTAL_CHANGE", false)}
	if v := r.Str("CA_UUIDS", false); v != "" {
		for _, u := range strings.Split(v, ",") {
			c.CAUUIDs = append(c.CAUUIDs, strings.TrimSpace(u))
		}
	}
	return c, r.Err()
}

type Device struct {
	cfg          Config
	origin, addr string
	transport    *http.Transport
	mu           sync.Mutex
}

var _ certpush.Uploader = (*Device)(nil)

func supportedVersion(v string) bool {
	p := strings.Split(v, ".")
	if len(p) != 3 {
		return false
	}
	var n [3]uint64
	for i, x := range p {
		var e error
		n[i], e = strconv.ParseUint(x, 10, 16)
		if e != nil || strconv.FormatUint(n[i], 10) != x {
			return false
		}
	}
	return n[0] > 32 || (n[0] == 32 && (n[1] > 1 || (n[1] == 1 && n[2] >= 3)))
}

func New(c Config) (*Device, error) {
	u, e := url.Parse(c.BaseURL)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" || (u.Path != "" && u.Path != "/") || u.RawPath != "" || u.ForceQuery || u.RawQuery != "" || strings.Contains(c.BaseURL, "#") {
		return nil, errors.New("avi: a bare HTTPS controller origin is required")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	if n, e := strconv.ParseUint(port, 10, 16); e != nil || n == 0 {
		return nil, errors.New("avi: invalid controller port")
	}
	if strings.TrimSpace(c.Username) == "" || c.Password == "" {
		return nil, errors.New("avi: controller credentials are required")
	}
	if !supportedVersion(c.APIVersion) {
		return nil, errors.New("avi: set the controller API version; 32.1.3 or later is required")
	}
	if !c.AllowPortalChange {
		return nil, errors.New("avi: set CERTPUSH_AVI_ALLOW_PORTAL_CHANGE only during exclusive portal maintenance and after planning for pinned clients")
	}
	seen := map[string]bool{}
	for _, id := range c.CAUUIDs {
		if !uuidPattern.MatchString(id) || seen[id] {
			return nil, errors.New("avi: invalid or duplicate intermediate object UUID")
		}
		seen[id] = true
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if c.CAFile != "" {
		b, e := os.ReadFile(c.CAFile)
		if e != nil {
			return nil, errors.New("avi: cannot read controller CA file")
		}
		p, e := x509.SystemCertPool()
		if e != nil || !p.AppendCertsFromPEM(b) {
			return nil, errors.New("avi: cannot load controller CA file")
		}
		tc.RootCAs = p
	}
	c.CAUUIDs = append([]string(nil), c.CAUUIDs...)
	addr := net.JoinHostPort(u.Hostname(), port)
	return &Device{cfg: c, origin: "https://" + addr, addr: addr, transport: &http.Transport{TLSClientConfig: tc}}, nil
}

func (*Device) Name() string      { return "avi" }
func (d *Device) Address() string { return d.addr }

type obj map[string]json.RawMessage
type jsonObj map[string]any

func (d *Device) call(ctx context.Context, h *http.Client, method, path, operation string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, e := json.Marshal(in)
		if e != nil {
			return errors.New("avi: cannot encode request")
		}
		body = bytes.NewReader(b)
	}
	req, e := http.NewRequestWithContext(ctx, method, d.origin+path, body)
	if e != nil {
		return errors.New("avi: cannot build request")
	}
	req.Header.Set("X-Avi-Version", d.cfg.APIVersion)
	req.Header.Set("X-Avi-Tenant", "admin")
	req.Header.Set("Accept", "application/json")
	if method != http.MethodGet {
		req.Header.Set("Referer", d.origin+"/")
		if in != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		origin, _ := url.Parse(d.origin + "/")
		for _, c := range h.Jar.Cookies(origin) {
			if c.Name == "csrftoken" {
				req.Header.Set("X-CSRFToken", c.Value)
			}
		}
	}
	if method == http.MethodPatch && path == systemPath {
		return portalPatch(ctx, h, req, out)
	}
	step := "avi: " + operation
	stage := method == http.MethodPost && path == certsPath
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%s response unavailable before dispatch: %w", step, err)
	}
	client := h
	if method != http.MethodGet {
		// Do not retain replay material or follow a redirect on a mutation.
		req.GetBody = nil
		changes := *h
		changes.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		client = &changes
	}
	resp, e := client.Do(req)
	if e != nil {
		cause := safeCallCause(e)
		if stage && !stagePreDispatch(e) {
			return stageUnknown(ctx, step+" response unavailable", cause)
		}
		return fmt.Errorf("%s response unavailable; check controller connectivity and trust before retrying: %w", step, cause)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated && !(out == nil && resp.StatusCode == http.StatusNoContent) {
		status := &httpx.StatusError{Code: resp.StatusCode}
		if stage && !stageRefusedStatus(resp.StatusCode) {
			return stageResponseUnknown(ctx, step+" response not confirmed", resp.StatusCode, nil)
		}
		return fmt.Errorf("%s returned %w", step, status)
	}
	if out == nil {
		return nil
	}
	const limit = 1 << 20
	b, e := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if e != nil || len(b) > limit || (resp.ContentLength >= 0 && int64(len(b)) != resp.ContentLength) ||
		!completeCallObject(b) || json.Unmarshal(b, out) != nil {
		if stage {
			return stageResponseUnknown(ctx, "avi: invalid response for "+operation, resp.StatusCode, safeCallCause(e))
		}
		return callInvalidError(operation, resp.StatusCode, safeCallCause(e))
	}
	if receipt, ok := out.(*stageReceipt); stage && ok {
		receipt.code = resp.StatusCode
	}
	return nil
}

func certificates(full []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for b := bytes.TrimSpace(full); len(b) > 0; {
		if len(certs) == 12 || !bytes.HasPrefix(b, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, errors.New("avi: invalid certificate bundle")
		}
		p, next := pem.Decode(b)
		if p == nil || p.Type != "CERTIFICATE" || len(p.Headers) != 0 {
			return nil, errors.New("avi: invalid certificate PEM")
		}
		c, e := x509.ParseCertificate(p.Bytes)
		if e != nil {
			return nil, errors.New("avi: invalid certificate")
		}
		if len(certs) == 0 && c.IsCA {
			return nil, errors.New("avi: expected a server leaf, not a CA")
		}
		if len(certs) > 0 && (!c.IsCA || certs[len(certs)-1].CheckSignatureFrom(c) != nil) {
			return nil, errors.New("avi: invalid issuer order or signature")
		}
		certs = append(certs, c)
		b = bytes.TrimSpace(next)
	}
	if len(certs) == 0 {
		return nil, errors.New("avi: certificate leaf required")
	}
	return certs, nil
}

func sameObject(a, b obj) bool {
	normalize := func(in obj) map[string]any {
		out := make(map[string]any, len(in))
		for key, raw := range in {
			var v any
			d := json.NewDecoder(bytes.NewReader(raw))
			d.UseNumber()
			if d.Decode(&v) != nil {
				return nil
			}
			out[key] = v
		}
		return out
	}
	return reflect.DeepEqual(normalize(a), normalize(b))
}

func objectRefMatches(ref, id string) bool {
	u, e := url.Parse(ref)
	if e != nil || u.User != nil || u.RawQuery != "" || u.RawPath != "" || (u.Scheme != "" && u.Scheme != "https") {
		return false
	}
	return u.Path == certsPath+"/"+id
}

func portal(raw obj) (obj, []string, error) {
	var p obj
	if json.Unmarshal(raw["portal_configuration"], &p) != nil || p == nil {
		return nil, nil, errors.New("avi: controller did not return portal configuration")
	}
	var refs []string
	if b, ok := p["sslkeyandcertificate_refs"]; ok && json.Unmarshal(b, &refs) != nil {
		return nil, nil, errors.New("avi: invalid portal certificate references")
	}
	if len(refs) > 1 {
		return nil, nil, errors.New("avi: dual portal certificates are not supported; no changes made")
	}
	return p, refs, nil
}

type sslObject struct {
	UUID        string `json:"uuid"`
	Name        string `json:"name"`
	Certificate struct {
		PEM string `json:"certificate"`
	} `json:"certificate"`
}

func (d *Device) Install(ctx context.Context, c certpush.Certificate) (installErr error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	chain := c.FullChain()
	if len(chain) > 1<<20 || len(c.KeyPEM) > 1<<20 {
		return errors.New("avi: PEM payload too large")
	}
	certs, e := certificates(chain)
	if e != nil {
		return e
	}
	leaf := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certs[0].Raw})
	if _, e = tls.X509KeyPair(leaf, c.KeyPEM); e != nil {
		return errors.New("avi: a matching PEM certificate and private key are required")
	}
	issuers := certs[1:]
	if n := len(issuers); n > 0 && bytes.Equal(issuers[n-1].RawIssuer, issuers[n-1].RawSubject) && issuers[n-1].CheckSignatureFrom(issuers[n-1]) == nil {
		issuers = issuers[:n-1]
	}
	if len(issuers) != len(d.cfg.CAUUIDs) {
		return errors.New("avi: supply one existing controller CA UUID for each intermediate in the bundle")
	}
	jar, e := cookiejar.New(nil)
	if e != nil {
		return errors.New("avi: cannot initialize controller session")
	}
	h := &http.Client{Jar: jar, Transport: d.transport, Timeout: 45 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	// Vendor SDK authenticates at /login and logs off with POST /logout.
	// https://github.com/vmware/alb-sdk/blob/eng/go/session/avisession.go
	if e = d.call(ctx, h, http.MethodPost, "/login", "controller login", jsonObj{"username": d.cfg.Username, "password": d.cfg.Password}, nil); e != nil {
		return e
	}
	defer func() {
		x, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = d.call(x, h, http.MethodPost, "/logout", "controller logout", nil, nil)
	}()
	u, _ := url.Parse(d.origin + "/")
	var session, csrf bool
	for _, cookie := range jar.Cookies(u) {
		if cookie.Name == "sessionid" && cookie.Value != "" {
			session = true
		}
		if cookie.Name == "csrftoken" && cookie.Value != "" {
			csrf = true
		}
	}
	if !session || !csrf {
		return errors.New("avi: controller did not establish an authenticated CSRF session")
	}
	var before obj
	if e = d.call(ctx, h, http.MethodGet, systemPath, "read portal settings", nil, &before); e != nil {
		return e
	}
	settings, _, e := portal(before)
	if e != nil {
		return e
	}
	ca := make([]jsonObj, 0, len(issuers))
	for i, id := range d.cfg.CAUUIDs {
		path := certsPath + "/" + id
		var found sslObject
		if e = d.call(ctx, h, http.MethodGet, path, "check intermediate object", nil, &found); e != nil {
			return e
		}
		p, rest := pem.Decode(bytes.TrimSpace([]byte(found.Certificate.PEM)))
		if found.UUID != id || p == nil || p.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 || !bytes.Equal(p.Bytes, issuers[i].Raw) {
			return errors.New("avi: configured intermediate object differs from supplied certificate chain")
		}
		ca = append(ca, jsonObj{"ca_ref": d.origin + path})
	}
	var suffix [8]byte
	if _, e = rand.Read(suffix[:]); e != nil {
		return errors.New("avi: cannot name staged certificate")
	}
	name := "certpush-portal-" + hex.EncodeToString(suffix[:])
	// https://developer.broadcom.com/xapis/vmware-avi-load-balancer/latest/api/sslkeyandcertificate/post/
	input := jsonObj{"name": name, "type": "SSL_CERTIFICATE_TYPE_SYSTEM", "format": "SSL_PEM", "certificate": jsonObj{"certificate": string(leaf)}, "key": string(c.KeyPEM), "skip_auto_chain": true, "ca_certs": ca}
	var added stageReceipt
	if e = d.call(ctx, h, http.MethodPost, certsPath, "stage portal certificate", input, &added); e != nil {
		return e
	}
	addedID, receiptErr := confirmedStage(added.result, name)
	if receiptErr != nil {
		return stageResponseUnknown(ctx, receiptErr.Error(), added.code, nil)
	}
	// Only reclaim the confirmed object from this attempt, and only if we
	// never sent a portal update. A failed PATCH response does not prove
	// that a switch failed or will not complete later.
	portalUpdateAttempted := false
	defer func() {
		if installErr == nil || portalUpdateAttempted {
			return
		}
		if !d.discardUnusedStage(ctx, h, addedID) {
			installErr = errors.Join(installErr, errors.New("avi: staged certificate cleanup not confirmed; inspect controller references before removing it"))
		}
	}()
	var current obj
	if e = d.call(ctx, h, http.MethodGet, systemPath, "recheck portal settings", nil, &current); e != nil {
		return e
	}
	now, _, e := portal(current)
	if e != nil {
		return e
	}
	if !sameObject(settings, now) {
		return errors.New("avi: portal settings changed while staging; no portal change made")
	}
	ref := d.origin + certsPath + "/" + addedID
	now["sslkeyandcertificate_refs"], _ = json.Marshal([]string{ref})
	// The vendor PATCH envelope is documented by the official SDK; send the
	// full unchanged sibling fields within the portal object only.
	// https://developer.broadcom.com/xapis/vmware-avi-load-balancer/latest/api/systemconfiguration/patch/
	// https://github.com/vmware/alb-sdk/blob/eng/go/session/avisession.go#L1266-L1271
	var patched obj
	if err := ctx.Err(); err != nil {
		return err
	}
	portalUpdateAttempted = true
	if e = d.call(ctx, h, http.MethodPatch, systemPath, "switch portal certificate", jsonObj{"replace": jsonObj{"portal_configuration": now}}, &patched); e != nil {
		if errors.Is(e, certpush.ErrOutcomeUnknown) {
			return e
		}
		return errors.Join(e, errors.New("avi: staged certificate retained; check the portal binding before retrying"))
	}
	live, refs, e := portal(patched)
	if e != nil || len(refs) != 1 || !objectRefMatches(refs[0], addedID) {
		return portalUnknown(ctx, errors.New("avi: portal update not confirmed; check the binding before retrying"))
	}
	delete(live, "sslkeyandcertificate_refs")
	delete(now, "sslkeyandcertificate_refs")
	if !sameObject(now, live) {
		return portalUnknown(ctx, errors.New("avi: controller reported other portal changes; inspect settings before retrying"))
	}
	return nil
}

// discardUnusedStage is only for our fresh, confirmed UUID before any PATCH
// attempt. It deliberately does not reclaim previous rotations' objects:
// this API does not document an atomic delete-if-unreferenced condition.
func (d *Device) discardUnusedStage(parent context.Context, h *http.Client, id string) bool {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), 5*time.Second)
	defer cancel()
	var settings obj
	if d.call(ctx, h, http.MethodGet, systemPath, "check portal before cleanup", nil, &settings) != nil {
		return false
	}
	_, refs, err := portal(settings)
	if err != nil {
		return false
	}
	for _, ref := range refs {
		u, err := url.Parse(ref)
		if err != nil {
			return false
		}
		other := strings.TrimPrefix(u.Path, certsPath+"/")
		if !uuidPattern.MatchString(other) || !objectRefMatches(ref, other) || strings.EqualFold(other, id) {
			return false
		}
	}
	// https://developer.broadcom.com/xapis/vmware-avi-load-balancer/latest/api/sslkeyandcertificate/uuid/delete/
	return d.call(ctx, h, http.MethodDelete, certsPath+"/"+id, "remove unused staged certificate", nil, nil) == nil
}
