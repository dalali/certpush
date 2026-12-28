package legoflow

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/devices/fritzbox"
	"github.com/dalali/certpush/devices/sshdev"
	"github.com/dalali/certpush/devices/vcenter"
	"github.com/dalali/certpush/devices/xcpng"
)

// Keep the real provider's policy, with an in-memory install and served leaf.
type policyUploader struct {
	*fakeUploader
	policy certpush.UploadKeyPolicy
}

func (d *policyUploader) RequiresRSAKey() bool { return d.policy.RequiresRSAKey() }

// The existing fake CA always makes an EC key. For these tests, emulate the
// effective key type that newClient passes to lego, using the local test CA.
type keyAwareACME struct {
	*fakeACME
	keyType certcrypto.KeyType
}

func (f keyAwareACME) Obtain(r certificate.ObtainRequest) (*certificate.Resource, error) {
	if f.keyType == certcrypto.EC256 || f.keyType == certcrypto.EC384 {
		return f.fakeACME.Obtain(r)
	}
	f.orders = append(f.orders, "upload")
	f.replaces = append(f.replaces, r.ReplacesCertID)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	_, p := f.ca.issueFor(f.t, &key.PublicKey, timeNow().Add(-time.Minute), 90*24*time.Hour, r.Domains...)
	return &certificate.Resource{Certificate: p, PrivateKey: certcrypto.PEMEncode(key)}, nil
}

func stateContents(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	files := make(map[string][]byte)
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		p, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		files[path] = p
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func TestRunUploadKeyPolicy(t *testing.T) {
	const base = "https://127.0.0.1:1"
	vc, err := vcenter.New(vcenter.Config{BaseURL: base})
	if err != nil {
		t.Fatal(err)
	}
	fb, err := fritzbox.New(fritzbox.Config{BaseURL: base, Password: "fixture"})
	if err != nil {
		t.Fatal(err)
	}
	xcp, err := xcpng.New(xcpng.Config{BaseURL: base, HostUUID: "fixture", Username: "fixture", Password: "fixture"})
	if err != nil {
		t.Fatal(err)
	}
	// Exercise the real preset-to-config path, independent of the shell's
	// SSH settings. Every RSA-only preset must inherit the capability.
	for _, k := range []string{sshdev.EnvUser, sshdev.EnvKeyFile, sshdev.EnvKnownHosts, sshdev.EnvInsecureHostKey,
		sshdev.EnvCertPath, sshdev.EnvKeyPath, sshdev.EnvReloadCmd, sshdev.EnvHTTPSAddr, sshdev.EnvCombinedPath, sshdev.EnvChainPath} {
		t.Setenv(k, "")
	}
	t.Setenv(sshdev.EnvHost, "127.0.0.1:1")
	t.Setenv(sshdev.EnvPassword, "fixture")
	providers := []certpush.Uploader{vc, fb, xcp}
	if !sshdev.Presets["unifi"].RSAOnly {
		t.Fatal("UniFi OS must exercise the RSA-only preset path")
	}
	for name, preset := range sshdev.Presets {
		if !preset.RSAOnly {
			continue
		}
		cfg, err := sshdev.PresetConfigFromEnv(name)
		if err != nil {
			t.Fatal(err)
		}
		d, err := sshdev.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		providers = append(providers, d)
	}

	for _, provider := range providers {
		t.Run(provider.Name(), func(t *testing.T) {
			policy, ok := provider.(certpush.UploadKeyPolicy)
			if !ok || !policy.RequiresRSAKey() {
				t.Fatal("provider did not declare its RSA-only upload restriction")
			}
			dev := &policyUploader{
				fakeUploader: &fakeUploader{fakeDev: fakeDev{provider.Name(), provider.Address()}},
				policy: policy,
			}
			h := newHarness(t, func() []byte { return dev.served })
			clients := 0
			newClient = func(_ context.Context, o Options, _ string) (acmeClient, error) {
				clients++
				return keyAwareACME{h.acme, o.KeyType}, nil
			}
			o := h.opts()
			first, err := Run(context.Background(), dev, o)
			if err != nil || !first.Renewed {
				t.Fatalf("default RSA run: renewed=%v: %v", first.Renewed, err)
			}
			h.now = h.now.Add(85 * 24 * time.Hour)
			st := newState(h.dir, dev, o.Domains, o.CADirURL)
			if err := st.recordFailure(h.now.Add(-48*time.Hour), errors.New("earlier failure")); err != nil {
				t.Fatal(err)
			}
			before := stateContents(t, h.dir)
			oldLeaf := bytes.Clone(dev.served)

			for _, force := range []bool{false, true} {
				for _, kt := range []certcrypto.KeyType{certcrypto.EC256, certcrypto.EC384} {
					o.Force, o.KeyType = force, kt
					res, err := Run(context.Background(), dev, o)
					if err == nil || !strings.Contains(err.Error(), "RSA keys only") || res.Renewed {
						t.Fatalf("unsupported key %q force=%v: renewed=%v: %v", kt, force, res.Renewed, err)
					}
					if clients != 1 || len(h.acme.orders) != 1 || dev.installs != 1 || !bytes.Equal(oldLeaf, dev.served) {
						t.Fatal("rejection contacted CA, installed, or changed the active certificate")
					}
					if !reflect.DeepEqual(before, stateContents(t, h.dir)) {
						t.Fatal("rejection changed the existing issuance or failure state")
					}
				}
			}

			o.Force, o.KeyType = false, certcrypto.RSA2048
			res, err := Run(context.Background(), dev, o)
			if err != nil || !res.Renewed || len(h.acme.orders) != 2 || dev.installs != 2 || bytes.Equal(oldLeaf, dev.served) {
				t.Fatalf("immediate corrected retry: renewed=%v: %v", res.Renewed, err)
			}
			leaf, err := certpush.LeafFromPEM(res.Certificate.CertPEM)
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := leaf.PublicKey.(*rsa.PublicKey); !ok {
				t.Fatal("corrected retry did not issue an RSA certificate")
			}
			if st.loadFailures() != nil {
				t.Fatal("successful retry did not clear the earlier failure")
			}
		})
	}
}

func TestRunECDSAUploadAllowed(t *testing.T) {
	ssh, err := sshdev.New(sshdev.Config{Host: "127.0.0.1:1", User: "fixture", CertPath: "/fixture.crt", KeyPath: "/fixture.key"})
	if err != nil || ssh.RequiresRSAKey() {
		t.Fatalf("ordinary SSH must allow EC keys: %v", err)
	}
	dev := &policyUploader{fakeUploader: &fakeUploader{fakeDev: fakeDev{"ssh", ssh.Address()}}, policy: ssh}
	h := newHarness(t, func() []byte { return dev.served })
	o := h.opts()
	o.KeyType = certcrypto.EC256
	res, err := Run(context.Background(), dev, o)
	if err != nil || !res.Renewed || len(h.acme.orders) != 1 || dev.installs != 1 {
		t.Fatalf("EC upload: renewed=%v: %v", res.Renewed, err)
	}
	leaf, err := certpush.LeafFromPEM(res.Certificate.CertPEM)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok {
		t.Fatal("EC uploader did not receive an EC certificate")
	}
}

type dualKeyDevice struct {
	*fakeCSRDev
}

func (d *dualKeyDevice) RequiresRSAKey() bool { return true }
func (d *dualKeyDevice) Install(context.Context, certpush.Certificate) error {
	return errors.New("upload must not be used for a CSR device")
}

func TestRunCSRDoesNotUseUploadKeyPolicy(t *testing.T) {
	dev := &dualKeyDevice{&fakeCSRDev{fakeDev: fakeDev{"dual", "device:443"}}}
	h := newHarness(t, func() []byte { return dev.served })
	o := h.opts()
	o.Force, o.KeyType = true, certcrypto.EC256
	res, err := Run(context.Background(), dev, o)
	if err != nil || !res.Renewed || dev.csrs != 1 || dev.imports != 1 ||
		len(h.acme.orders) != 1 || h.acme.orders[0] != "csr" {
		t.Fatalf("CSR path: renewed=%v, orders=%v: %v", res.Renewed, h.acme.orders, err)
	}
}
