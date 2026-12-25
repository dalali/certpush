package redfish

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/dalali/certpush"
	"github.com/dalali/certpush/internal/devmsg"
)

// HPE iLO 5 and 6 keep the web server certificate only in the OEM resource
// HpeHttpsCert (/redfish/v1/Managers/1/SecurityService/HttpsCert); the
// standard NetworkProtocol HTTPS certificate collection first appears in
// iLO 7 1.19. HPE's ilorest "certificate" command uses HpeHttpsCert on every
// generation, and so does this provider.
//
// HpeHttpsCert.GenerateCSR builds the CSR in the background: HPE says to wait
// up to about 10 minutes and then read CertificateSigningRequest.
// HpeHttpsCert.ImportCertificate takes "Certificate", "the PEM formatted X509
// certificate", and "Imports a Trusted Certificate and iLO is reset."

type iloHTTPSCert struct {
	CSR     string `json:"CertificateSigningRequest"`
	Actions struct {
		GenerateCSR struct {
			Target string `json:"target"`
		} `json:"#HpeHttpsCert.GenerateCSR"`
		Import struct {
			Target string `json:"target"`
		} `json:"#HpeHttpsCert.ImportCertificate"`
	} `json:"Actions"`
}

// iloCertURI finds HpeHttpsCert through Manager Oem.Hpe.Links.SecurityService
// and its Links.HttpsCert, as HPE's python-ilorest-library examples do.
func (d *Device) iloCertURI(ctx context.Context) (string, error) {
	mgr, err := d.manager(ctx)
	if err != nil {
		return "", err
	}
	sec := mgr.Oem.Hpe.Links.SecurityService.ID
	if sec == "" {
		return "", errors.New("redfish: manager has no Oem.Hpe.Links.SecurityService; is this an HPE iLO 5 or later?")
	}
	var ss struct {
		Links struct {
			HttpsCert odataID `json:"HttpsCert"`
		} `json:"Links"`
	}
	if err := d.do(ctx, http.MethodGet, sec, nil, &ss); err != nil {
		return "", err
	}
	if ss.Links.HttpsCert.ID == "" {
		return "", errors.New("redfish: iLO SecurityService has no HttpsCert link")
	}
	return ss.Links.HttpsCert.ID, nil
}

func (d *Device) iloGenerateCSR(ctx context.Context, r certpush.CSRRequest) ([]byte, error) {
	for _, n := range r.AlternativeNames {
		if n != "" && !strings.EqualFold(n, r.CommonName) {
			return nil, fmt.Errorf("redfish: iLO can't put extra subject alternative names such as %q in its CSR; use the iLO name as the only name", n)
		}
	}
	uri, err := d.iloCertURI(ctx)
	if err != nil {
		return nil, err
	}
	var before iloHTTPSCert
	if err := d.do(ctx, http.MethodGet, uri, nil, &before); err != nil {
		return nil, err
	}
	target := before.Actions.GenerateCSR.Target
	if target == "" {
		target = strings.TrimRight(uri, "/") + "/Actions/HpeHttpsCert.GenerateCSR"
	}
	body := map[string]any{
		"Action":     "HpeHttpsCert.GenerateCSR",
		"CommonName": r.CommonName,
		"Country":    orDefault(r.Country, "US"),
		"State":      orDefault(r.State, "NA"),
		"City":       orDefault(r.City, "NA"),
		"OrgName":    orDefault(r.Organization, "NA"),
		"OrgUnit":    orDefault(r.OrgUnit, "NA"),
		// HPE: "Many Certificate Authorities reject the IncludeIP=True input
		// parameter."
		"IncludeIP": false,
	}
	if err := d.do(ctx, http.MethodPost, target, body, nil); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(d.cfg.CSRWait)
	for {
		var now iloHTTPSCert
		if err := d.do(ctx, http.MethodGet, uri, nil, &now); err != nil {
			return nil, err
		}
		if strings.Contains(now.CSR, "CERTIFICATE REQUEST") && now.CSR != before.CSR {
			return []byte(now.CSR), nil
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("redfish: iLO produced no new CSR within %s", d.cfg.CSRWait)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(d.pollEvery):
		}
	}
}

func (d *Device) iloImport(ctx context.Context, cert certpush.Certificate) error {
	// iLO takes one certificate; send the leaf even when the caller passed
	// leaf and intermediates together in CertPEM.
	leaf, _ := certpush.SplitLeaf(cert.FullChain())
	uri, err := d.iloCertURI(ctx)
	if err != nil {
		return err
	}
	var hc iloHTTPSCert
	if err := d.do(ctx, http.MethodGet, uri, nil, &hc); err != nil {
		return err
	}
	target := hc.Actions.Import.Target
	if target == "" {
		target = strings.TrimRight(uri, "/") + "/Actions/HpeHttpsCert.ImportCertificate"
	}
	// HPE documents a single "PEM formatted X509 certificate"; iLO resets
	// itself after the import, so no separate reset is sent.
	body := map[string]any{
		"Action":      "HpeHttpsCert.ImportCertificate",
		"Certificate": string(leaf),
	}
	return devmsg.Upload("redfish: iLO import certificate", d.do(ctx, http.MethodPost, target, body, nil))
}
