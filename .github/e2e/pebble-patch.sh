#!/usr/bin/env bash
# Rebuilds Pebble where it differs from Let's Encrypt in a way that a device
# notices: pebble-patch.sh cn|ski
#
# cn: accept a CSR that names a domain only in its common name. RFC 8555
#   section 7.4 allows that ("Identifiers of type dns MUST appear either in the
#   commonName portion of the requested subject name or in an extensionRequest
#   attribute requesting a subjectAltName extension"), and Let's Encrypt accepts
#   it, but Pebble only reads the subjectAltName extension. OpenBMC needs it:
#   phosphor-certificate-manager writes AlternativeNames into the CSR's subject,
#   not as subjectAltName extensions, so its CSRs name the domain in the common
#   name alone.
#
# ski: give certificates a subject key identifier, as Let's Encrypt's default
#   profile (classic) does and Pebble doesn't. RouterOS mixes up certificates
#   without one, so certpush refuses to renew with them there.
set -eu
src=$(go env GOMODCACHE)/github.com/letsencrypt/pebble/v2@$PEBBLE_VERSION
dst=${RUNNER_TEMP:-/tmp}/pebble-src
rm -rf "$dst"
cp -r "$src" "$dst"
chmod -R u+w "$dst"
case "${1:-}" in
cn)
  f=wfe/wfe.go
  anchor='	// sort and deduplicate CSR SANs'
  code='	// certpush e2e: RFC 8555 7.4 lets a dns identifier be in the CN alone.
	if cn := parsedCSR.Subject.CommonName; cn != "" {
		found := false
		for _, n := range parsedCSR.DNSNames {
			found = found || strings.EqualFold(n, cn)
		}
		if !found {
			parsedCSR.DNSNames = append(parsedCSR.DNSNames, cn)
		}
	}' ;;
ski)
  f=ca/ca.go
  anchor='	if ca.ocspResponderURL != "" {'
  code='	// certpush e2e: as in the classic profile of Let'"'"'s Encrypt.
	if template.SubjectKeyId, err = makeSubjectKeyID(key); err != nil {
		return nil, err
	}' ;;
*) echo "usage: pebble-patch.sh cn|ski" >&2; exit 1 ;;
esac
cd "$dst"
[ "$(grep -cxF "$anchor" "$f")" = 1 ] || { echo "pebble-patch: anchor not found once in $f" >&2; exit 1; }
ANCHOR=$anchor CODE=$code awk '$0 == ENVIRON["ANCHOR"] { print ENVIRON["CODE"] } { print }' "$f" >"$f.new"
mv "$f.new" "$f"
go build -o "$(go env GOPATH)/bin/pebble" ./cmd/pebble
echo "pebble rebuilt ($1)"
