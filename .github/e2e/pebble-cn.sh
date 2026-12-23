#!/bin/sh
# Rebuilds Pebble so that it accepts a CSR that names a domain only in its
# common name. RFC 8555 section 7.4 allows that ("Identifiers of type dns
# MUST appear either in the commonName portion of the requested subject name
# or in an extensionRequest attribute requesting a subjectAltName
# extension"), and Let's Encrypt accepts it, but Pebble only reads the
# subjectAltName extension. OpenBMC needs it: phosphor-certificate-manager
# writes AlternativeNames into the CSR's subject, not as subjectAltName
# extensions, so its CSRs name the domain in the common name alone.
set -eu
src=$(go env GOMODCACHE)/github.com/letsencrypt/pebble/v2@$PEBBLE_VERSION
dst=${RUNNER_TEMP:-/tmp}/pebble-src
rm -rf "$dst"
cp -r "$src" "$dst"
chmod -R u+w "$dst"
f="$dst/wfe/wfe.go"
anchor='	// sort and deduplicate CSR SANs'
grep -qF "$anchor" "$f" || { echo "pebble-cn: anchor not found in $f" >&2; exit 1; }
awk -v a="$anchor" '$0 == a {
  print "\t// certpush e2e: RFC 8555 7.4 lets a dns identifier be in the CN alone."
  print "\tif cn := parsedCSR.Subject.CommonName; cn != \"\" {"
  print "\t\tfound := false"
  print "\t\tfor _, n := range parsedCSR.DNSNames {"
  print "\t\t\tfound = found || strings.EqualFold(n, cn)"
  print "\t\t}"
  print "\t\tif !found {"
  print "\t\t\tparsedCSR.DNSNames = append(parsedCSR.DNSNames, cn)"
  print "\t\t}"
  print "\t}"
} { print }' "$f" > "$f.new"
mv "$f.new" "$f"
cd "$dst"
go build -o "$(go env GOPATH)/bin/pebble" ./cmd/pebble
echo "pebble rebuilt with the RFC 8555 7.4 common-name rule"
