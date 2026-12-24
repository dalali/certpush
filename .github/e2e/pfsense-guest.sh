#!/bin/sh
# Runs inside the freshly installed pfSense CE (fetched and started from its
# console shell by pfsense-install.steps): installs the pfREST package,
# pfSense-pkg-RESTAPI (Apache-2.0, https://github.com/pfrest/pfSense-pkg-RESTAPI),
# pinned to one release and checked against its SHA-256 before it's installed.
# Prints SETUP-DONE or SETUP-FAIL for the console driver.
want_version=2.9.2
pkg_release=v2.11.1
pkg_sha256=7e6f45b19bef218100ca9a220f0a652dded0c06844396a9f0c3543d43b4f9fde
v=$(cut -d- -f1 /etc/version)
if [ "$v" != "$want_version" ]; then
  echo "pfSense is $v, but the pfREST package is pinned for $want_version"
  echo SETUP-FAIL; exit 1
fi
url="https://github.com/pfrest/pfSense-pkg-RESTAPI/releases/download/$pkg_release/pfSense-$v-pkg-RESTAPI.pkg"
if ! fetch -q -o /tmp/restapi.pkg "$url"; then
  echo "couldn't download the pfREST package"; echo SETUP-FAIL; exit 1
fi
if [ "$(sha256 -q /tmp/restapi.pkg)" != "$pkg_sha256" ]; then
  echo "the pfREST package's SHA-256 doesn't match"; echo SETUP-FAIL; exit 1
fi
if pkg-static add /tmp/restapi.pkg >/tmp/restapi.log 2>&1; then
  echo "SETUP-DONE for pfSense $v"
else
  echo "the pfREST package didn't install ($(wc -l </tmp/restapi.log) log lines, not printed)"
  echo SETUP-FAIL
fi
