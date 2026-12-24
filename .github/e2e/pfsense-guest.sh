#!/bin/sh
# Runs inside the freshly installed pfSense CE (fetched and started from its
# console shell by pfsense-install.steps): installs the pfREST package,
# pfSense-pkg-RESTAPI (Apache-2.0, https://github.com/pfrest/pfSense-pkg-RESTAPI),
# built for this pfSense version. Prints SETUP-DONE or SETUP-FAIL for the
# console driver.
v=$(cut -d- -f1 /etc/version)
url="https://github.com/pfrest/pfSense-pkg-RESTAPI/releases/latest/download/pfSense-$v-pkg-RESTAPI.pkg"
if pkg-static add "$url" >/tmp/restapi.log 2>&1; then
  echo "SETUP-DONE for pfSense $v"
else
  tail -5 /tmp/restapi.log
  echo SETUP-FAIL
fi
