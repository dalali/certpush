#!/bin/sh
# Synthetic parser checks only; no network, VMs, containers or packages.
set -eu
. "$(dirname "$0")/tested-version.sh"

expect() {
  if [ "$1" != "$2" ]; then
    printf '%s\n' 'tested-version self-test failed' >&2
    exit 1
  fi
}

expect "$(report_tested_version "$(tested_package_version 'installed 1:2.8.30-1ubuntu0.1')")" 'tested version: 2.8.30'
expect "$(report_tested_version "$(tested_package_version 'installed 314')")" 'tested version: 314'
expect "$(report_tested_version "$(tested_package_version 'installed 9.0~rc1')")" 'tested version: unavailable'
expect "$(report_tested_version "$(tested_package_version 'installed 9.0-rc1')")" 'tested version: unavailable'
expect "$(report_tested_version "$(tested_package_version 'installed 9.0-1~rc1')")" 'tested version: unavailable'
expect "$(report_tested_version "$(tested_package_version 'installed 9.0-1+deb13u2')")" 'tested version: 9.0'
expect "$(report_tested_version "$(tested_package_version 'config-files 9.0-1')")" 'tested version: unavailable'
expect "$(report_tested_version "$(tested_package_version 'installed 9.0 mixed-with-sensitive-output')")" 'tested version: unavailable'
expect "$(report_tested_version "$(printf '%s\n' '{"version":"v1.0.3","other":"synthetic-secret"}' | tested_adguard_version)")" 'tested version: 1.0.3'
expect "$(report_tested_version "$(printf '%s\n' '{"version":{"major":2,"minor":17,"revision":1},"other":"synthetic-secret"}' | tested_npm_version)")" 'tested version: 2.17.1'
expect "$(report_tested_version "$(printf '%s\n' '{"version":{"major":2,"minor":17.5,"revision":1}}' | tested_npm_version || true)")" 'tested version: unavailable'
expect "$(report_tested_version "$(printf '%s\n' '{"version":{"major":2,"minor":17,"revision":"synthetic-secret"}}' | tested_npm_version || true)")" 'tested version: unavailable'
expect "$(report_tested_version "$(printf '9.2\nsynthetic-secret')")" 'tested version: unavailable'
expect "$(report_tested_version "$(printf '::warning::synthetic-secret')")" 'tested version: unavailable'
expect "$(report_tested_version '12345.42.2')" 'tested version: unavailable'
printf '%s\n' 'tested-version self-test passed'
