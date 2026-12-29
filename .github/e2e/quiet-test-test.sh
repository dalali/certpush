#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
temp=$(mktemp -d)
trap 'rm -rf -- "$temp"' EXIT
export RUNNER_TEMP="$temp"
rc=0
out=$(bash quiet-test.sh bash -c 'printf "%s\n" "do-not-publish-sentinel" "CERTPUSH_CI_FAILURE:renewal:installation" "CERTPUSH_CI_FAILURE:setup:configuration do-not-publish-sentinel" "CERTPUSH_CI_FAILURE:unknown:installation" "CERTPUSH_CI_FAILURE:verification:certificate"; exit 17' 2>&1) || rc=$?
[[ "$rc" == 17 && "$out" == 'certpush test failed: stage=renewal category=installation' ]]
rc=0
out=$(bash quiet-test.sh bash -c 'printf "%s\n" "do-not-publish-sentinel"; exit 19' 2>&1) || rc=$?
[[ "$rc" == 19 && "$out" == 'certpush test failed: stage=test-runner category=unexpected' ]]
out=$(bash quiet-test.sh bash -c 'printf "%s\n" "do-not-publish-sentinel"' 2>&1)
[[ "$out" == 'certpush test passed' ]]
[[ -z $(ls -A "$temp") ]]
