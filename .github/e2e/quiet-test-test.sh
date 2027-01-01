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
rc=0
out=$(bash quiet-test.sh bash -c 'printf "%s\n" "CERTPUSH_CI_FAILURE:first-install:outcome-unknown:Data-count" "CERTPUSH_CI_FAILURE:first-install:outcome-unknown:data count" "CERTPUSH_CI_FAILURE:first-install:outcome-unknown:item-count" "CERTPUSH_CI_FAILURE:first-install:outcome-unknown:data-count"; exit 17' 2>&1) || rc=$?
[[ "$rc" == 17 && "$out" == 'certpush test failed: stage=first-install category=outcome-unknown reason=data-count' ]]
rc=0
out=$(bash quiet-test.sh bash -c 'printf "%s\n" "CERTPUSH_CI_FAILURE:first-install:outcome-unknown:not-a-listed-reason" "CERTPUSH_CI_FAILURE:renewal:installation"; exit 17' 2>&1) || rc=$?
[[ "$rc" == 17 && "$out" == 'certpush test failed: stage=renewal category=installation' ]]

json_result() {
  local want_rc=$1 want=$2 result=$3 events=$4 actual=0 out
  out=$(bash quiet-test.sh --require-go-test TestFixture bash -c 'printf "%s\n" "$1"; exit "$2"' _ "$events" "$result" 2>&1) || actual=$?
  [[ "$actual" == "$want_rc" && "$out" == "$want" ]]
}
started='{"Action":"run","Test":"TestFixture"}'
passed='{"Action":"pass","Test":"TestFixture"}'
skipped='{"Action":"skip","Test":"TestFixture"}'
failed='{"Action":"fail","Test":"TestFixture"}'
generic='certpush test failed: required Go test did not run and pass'
json_result 0 'certpush test passed' 0 "$started"$'\n'"$passed"
json_result 1 "$generic" 0 "$started"$'\n'"$skipped"
json_result 1 "$generic" 0 '{"Action":"pass","Package":"fixture"}'
json_result 1 "$generic" 0 "$passed"
json_result 1 "$generic" 0 "$started"$'\n'"$passed"$'\n'"$skipped"
json_result 17 'certpush test failed: stage=renewal category=installation' 17 "$started"$'\n''{"Action":"output","Test":"TestFixture","Output":"sensitive-sentinel\nCERTPUSH_CI_FAILURE:renewal:installation\n"}'$'\n'"$failed"
json_result 17 'certpush test failed: stage=test-runner category=unexpected' 17 "$started"$'\n'"$passed"
[[ -z $(ls -A "$temp") ]]
