#!/usr/bin/env bash
# Run a test without publishing its raw output, even on failure. Print only
# exact, fixed stage/category combinations emitted by certpush's test helpers.
set -euo pipefail
umask 077
log=$(mktemp "${RUNNER_TEMP:-/tmp}/certpush-test.XXXXXXXX")
trap 'rm -f -- "$log"' EXIT
expected_test=
if [[ "${1:-}" == --require-go-test ]]; then
  expected_test=${2:?expected Go test name required}
  shift 2
fi
rc=0
"$@" >"$log" 2>&1 || rc=$?
if ((rc == 0)); then
  # Go exits successfully for an absent test, or one that skipped.
  if [[ -n "$expected_test" ]] && ! jq -Rne --arg test "$expected_test" '
    [inputs | fromjson? | objects | select(.Test == $test) |
      .Action | select(. == "run" or . == "skip" or . == "fail" or . == "pass")]
    == ["run", "pass"]
  ' "$log" >/dev/null 2>&1; then
    printf '%s\n' 'certpush test failed: required Go test did not run and pass'
    exit 1
  fi
  printf '%s\n' 'certpush test passed'
  exit 0
fi
report_lines() {
  if [[ -z "$expected_test" ]]; then
    cat -- "$log"
  else
    # Only the fixed marker allowlist below can publish any output.
    jq -Rr --arg test "$expected_test" '
      fromjson? | objects | select(.Test == $test and .Action == "output") |
      .Output | strings
    ' "$log" 2>/dev/null
  fi
}
# The only reasons that may be printed, the same list as ciReasons in
# legoflow/ci_failure_e2e_test.go.
reasons='transport-interrupted action-top-level-info action-code action-message-id action-severity body-read-failed body-too-large body-length-mismatch outer-shape invalid-json duplicate-field data-missing data-shape data-count certificate-shape fingerprint-missing fingerprint-invalid fingerprint-mismatch fingerprint-repeated pem-invalid pem-mismatch metadata-invalid error-field status-field success-field nested-field contradictory-refusal'
found=false
while IFS= read -r line || [[ -n "$line" ]]; do
  if [[ "$line" =~ ^CERTPUSH_CI_FAILURE:(setup|readiness|first-install|recheck|renewal|rsa-install|ecdsa-install|verification|restore):(canceled|deadline|outcome-unknown|incomplete|backoff|configuration|authorization|issuance|installation|certificate|lifecycle|unexpected)(:([a-z-]+))?$ ]]; then
    stage=${BASH_REMATCH[1]} category=${BASH_REMATCH[2]} reason=${BASH_REMATCH[4]}
    if [[ -z "$reason" ]]; then
      printf 'certpush test failed: stage=%s category=%s\n' "$stage" "$category"
    elif [[ " $reasons " == *" $reason "* ]]; then
      printf 'certpush test failed: stage=%s category=%s reason=%s\n' "$stage" "$category" "$reason"
    else
      continue
    fi
    found=true
    break
  fi
done < <(report_lines)
if [[ "$found" == false ]]; then
  printf '%s\n' 'certpush test failed: stage=test-runner category=unexpected'
fi
exit "$rc"
