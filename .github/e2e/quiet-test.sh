#!/usr/bin/env bash
# Run a test without publishing its raw output, even on failure. Print only
# exact, fixed stage/category combinations emitted by certpush's test helpers.
set -euo pipefail
umask 077
log=$(mktemp "${RUNNER_TEMP:-/tmp}/certpush-test.XXXXXXXX")
trap 'rm -f -- "$log"' EXIT
rc=0
"$@" >"$log" 2>&1 || rc=$?
if ((rc == 0)); then
  printf '%s\n' 'certpush test passed'
  exit 0
fi
found=false
while IFS= read -r line || [[ -n "$line" ]]; do
  if [[ "$line" =~ ^CERTPUSH_CI_FAILURE:(setup|readiness|first-install|recheck|renewal|rsa-install|ecdsa-install|verification|restore):(canceled|deadline|outcome-unknown|incomplete|backoff|configuration|authorization|issuance|installation|certificate|lifecycle|unexpected)$ ]]; then
    printf 'certpush test failed: stage=%s category=%s\n' "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}"
    found=true
    break
  fi
done <"$log"
if [[ "$found" == false ]]; then
  printf '%s\n' 'certpush test failed: stage=test-runner category=unexpected'
fi
exit "$rc"
