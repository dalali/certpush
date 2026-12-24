#!/usr/bin/env bash
# Self-test for pii-check.sh with made-up words, in a throwaway repository:
# a listed word in an added line fails without the word in the output, a
# clean commit passes, and an unreadable PII_DENY_FILE fails.
# Usage: pii-check-test.sh [path to pii-check.sh]
set -euo pipefail
checker=${1:-$(dirname "$0")/pii-check.sh}
checker=$(cd "$(dirname "$checker")" && pwd)/$(basename "$checker")
tmp=$(mktemp -d)
list=$(mktemp)
trap 'rm -rf "$tmp" "$list"' EXIT
git -C "$tmp" init -q
g() { git -C "$tmp" -c user.name=dalali-claudie -c user.email=noreply@anthropic.com "$@"; }
g commit -q --allow-empty -m base
base=$(g rev-parse HEAD)
fail=0
check() { # check NAME WANT(0|1) [env...] ; runs the checker on base..HEAD
  local name=$1 want=$2 got=0
  shift 2
  out=$(cd "$tmp" && env -u PII_DENY_WORDS -u PII_DENY_FILE "$@" bash "$checker" "$base" HEAD 2>&1) || got=1
  if [ "$got" != "$want" ]; then
    echo "FAIL $name: exit $got, want $want"; printf '%s\n' "$out" | sed 's/^/    /'; fail=1
  elif grep -qi 'zorblequix' <<<"$out"; then
    echo "FAIL $name: the listed word is in the output"; fail=1
  elif grep -qF "$tmp" <<<"$out"; then
    echo "FAIL $name: a path is in the output"; fail=1
  else
    echo "ok   $name"
  fi
}
echo "a clean line" >"$tmp/a.txt"; g add a.txt; g commit -q -m clean
check "clean commit" 0 PII_DENY_WORDS=zorblequix
echo "made by Zorblequix" >"$tmp/b.txt"; g add b.txt; g commit -q -m "add b"
check "listed word in an added line" 1 PII_DENY_WORDS=zorblequix
printf 'zorblequix\n' >"$list"
check "listed word from PII_DENY_FILE" 1 PII_DENY_FILE="$list"
g reset -q --hard HEAD~1
check "clean commit, list from a file that can't be read" 1 PII_DENY_FILE="$tmp/no-such-list"
check "a directory as PII_DENY_FILE" 1 PII_DENY_FILE="$tmp"
# The word on the file's last line, with no newline after it.
echo "made by Zorblequix" >"$tmp/b.txt"; g add b.txt; g commit -q -m "add b again"
printf 'someoneelse\nzorblequix' >"$list"
check "listed word on a last line without a newline" 1 PII_DENY_FILE="$list"
g reset -q --hard HEAD~1
if [ "$(id -u)" != 0 ]; then
  printf 'zorblequix\n' >"$list"; chmod 000 "$list"
  check "a list file without read permission" 1 PII_DENY_FILE="$list"
  chmod 600 "$list"
else
  echo "skip a list file without read permission (running as root)"
fi
exit $fail
