#!/usr/bin/env bash
# Self-test for pii-check.sh with made-up words, in a throwaway repository:
# a listed word in an added line fails without the word in the output, a
# clean commit passes, and an unreadable PII_DENY_FILE fails. Text mode
# (titles, descriptions, branch names, comments, squash messages) is tested
# with a made-up name and email address in each place.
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
  out=$(cd "$tmp" && env -u PII_DENY_WORDS -u PII_DENY_FILE -u PII_DENY_HASHES -u PII_REQUIRE_WORDS "$@" bash "$checker" "$base" HEAD 2>&1) || got=1
  if [ "$got" != "$want" ]; then
    echo "FAIL $name: exit $got, want $want"; printf '%s\n' "$out" | sed 's/^/    /'; fail=1
  elif grep -qi -e 'zorblequix' -e 'mailbox-sample' <<<"$out"; then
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

# Text mode: made-up name and address in each kind of text the workflows check.
fake_mail="zorble.quix"'@'"mailbox-sample.org"
checkt() { # checkt NAME WANT LABEL TEXT [env...]
  local name=$1 want=$2 label=$3 text=$4 got=0
  shift 4
  out=$(printf '%s\n' "$text" | env -u PII_DENY_WORDS -u PII_DENY_FILE -u PII_DENY_HASHES -u PII_REQUIRE_WORDS "$@" bash "$checker" --text "$label" 2>&1) || got=1
  if [ "$got" != "$want" ]; then
    echo "FAIL $name: exit $got, want $want"; printf '%s\n' "$out" | sed 's/^/    /'; fail=1
  elif grep -qiF -e zorblequix -e "$fake_mail" <<<"$out"; then
    echo "FAIL $name: what matched is in the output"; fail=1
  else
    echo "ok   $name"
  fi
}
for label in "pull request title" "pull request description" "branch name" "comment" "review" "issue title" "issue text" "squash message"; do
  checkt "$label: clean" 0 "$label" "Fix the renewal window" PII_DENY_WORDS=zorblequix PII_REQUIRE_WORDS=1
  checkt "$label: listed name" 1 "$label" "Thanks Zorblequix, merged" PII_DENY_WORDS=zorblequix PII_REQUIRE_WORDS=1
  checkt "$label: email address" 1 "$label" "write to $fake_mail" PII_DENY_WORDS=zorblequix PII_REQUIRE_WORDS=1
done
checkt "branch name with the name between slashes" 1 "branch name" "$(printf 'claude/zorblequix_fix' | tr '/_.-' '    ')" PII_DENY_WORDS=zorblequix
checkt "co-author line with a personal address" 1 "squash message" "Co-Authored-By: Someone <$fake_mail>" PII_DENY_WORDS=zorblequix
checkt "no-reply co-author line" 0 "squash message" "Co-Authored-By: Claude <noreply@anthropic.com>" PII_DENY_WORDS=zorblequix
checkt "example.com address" 0 "comment" "write to ops"'@'"example.com" PII_DENY_WORDS=zorblequix
checkt "no word list where one is required" 1 "comment" "a clean line" PII_REQUIRE_WORDS=1
checkt "no word list where none is required" 0 "comment" "a clean line"
checkt "a label that isn't plain words" 1 'comment$(id)' "a clean line" PII_DENY_WORDS=zorblequix
echo "made by Zorblequix" >"$tmp/c.txt"; g add c.txt; g commit -q -m "add c"
check "commits: no word list where one is required" 1 PII_REQUIRE_WORDS=1
g reset -q --hard HEAD~1
g commit -q --allow-empty -m "fix, thanks to Zorblequix"
check "commits: listed name in a message" 1 PII_DENY_WORDS=zorblequix
g reset -q --hard HEAD~1
g commit -q --allow-empty -m "fix" -m "Co-Authored-By: Someone <$fake_mail>"
check "commits: personal address in a co-author line" 1 PII_DENY_WORDS=zorblequix
g reset -q --hard HEAD~1
git -C "$tmp" -c user.name=Zorblequix -c user.email=noreply@anthropic.com commit -q --allow-empty -m "fix"
check "commits: listed name as author" 1 PII_DENY_WORDS=zorblequix
g reset -q --hard HEAD~1
# Keyed hashes in place of words (how CI gets the list), made by the
# helper from a made-up word on standard input.
helper=$(dirname "$checker")/pii-hashes.py
H=$(printf 'zorblequix, Someone Else\n' | python3 "$helper" 2>/dev/null)
[[ $H =~ ^v1:[0-9a-f]{64}:[0-9a-f]{64}(,[0-9a-f]{64})*$ ]] && echo "ok   helper makes a value in the right form" || { echo "FAIL helper's value isn't in the form v1:KEY:HASH"; fail=1; }
grep -qi zorblequix <<<"$H" && { echo "FAIL the helper's value holds the word"; fail=1; }
for label in "pull request title" "pull request description" "branch name" "comment" "review" "squash message"; do
  checkt "hashes, $label: clean" 0 "$label" "Fix the renewal window" PII_DENY_HASHES="$H" PII_REQUIRE_WORDS=1
  checkt "hashes, $label: listed name" 1 "$label" "Thanks ZORBLEQUIX's patch" PII_DENY_HASHES="$H" PII_REQUIRE_WORDS=1
done
checkt "hashes: second word of a two-word entry" 1 "comment" "ask else" PII_DENY_HASHES="$H"
checkt "hashes: name joined by underscores" 1 "branch name" "claude zorblequix_fix" PII_DENY_HASHES="$H"
checkt "hashes: a longer word that contains the name" 0 "comment" "zorblequixes" PII_DENY_HASHES="$H"
checkt "hashes: a value in the wrong form" 1 "comment" "a clean line" PII_DENY_HASHES="v1:abc:def"
checkt "hashes: a value without the version" 1 "comment" "a clean line" PII_DENY_HASHES="${H#v1:}"
H2=$(printf 'zorblequix\n' | python3 "$helper" 2>/dev/null)
[ "$H" != "$H2" ] && echo "ok   each run makes a new key" || { echo "FAIL two runs made the same value"; fail=1; }
echo "made by Zorblequix" >"$tmp/d.txt"; g add d.txt; g commit -q -m "add d"
check "commits, hashes: listed name in an added line" 1 PII_DENY_HASHES="$H" PII_REQUIRE_WORDS=1
g reset -q --hard HEAD~1
git -C "$tmp" -c user.name=Zorblequix -c user.email=noreply@anthropic.com commit -q --allow-empty -m "fix"
check "commits, hashes: listed name as author" 1 PII_DENY_HASHES="$H"
g reset -q --hard HEAD~1
g commit -q --allow-empty -m "fix" -m "thanks zorblequix"
check "commits, hashes: listed name in a message" 1 PII_DENY_HASHES="$H"
g reset -q --hard HEAD~1
check "commits, hashes: clean" 0 PII_DENY_HASHES="$H" PII_REQUIRE_WORDS=1

exit $fail
