#!/usr/bin/env bash
# Refuses commits that would put personal information into certpush.
# For every commit in BASE..HEAD it checks:
#   - author and committer email: a no-reply address only;
#   - author and committer name: one of the project's handles only;
#   - the commit message and the lines that commit adds: no email address
#     except exact no-reply forms and reserved example and test domains.
# Each commit is checked on its own, so something added in one commit and
# removed in a later one still fails. Any git error fails the check.
#
# Personal names: words listed in PII_DENY_WORDS (in CI the repository
# secret of that name) or in the file named by PII_DENY_FILE (kept outside
# the repository) may be separated by commas or whitespace (including
# newlines). They are refused, case-insensitively and as whole words, in
# author and committer names, commit messages and added lines. The list
# lives only there, never in this repository, and a match is reported
# without the word.
#
# In CI the names are given as keyed hashes instead, so no secret holds them
# in plain text: PII_DENY_HASHES is "v1:KEY:HASH,HASH,...", where KEY is 64
# hex digits and each HASH is the HMAC-SHA256, in hex, of one word under KEY,
# after Unicode NFKC normalisation and case folding. Every word of the text
# (letters and digits, underscores also splitting) is hashed the same way
# and compared, so a name written joined ("firstlast") matches only if that
# joined form is listed too. Make the value with .github/pii-hashes.py,
# which reads the words without showing them. A value that isn't in this form is an error.
#
# Text mode checks any other text the same way (email addresses and listed
# words): pull request titles, descriptions and branch names, comments,
# reviews, issues and squash messages. The text comes on standard input,
# never as an argument, and is never printed.
#
# With PII_REQUIRE_WORDS=1 (set in CI), having neither words nor hashes is
# an error, not a pass.
#
# Not covered: earlier versions of an edited text, and personal information
# that is neither an email address nor a listed word (phone numbers, street
# addresses). Those stay under the rule in sub-agent.md.
#
# Usage: pii-check.sh BASE HEAD
#        pii-check.sh --text LABEL < text
# Used by the pii-check workflows and by the maintainers' pre-push hook and
# merge script.
set -euo pipefail
mode=commits
if [ "${1:-}" = --text ]; then
  mode=text
  label=${2:?usage: pii-check.sh --text LABEL < text}
  # The label is printed in the log, so it must be a few plain words.
  [[ $label =~ ^[a-z][a-z\ -]{0,40}$ ]] || { echo "pii-check: the label must be a few plain words" >&2; exit 2; }
else
  base=${1:?usage: pii-check.sh BASE HEAD}
  head=${2:?usage: pii-check.sh BASE HEAD}
fi

# No-reply addresses that may author or commit.
ok_email='^(noreply@anthropic\.com|noreply@openai\.com|noreply@github\.com|([0-9]+\+)?[A-Za-z0-9-]+@users\.noreply\.github\.com)$'
# Author and committer names: agent names and contributors' GitHub handles,
# never a person's real name. A contributor committing with their own GitHub
# no-reply address may also use that address's handle (own_handle below).
ok_name='^(dalali-claudie|dalali-gpt|Claude|Codex|GitHub|karegyudon)$'
# Email addresses allowed in text: the exact no-reply forms above and
# reserved domains (RFC 2606, RFC 6761) plus local realms used in examples.
ok_text_email='^(noreply@anthropic\.com|noreply@openai\.com|noreply@github\.com|([0-9]+\+)?[A-Za-z0-9-]+@users\.noreply\.github\.com|[^@]+@(([A-Za-z0-9-]+\.)*(example\.(com|org|net)|example|test|invalid|localhost|local|lan)))$'
email_re='[A-Za-z0-9_%+-]([A-Za-z0-9._%+-]*[A-Za-z0-9_%+-])?@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}'

# own_handle NAME EMAIL: a contributor may commit under their own GitHub
# handle when the email is that handle's GitHub no-reply address.
own_handle() {
  [[ $2 =~ ^([0-9]+\+)?([A-Za-z0-9-]+)@users\.noreply\.github\.com$ ]] && [ "$1" = "${BASH_REMATCH[2]}" ]
}

# The list file is read once, in a checked step: a file that was set but
# can't be read is an error, not a smaller list, and the path isn't printed.
file_words=
if [ -n "${PII_DENY_FILE:-}" ]; then
  if ! [ -f "$PII_DENY_FILE" ] || ! file_words=$(cat -- "$PII_DENY_FILE" 2>/dev/null); then
    echo "pii-check: PII_DENY_FILE is set but can't be read" >&2
    exit 1
  fi
fi
deny=()
# Each word is its own entry. Preserve internal punctuation and do not join
# adjacent words. The here-string adds a final newline for the last entry.
words="${PII_DENY_WORDS:-}"$'\n'"$file_words"
while IFS= read -r w; do
  [ -n "$w" ] && deny+=("$w")
done <<<"${words//[,[:space:]]/$'\n'}"
# Keyed hashes: checked for form here; the hashing itself is in hash_match.
hashes=${PII_DENY_HASHES:-}
hashes=$(tr -d '[:space:]' <<<"$hashes")
if [ -n "$hashes" ] && ! [[ $hashes =~ ^v1:[0-9a-f]{64}:[0-9a-f]{64}(,[0-9a-f]{64})*$ ]]; then
  echo "pii-check: PII_DENY_HASHES is set but isn't in the form v1:KEY:HASH,HASH (make it with .github/pii-hashes.py)" >&2
  exit 1
fi
if [ -n "$hashes" ] && ! command -v python3 >/dev/null; then
  echo "pii-check: PII_DENY_HASHES needs python3" >&2
  exit 1
fi
# have_list: 1 when there are words or hashes to check against.
have_list=0
{ [ ${#deny[@]} -gt 0 ] || [ -n "$hashes" ]; } && have_list=1
if [ "$have_list" = 0 ]; then
  if [ "${PII_REQUIRE_WORDS:-}" = 1 ]; then
    echo "pii-check: failed. No PII_DENY_HASHES, PII_DENY_WORDS or PII_DENY_FILE set, so personal names can't be checked (set the repository secret PII_DENY_HASHES)" >&2
    exit 1
  fi
  echo "pii-check: no PII_DENY_HASHES, PII_DENY_WORDS or PII_DENY_FILE set; personal names aren't checked" >&2
fi

fail=0
problem() { echo "pii-check: ${*#commit -: }" >&2; fail=1; }
# check_text COMMIT WHAT: reads text on stdin and flags email addresses
# outside the allowed forms. The address itself is never printed.
check_text() {
  local e
  while read -r e; do
    [ -z "$e" ] && continue
    [[ $e =~ $ok_text_email ]] || problem "commit $1: $2 contains an email address outside the allowed forms (use example.com)"
  done < <(grep -oE "$email_re" || true)
}
# check_words COMMIT WHAT: reads text on stdin and flags any listed word.
# The word is never printed.
check_words() {
  local text w
  text=$(cat)
  for w in "${deny[@]}"; do
    grep -qiwF -- "$w" <<<"$text" && problem "commit $1: $2 contains a listed personal name"
  done
  if [ -n "$hashes" ] && ! hash_match <<<"$text"; then
    problem "commit $1: $2 contains a listed personal name"
  fi
  return 0
}
# readable_text: reads a file's bytes on stdin and prints the text in it:
# runs of printable ASCII or Latin-1, and UTF-16 text. Not covered: text
# that is compressed or encoded inside the file, such as ZIP-based files
# (docx, xlsx, odt, jar), gzip or other archives, compressed PDF streams,
# compressed PNG text chunks, and base64 inside a binary file. Keep such
# files out of the repository, or check them by hand.
readable_text() {
  python3 -c '
import re, sys
b = sys.stdin.buffer.read()
out = [m.group().decode("latin-1") for m in re.finditer(rb"[\x20-\x7e\xa0-\xff\t]{3,}", b)]
for enc in ("utf-16-le", "utf-16-be"):
    for start in (0, 1):
        t = b[start:].decode(enc, "replace")
        out += re.findall(r"[^\x00-\x08\x0e-\x1f\ufffd]{3,}", t)
print("\n".join(out))
'
}
# hash_match: reads text on stdin; fails if a word's keyed hash is listed in
# PII_DENY_HASHES. Prints nothing.
hash_match() {
  HASHES=$hashes python3 -c '
import hashlib, hmac, os, re, sys, unicodedata
_, key, listed = os.environ["HASHES"].split(":")
key, listed = bytes.fromhex(key), set(listed.split(","))
raw = sys.stdin.buffer.read()
text = raw.decode("utf-8", "replace")
try:
    raw.decode("utf-8")
except UnicodeDecodeError:
    text += "\n" + raw.decode("latin-1")  # text in another 8-bit encoding
text = unicodedata.normalize("NFKC", text).casefold()
for word in set(re.findall(r"[^\W_]+", text)):
    if hmac.new(key, word.encode(), hashlib.sha256).hexdigest() in listed:
        sys.exit(1)
'
}

if [ "$mode" = text ]; then
  text=$(cat)
  # A branch name is checked as it is (so an address in it is seen) and with
  # underscores as spaces (so a name joined by them is a word of its own).
  [ "$label" = "branch name" ] && text=$text$'\n'${text//_/ }
  check_text "-" "the $label" <<<"$text"
  [ "$have_list" = 0 ] || check_words "-" "the $label" <<<"$text"
  if [ "$fail" -ne 0 ]; then
    echo "pii-check: failed. Remove the personal information from the $label." >&2
    exit 1
  fi
  echo "pii-check: ok (the $label)"
  exit 0
fi

commits=$(git rev-list "$base..$head")
for sha in $commits; do
  short=$(git rev-parse --short "$sha")
  an=$(git log -1 --format=%an "$sha"); ae=$(git log -1 --format=%ae "$sha")
  cn=$(git log -1 --format=%cn "$sha"); ce=$(git log -1 --format=%ce "$sha")
  # Names and addresses are never echoed: the job log is public.
  [[ $ae =~ $ok_email ]] || problem "commit $short: author email is not a no-reply address"
  [[ $ce =~ $ok_email ]] || problem "commit $short: committer email is not a no-reply address"
  [[ $an =~ $ok_name ]] || own_handle "$an" "$ae" || problem "commit $short: author name is not one of the project's handles or the author's own GitHub handle"
  [[ $cn =~ $ok_name ]] || own_handle "$cn" "$ce" || problem "commit $short: committer name is not one of the project's handles or the committer's own GitHub handle"
  msg=$(git log -1 --format=%B "$sha")
  check_text "$short" "its message" <<<"$msg"
  if [ "$have_list" = 1 ]; then
    # A here-string, not a pipe: a pipe would run check_words in a subshell,
    # and what it found would be lost.
    check_words "$short" "its author or committer" <<<"$(printf '%s\n%s\n%s\n%s\n' "$an" "$cn" "$ae" "$ce")"
    check_words "$short" "its message" <<<"$msg"
  fi
  # What this commit changes: against its first parent for a merge, so a
  # merge's own changes are read too, and against nothing for a first
  # commit. Rename-safe. The checker itself is read too, with no exemption.
  tree=(git diff-tree -r -m --first-parent --root --no-renames --no-color --no-commit-id)
  paths=(-- .)
  added=$("${tree[@]}" -p --unified=0 "$sha" "${paths[@]}")
  # Added lines, without the "+++ path" header that follows each "--- path"
  # line: an added line whose text itself starts with "++" is kept.
  lines=$(awk '/^--- / { hdr = 1; next } hdr && /^\+\+\+ / { hdr = 0; next } { hdr = 0 } /^\+/' <<<"$added")
  check_text "$short" "an added line" <<<"$lines"
  [ "$have_list" = 0 ] || check_words "$short" "an added line" <<<"$lines"
  # File names, added or changed.
  # -z: names as they are, not quoted with escapes (accents, quotes).
  names=$("${tree[@]}" -z --name-only "$sha" "${paths[@]}" | tr '\0' '\n')
  check_text "$short" "a file name" <<<"$names"
  [ "$have_list" = 0 ] || check_words "$short" "a file name" <<<"$names"
  # Files git can't show as text (binary, or text in an encoding such as
  # UTF-16) aren't in the diff above: their readable text is taken out and
  # checked too.
  while IFS=$'\t' read -r -d '' a d f; do
    [ "$a" = - ] && [ "$d" = - ] || continue
    git cat-file -e "$sha:$f" 2>/dev/null || continue # deleted
    text=$(git cat-file blob "$sha:$f" | readable_text)
    check_text "$short" "a file git reads as binary" <<<"$text"
    [ "$have_list" = 0 ] || check_words "$short" "a file git reads as binary" <<<"$text"
  done < <("${tree[@]}" -z --numstat "$sha" "${paths[@]}")
done

if [ "$fail" -ne 0 ]; then
  echo "pii-check: failed. Re-author the commits with a no-reply identity (see sub-agent.md) and remove personal information from every commit, not just the final version." >&2
  exit 1
fi
echo "pii-check: ok ($(wc -w <<<"$commits") commits)"
