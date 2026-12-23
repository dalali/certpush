#!/usr/bin/env bash
# Refuses commits that would put personal information into certpush:
#   - a commit author or committer whose email isn't a no-reply address, or
#     whose name isn't one of the project's agent or contributor handles;
#   - an email address in a commit message or in an added line, unless it
#     is a no-reply address or uses a reserved example or test domain.
# Usage: pii-check.sh BASE HEAD   (checks the commits in BASE..HEAD)
# Used by CI on every pull request and by the maintainers' pre-push hook.
set -euo pipefail
base=${1:?usage: pii-check.sh BASE HEAD}
head=${2:?usage: pii-check.sh BASE HEAD}

# No-reply addresses that may author or commit.
ok_email='^(noreply@anthropic\.com|noreply@openai\.com|noreply@github\.com|([0-9]+\+)?[A-Za-z0-9-]+@users\.noreply\.github\.com)$'
# Author and committer names: agent names and contributors' GitHub handles,
# never a person's real name. Add a contributor's handle here when their
# commit is brought in.
ok_name='^(dalali-claudie|dalali-gpt|Claude|Codex|GitHub|karegyudon)$'
# Email addresses allowed in text: no-reply addresses and reserved domains
# (RFC 2606 and RFC 6761) plus local appliance realms used in examples.
ok_text_email='@(([A-Za-z0-9-]+\.)*(example\.(com|org|net)|example|test|invalid|localhost|local|lan)|anthropic\.com|openai\.com|github\.com|users\.noreply\.github\.com)$'
email_re='[A-Za-z0-9_%+-]([A-Za-z0-9._%+-]*[A-Za-z0-9_%+-])?@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}'

fail=0
problem() { echo "pii-check: $*" >&2; fail=1; }

while read -r sha; do
  an=$(git log -1 --format=%an "$sha"); ae=$(git log -1 --format=%ae "$sha")
  cn=$(git log -1 --format=%cn "$sha"); ce=$(git log -1 --format=%ce "$sha")
  short=$(git log -1 --format=%h "$sha")
  [[ $ae =~ $ok_email ]] || problem "commit $short: author email is not a no-reply address"
  [[ $ce =~ $ok_email ]] || problem "commit $short: committer email is not a no-reply address"
  [[ $an =~ $ok_name ]] || problem "commit $short: author name '$an' is not an allowed handle"
  [[ $cn =~ $ok_name ]] || problem "commit $short: committer name '$cn' is not an allowed handle"
  while read -r e; do
    [ -z "$e" ] && continue
    [[ $e =~ $ok_text_email ]] || problem "commit $short: its message contains an email address outside the allowed domains"
  done < <(git log -1 --format=%B "$sha" | grep -oE "$email_re" || true)
done < <(git rev-list "$base..$head")

while read -r e; do
  [ -z "$e" ] && continue
  [[ $e =~ $ok_text_email ]] || problem "an added line contains an email address outside the allowed domains (use example.com)"
done < <(git diff "$base...$head" -- . ':(exclude).github/pii-check.sh' | grep '^+' | grep -v '^+++' | grep -oE "$email_re" | sort -u || true)

if [ "$fail" -ne 0 ]; then
  echo "pii-check: failed. Re-author the commits with a no-reply identity (see sub-agent.md) and remove personal information from the change." >&2
  exit 1
fi
echo "pii-check: ok ($(git rev-list --count "$base..$head") commits)"
