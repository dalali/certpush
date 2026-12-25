#!/usr/bin/env python3
"""Make the value of the PII_DENY_HASHES secret for pii-check.sh.

Asks for the personal words to refuse (comma separated) without showing
them. The checker compares single words, so list every form to catch:
first name, last name, and the two joined into one word (a name written as
"firstlast" is one word and matches neither part). Don't list an email
address (the checker refuses personal addresses anyway, and its parts, such
as the mail provider's name, would then match far too much) or an account
handle the repository uses. It then makes a new random key, and prints v1:KEY:HASH,HASH,... with one
HMAC-SHA256 hash per word. The words are not printed, saved or sent
anywhere; only the printed value goes into the repository secret. A new run
makes a new key, so the whole value is replaced each time.

Usage: python3 .github/pii-hashes.py
"""
import getpass
import hashlib
import hmac
import re
import secrets
import sys
import unicodedata


def main() -> int:
    typed = getpass.getpass("Words to refuse, comma separated (not shown): ")
    words = set()
    for part in typed.split(","):
        text = unicodedata.normalize("NFKC", part).casefold()
        # The checker compares single words, so "first last" counts as two.
        words.update(re.findall(r"[^\W_]+", text))
    if not words:
        print("No words given; nothing made.", file=sys.stderr)
        return 1
    key = secrets.token_bytes(32)
    hashes = sorted(hmac.new(key, w.encode(), hashlib.sha256).hexdigest() for w in words)
    print(f"{len(words)} word(s). Value for PII_DENY_HASHES:", file=sys.stderr)
    print(f"v1:{key.hex()}:{','.join(hashes)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
