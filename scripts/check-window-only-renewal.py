#!/usr/bin/env python3
"""Exit 0 only when a publication changes nothing but the revocation validity window.

Usage: check-window-only-renewal.py BASE_REF
Compares HEAD with BASE_REF (merge base). Allowed: exactly
packs/revocations.json and packs/revocations.sigstore.json change, and in the
document only issued_at, not_after and sequence (exactly +1) differ. The
revoked lists must be identical. Any other result exits 1 and a person merges.
"""
import json
import subprocess
import sys

DOC = "packs/revocations.json"
BUNDLE = "packs/revocations.sigstore.json"
WINDOW_KEYS = {"issued_at", "not_after", "sequence"}


def git(*args):
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout


def verdict(changed, old, new):
    """Return None when the change is window-only, else the reason it is not."""
    if set(changed) != {DOC, BUNDLE}:
        return f"changed files are not exactly the feed and its signature: {sorted(changed)}"
    for name, document in (("previous", old), ("new", new)):
        if not isinstance(document.get("sequence"), int):
            return f"{name} document has no integer sequence"
    if new["sequence"] != old["sequence"] + 1:
        return "sequence did not advance by exactly one"
    if set(old) != set(new):
        return "document keys changed"
    other = sorted(k for k in old if k not in WINDOW_KEYS and old[k] != new[k])
    if other:
        return f"fields other than the validity window changed: {other}"
    return None


def main(argv):
    base = git("merge-base", argv[1], "HEAD").strip()
    changed = git("diff", "--name-only", base, "HEAD").split()
    if DOC not in changed:
        print("not a feed renewal")
        return 1
    reason = verdict(changed, json.loads(git("show", f"{base}:{DOC}")), json.loads(git("show", f"HEAD:{DOC}")))
    if reason:
        print(f"needs a human merge: {reason}")
        return 1
    print("validity-window-only renewal")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
