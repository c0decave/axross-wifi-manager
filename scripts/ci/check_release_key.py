#!/usr/bin/env python3
"""A release is only built once a real release key is pinned:

    python3 -I scripts/ci/check_release_key.py [ROOT]

Fails (exit 1) while security/release-keys.txt or release.toml [keys] field_keys still has no key or a
placeholder, when a key is not 32 bytes of base64 or is all zero, or when a field key is not pinned.
(Weak keys of small order and test keys are refused by scripts/sign_release.py.)
"""
import base64
import binascii
import re
import sys


def decode(text):
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return None
    return raw if len(raw) == 32 and any(raw) else None


def problems(pins_text, toml_text):
    out = []
    pins = []
    for line in pins_text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key = decode(line.split()[0])
        if key is None:
            out.append(f"security/release-keys.txt: {line.split()[0]!r} is not a public key")
        else:
            pins.append(key)
    if not pins:
        out.append("security/release-keys.txt pins no release key")
    match = re.search(r"^field_keys\s*=\s*\[(.*?)\]", toml_text, re.S | re.M)
    fields = re.findall(r'"([^"]*)"', match.group(1)) if match else []
    if not fields:
        out.append("release.toml has no field_keys")
    for text in fields:
        key = decode(text)
        if key is None:
            out.append(f"release.toml field_keys: {text!r} is not a public key (still the placeholder?)")
        elif key not in pins:
            out.append("release.toml field_keys holds a key that security/release-keys.txt does not pin")
    return out


def main(argv):
    root = argv[1] if len(argv) > 1 else "."
    try:
        with open(f"{root}/security/release-keys.txt", encoding="utf-8") as pins, \
                open(f"{root}/release.toml", encoding="utf-8") as toml:
            found = problems(pins.read(), toml.read())
    except OSError as exc:
        found = [str(exc)]
    for problem in found:
        print(f"::error::{problem} (docs/RELEASING.md, 'The key')")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
