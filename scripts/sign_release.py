#!/usr/bin/env -S python3 -I
"""Sign a release's SHA256SUMS on the maintainer's machine (axross-shared).

One signer for every axross project. A project keeps this file
byte-identical as ``scripts/sign_release.py`` (kit.lock checks it) and
describes itself in ``release.toml`` at its root (sign-release/README.md).

CI builds a release as a draft and never sees a release key. The maintainer
signs the draft here: ``SHA256SUMS.sig`` is the raw 64-byte Ed25519
signature of the exact bytes of ``SHA256SUMS`` (release-spec/SPEC.md),
made with a key whose public half the project pins.

    sign_release.py keygen  --key KEY [--encrypt]   a new key pair: the private
                                                    half to KEY (mode 600), the
                                                    public half printed, to pin
    sign_release.py pubkey  --key KEY               the public half, as base64,
                                                    as a Rust array, as a pins line
    sign_release.py check   SHA256SUMS [--version V]
                                                    the release-spec rules (no key)
    sign_release.py sign    SHA256SUMS --key KEY [--version V] [--header LINE]
                                                    writes SHA256SUMS.sig
    sign_release.py verify  SHA256SUMS [SIG] [--version V]
                                                    the signature against the
                                                    pinned keys (no key)
    sign_release.py release vX.Y.Z --key KEY [--publish]
        the draft's SHA256SUMS downloaded and checked, every file of the draft
        checked against it, signed, SHA256SUMS.sig uploaded; --publish then
        publishes the draft (a pre-release as a pre-release, never Latest)
    sign_release.py vectors vectors.json [--no-signatures]
                                                    the release-spec vectors
                                                    (--no-signatures: no
                                                    cryptography needed)
    sign_release.py self-test [--vectors vectors.json]
                                                    signs and checks with keys
                                                    made in memory (no key read)

Guards (each refuses; nothing is written or uploaded after a refusal;
sign-release/README.md has the full table):

* the key file must be a regular file of its own (lstat first, then
  O_NOFOLLOW|O_NONBLOCK, checked again on the open file), not readable by
  group or others, at most 16 KiB; an encrypted key asks for its passphrase
  on a terminal; no key material is ever printed, only the public half;
* the key's public half must be pinned by the project (release.toml
  ``[keys] pins``), and be a *field key* (``field_keys``): a pinned key that
  no installed copy trusts yet is the next key of a rotation, and signing
  with it would strand every installed copy. ``--allow-new-key`` signs
  anyway, with a warning, once a release that pins the new key is in use;
* a pins file holding a weak key (all-zero, small-order, non-canonical) or
  a release-spec TEST key is refused;
* ``sign`` and ``release`` take only the project's own release.toml (the
  one beside ``scripts/``): a configuration of one's own would let any key
  sign;
* SHA256SUMS must follow release-spec/SPEC.md exactly; ``--header`` takes
  one declared line only; ``release`` also needs the version line to name
  the tag's version (or, without one, the ``[assets] required`` files of
  this version), every file of the draft to be listed and every listed file
  to be in the draft;
* ``[release.attest]``: every file (and SHA256SUMS with ``sums = true``)
  must carry a build-provenance attestation whose certificate names
  exactly the project's release workflow at the tag, built from the tag's
  commit (as the maintainer's clone and GitHub both name it); fails
  closed. Every release.toml states it, or ``attest = false``;
* the new signature is verified with the release-spec check against the
  pinned keys before anything is written; files are written atomically;
* ``release`` checks the key before any network call, finds the one
  release of the tag and then uses its id only, refuses a release that is
  not a draft (``--allow-published`` to re-sign one), downloads and hashes
  every file (always), reads the release again before uploading and
  before publishing and refuses any change, and says a failing ``gh`` in
  one line.

Needs Python 3.11+ (tomllib), the ``cryptography`` package and, for
``release``, the GitHub CLI (``gh``) logged in with write access.

Exit status: 0 done, 1 refused, 2 usage.
"""

from __future__ import annotations

import sys

# Run as `python3 -I scripts/sign_release.py` (the shebang does so): the
# script's own folder must not be on the import path while a release key is
# loaded. Without -I it is taken off before anything else is imported.
if __name__ == "__main__" and not sys.flags.isolated and sys.path:
    del sys.path[0]

import argparse
import ast
import base64
import binascii
import fnmatch
import getpass
import hashlib
import os
import re
import stat
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

try:
    import tomllib
except ImportError:  # Python < 3.11
    tomllib = None

TOOL_VERSION = "1"
SCRIPT = Path(__file__).resolve()
ROOT = SCRIPT.parent.parent
#: The project's own configuration: the only one ``sign`` and ``release`` take.
DEFAULT_CONFIG = ROOT / "release.toml"

SUMS = "SHA256SUMS"
SIG = "SHA256SUMS.sig"
MAX_SUMS_BYTES = 64 << 10
MAX_ENTRIES = 500
MAX_HEADERS = 8
SIG_BYTES = 64
KEY_BYTES = 32
ZERO_KEY = bytes(KEY_BYTES)
_P = 2**255 - 19
#: Small-order points, sign bit cleared (release-spec/SPEC.md R6).
SMALL_ORDER = frozenset(bytes.fromhex(h) for h in (
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
))
RESERVED_NAMES = frozenset({"sha256sums", "sha256sums.sig"})
_DEVICE = re.compile(r"(con|prn|aux|nul|com[0-9]|lpt[0-9])(\..*)?", re.ASCII | re.IGNORECASE)
MAX_KEY_BYTES = 16 << 10
MAX_CONFIG_BYTES = 64 << 10
MAX_PINS_BYTES = 4 << 20

#: The public halves of the release-spec TEST keys (their seeds are public,
#: release-spec/gen_vectors.py): no project may pin them.
SPEC_TEST_KEYS = frozenset({
    "MzCZij9vstw6mKjzEzev+LkJ+WsZA7J1PC7K2KxJ8eY=",
    "/3fbyycPKcaPieeb23KeNElh3zx1GCIyMYma7gqnJPY=",
})

_ENTRY = re.compile(r"([0-9a-f]{64})(  | \*)([A-Za-z0-9][A-Za-z0-9._-]{0,199})", re.ASCII)
_NUM = r"(?:0|[1-9][0-9]{0,5})"
_IDENT = r"[0-9A-Za-z]+"
_VERSION = re.compile(rf"{_NUM}\.{_NUM}\.{_NUM}(?:-({_IDENT}(?:\.{_IDENT})*))?", re.ASCII)
_TAG = re.compile(rf"v({_NUM}\.{_NUM}\.{_NUM}(?:-{_IDENT}(?:\.{_IDENT})*)?)", re.ASCII)
_PROJECT = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}", re.ASCII)
_REPO = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}", re.ASCII)
_CONST = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}", re.ASCII)


class Refused(Exception):
    """Refused; the text says why (never key material)."""


# --------------------------------------------------------------------------
# The release-spec rules (release-spec/SPEC.md; the same vectors hold for
# this copy and for release-spec/release_spec.py)
# --------------------------------------------------------------------------


class SpecError(Refused):
    def __init__(self, cls: str, message: str):
        super().__init__(f"{SUMS}: {message} [{cls}]")
        self.cls = cls


def valid_version(text: str) -> bool:
    """``X.Y.Z[-pre]`` as SPEC.md R5 has it."""
    match = _VERSION.fullmatch(text) if isinstance(text, str) else None
    if match is None:
        return False
    pre = match.group(1)
    if pre is None:
        return True
    return len(pre) <= 32 and not any(
        p.isdigit() and len(p) > 1 and p[0] == "0" for p in pre.split("."))


@dataclass
class Sums:
    version: str | None
    headers: dict = field(default_factory=dict)
    entries: dict = field(default_factory=dict)


def check_sums(data: bytes, version_line: str | None, headers: tuple = (),
               release_version: str | None = None) -> Sums:
    """*data* checked against SPEC.md; SpecError (a Refused) otherwise.
    *headers*: ``(prefix, value regex)`` pairs the project declares."""
    if len(data) > MAX_SUMS_BYTES:
        raise SpecError("too-large", f"{len(data)} bytes, more than {MAX_SUMS_BYTES}")
    for i, byte in enumerate(data):
        if byte != 0x0A and not 0x20 <= byte <= 0x7E:
            raise SpecError("bad-byte", f"byte 0x{byte:02x} at offset {i}: only printable "
                            "ASCII and LF (no CR, TAB, BOM or non-ASCII)")
    if not data.endswith(b"\n"):
        raise SpecError("no-final-newline", "the last line does not end with LF")
    lines = data[:-1].decode("ascii").split("\n")
    for number, line in enumerate(lines, 1):
        if not line:
            raise SpecError("empty-line", f"line {number} is empty")
    sums = Sums(None)
    if version_line is not None:
        head = version_line.rstrip(" ")
        marks = [line == head or line.startswith(version_line) for line in lines]
        if not marks[0] and any(marks):
            raise SpecError("version-not-first", f"line {marks.index(True) + 1}: the version "
                            "line is not line 1")
    in_headers, count, folded = True, 0, set()
    for number, line in enumerate(lines, 1):
        if line.startswith("#"):
            if version_line is None:
                raise SpecError("header-unknown", f"line {number}: this project's {SUMS} has "
                                "no '#' line")
            head = version_line.rstrip(" ")
            if line == head or line.startswith(version_line):
                if sums.version is not None:
                    raise SpecError("version-twice", f"line {number}: a second version line")
                if number != 1:
                    raise SpecError("version-not-first", f"line {number}: the version line "
                                    "is not line 1")
                value = line[len(version_line):] if line.startswith(version_line) else ""
                if not valid_version(value):
                    raise SpecError("version-malformed", f"line 1 names no version: "
                                    f"{value[:40]!r}")
                sums.version = value
                count += 1
                continue
            match = next(((p, v) for p, v in headers if line.startswith(p)), None)
            if match is None:
                raise SpecError("header-unknown", f"line {number}: {line[:60]!r} is no header "
                                "this project declares")
            if sums.version is None:
                raise SpecError("version-missing", f"line {number}: a header before the "
                                "version line")
            if not in_headers:
                raise SpecError("header-misplaced", f"line {number}: a header after an entry")
            prefix, pattern = match
            if prefix in sums.headers:
                raise SpecError("header-twice", f"line {number}: {prefix.strip()!r} twice")
            value = line[len(prefix):]
            if not re.fullmatch(pattern, value, re.ASCII):
                raise SpecError("header-malformed", f"line {number}: {line[:60]!r}")
            count += 1
            if count > MAX_HEADERS:
                raise SpecError("too-many-headers", f"more than {MAX_HEADERS} header lines")
            sums.headers[prefix] = value
            continue
        if version_line is not None and sums.version is None:
            raise SpecError("version-missing", f"line 1 is not '{version_line}X.Y.Z'")
        in_headers = False
        entry = _ENTRY.fullmatch(line)
        if entry is None:
            raise SpecError("bad-entry", f"line {number} is not '<sha256>  <name>': "
                            f"{line[:80]!r}")
        name = entry.group(3)
        if name.endswith(".") or name.lower() in RESERVED_NAMES or _DEVICE.fullmatch(name):
            raise SpecError("bad-entry", f"line {number}: {name!r} is a name no release file "
                            "may have")
        if name.lower() in folded:
            raise SpecError("duplicate-name", f"line {number}: {name} is listed twice (letter "
                            "case ignored)")
        folded.add(name.lower())
        if len(sums.entries) >= MAX_ENTRIES:
            raise SpecError("too-many-entries", f"more than {MAX_ENTRIES} entries")
        sums.entries[name] = entry.group(1)
    if version_line is not None and sums.version is None:
        raise SpecError("version-missing", f"no '{version_line}X.Y.Z' line")
    if not sums.entries:
        raise SpecError("no-entries", "no file is listed")
    if release_version is not None and version_line is not None \
            and sums.version != release_version:
        raise SpecError("version-mismatch", f"the version line names {sums.version}, the "
                        f"release is {release_version}")
    return sums


def _crypto():
    try:
        from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
            Ed25519PublicKey,
        )
    except ImportError:
        raise Refused("sign_release.py needs the Python package cryptography") from None
    return serialization, Ed25519PrivateKey, Ed25519PublicKey, InvalidSignature, \
        UnsupportedAlgorithm


def weak_key(key: bytes) -> bool:
    """Not 32 bytes, a non-canonical encoding (y >= p), or a small-order
    point whatever its sign bit: such a key lets anyone forge (SPEC.md R6)."""
    if len(key) != KEY_BYTES:
        return True
    if int.from_bytes(key, "little") & ((1 << 255) - 1) >= _P:
        return True
    return key[:31] + bytes([key[31] & 0x7F]) in SMALL_ORDER


def verify_signature(data: bytes, signature: bytes, keys) -> bytes:
    """The pinned key that signed exactly *data*; SpecError otherwise. The
    all-zero placeholder key verifies nothing (OpenSSL accepts a forged
    signature for it: release-spec vector sig-zero-key-only-forged)."""
    if len(signature) != SIG_BYTES:
        raise SpecError("sig-length", f"{SIG} is {len(signature)} bytes, not {SIG_BYTES}")
    usable = []
    for key in keys:
        if not weak_key(bytes(key)) and key not in usable:
            usable.append(bytes(key))
    if not usable:
        raise SpecError("no-usable-key", "no usable release key is pinned (an all-zero, "
                        "small-order or non-canonical key is none)")
    _, _, public_type, invalid, _ = _crypto()
    for raw in usable:
        try:
            public_type.from_public_bytes(raw).verify(bytes(signature), bytes(data))
        except (invalid, ValueError):
            continue
        return raw
    raise SpecError("sig-invalid", f"{SIG} is no signature of this {SUMS} by a pinned key")


def verify_release(data: bytes, signature: bytes, keys, version_line, headers=(),
                   release_version=None) -> Sums:
    """Size, then signature, then content: SPEC.md's order."""
    if len(data) > MAX_SUMS_BYTES:
        raise SpecError("too-large", f"{len(data)} bytes, more than {MAX_SUMS_BYTES}")
    verify_signature(data, signature, keys)
    return check_sums(data, version_line, headers, release_version)


# --------------------------------------------------------------------------
# release.toml
# --------------------------------------------------------------------------


@dataclass
class Config:
    path: Path
    root: Path
    project: str
    repo: str
    pins: Path
    pins_format: str
    pins_names: tuple
    field_keys: tuple  # raw 32-byte keys
    version_line: str | None
    headers: tuple  # ((prefix, value regex), ...)
    asset_patterns: tuple
    asset_required: tuple
    prerelease: bool
    publish_latest: bool
    require_draft: bool
    attest_workflow: str | None = None  # [release.attest] workflow
    attest_sums: bool = False
    attest_deny_self_hosted: bool = True

    def check(self, data: bytes, release_version: str | None = None) -> Sums:
        return check_sums(data, self.version_line, self.headers, release_version)


_SCHEMA = {
    "": {"project", "repo", "keys", "sums", "assets", "release", "sign_release"},
    "keys": {"pins", "format", "names", "field_keys"},
    "sums": {"version_line", "headers"},
    "assets": {"patterns", "required"},
    "release": {"prerelease", "publish_latest", "require_draft", "attest"},
    "attest": {"workflow", "sums", "deny_self_hosted"},
    "header": {"prefix", "value"},
}


def _b64_key(text, where: str) -> bytes:
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, TypeError, ValueError):
        raise Refused(f"{where}: not a base64 key") from None
    if len(raw) != KEY_BYTES:
        raise Refused(f"{where}: an Ed25519 public key is {KEY_BYTES} bytes, this is {len(raw)}")
    return raw


def load_config(path: Path) -> Config:
    """*path* (release.toml) read and checked; Refused for any mistake,
    unknown keys included (a typo must not switch a guard off)."""
    if tomllib is None:
        raise Refused("sign_release.py needs Python 3.11 or later (tomllib)")
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise Refused(f"cannot read {path}: {exc.strerror}") from None
    if len(raw) > MAX_CONFIG_BYTES:
        raise Refused(f"{path}: larger than {MAX_CONFIG_BYTES} bytes")
    try:
        doc = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise Refused(f"{path}: not TOML: {exc}") from None

    def table(obj, name):
        if not isinstance(obj, dict):
            raise Refused(f"{path}: [{name}] is not a table")
        unknown = set(obj) - _SCHEMA[name if name in _SCHEMA else ""]
        if unknown:
            raise Refused(f"{path}: unknown key(s) in [{name or 'top level'}]: "
                          f"{', '.join(sorted(unknown))}")
        return obj

    def get(obj, key, kind, where, default=None, required=False):
        if key not in obj:
            if required:
                raise Refused(f"{path}: {where}{key} is required")
            return default
        value = obj[key]
        if kind is list:
            if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
                raise Refused(f"{path}: {where}{key} must be a list of strings")
        elif not isinstance(value, kind) or (kind is int and isinstance(value, bool)):
            raise Refused(f"{path}: {where}{key} must be a {kind.__name__}")
        return value

    table(doc, "")
    project = get(doc, "project", str, "", required=True)
    if not _PROJECT.fullmatch(project):
        raise Refused(f"{path}: project {project!r} is not a plain lower-case name")
    repo = get(doc, "repo", str, "", required=True)
    if not _REPO.fullmatch(repo):
        raise Refused(f"{path}: repo {repo!r} is not OWNER/NAME")
    want = get(doc, "sign_release", str, "", default=TOOL_VERSION)
    if want != TOOL_VERSION:
        raise Refused(f"{path}: written for sign_release {want}, this is {TOOL_VERSION}")
    keys = table(get(doc, "keys", dict, "", required=True), "keys")
    pins_rel = get(keys, "pins", str, "[keys] ", required=True)
    root = path.resolve().parent
    pins = (root / pins_rel).resolve()
    if root not in pins.parents:
        raise Refused(f"{path}: [keys] pins must be a file inside the repository")
    fmt = get(keys, "format", str, "[keys] ", required=True)
    if fmt not in ("lines", "rust", "python"):
        raise Refused(f"{path}: [keys] format must be lines, rust or python")
    names = tuple(get(keys, "names", list, "[keys] ", default=[]))
    if fmt == "lines" and names:
        raise Refused(f"{path}: [keys] names is for format rust or python only")
    if fmt != "lines" and not names:
        raise Refused(f"{path}: [keys] names (the constants holding the keys) is required "
                      f"for format {fmt}")
    for name in names:
        if not _CONST.fullmatch(name):
            raise Refused(f"{path}: [keys] names: {name!r} is no constant name")
    field_list = get(keys, "field_keys", list, "[keys] ", required=True)
    if not field_list:
        raise Refused(f"{path}: [keys] field_keys lists no key (the keys installed copies "
                      "trust)")
    field_keys = tuple(_b64_key(k, f"{path}: [keys] field_keys") for k in field_list)
    sums = table(get(doc, "sums", dict, "", default={}), "sums")
    version_line = get(sums, "version_line", str, "[sums] ")
    if version_line is not None and not re.fullmatch(r"# [a-z0-9][a-z0-9._-]{0,63} ",
                                                     version_line, re.ASCII):
        raise Refused(f"{path}: [sums] version_line must be '# <project> ' (with the space)")
    headers = []
    header_list = sums.get("headers", [])
    if not isinstance(header_list, list):
        raise Refused(f"{path}: [sums] headers must be a list of tables")
    for i, h in enumerate(header_list):
        h = table(h, "header")
        prefix = get(h, "prefix", str, f"[sums] headers[{i}].", required=True)
        value = get(h, "value", str, f"[sums] headers[{i}].", required=True)
        if not re.fullmatch(r"# [a-z0-9][a-z0-9._-]{0,63} ", prefix, re.ASCII):
            raise Refused(f"{path}: [sums] headers[{i}].prefix must be '# <name> '")
        try:
            re.compile(value)
        except re.error:
            raise Refused(f"{path}: [sums] headers[{i}].value is no regular expression") from None
        if version_line is None:
            raise Refused(f"{path}: [sums] headers need a version_line")
        if prefix == version_line or any(prefix == p for p, _ in headers):
            raise Refused(f"{path}: [sums] headers[{i}].prefix is used twice")
        headers.append((prefix, value))
    assets = table(get(doc, "assets", dict, "", default={}), "assets")
    patterns = tuple(get(assets, "patterns", list, "[assets] ", default=[]))
    required = tuple(get(assets, "required", list, "[assets] ", default=[]))
    for pattern in patterns + required:
        if "/" in pattern or not pattern:
            raise Refused(f"{path}: [assets] pattern {pattern!r}: a file name pattern")
    if version_line is None and not any("{version}" in p for p in required):
        raise Refused(f"{path}: a project without [sums] version_line binds SHA256SUMS to the "
                      "tag through its file names: [assets] required needs at least one "
                      "pattern with {version} (the files its updater fetches)")
    release = table(get(doc, "release", dict, "", default={}), "release")
    attest = release.get("attest")
    workflow, attest_sums, deny = None, False, True
    if attest is None or attest is True:
        raise Refused(f"{path}: [release] needs an explicit provenance setting: a "
                      "[release.attest] table (the release workflow attests its files), or "
                      "attest = false (it does not)")
    if attest is not False:
        attest = table(attest, "attest")
        workflow = get(attest, "workflow", str, "[release.attest] ", required=True)
        if not re.fullmatch(r"\.github/workflows/[A-Za-z0-9._-]+\.ya?ml", workflow, re.ASCII):
            raise Refused(f"{path}: [release.attest] workflow must be .github/workflows/<file>.yml")
        attest_sums = get(attest, "sums", bool, "[release.attest] ", default=False)
        deny = get(attest, "deny_self_hosted", bool, "[release.attest] ", default=True)
    return Config(
        path=path, root=root, project=project, repo=repo, pins=pins, pins_format=fmt,
        pins_names=names, field_keys=field_keys, version_line=version_line,
        headers=tuple(headers), asset_patterns=patterns, asset_required=required,
        prerelease=get(release, "prerelease", bool, "[release] ", default=False),
        publish_latest=get(release, "publish_latest", bool, "[release] ", default=True),
        require_draft=get(release, "require_draft", bool, "[release] ", default=True),
        attest_workflow=workflow, attest_sums=attest_sums, attest_deny_self_hosted=deny,
    )


def _pins_lines(text: str, source: Path) -> list:
    keys = []
    for n, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        keys.append(_b64_key(line.split()[0], f"{source}:{n}"))
    return keys


def _rust_const_body(text: str, name: str, source: Path) -> str:
    match = re.search(rf"\bconst\s+{name}\s*:", text)
    if match is None:
        raise Refused(f"{source}: no const {name}")
    at = text.find("=", match.end())
    depth = 0
    for i in range(at + 1, len(text)):
        c = text[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == ";" and depth == 0:
            return text[at + 1:i]
    raise Refused(f"{source}: const {name} has no end")


def _pins_rust(text: str, names, source: Path) -> list:
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    text = re.sub(r"//[^\n]*", " ", text)
    keys = []
    for name in names:
        for group in re.findall(r"\[([^\[\]]*)\]", _rust_const_body(text, name, source)):
            items = [v.strip() for v in group.split(",")]
            if items and items[-1] == "":
                items.pop()
            if len(items) != KEY_BYTES:
                continue
            if not all(re.fullmatch(r"0x[0-9a-fA-F]{1,2}|[0-9]{1,3}", v) for v in items):
                continue
            values = [int(v, 0) for v in items]
            if all(v < 256 for v in values):
                keys.append(bytes(values))
    return keys


def _pins_python(text: str, names, source: Path) -> list:
    try:
        tree = ast.parse(text, filename=str(source))
    except SyntaxError:
        raise Refused(f"{source}: not Python") from None
    found = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target, value = node.targets[0], node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            target, value = node.target, node.value
        else:
            continue
        if isinstance(target, ast.Name) and target.id in names:
            try:
                found[target.id] = ast.literal_eval(value)
            except ValueError:
                raise Refused(f"{source}: {target.id} is not a literal") from None
    keys = []
    for name in names:
        if name not in found:
            raise Refused(f"{source}: no {name} = (...) at module level")
        value = found[name]
        if isinstance(value, str):
            value = (value,)
        if not isinstance(value, (tuple, list)) or not all(isinstance(v, str) for v in value):
            raise Refused(f"{source}: {name} is not a tuple of base64 strings")
        keys += [_b64_key(v, f"{source}: {name}") for v in value]
    return keys


def pinned_keys(cfg: Config) -> list:
    """The keys the project pins, each once, never the all-zero placeholder;
    Refused when none is pinned or a release-spec TEST key is."""
    try:
        with open(cfg.pins, "rb") as fh:
            data = fh.read(MAX_PINS_BYTES + 1)
    except OSError as exc:
        raise Refused(f"cannot read the pins file {cfg.pins}: {exc.strerror}") from None
    if len(data) > MAX_PINS_BYTES:
        raise Refused(f"{cfg.pins}: larger than {MAX_PINS_BYTES} bytes")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise Refused(f"{cfg.pins}: not UTF-8 text") from None
    if cfg.pins_format == "lines":
        found = _pins_lines(text, cfg.pins)
    elif cfg.pins_format == "rust":
        found = _pins_rust(text, cfg.pins_names, cfg.pins)
    else:
        found = _pins_python(text, cfg.pins_names, cfg.pins)
    keys = []
    for raw in found:
        if weak_key(raw):
            raise Refused(f"{cfg.pins} pins {b64(raw)}: an all-zero, small-order or "
                          "non-canonical key, with which anyone can forge a signature; remove it")
        if raw not in keys:
            keys.append(raw)
    for raw in keys:
        if b64(raw) in SPEC_TEST_KEYS:
            raise Refused(f"{cfg.pins} pins a release-spec TEST key ({b64(raw)}): its private "
                          "half is public")
    if not keys:
        raise Refused(f"{cfg.pins} pins no release key")
    for raw in cfg.field_keys:
        if raw not in keys:
            raise Refused(f"{cfg.path}: field key {b64(raw)} is not pinned in {cfg.pins}")
    return keys


# --------------------------------------------------------------------------
# Keys
# --------------------------------------------------------------------------


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def read_key_file(path: Path) -> bytes:
    """The bytes of *path*: refused when it is a symbolic link, not a
    regular file, readable by group or others, or larger than a PEM key
    (checked on the open file)."""
    try:
        before = os.lstat(path)
    except OSError as exc:
        raise Refused(f"cannot open the key file {path}: {exc.strerror}") from None
    if stat.S_ISLNK(before.st_mode):
        raise Refused(f"{path} is a symbolic link; the key must be a regular file")
    if not stat.S_ISREG(before.st_mode):
        raise Refused(f"{path} is not a regular file; the key must be a regular file")
    flags = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
             | getattr(os, "O_NONBLOCK", 0))  # (a FIFO swapped in never blocks the open)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if os.path.islink(path):
            raise Refused(f"{path} is a symbolic link; the key must be a regular file") from None
        raise Refused(f"cannot open the key file {path}: {exc.strerror}") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or (info.st_dev, info.st_ino) != (
                before.st_dev, before.st_ino):
            raise Refused(f"{path} is not a regular file; the key must be a regular file")
        if os.name == "posix" and info.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise Refused(f"{path} is readable by group or others (mode "
                          f"{stat.S_IMODE(info.st_mode):04o}); chmod 600 it first")
        with os.fdopen(fd, "rb", closefd=False) as fh:
            data = fh.read(MAX_KEY_BYTES + 1)
    finally:
        os.close(fd)
    if len(data) > MAX_KEY_BYTES:
        raise Refused(f"{path} is larger than {MAX_KEY_BYTES} bytes; not a PEM private key")
    return data


def load_private_key(pem: bytes, passphrase=None):
    """The Ed25519 key of *pem*; an encrypted one asks for its passphrase
    (or takes *passphrase*). Errors never quote the file."""
    serialization, private_type, _, _, unsupported = _crypto()
    try:
        try:
            key = serialization.load_pem_private_key(pem, password=None)
        except TypeError:  # encrypted
            if passphrase is None:
                passphrase = ask_passphrase("Passphrase of the release key: ")
            key = serialization.load_pem_private_key(pem, password=passphrase)
    except (ValueError, TypeError, unsupported):
        raise Refused("cannot read the private key (not a PEM private key, or a wrong "
                      "passphrase)") from None
    if not isinstance(key, private_type):
        raise Refused("the private key is not an Ed25519 key")
    return key


def ask_passphrase(prompt: str) -> bytes:
    """A passphrase from the terminal; refused without one (never echoed)."""
    if not (sys.stdin.isatty() and sys.stderr.isatty()):
        raise Refused("an encrypted key needs its passphrase from a terminal")
    try:
        return getpass.getpass(prompt).encode("utf-8")
    except (EOFError, KeyboardInterrupt, getpass.GetPassWarning):
        raise Refused("no passphrase given") from None


def public_raw(key) -> bytes:
    serialization = _crypto()[0]
    return key.public_key().public_bytes(serialization.Encoding.Raw,
                                         serialization.PublicFormat.Raw)


def check_signing_key(cfg: Config, key, trusted: list, allow_new_key: bool) -> bytes:
    """The key's public half, when the project may sign with it."""
    raw = public_raw(key)
    if raw not in trusted:
        raise Refused(f"the public key {b64(raw)} is not pinned in {cfg.pins.name}: every "
                      "installed copy would refuse this release")
    if raw not in cfg.field_keys:
        if not allow_new_key:
            raise Refused(f"the public key {b64(raw)} is pinned but not a field key "
                          "(release.toml [keys] field_keys): the copies in use do not trust it "
                          "yet and would refuse this release. Sign with a field key; "
                          "--allow-new-key signs anyway, once a release pinning this key is "
                          "in use (release-spec/SPEC.md, \"Key rotation\")")
        print(f"sign_release: WARNING: {b64(raw)} is not a field key: copies that pin only "
              "the field keys will refuse this release", file=sys.stderr)
    return raw


def keygen_refusal(key: Path) -> str | None:
    """Why a private key may not be written at *key* (None: it may): not
    inside a git work tree, not in a folder others may read or enter, not
    over an existing file."""
    folder = key.expanduser().absolute().parent
    probe = folder
    while True:
        if (probe / ".git").exists():
            return (f"{key}: inside the git work tree {probe}: a private key never goes into "
                    "a checkout; give a path outside every repository")
        if probe.parent == probe:
            break
        probe = probe.parent
    if not folder.is_dir():
        return f"{folder}: no such folder (make it with mode 0700 first)"
    if os.name == "posix" and folder.stat().st_mode & 0o077:
        return (f"{folder}: others may read or enter this folder (mode "
                f"{folder.stat().st_mode & 0o777:o}); keep the key in a folder of mode 0700")
    if os.path.lexists(key):
        return f"{key} exists: not overwritten"
    return None


def keygen(path: Path, encrypt: bool = False, passphrase: bytes | None = None) -> bytes:
    refusal = keygen_refusal(path)
    if refusal:
        raise Refused(refusal)
    serialization, private_type, _, _, _ = _crypto()
    if encrypt and passphrase is None:
        first = ask_passphrase("Passphrase for the new key: ")
        if not first or first != ask_passphrase("The passphrase again: "):
            raise Refused("the passphrases are empty or differ")
        passphrase = first
    algorithm = (serialization.BestAvailableEncryption(passphrase) if encrypt
                 else serialization.NoEncryption())
    new = private_type.generate()
    pem = new.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            algorithm)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(pem)
    return public_raw(new)


def show_public(raw: bytes, cfg: Config | None, label: str) -> None:
    print(f"base64: {b64(raw)}")
    print("rust:   [" + ", ".join(f"0x{b:02x}" for b in raw) + "]")
    print(f"line:   {b64(raw)}  {label}")
    if cfg is not None:
        try:
            trusted = pinned_keys(cfg)
        except Refused as exc:
            print(f"pins:   {exc}")
            return
        state = ("a field key" if raw in cfg.field_keys else
                 "pinned, not a field key" if raw in trusted else "NOT pinned")
        print(f"pins:   {state} ({cfg.pins.name})")


# --------------------------------------------------------------------------
# Signing
# --------------------------------------------------------------------------


def write_atomically(path: Path, data: bytes) -> None:
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".part")
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def read_sums(path: Path) -> bytes:
    try:
        with open(path, "rb") as fh:
            data = fh.read(MAX_SUMS_BYTES + 1)
    except OSError as exc:
        raise Refused(f"cannot read {path}: {exc.strerror}") from None
    if len(data) > MAX_SUMS_BYTES:
        raise SpecError("too-large", f"{path} is larger than {MAX_SUMS_BYTES} bytes")
    return data


def with_lines(cfg: Config, data: bytes, version: str | None, extra: list) -> bytes:
    """*data* with the version line (when the project has one and *data*
    has none) and the *extra* header lines after it; a line that is there
    with another value is Refused."""
    if version is not None and not valid_version(version):
        raise Refused(f"--version {version!r} is no X.Y.Z[-pre]")
    if cfg.version_line is None:
        if extra:
            raise Refused(f"{cfg.project}'s {SUMS} has no header lines (release.toml [sums])")
        return data
    if version is not None and not data.startswith(b"#"):
        data = f"{cfg.version_line}{version}\n".encode("ascii") + data
    if not extra:
        return data
    lines = data.split(b"\n")
    at = 1 if lines and lines[0].startswith(cfg.version_line.encode()) else 0
    while at < len(lines) and lines[at].startswith(b"#"):
        at += 1
    for line in extra:
        prefix = next((p for p, _ in cfg.headers if line.startswith(p)), None)
        if prefix is None:
            raise Refused(f"--header {line[:60]!r}: release.toml declares no such header")
        pattern = dict(cfg.headers)[prefix]
        if not all(0x20 <= ord(c) <= 0x7E for c in line) or not re.fullmatch(
                pattern, line[len(prefix):], re.ASCII):
            raise Refused(f"--header {line[:60]!r}: one line '{prefix}<value>' whose value "
                          f"matches {pattern!r} (no line break, printable ASCII)")
        present = [x for x in lines if x.startswith(prefix.encode())]
        if present:
            if present != [line.encode("ascii")]:
                raise Refused(f"{SUMS} has {present[0][:60].decode('ascii', 'replace')!r}, "
                              f"not {line!r}")
            continue
        lines.insert(at, line.encode("ascii"))
        at += 1
    return b"\n".join(lines)


def check_assets(cfg: Config, names, version: str | None) -> None:
    """Every name fits ``[assets] patterns`` and every ``required`` pattern
    has a file (``{version}`` is the release's version)."""
    if not cfg.asset_patterns and not cfg.asset_required:
        return
    if version is None:
        raise Refused("release.toml [assets] needs the release's version (--version)")
    patterns = [p.replace("{version}", version) for p in cfg.asset_patterns]
    if patterns:
        stray = [n for n in names if not any(fnmatch.fnmatchcase(n, p) for p in patterns)]
        if stray:
            raise Refused(f"files that fit no [assets] pattern for {version}: {stray[:10]}")
    for pattern in cfg.asset_required:
        want = pattern.replace("{version}", version)
        if not any(fnmatch.fnmatchcase(n, want) for n in names):
            raise Refused(f"no file of the release fits the required pattern {want!r}")


def sign_sums(cfg: Config, key, data: bytes, *, version: str | None = None, extra=(),
              release_version: str | None = None, allow_new_key: bool = False):
    """``(data, signature)``: *data* with any added lines, checked against
    the spec and signed; the signature is verified against the pins first."""
    trusted = pinned_keys(cfg)
    raw = check_signing_key(cfg, key, trusted, allow_new_key)
    data = with_lines(cfg, data, version, list(extra))
    sums = cfg.check(data, release_version or (version if cfg.version_line else None))
    check_assets(cfg, list(sums.entries), sums.version or version or release_version)
    signature = key.sign(data)
    try:
        verify_release(data, signature, trusted, cfg.version_line, cfg.headers, sums.version)
        if verify_signature(data, signature, [raw]) != raw:
            raise Refused("another key")
    except Refused as exc:
        raise Refused(f"the new signature does not verify, nothing written: {exc}") from None
    return data, signature


def cmd_sign(cfg: Config, sums_path: Path, key_path: Path, *, version=None, extra=(),
             out: Path | None = None, allow_new_key=False, passphrase=None) -> Path:
    target = out or sums_path.with_name(SIG)
    if target.resolve() == sums_path.resolve():
        raise Refused(f"--out {target} is the {SUMS} being signed")
    key = load_private_key(read_key_file(key_path), passphrase)
    original = read_sums(sums_path)
    data, signature = sign_sums(cfg, key, original, version=version, extra=extra,
                                allow_new_key=allow_new_key)
    try:
        if data != original:
            write_atomically(sums_path, data)  # with the lines it is signed with
        write_atomically(target, signature)
    except OSError as exc:
        raise Refused(f"cannot write {target}: {exc.strerror}") from None
    print(f"{target}: signed {len(data)} bytes of {sums_path.name} with {b64(public_raw(key))}")
    return target


# --------------------------------------------------------------------------
# A draft release on GitHub
# --------------------------------------------------------------------------


def gh(*args: str, capture: bool = False, binary: bool = False, out: Path | None = None):
    """The GitHub CLI; a failure is one line, never a traceback. *capture*
    returns its output (bytes with *binary*); *out* writes it to a file."""
    try:
        if out is not None:
            with open(out, "wb") as fh:
                subprocess.run(["gh", *args], check=True, stdout=fh)
            return ""
        result = subprocess.run(["gh", *args], check=True, text=not binary,
                                stdout=subprocess.PIPE if capture else None)
    except FileNotFoundError:
        raise Refused("the GitHub CLI (gh) is not installed") from None
    except subprocess.CalledProcessError as exc:
        what = " ".join(a for a in args[:3] if not a.startswith("-"))
        raise Refused(f"gh {what} failed (exit {exc.returncode}): nothing was signed or "
                      "uploaded after it") from None
    return result.stdout if capture else ""


def gh_json(path: str):
    import json

    try:
        return json.loads(gh("api", path, capture=True))
    except ValueError:
        raise Refused(f"gh api {path}: no JSON answer") from None


def tag_version(cfg: Config, tag: str) -> str:
    match = _TAG.fullmatch(tag)
    if match is None or not valid_version(match.group(1)):
        raise Refused(f"{tag!r} is no vX.Y.Z (or vX.Y.Z-<pre-release>) tag")
    version = match.group(1)
    if "-" in version and not cfg.prerelease:
        raise Refused(f"{tag} is a pre-release; release.toml [release] prerelease is false")
    return version


def publish_fields(cfg: Config, tag: str) -> list:
    """The PATCH fields that publish the draft: a pre-release stays a
    pre-release and never becomes Latest."""
    if "-" in tag:
        return ["-F", "draft=false", "-F", "prerelease=true", "-f", "make_latest=false"]
    latest = "true" if cfg.publish_latest else "false"
    return ["-F", "draft=false", "-F", "prerelease=false", "-f", f"make_latest={latest}"]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def find_release(cfg: Config, tag: str) -> dict:
    """The one release (draft or not) whose tag is *tag*, from the API: by
    its id from here on, never by the tag again (GitHub allows several
    drafts of one tag; ``gh`` would pick one of them)."""
    found = [r for r in gh_json(f"repos/{cfg.repo}/releases?per_page=100")
             if isinstance(r, dict) and r.get("tag_name") == tag]
    if len(found) != 1:
        raise Refused(f"{len(found)} releases of {cfg.repo} carry the tag {tag} among the 100 "
                      "newest: exactly one is needed")
    if not isinstance(found[0].get("id"), int):
        raise Refused(f"the release {tag} has no id")
    return found[0]


def asset_state(rel: dict) -> dict:
    """{name: (id, size, updated_at, digest)} of a release's assets."""
    state = {}
    for asset in rel.get("assets") or []:
        name = asset.get("name")
        if not isinstance(name, str) or name in state:
            raise Refused(f"the release lists an asset name twice or none: {name!r}")
        state[name] = (asset.get("id"), asset.get("size"), asset.get("updated_at"),
                       asset.get("digest"))
    return state


def download_asset(cfg: Config, asset_id, target: Path) -> None:
    if not isinstance(asset_id, int):
        raise Refused(f"an asset without an id: {target.name}")
    gh("api", "-H", "Accept: application/octet-stream",
       f"repos/{cfg.repo}/releases/assets/{asset_id}", out=target)


def check_digest(name: str, path: Path, state: tuple, want: str) -> None:
    """*path* hashes to *want* (from SHA256SUMS) and to GitHub's digest of
    the asset, where the API gives one."""
    have = sha256_file(path)
    if have != want:
        raise Refused(f"{name}: its SHA-256 is not the one in {SUMS}")
    digest = state[3]
    if isinstance(digest, str) and digest.startswith("sha256:") and digest[7:] != have:
        raise Refused(f"{name}: GitHub's digest of the asset differs from the file downloaded")


def tag_commit(cfg: Config, tag: str) -> str:
    """The commit of *tag* in the maintainer's own clone (the repository
    of release.toml), which must equal the commit the tag names on GitHub.
    The attestations are bound to it: a tag moved on GitHub to another
    commit, and rebuilt there, is refused."""
    try:
        local = subprocess.run(["git", "-C", str(cfg.root), "rev-parse", "--verify", "--quiet",
                                f"refs/tags/{tag}^{{commit}}"], capture_output=True, text=True)
    except FileNotFoundError:
        raise Refused("git is not installed: the tag's commit cannot be read") from None
    commit = local.stdout.strip()
    if local.returncode != 0 or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise Refused(f"the tag {tag} is not in this clone ({cfg.root}): fetch the tags first "
                      "(git fetch --tags), so the attestations can be bound to its commit")
    ref = gh_json(f"repos/{cfg.repo}/git/ref/tags/{tag}")
    obj = ref.get("object") if isinstance(ref, dict) else None
    for _ in range(4):  # an annotated tag names a tag object first
        if not isinstance(obj, dict) or obj.get("type") != "tag":
            break
        tag_obj = gh_json(f"repos/{cfg.repo}/git/tags/{obj.get('sha')}")
        obj = tag_obj.get("object") if isinstance(tag_obj, dict) else None
    remote = obj.get("sha") if isinstance(obj, dict) and obj.get("type") == "commit" else None
    if remote != commit:
        raise Refused(f"the tag {tag} names {commit[:12]} here and {str(remote)[:12]} on "
                      f"GitHub: not signed (was the tag moved?)")
    return commit


def attested(cfg: Config, path: Path, tag: str, commit: str) -> None:
    """Refused unless GitHub holds a build-provenance attestation of *path*
    (its SHA-256) whose certificate names exactly the project's release
    workflow at refs/tags/*tag*, built from *commit* (on GitHub's runners,
    unless deny_self_hosted = false). A file put into the draft by hand,
    built anywhere else, or built from another commit, is never signed."""
    identity = f"https://github.com/{cfg.repo}/{cfg.attest_workflow}@refs/tags/{tag}"
    args = ["attestation", "verify", str(path), "--repo", cfg.repo,
            "--cert-identity", identity, "--source-ref", f"refs/tags/{tag}",
            "--source-digest", commit]
    if cfg.attest_deny_self_hosted:
        args.append("--deny-self-hosted-runners")
    try:
        gh(*args, capture=True)
    except Refused:
        raise Refused(f"{path.name}: no build-provenance attestation by "
                      f"{cfg.repo}/{cfg.attest_workflow} for {tag}: not signed (run "
                      f"`gh attestation verify {path.name} --repo {cfg.repo}` to see why)") from None


def release(cfg: Config, tag: str, key, *, publish: bool = False,
            allow_new_key: bool = False, allow_published: bool = False) -> None:
    version = tag_version(cfg, tag)
    # the key before any network call
    check_signing_key(cfg, key, pinned_keys(cfg), allow_new_key)
    rel = find_release(cfg, tag)
    rid = rel["id"]
    commit = tag_commit(cfg, tag) if cfg.attest_workflow else None
    fixed = {k: rel.get(k) for k in ("tag_name", "target_commitish", "prerelease")}

    def same_release(now: dict, when: str) -> None:
        moved = {k: now.get(k) for k in fixed if now.get(k) != fixed[k]}
        if moved:
            raise Refused(f"the release {rid} changed {when} ({', '.join(moved)}: now "
                          f"{moved}): nothing more is done")
    if cfg.require_draft and not rel.get("draft") and not allow_published:
        raise Refused(f"{tag} is published, not a draft (--allow-published re-signs it)")
    state = asset_state(rel)
    if SUMS not in state:
        raise Refused(f"{tag} has no {SUMS}")
    if not isinstance(state[SUMS][1], int) or not 0 <= state[SUMS][1] <= MAX_SUMS_BYTES:
        raise SpecError("too-large", f"{tag}'s {SUMS} is {state[SUMS][1]} bytes")
    with tempfile.TemporaryDirectory(prefix=f"{cfg.project}-sign-") as tmp:
        folder = Path(tmp)
        download_asset(cfg, state[SUMS][0], folder / SUMS)
        data = read_sums(folder / SUMS)
        digest = state[SUMS][3]
        if isinstance(digest, str) and digest.startswith("sha256:") \
                and digest[7:] != hashlib.sha256(data).hexdigest():
            raise Refused(f"{SUMS}: GitHub's digest of the asset differs from the download")
        sums = cfg.check(data, version)
        files = [n for n in state if n not in (SUMS, SIG)]
        missing = [n for n in files if n not in sums.entries]
        if missing:
            raise Refused(f"files of the release without an entry in {SUMS}: {missing}")
        gone = [n for n in sums.entries if n not in files]
        if gone:
            raise Refused(f"entries of {SUMS} with no file in the release: {gone}")
        check_assets(cfg, files, version)
        if cfg.attest_workflow and cfg.attest_sums:
            attested(cfg, folder / SUMS, tag, commit)
        for name in files:  # every file, always: downloaded, hashed, attested
            download_asset(cfg, state[name][0], folder / name)
            check_digest(name, folder / name, state[name], sums.entries[name])
            if cfg.attest_workflow:
                attested(cfg, folder / name, tag, commit)
            (folder / name).unlink()
            print(f"ok  {name}")
        data, signature = sign_sums(cfg, key, data, release_version=version,
                                    allow_new_key=allow_new_key)
        # the release again, by its id: still the draft whose files were checked
        now = gh_json(f"repos/{cfg.repo}/releases/{rid}")
        same_release(now, "while it was checked")
        unchanged = {n: v for n, v in asset_state(now).items() if n != SIG}
        if unchanged != {n: v for n, v in state.items() if n != SIG}:
            raise Refused(f"the assets of {tag} changed while they were checked: nothing "
                          "uploaded")
        if cfg.require_draft and not now.get("draft") and not allow_published:
            raise Refused(f"{tag} was published while it was checked: nothing uploaded")
        old_sig = asset_state(now).get(SIG)
        if old_sig is not None:
            gh("api", "-X", "DELETE", f"repos/{cfg.repo}/releases/assets/{old_sig[0]}",
               capture=True)
        write_atomically(folder / SIG, signature)
        gh("api", "-X", "POST", "-H", "Content-Type: application/octet-stream",
           "--input", str(folder / SIG),
           f"https://uploads.github.com/repos/{cfg.repo}/releases/{rid}/assets?name={SIG}",
           capture=True)
        after = gh_json(f"repos/{cfg.repo}/releases/{rid}")
        same_release(after, "around the upload")
        after_state = asset_state(after)
        if {n: v for n, v in after_state.items() if n != SIG} != unchanged \
                or SIG not in after_state:
            raise Refused(f"the assets of {tag} changed around the upload: not published")
        download_asset(cfg, after_state[SIG][0], folder / "uploaded.sig")
        if (folder / "uploaded.sig").read_bytes() != signature:
            raise Refused(f"the uploaded {SIG} is not the signature made: not published")
        print(f"{SIG} uploaded to {cfg.repo} {tag} (release {rid})")
    if publish:
        gh("api", "-X", "PATCH", f"repos/{cfg.repo}/releases/{rid}", "-f", f"tag_name={tag}",
           *publish_fields(cfg, tag), capture=True)
        final = gh_json(f"repos/{cfg.repo}/releases/{rid}")
        if final.get("tag_name") != tag:
            raise Refused(f"the release {rid} was published under {final.get('tag_name')!r}, "
                          f"not {tag}: check it and withdraw it if needed")
        if asset_state(final) != after_state:
            raise Refused(f"{tag} was published, but its assets changed at that moment: "
                          "check the release and withdraw it if needed")
        print(f"{tag} published" + (" as a pre-release" if "-" in tag else ""))


def cmd_verify(cfg: Config, sums_path: Path, sig_path: Path | None, version: str | None) -> int:
    data = read_sums(sums_path)
    sig_path = sig_path or sums_path.with_name(SIG)
    try:
        with open(sig_path, "rb") as fh:
            signature = fh.read(SIG_BYTES + 1)
    except OSError as exc:
        raise Refused(f"cannot read {sig_path}: {exc.strerror}") from None
    trusted = pinned_keys(cfg)
    sums = verify_release(data, signature, trusted, cfg.version_line, cfg.headers, version)
    raw = verify_signature(data, signature, trusted)
    note = "a field key" if raw in cfg.field_keys else "pinned, not a field key"
    print(f"{sums_path}: signed by {b64(raw)} ({note}); version {sums.version or '(no line)'}, "
          f"{len(sums.entries)} files")
    print(f"now check the files: sha256sum -c {SUMS} (in their folder)")
    return 0


# --------------------------------------------------------------------------
# Self-test: keys made in memory, never a key file of the maintainer's
# --------------------------------------------------------------------------


SIGNATURE_CLASSES = ("too-large", "sig-length", "no-usable-key", "sig-invalid")


def _vectors(path: Path, signatures: bool = True) -> list:
    """The release-spec vectors against this copy of the rules: failures.
    Without *signatures* (no ``cryptography`` needed) only the content rules
    run, and the cases that end at the signature are left out."""
    import json

    doc = json.loads(path.read_text(encoding="utf-8"))
    keys = {n: base64.b64decode(v) for n, v in doc["keys"].items()}
    failures = []
    for case in doc["sums_cases"]:
        prof = doc["profiles"][case["profile"]]
        headers = tuple((h["prefix"], h["value"]) for h in prof.get("headers", ()))
        if not signatures and case["expect"] in SIGNATURE_CLASSES[1:]:
            continue
        try:
            data = base64.b64decode(case["sums"])
            if signatures:
                verify_release(data, base64.b64decode(case["sig"]),
                               [keys[k] for k in case["keys"]], prof.get("version_line"),
                               headers, case.get("release_version"))
            else:
                check_sums(data, prof.get("version_line"), headers, case.get("release_version"))
            got = "ok"
        except SpecError as exc:
            got = exc.cls
        if got != case["expect"]:
            failures.append(f"{case['id']}: expected {case['expect']}, got {got}")
    for case in doc["version_cases"]:
        if valid_version(case["version"]) != case["valid"]:
            failures.append(f"version {case['version']!r}: expected valid={case['valid']}")
    return failures


def self_test(vectors: Path | None = None) -> int:
    import contextlib
    import io

    _, private_type, _, _, _ = _crypto()
    good, other, new = private_type.generate(), private_type.generate(), private_type.generate()

    def refused(f) -> bool:
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                f()
        except Refused:
            return True
        return False

    with tempfile.TemporaryDirectory(prefix="sign-release-self-test-") as tmp:
        root = Path(tmp)
        (root / "security").mkdir()
        (root / "security" / "release-keys.txt").write_text(
            f"# self-test keys, made in memory\n{b64(public_raw(good))}  good\n"
            f"{b64(public_raw(new))}  next\n", encoding="utf-8")
        conf = root / "release.toml"
        conf.write_text(
            'project = "example"\nrepo = "example/example"\n'
            '[keys]\npins = "security/release-keys.txt"\nformat = "lines"\n'
            f'field_keys = ["{b64(public_raw(good))}"]\n'
            '[sums]\nversion_line = "# example "\n'
            'headers = [{ prefix = "# example-issue ", value = "0|[1-9][0-9]{0,8}" }]\n'
            '[assets]\npatterns = ["example-{version}.*"]\nrequired = ["example-{version}.apk"]\n'
            '[release]\nprerelease = true\nattest = false\n', encoding="utf-8")
        cfg = load_config(conf)
        body = (b"%s  example-0.3.0.apk\n" % (b"a" * 64)) + (b"%s *example-0.3.0.jar\n" % (b"b" * 64))
        sums = b"# example 0.3.0\n" + body
        data, sig = sign_sums(cfg, good, sums)
        assert data == sums and len(sig) == 64
        trusted = pinned_keys(cfg)
        assert verify_signature(sums, sig, trusted) == public_raw(good)
        # the key guards
        assert refused(lambda: sign_sums(cfg, other, sums)), "an unpinned key signed"
        assert refused(lambda: sign_sums(cfg, new, sums)), "a key not yet in the field signed"
        with contextlib.redirect_stderr(io.StringIO()) as warned:
            assert sign_sums(cfg, new, sums, allow_new_key=True)[0] == sums
        assert "WARNING" in warned.getvalue(), "a non-field key signed without a warning"
        # the content guards
        assert refused(lambda: verify_signature(sums + b"x\n", sig, trusted)), "changed SUMS passed"
        assert refused(lambda: verify_signature(sums, sig, [public_raw(other)])), "other key passed"
        assert refused(lambda: verify_signature(sums, sig, [ZERO_KEY])), "the zero key passed"
        assert refused(lambda: verify_signature(sums, sig[:63], trusted)), "63 bytes passed"
        assert refused(lambda: sign_sums(cfg, good, body)), "no version line signed"
        assert refused(lambda: sign_sums(cfg, good, body + b"# example 0.3.0\n")), "version last"
        assert refused(lambda: sign_sums(cfg, good, sums + b"# example 0.3.0\n")), "two versions"
        assert refused(lambda: sign_sums(cfg, good, sums.replace(b"\n", b"\r\n"))), "CRLF signed"
        assert refused(lambda: sign_sums(cfg, good, b"# other 0.3.0\n" + body)), "other project"
        assert refused(lambda: sign_sums(cfg, good, sums + b"%s  example-0.3.0.apk\n" % (b"c" * 64))), \
            "a name twice"
        assert refused(lambda: sign_sums(cfg, good, sums + b"%s  stray.bin\n" % (b"c" * 64))), \
            "a file outside [assets] patterns"
        assert refused(lambda: sign_sums(cfg, good, b"# example 0.3.0\n%s  example-0.3.0.jar\n"
                                         % (b"a" * 64))), "the required asset missing"
        pre = b"# example 0.3.0-rc.1\n" + body.replace(b"0.3.0", b"0.3.0-rc.1")
        assert sign_sums(cfg, good, pre)[0] == pre
        added = sign_sums(cfg, good, body, version="0.3.0", extra=["# example-issue 2"])[0]
        assert added == b"# example 0.3.0\n# example-issue 2\n" + body, added
        assert refused(lambda: sign_sums(cfg, good, added, extra=["# example-issue 3"])), \
            "another issue number replaced"
        assert refused(lambda: sign_sums(cfg, good, sums, version="0.3.1")), "a mismatch signed"
        # the key file
        key_file = root / "k.pem"
        serialization = _crypto()[0]
        key_file.write_bytes(good.private_bytes(serialization.Encoding.PEM,
                                                serialization.PrivateFormat.PKCS8,
                                                serialization.NoEncryption()))
        if os.name == "posix":
            key_file.chmod(0o644)
            assert refused(lambda: read_key_file(key_file)), "a key others may read was read"
            key_file.chmod(0o600)
            link = root / "link.pem"
            link.symlink_to(key_file)
            assert refused(lambda: read_key_file(link)), "a symbolic link was read"
        assert public_raw(load_private_key(read_key_file(key_file))) == public_raw(good)
        assert refused(lambda: load_private_key(b"not a key")), "garbage loaded"
        # keygen refuses a git work tree and an open folder
        (root / "repo" / ".git").mkdir(parents=True)
        assert keygen_refusal(root / "repo" / "k.pem") is not None
        open_dir = root / "open"
        open_dir.mkdir(mode=0o755)
        if os.name == "posix":
            open_dir.chmod(0o755)
            assert keygen_refusal(open_dir / "k.pem") is not None
        # pins: a test key or a zero-only file is refused
        pins = root / "security" / "release-keys.txt"
        saved = pins.read_text(encoding="utf-8")
        pins.write_text(saved + "MzCZij9vstw6mKjzEzev+LkJ+WsZA7J1PC7K2KxJ8eY=  spec test\n")
        assert refused(lambda: pinned_keys(cfg)), "a release-spec TEST key was pinned"
        for weak in ("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                     "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                     "7P///////////////////////////////////////38=",
                     "7v///////////////////////////////////////38="):
            pins.write_text(saved + f"{weak}  placeholder\n")
            assert refused(lambda: pinned_keys(cfg)), f"the weak key {weak} was pinned"
        assert refused(lambda: verify_signature(sums, bytes([1]) + bytes(63),
                                                [bytes([1]) + bytes(31)])), "identity key used"
        assert refused(lambda: sign_sums(cfg, good, body, version="0.3.0",
                                         extra=["# example-issue 1\n%s  x.bin" % ("a" * 64)])), \
            "a header with a line break was added"
        if hasattr(os, "mkfifo"):
            fifo = root / "fifo.pem"
            os.mkfifo(fifo, 0o600)
            assert refused(lambda: read_key_file(fifo)), "a FIFO was opened as the key"
        pins.write_text(saved)
        # rust and python pins
        rs = root / "update.rs"
        arr = ", ".join(f"0x{b:02x}" for b in public_raw(good))
        rs.write_text(f"pub const UPDATE_PUBLIC_KEY: [u8; 32] = [\n    {arr}, // key\n];\n"
                      "pub const TRUSTED_KEYS: &[[u8; 32]] = &[UPDATE_PUBLIC_KEY, [0u8; 32]];\n"
                      f"pub const OTHER: [[u8; 32]; 1] = [[{', '.join(['0x01'] * 32)}]];\n")
        cfg.pins, cfg.pins_format, cfg.pins_names = rs, "rust", ("UPDATE_PUBLIC_KEY", "TRUSTED_KEYS")
        assert pinned_keys(cfg) == [public_raw(good)]
        py = root / "pins.py"
        py.write_text(f'TRUSTED_KEYS: tuple[str, ...] = (\n    "{b64(public_raw(good))}",  # x\n)\n')
        cfg.pins, cfg.pins_format, cfg.pins_names = py, "python", ("TRUSTED_KEYS",)
        assert pinned_keys(cfg) == [public_raw(good)]
        cfg = load_config(conf)
        # configuration mistakes are refused
        conf2 = root / "bad.toml"
        conf2.write_text(conf.read_text(encoding="utf-8").replace("[release]", "[release]\nlatest = 1"))
        assert refused(lambda: load_config(conf2)), "an unknown key was taken"
        conf2.write_text(conf.read_text(encoding="utf-8").replace('pins = "security/', 'pins = "../'))
        assert refused(lambda: load_config(conf2)), "pins outside the repository were taken"
        # release: tags, publishing, the key before the network, gh failures
        assert tag_version(cfg, "v0.3.0-rc.1") == "0.3.0-rc.1" and tag_version(cfg, "v0.3.0")
        for bad in ("v0.3.0-", "v0.3.0-a b", "0.3.0", "v0.3", "v01.3.0", "v0.3.0+b"):
            assert refused(lambda: tag_version(cfg, bad)), bad
        assert "prerelease=true" in publish_fields(cfg, "v0.3.0-rc.1")
        assert "make_latest=false" in publish_fields(cfg, "v0.3.0-rc.1")
        assert "make_latest=true" in publish_fields(cfg, "v0.3.0")
        calls = []
        real_gh = globals()["gh"]
        globals()["gh"] = lambda *a, **k: calls.append(a) or ""
        try:
            assert refused(lambda: release(cfg, "v0.3.0", other)), "an unpinned key released"
            assert refused(lambda: release(cfg, "v0.3.0", new)), "a non-field key released"
            assert calls == [], f"gh ran before the key was checked: {calls}"
            # a published release is refused, after one read-only call
            listing = ('[{"tag_name": "v0.3.0", "id": 7, "draft": false, "assets": '
                       '[{"name": "SHA256SUMS", "id": 1, "size": 10}]}]')
            globals()["gh"] = lambda *a, **k: calls.append(a) or listing
            assert refused(lambda: release(cfg, "v0.3.0", good)), "a published release signed"
            assert len(calls) == 1 and calls[0][0] == "api", calls
            two = listing[:-1] + ', {"tag_name": "v0.3.0", "id": 8, "draft": true}]'
            globals()["gh"] = lambda *a, **k: two
            assert refused(lambda: release(cfg, "v0.3.0", good)), "two drafts of one tag"
        finally:
            globals()["gh"] = real_gh
        if os.name == "posix":
            fake = root / "bin"
            fake.mkdir()
            (fake / "gh").write_text("#!/bin/sh\nexit 3\n")
            (fake / "gh").chmod(0o755)
            path = os.environ.get("PATH", "")
            os.environ["PATH"] = f"{fake}{os.pathsep}{path}"
            try:
                assert refused(lambda: gh("release", "view", "v0.1.0")), "a failing gh passed"
            finally:
                os.environ["PATH"] = path
        # sign and release take the project's own configuration only
        with contextlib.redirect_stderr(io.StringIO()):
            for argv in (["sign", "x", "--key", "k", "--config", str(conf)],
                         ["release", "v1.0.0", "--key", "k", "--config", str(conf)],
                         ["sign", "x", "--key", "k", "--pinned-from", "p"]):
                try:
                    main(argv)
                except SystemExit as exc:
                    assert exc.code == 2, argv
                else:
                    raise AssertionError(f"{argv} was taken")
    if vectors is not None:
        failures = _vectors(vectors)
        for failure in failures:
            print(f"self-test: vector {failure}", file=sys.stderr)
        if failures:
            return 1
        print(f"self-test: the release-spec vectors of {vectors} hold")
    print("self-test: ok")
    return 0


# --------------------------------------------------------------------------


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="cmd", required=True)

    def with_config(p):
        p.add_argument("--config", type=Path, default=DEFAULT_CONFIG,
                       help="release.toml (default: the project's own, beside scripts/)")

    p = sub.add_parser("keygen", help="a new key pair")
    p.add_argument("--key", type=Path, required=True)
    p.add_argument("--encrypt", action="store_true", help="protect it with a passphrase")
    with_config(p)
    p = sub.add_parser("pubkey", help="the public half of a key")
    p.add_argument("--key", type=Path, required=True)
    with_config(p)
    p = sub.add_parser("check", help="SHA256SUMS against the release-spec rules")
    p.add_argument("sums", type=Path)
    p.add_argument("--version")
    with_config(p)
    # (sign and release take the project's own release.toml only)
    p = sub.add_parser("sign", help="write SHA256SUMS.sig")
    p.add_argument("sums", type=Path)
    p.add_argument("--key", type=Path, required=True)
    p.add_argument("--version", help="the release's version: the version line is added when "
                   "missing (and checked when present); [assets] patterns use it")
    p.add_argument("--header", action="append", default=[], metavar="LINE",
                   help="a header line release.toml declares, added after the version line")
    p.add_argument("--out", type=Path)
    p.add_argument("--allow-new-key", action="store_true")
    p = sub.add_parser("verify", help="a signature against the pinned keys")
    p.add_argument("sums", type=Path)
    p.add_argument("sig", type=Path, nargs="?")
    p.add_argument("--version")
    with_config(p)
    p = sub.add_parser("release", help="sign a draft release on GitHub")
    p.add_argument("tag")
    p.add_argument("--key", type=Path, required=True)
    p.add_argument("--publish", action="store_true")
    p.add_argument("--allow-new-key", action="store_true")
    p.add_argument("--allow-published", action="store_true",
                   help="re-sign a release that is not a draft any more")
    p = sub.add_parser("vectors", help="the release-spec vectors against these rules")
    p.add_argument("vectors", type=Path)
    p.add_argument("--no-signatures", action="store_true",
                   help="the content rules only (no cryptography package needed)")
    p = sub.add_parser("self-test", help="keys made in memory; no key file is read")
    p.add_argument("--vectors", type=Path, help="also run the release-spec vectors.json")
    args = parser.parse_args(argv)
    try:
        if args.cmd == "self-test":
            return self_test(args.vectors)
        if args.cmd == "vectors":
            failures = _vectors(args.vectors, not args.no_signatures)
            for failure in failures:
                print(f"vector {failure}", file=sys.stderr)
            if failures:
                return 1
            print(f"{args.vectors}: every vector holds"
                  + (" (content rules only)" if args.no_signatures else ""))
            return 0
        if args.cmd == "keygen":
            try:  # (only for the label: keygen needs no valid configuration)
                cfg = load_config(args.config) if args.config.exists() else None
            except Refused:
                cfg = None
            raw = keygen(args.key, args.encrypt)
            print(f"{args.key} written (mode 600; keep it off CI and out of every repository)")
            show_public(raw, None, f"{cfg.project if cfg else 'release'}-signing")
            return 0
        cfg = load_config(args.config if hasattr(args, "config") else DEFAULT_CONFIG)
        if args.cmd == "check":
            sums = cfg.check(read_sums(args.sums), args.version)
            check_assets(cfg, list(sums.entries), sums.version or args.version)
            print(f"{args.sums}: follows the release spec; version "
                  f"{sums.version or '(no line)'}, {len(sums.entries)} files")
            return 0
        if args.cmd == "verify":
            return cmd_verify(cfg, args.sums, args.sig, args.version)
        if args.cmd == "pubkey":
            show_public(public_raw(load_private_key(read_key_file(args.key))), cfg,
                        f"{cfg.project}-signing")
            return 0
        if args.cmd == "sign":
            cmd_sign(cfg, args.sums, args.key, version=args.version, extra=args.header,
                     out=args.out, allow_new_key=args.allow_new_key)
            return 0
        key = load_private_key(read_key_file(args.key))
        release(cfg, args.tag, key, publish=args.publish, allow_new_key=args.allow_new_key,
                allow_published=args.allow_published)
        return 0
    except Refused as exc:
        print(f"sign_release: refused: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
