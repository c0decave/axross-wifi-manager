#!/usr/bin/env python3
"""Check the i18n catalogs of an axross tool (CI step; Python 3.8+, stdlib only).

    python3 -I scripts/kit/check_catalogs.py --dir i18n [--src src] [--allow i18n/allow.txt] [--strict]

Catalogs: <dir>/de.tsv en.tsv pl.tsv es.tsv, lines `key<TAB>text` (format: i18n/README.md).
Errors (exit 1): parse errors with line numbers, duplicate keys, empty texts, a key missing in a
language, different placeholders, missing or foreign plural forms (de/en/es: one other; pl: one
few many other), a plural `.other` without {count}, and (with --src) keys no source file uses.
Warnings: a text in de/pl/es identical to the English one (--strict makes them errors).

Allow-list (--allow), one entry per line, `#` comments:
    identical-text OK        a text that is the same in every language
    identical-key app.usb    a key whose texts may equal the English one (trailing * = prefix)
    unused-key dyn.menu.*    keys built at run time, not found by the scan
"""
import argparse
import os
import re
import sys

LANGS = ("de", "en", "pl", "es")
PLURAL_FORMS = ("one", "few", "many", "other")
REQUIRED = {"de": ("one", "other"), "en": ("one", "other"), "es": ("one", "other"),
            "pl": ("one", "few", "many", "other")}
KEY_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$")
NAME_RE = re.compile(r"^[a-z][a-z0-9_]*$")
USE_RE = re.compile(r"""(?<![A-Za-z0-9_])(?:t!|tr)\(\s*"([^"\\]+)\"""")


def placeholders(text):
    """The set of {names}; raises ValueError for broken braces."""
    out = set()
    i = 0
    while i < len(text):
        c = text[i]
        if c == "{":
            if text[i + 1:i + 2] == "{":
                i += 2
                continue
            end = text.find("}", i)
            if end < 0:
                raise ValueError("'{' without closing '}'")
            name = text[i + 1:end]
            if not NAME_RE.match(name):
                raise ValueError("bad placeholder '{%s}' (lowercase name expected)" % name)
            out.add(name)
            i = end + 1
        elif c == "}":
            if text[i + 1:i + 2] == "}":
                i += 2
                continue
            raise ValueError("'}' without opening '{'")
        else:
            i += 1
    return out


def unescape(raw):
    out = []
    i = 0
    while i < len(raw):
        c = raw[i]
        if c != "\\":
            out.append(c)
            i += 1
            continue
        nxt = raw[i + 1:i + 2]
        if nxt == "":
            raise ValueError("text ends with a lone '\\'")
        if nxt not in ("n", "t", "\\"):
            raise ValueError("unknown escape '\\%s' (only \\n \\t \\\\)" % nxt)
        out.append({"n": "\n", "t": "\t", "\\": "\\"}[nxt])
        i += 2
    return "".join(out)


def parse(src):
    """-> (entries {key: text}, errors [(line, msg)])."""
    entries, first, errors = {}, {}, []
    for n, line in enumerate(src.split("\n"), 1):
        line = line.rstrip("\r")
        if not line.strip() or line.startswith("#"):
            continue
        if "\t" not in line:
            errors.append((n, "no TAB between key and text"))
            continue
        key, raw = line.split("\t", 1)
        if "\t" in raw:
            errors.append((n, "a second TAB (write \\t in the text)"))
        elif not KEY_RE.match(key):
            errors.append((n, "bad key '%s'" % key))
        elif key in first:
            errors.append((n, "duplicate key '%s' (first on line %d)" % (key, first[key])))
        elif raw == "":
            errors.append((n, "empty text for '%s'" % key))
        elif raw != raw.strip():
            errors.append((n, "leading or trailing blanks in the text of '%s'" % key))
        else:
            try:
                placeholders(raw)
                entries[key] = unescape(raw)
            except ValueError as e:
                errors.append((n, "'%s': %s" % (key, e)))
            first[key] = n
            continue
        first.setdefault(key, n)
    return entries, errors


def base_of(key):
    head, _, last = key.rpartition(".")
    if head and last in PLURAL_FORMS:
        return head, last
    return key, ""


def parse_allow(text):
    out = []
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#") and " " in line:
            kind, value = line.split(None, 1)
            out.append((kind, value.strip()))
    return out


def allowed(allow, kind, value):
    for k, a in allow:
        if k == kind and (value.startswith(a[:-1]) if a.endswith("*") else a == value):
            return True
    return False


def used_keys(src_dirs):
    keys = set()
    for d in src_dirs:
        for root, _dirs, files in os.walk(d):
            for f in files:
                if f.endswith(".rs") and f != "i18n.rs":  # the kit file has example keys
                    with open(os.path.join(root, f), encoding="utf-8") as fh:
                        keys.update(USE_RE.findall(fh.read()))
    return keys


def check(texts, allow=(), used=None):
    """texts {lang: file text} -> (errors, warnings), both lists of strings."""
    errors, warnings = [], []
    tables = {}
    for lang in LANGS:
        if lang not in texts:
            errors.append("%s.tsv: catalog missing" % lang)
            continue
        entries, errs = parse(texts[lang])
        errors.extend("%s.tsv: line %d: %s" % (lang, n, m) for n, m in errs)
        tables[lang] = entries
    bases = {}  # base -> lang -> form -> placeholder set
    for lang, entries in tables.items():
        for key, text in entries.items():
            base, form = base_of(key)
            bases.setdefault(base, {}).setdefault(lang, {})[form] = placeholders(text)
    for base in sorted(bases):
        per = bases[base]
        unions = []
        for lang in tables:
            forms = per.get(lang)
            if forms is None:
                errors.append("%s: key '%s' is missing" % (lang, base))
                continue
            plural = any(f for f in forms)
            if plural and "" in forms:
                errors.append("%s: '%s' is both plain and plural" % (lang, base))
            if plural:
                for f in REQUIRED[lang]:
                    if f not in forms:
                        errors.append("%s: '%s.%s' is missing" % (lang, base, f))
                for f in forms:
                    if f and f not in REQUIRED[lang]:
                        errors.append("%s: '%s.%s' is not a form of %s" % (lang, base, f, lang))
                if "other" in forms and "count" not in forms["other"]:
                    errors.append("%s: '%s.other' has no {count}" % (lang, base))
            unions.append((lang, set().union(*forms.values())))
        for lang, u in unions[1:]:
            if u != unions[0][1]:
                errors.append("placeholders of '%s' differ: %s %s vs %s %s" % (
                    base, unions[0][0], sorted(unions[0][1]), lang, sorted(u)))
    en = tables.get("en", {})
    for lang in ("de", "pl", "es"):
        for key, text in tables.get(lang, {}).items():
            if en.get(key) == text and not allowed(allow, "identical-text", text) \
                    and not allowed(allow, "identical-key", key):
                warnings.append("%s: '%s' equals the English text (untranslated?)" % (lang, key))
    if used is not None:
        for base in sorted(bases):
            if base not in used and not allowed(allow, "unused-key", base):
                errors.append("key '%s' is not used in the source" % base)
        for key in sorted(used):
            if key not in bases and not any(key.startswith(b + ".") for b in bases):
                errors.append("source uses '%s', which no catalog has" % key)
    return errors, warnings


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--dir", required=True, help="folder with de.tsv en.tsv pl.tsv es.tsv")
    ap.add_argument("--src", action="append", default=[], help="source folder to scan for t!(\"key\") (repeatable)")
    ap.add_argument("--allow", help="allow-list file")
    ap.add_argument("--strict", action="store_true", help="warnings are errors")
    a = ap.parse_args(argv)
    texts = {}
    for lang in LANGS:
        p = os.path.join(a.dir, lang + ".tsv")
        if os.path.isfile(p):
            with open(p, encoding="utf-8", newline="") as fh:
                texts[lang] = fh.read()
    allow = []
    if a.allow:
        with open(a.allow, encoding="utf-8") as fh:
            allow = parse_allow(fh.read())
    errors, warnings = check(texts, allow, used_keys(a.src) if a.src else None)
    for w in warnings:
        print("WARNING:", w)
    for e in errors:
        print("ERROR:", e)
    print("i18n: %d errors, %d warnings" % (len(errors), len(warnings)))
    return 1 if errors or (a.strict and warnings) else 0


if __name__ == "__main__":
    sys.exit(main())
