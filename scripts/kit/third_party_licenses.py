# Canonical copy: axross-shared ci-kit/third_party_licenses.py (consumers carry it byte-identical as scripts/kit/third_party_licenses.py; change it here).
"""The licences of what a Rust program is built from, for one target, from
Cargo.lock (through `cargo metadata`): every crate linked into the program
(normal dependencies; not build scripts' or tests'), its licence, and the
licence texts its package carries - the files at its top and in its folders
two deep named LICENSE, COPYING, NOTICE, OFL, UFL ... (egui's fonts: the
OFL, the Ubuntu Font Licence and the icon fonts' licences in
epaint_default_fonts/fonts). A crate that carries no text gets the standard
text of its licence from licenses/ next to this script. The workspace's own
crates are the program itself (under its own LICENSE) and are not listed.
The output is the same on every OS (paths with "/", one sort order, LF line
ends), so CI can check the lists on Linux, macOS and Windows.

    python3 -I scripts/kit/third_party_licenses.py --target x86_64-unknown-linux-gnu --output THIRD_PARTY_LICENSES.md
    python3 -I scripts/kit/third_party_licenses.py --target x86_64-unknown-linux-gnu --check THIRD_PARTY_LICENSES.md

Run it from the workspace (cargo finds Cargo.toml from the current folder,
or from --root).

Options:

--target TRIPLE      (required) the platform the list is for
                     (`cargo metadata --filter-platform`).
--output FILE        write the list to FILE (UTF-8, LF); without --output
                     and --check the list goes to stdout.
--check FILE         exit 1 when FILE is not what Cargo.lock gives now (a
                     crate added, updated or removed without the file made
                     again); prints the command that makes it again and the
                     first differing lines as an `::error` annotation.
--offline            pass --offline to cargo.
--features LIST      the program's features the list covers too
                     (comma-separated, passed to cargo metadata).
--config FILE        a JSON object with the repository's own settings: the
                     keys product, self_licence, made_by, features_note,
                     egui_fonts, own_fonts, keep_form_feeds (the options of
                     the same names; an option given on the command line
                     wins). own_fonts can only be given here.
--product NAME       the program's name in the header (default: the root
                     package's name).
--self-licence TEXT  the program's own licence in the header (default:
                     "LICENSE (Apache-2.0)").
--made-by PATH       the script named in the header (default:
                     scripts/kit/third_party_licenses.py). A list made by an
                     older per-repository copy names
                     scripts/third_party_licenses.py.
--features-note LINE a line printed under the header when --features is
                     given ("{features}" becomes the features); repeatable,
                     one per line. Config: a list of lines.
--egui-fonts         add the section "Fonts in the program" naming the fonts
                     of egui's epaint_default_fonts the program carries (the
                     symbol fonts only with its `monochrome_emoji_fonts`
                     feature on). Nothing is added when the crate is not
                     linked. Config: true/false.
own_fonts            (config only) the program's own fonts, a section after
                     egui's: {"intro": [lines before the table],
                     "fonts": [{"file", "for", "licence", "text", "from"}]};
                     "text" is a path from the workspace root, read and
                     listed with the crates' texts.
--keep-form-feeds    keep form feeds (page breaks of old licence texts) in
                     the crates' texts. By default they are removed (no
                     invisible control characters in the file); lists made
                     by older copies of the script may still carry them.
--licenses-dir DIR   the standard texts (default: licenses/ next to this
                     script): <SPDX id>.txt, e.g. MIT.txt, Apache-2.0.txt.
--metadata FILE      read `cargo metadata --format-version 1` output from
                     FILE instead of running cargo (tests; no network).
--root DIR           the workspace root: where cargo runs and own_fonts
                     paths start (default: cargo's workspace_root, else the
                     current folder).

Exits 1 when a listed crate has no licence text at all (neither its own nor
a standard one), when a licence file is a symbolic link (a Windows checkout
without symlinks holds the link's path instead of the text, so the list
would differ between OSes), or when --check finds a difference.

The order is fixed: crates by (name, version, package id), the texts by
their first user and then the text itself, so two runs (Python's hash
order changes with every process) and two OSes give the same bytes.
"""

import argparse
import difflib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
NAMES = re.compile(r"(licen[cs]e|copying|notice|copyright|unlicense|^ofl|^ufl)", re.I)
SKIP_DIRS = {"src", "tests", "benches", "examples", "target", ".git", ".github"}
DEFAULT_MADE_BY = "scripts/kit/third_party_licenses.py"
DEFAULT_SELF_LICENCE = "LICENSE (Apache-2.0)"


def escape_data(text):
    """A workflow command's message: %, CR and LF encoded."""
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def escape_property(text):
    return escape_data(text).replace(":", "%3A").replace(",", "%2C")


def metadata(target, offline, features=None, root=None):
    args = ["cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", target]
    if features:
        args += ["--features", features]
    if offline:
        args.append("--offline")
    # (encoding given: the runner's code page is not UTF-8 on Windows)
    out = subprocess.run(args, cwd=root, check=True, capture_output=True, text=True, encoding="utf-8").stdout
    return json.loads(out)


def linked(meta):
    """The packages linked into the program: from the root, normal edges."""
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    root = meta["resolve"].get("root")
    if root is None:
        raise SystemExit("cargo metadata names no root package (a virtual workspace): run it in the program's package")
    seen, todo = set(), [root]
    while todo:
        pid = todo.pop()
        for dep in nodes[pid]["deps"]:
            if any(k["kind"] is None for k in dep["dep_kinds"]) and dep["pkg"] not in seen:
                seen.add(dep["pkg"])
                todo.append(dep["pkg"])
    packages = {p["id"]: p for p in meta["packages"]}
    # (the workspace's own crates are this program, under its LICENSE; a path
    # dependency from outside the workspace - a vendored or patched crate -
    # is listed like one from a registry)
    own = set(meta.get("workspace_members") or [])
    return sorted(
        (packages[i] for i in seen if i not in own),
        # (the id last: the same name and version from two sources - a
        # registry and a git fork - must not tie, or the order would follow
        # the set's hash order, which changes from run to run)
        key=lambda p: (p["name"], p["version"], p["id"]),
    )


# The fonts egui carries (in epaint_default_fonts; egui installs them all):
# (font file, what it is, licence, its text's file, the crate feature it
# needs). The symbol fonts only with egui's `monochrome_emoji_fonts` on.
EGUI_FONTS = [
    ("Ubuntu-Light.ttf", "the proportional text", "Ubuntu Font Licence 1.0", "fonts/UFL.txt", None),
    ("Hack-Regular.ttf", "the monospace text, the arrows", "MIT (Hack), Bitstream Vera Licence", "fonts/Hack-Regular.txt", None),
    ("egui-icons.ttf", "five logos", "MIT (a subset of emoji-icon-font)", "fonts/egui-icons.txt", None),
    ("NotoEmoji-Regular.ttf", "symbols (Noto Emoji)", "OFL-1.1", "fonts/OFL.txt", "monochrome_emoji_fonts"),
    ("emoji-icon-font.ttf", "symbols: record, stop, pause, folders, files", "MIT", "fonts/emoji-icon-font-mit-license.txt", "monochrome_emoji_fonts"),
]


def egui_fonts(meta, packages):
    """The section naming the egui fonts built into the program (the same
    text on every OS: nothing in it comes from a path)."""
    pkg = next((p for p in packages if p["name"] == "epaint_default_fonts"), None)
    if pkg is None:
        return []
    node = next(n for n in meta["resolve"]["nodes"] if n["id"] == pkg["id"])
    on = set(node.get("features", []))
    lines = [
        "## Fonts in the program",
        "",
        f"The program carries these fonts of epaint_default_fonts {pkg['version']} (egui's);",
        "their licence texts are below, under that crate.",
        "",
        "| Font | For | Licence | Text |",
        "|---|---|---|---|",
    ]
    for name, what, lic, text, feature in EGUI_FONTS:
        if feature is None or feature in on:
            lines.append(f"| {name} | {what} | {lic} | {text} |")
    lines.append("")
    return lines


def own_fonts(spec, root):
    """The section naming the program's own fonts, and their licence texts."""
    lines = list(spec.get("intro", [])) + [
        "",
        "| Font | For | Licence | Text | From |",
        "|---|---|---|---|---|",
    ]
    if not spec.get("intro"):
        lines = lines[1:]
    found = []
    for font in spec.get("fonts", []):
        name, what, lic, text, origin = (font[k] for k in ("file", "for", "licence", "text", "from"))
        lines.append(f"| {name} | {what} | {lic} | {text} | {origin} |")
        body = (Path(root) / text).read_text(encoding="utf-8").replace("\r\n", "\n").strip() + "\n"
        found.append((f"{name} ({text})", body))
    lines.append("")
    return lines, found


def linked_path(top, path):
    """Whether *path*, or a folder between *top* and it, is a symbolic link."""
    path = Path(os.path.normpath(str(path)))
    if path.is_symlink():
        return True
    for parent in path.parents:
        if parent == top or top not in parent.parents:
            return False
        if parent.is_symlink():
            return True
    return False


def texts(package, keep_form_feeds=False, links=None):
    """(file, text) of the licence files the package carries. A licence file
    that is a symbolic link is not read but named in *links*: a Windows
    checkout without symlinks holds the link's target path instead of the
    text, so the list would differ between OSes."""
    top = Path(package["manifest_path"]).parent
    links = [] if links is None else links
    found = []
    # (sorted and named with "/" on every OS: the checked-in lists are compared
    # byte for byte, also on the Windows runner)
    for path in sorted(top.rglob("*"), key=lambda q: q.relative_to(top).as_posix()):
        rel = path.relative_to(top)
        if len(rel.parts) > 3 or not (path.is_file() or path.is_symlink()):
            continue
        if any(part in SKIP_DIRS for part in rel.parts[:-1]):
            continue
        name = path.name
        font_text = "fonts" in rel.parts[:-1] and name.endswith(".txt")
        if not (NAMES.search(name) or font_text):
            continue
        if path.suffix in {".rs", ".toml", ".json", ".html", ".py", ".sh"}:
            continue
        if linked_path(top, path):
            links.append(f"{package['name']} {package['version']} ({rel.as_posix()})")
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if not keep_form_feeds:
            # (form feeds - page breaks of old licence texts - left out: no
            # invisible control characters in the file)
            text = text.replace("\f", "")
        if text.strip():
            found.append((rel.as_posix(), text.strip() + "\n"))
    if package.get("license_file"):
        # (named with "/" on every OS, as the files found above)
        name = package["license_file"].replace("\\", "/")
        own = top / name
        if all(f != name for f, _ in found) and linked_path(top, own):
            links.append(f"{package['name']} {package['version']} ({name})")
        elif own.is_file() and all(f != name for f, _ in found):
            text = own.read_text(encoding="utf-8", errors="replace")
            if not keep_form_feeds:
                text = text.replace("\f", "")
            found.append((name, text.strip() + "\n"))
    return found


# (how a carried text is known to be of a licence: one whose text is not
# carried gets the standard one)
MARKS = {
    "MIT": "Permission is hereby granted",
    "Apache-2.0": "Apache License",
    "BSL-1.0": "Boost Software License",
}


def standard(expression, found, licenses_dir):
    """The standard texts of the licences named in an SPDX expression that
    the package's own files do not carry."""
    out = []
    for spdx in sorted(set(re.findall(r"[A-Za-z0-9.\-+]+", expression or "")) - {"AND", "OR", "WITH"}):
        path = Path(licenses_dir) / f"{spdx}.txt"
        mark = MARKS.get(spdx)
        if path.is_file() and not (mark and any(mark in t for _, t in found)):
            out.append((f"standard text: {spdx}", path.read_text(encoding="utf-8").strip() + "\n"))
    return out


def render(target, packages, meta, settings):
    """The list as text, and the crates no text was found for."""
    s = settings
    product = s["product"]
    lines = [
        "# Third-party licences",
        "",
        f"What {product} is built from for `{target}`, from Cargo.lock: each crate,",
        "its licence and the licence texts it carries (made by",
        f"`{s['made_by']}` - not edited by hand). {product} itself:",
        f"{s['self_licence']}.",
        "",
    ]
    if s.get("features") and s.get("features_note"):
        lines += [line.replace("{features}", s["features"]) for line in s["features_note"]]
        lines.append("")
    lines += [
        "| Crate | Version | Licence |",
        "|---|---|---|",
    ]
    groups = {}
    missing = []
    links = []
    for p in packages:
        lic = p.get("license") or ("see " + p["license_file"].replace("\\", "/") if p.get("license_file") else "?")
        lines.append(f"| {p['name']} | {p['version']} | {lic} |")
        found = texts(p, s["keep_form_feeds"], links)
        found += standard(p.get("license"), found, s["licenses_dir"])
        if not found:
            missing.append(f"{p['name']} {p['version']} ({lic})")
        for name, text in found:
            groups.setdefault(text, []).append(f"{p['name']} {p['version']} ({name})")
    lines.append("")
    if s["egui_fonts"]:
        lines += egui_fonts(meta, packages)
    if s.get("own_fonts"):
        own, own_texts = own_fonts(s["own_fonts"], s["root"])
        lines += own
        for name, text in own_texts:
            groups.setdefault(text, []).append(name)
    lines += ["## The texts", ""]
    # (the text second: two groups never tie)
    for text, users in sorted(groups.items(), key=lambda g: (g[1][0], g[0])):
        lines.append("### " + ", ".join(users))
        lines.append("")
        lines.append("```text")
        lines.append(text.replace("```", "'''").rstrip("\n"))
        lines.append("```")
        lines.append("")
    return "\n".join(lines), missing, links


CONFIG_KEYS = {"product", "self_licence", "made_by", "features_note", "egui_fonts", "own_fonts", "keep_form_feeds"}


def settings_of(args, meta):
    config = {}
    if args.config:
        config = json.loads(Path(args.config).read_text(encoding="utf-8"))
        if not isinstance(config, dict):
            raise SystemExit(f"{args.config}: not a JSON object")
        unknown = set(config) - CONFIG_KEYS
        if unknown:
            raise SystemExit(f"{args.config}: unknown keys {', '.join(sorted(unknown))}")
    packages = {p["id"]: p for p in meta["packages"]}
    root_pkg = packages.get(meta["resolve"].get("root") or "", {})

    def pick(name, default):
        given = getattr(args, name)
        if given is not None:
            return given
        return config.get(name, default)

    root = args.root or meta.get("workspace_root") or "."
    return {
        "product": pick("product", root_pkg.get("name", "this program")),
        "self_licence": pick("self_licence", DEFAULT_SELF_LICENCE),
        "made_by": pick("made_by", DEFAULT_MADE_BY),
        "features": args.features,
        "features_note": pick("features_note", []),
        "egui_fonts": bool(pick("egui_fonts", False)),
        "own_fonts": config.get("own_fonts"),
        "keep_form_feeds": bool(pick("keep_form_feeds", False)),
        "licenses_dir": args.licenses_dir or str(HERE / "licenses"),
        "root": root,
    }


def again(argv):
    """The command line that makes the checked file again: --check as --output."""
    out = []
    for word in argv:
        if word == "--check":
            out.append("--output")
        elif word.startswith("--check="):
            out.append("--output=" + word[len("--check="):])
        else:
            out.append(word)
    return " ".join(out)


def parser():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--target", required=True)
    ap.add_argument("--check", metavar="FILE")
    ap.add_argument("--output", metavar="FILE", help="written as UTF-8 (else stdout)")
    ap.add_argument("--offline", action="store_true")
    ap.add_argument("--features", help="the program's features covered too (comma-separated)")
    ap.add_argument("--config", metavar="FILE", help="JSON: the repository's own settings")
    ap.add_argument("--product")
    ap.add_argument("--self-licence", dest="self_licence")
    ap.add_argument("--made-by", dest="made_by")
    ap.add_argument("--features-note", dest="features_note", action="append", metavar="LINE")
    ap.add_argument("--egui-fonts", dest="egui_fonts", action="store_const", const=True)
    ap.add_argument("--keep-form-feeds", dest="keep_form_feeds", action="store_const", const=True)
    ap.add_argument("--licenses-dir", dest="licenses_dir", metavar="DIR")
    ap.add_argument("--metadata", metavar="FILE", help="cargo metadata JSON instead of running cargo")
    ap.add_argument("--root", metavar="DIR")
    return ap


def main(argv=None):
    # (UTF-8 out on every runner: a Windows console's code page cannot write
    # every licence text or crate name, and -I ignores PYTHONIOENCODING)
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    argv = sys.argv[1:] if argv is None else list(argv)
    a = parser().parse_args(argv)
    if a.metadata:
        meta = json.loads(Path(a.metadata).read_text(encoding="utf-8"))
    else:
        meta = metadata(a.target, a.offline, a.features, a.root)
    settings = settings_of(a, meta)
    text, missing, links = render(a.target, linked(meta), meta, settings)
    if links:
        print("licence files that are symbolic links (a Windows checkout holds the link's path, "
              "not the text, so the list would differ between OSes): " + "; ".join(links), file=sys.stderr)
        return 1
    if missing:
        print("no licence text for: " + "; ".join(missing), file=sys.stderr)
        return 1
    if a.check:
        have = Path(a.check).read_text(encoding="utf-8")
        if have != text:
            feat = f" --features {a.features}" if a.features else ""
            print(f"{a.check} is not what Cargo.lock gives for {a.target}{feat}: make it again with\n"
                  f"  python3 -I scripts/kit/third_party_licenses.py {again(argv)}",
                  file=sys.stderr)
            # where it differs, as an annotation (the job's log is not always at hand)
            diff = list(difflib.unified_diff(have.splitlines(), text.splitlines(),
                                             a.check, "Cargo.lock", n=1, lineterm=""))[:30]
            title = escape_property(f"licences differ ({a.target})")
            print(f"::error title={title}::{escape_data(chr(10).join(diff)[:3000])}")
            return 1
        print(f"{a.check}: up to date")
        return 0
    if a.output:
        with open(a.output, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
    else:
        sys.stdout.buffer.write(text.encode("utf-8"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
