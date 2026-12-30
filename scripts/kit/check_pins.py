# Canonical copy: axross-shared ci-kit/check_pins.py (consumers carry it byte-identical as scripts/kit/check_pins.py; change it here).
"""Every pin a project's supply chain rests on, checked before a build.

    python3 -I scripts/kit/check_pins.py [--root DIR] [--rules FILE]

Always checked:

- every action in .github/workflows/*.yml|yaml, in composite actions
  (.github/actions/**/action.yml|yaml) and in every local action or
  workflow these use (`uses: ./path`, wherever it lies, followed through
  the files it reaches) is named by a full commit SHA with
  its version in a comment (`uses: owner/repo@<40 hex> # vX.Y.Z`); local
  actions and workflows (`./...`) are the repository's own. A `uses:` that
  is not a 40-hex commit (a tag, a branch, `docker://...`, a quoted value)
  is a finding. The key may be quoted or spaced (`"uses":`, `'uses':`,
  `uses :`), and steps written in flow style on one line
  (`- {uses: owner/repo@ref, ...}`) are checked too. A local
  `uses: ./path` with no action.yml/action.yaml or workflow there in the
  repository is a finding (it cannot be read);
- there are workflow files at all (none found under --root is a finding: a
  wrong folder must not pass as "all pinned").

Without --rules ONLY these are checked: the submodule, Cargo.toml, lock and
Gradle rules below run only when the rules file asks for them.

Opt-in, from the JSON rules file (--rules); every key is optional:

    {
      "submodules": [{"path": "axross-amp", "url": "https://github.com/OWNER/axross-amp"}],
      "cargo_path_deps": [{"name": "axross-amp", "path": "axross-amp"}],
      "lock_subset": {"lock": "Cargo.lock", "baseline": "axross-amp/Cargo.lock",
                      "allow": ["axross-amp-android"],
                      "missing_hint": "git submodule update --init"},
      "gradle": {"dir": "android",
                 "allowed_dependencies": [["testImplementation", "junit:junit:4.13.2"]],
                 "repositories": ["google", "mavenCentral", "gradlePluginPortal"]}
    }

- submodules: each path is a submodule (a gitlink, mode 160000, in the
  index) and .gitmodules has a section with exactly that path and URL;
- cargo_path_deps: Cargo.toml takes the crate from that path and nothing
  else: every declaration of it, in every dependency table
  ([dependencies], [dev-dependencies], [build-dependencies], their
  [target.*] forms, [workspace.dependencies], [patch.*], [replace]), is
  exactly `name = { path = "path" }`, and there is at least one. A table
  form ([dependencies.name]), a dotted key (name.workspace = true) or a
  rename (`package = "name"`) is a finding;
- lock_subset: every package of `lock` (default Cargo.lock) - its name,
  version, source and checksum - is in `baseline` (the reviewed lock),
  except the names in `allow` (the project's own packages). The same
  version from another source (a git fork) or with another checksum is a
  finding;
- gradle: every *.gradle.kts under `dir` names exact versions (no `+`,
  `latest.`, ranges, SNAPSHOT; plugin versions X.Y.Z). Every
  `repositories { }` block holds only the `repositories` (default:
  google, mavenCentral, gradlePluginPortal), as `name()` or as
  `name { content { includeGroup...("...") / exclude...("...") } }` (a
  filter only narrows a repository; a url or credentials in it are
  findings); `maven(...)`,
  `maven { }`/`maven{`, `ivy`, `flatDir`, `exclusiveContent`, `mavenLocal`
  and `jcenter` are findings wherever they appear. Every `dependencies { }`
  block (also buildscript's and nested ones) holds only
  `conf("group:name:version")` pairs listed in `allowed_dependencies`
  ([conf, coordinate]; default none) and `conf(project(":module"))` (the
  repository's own code); any other notation - named arguments, a version
  catalog (`libs.x`), `platform()`, `files()`, `kotlin()`, a closure - is a
  finding. A version catalog (*.versions.toml) or `alias(...)` is a
  finding, as is a Groovy *.gradle file (these checks read Kotlin DSL
  only). Blocks, braces, `;` and keywords are matched with comments
  (`//`, nested `/* */`) and string contents left out, so a `}` in a
  comment or a string does not close a block early.

Known limits (textual checks, not a YAML, TOML or Kotlin parser): a
dependency added from a variable or a function defined elsewhere in the
script (`add("implementation", x)`) and a repository added outside a
`repositories { }` block through the API are not seen; a `uses:` produced
by YAML anchors or aliases, or written with escapes in a double-quoted
key, is not seen (GitHub refuses merge keys).

Options: --root DIR, the repository (default: the current folder);
--rules FILE, the rules above (a path from the current folder).

Exits 1 with one line per finding, else prints one line naming what was
checked.
"""
import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

USES = re.compile(r"""^\s*(?:-\s*)?(["']?)uses\1\s*:\s*(\S+)(.*)$""")
FLOW_USES = re.compile(r"""[{,]\s*['"]?uses['"]?\s*:\s*['"]?([^\s,'"{}]+)""")
PINNED = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$")
VERSION = re.compile(r"#\s*v\d+(\.\d+)*\b")
DEPENDENCY = re.compile(r'^(\w+)\(\s*"([^"]+)"\s*\)$')
PROJECT = re.compile(r'^(\w+)\(\s*project\(\s*"(:[A-Za-z0-9_:.-]+)"\s*\)\s*\)$')
REPOSITORY_ENTRY = re.compile(r"^(\w+)\s*(?:\(\)|\{)$")
CONTENT_FILTER = re.compile(r"^(?:content\s*\{|(?:include|exclude)\w*\(\s*\"[^\"]*\"(?:\s*,\s*\"[^\"]*\")*\s*\)|\})$")
FORBIDDEN_REPOSITORIES = re.compile(r"\b(?:maven|ivy|flatDir|exclusiveContent)\s*[({]|\bmavenLocal\b|\bjcenter\b")
REPOSITORIES = ["google", "mavenCentral", "gradlePluginPortal"]
RULE_KEYS = {"submodules", "cargo_path_deps", "lock_subset", "gradle"}


def rel(path, root):
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def local_targets(text):
    """The local actions and reusable workflows a file uses (`uses: ./path`)."""
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    return re.findall(r"""(?:^|[\s{,-])["']?uses["']?\s*:\s*["']?\.(/[^\s"'#,}]*)""", code, re.M)


def workflow_files(root, problems=None):
    """The workflows, the composite actions under .github/actions, and every
    local action or workflow they use (`uses: ./path`, followed through the
    files it reaches). A local `uses:` whose target is not in the repository
    is put in *problems*."""
    github = root / ".github"
    files = sorted(github.glob("workflows/*.yml")) + sorted(github.glob("workflows/*.yaml"))
    actions = [p for p in github.glob("actions/**/action.y*ml") if p.name in ("action.yml", "action.yaml")]
    files += sorted(actions, key=lambda p: p.as_posix())
    seen = {p.resolve() for p in files}
    todo = list(files)
    base = root.resolve()
    while todo:
        path = todo.pop(0)
        for target in local_targets(path.read_text(encoding="utf-8")):
            where = (root / target.lstrip("/")).resolve()
            found = None
            if base in where.parents or where == base:
                if where.is_file() and where.suffix in (".yml", ".yaml"):
                    found = where
                elif where.is_dir():
                    found = next((where / n for n in ("action.yml", "action.yaml") if (where / n).is_file()), None)
            if found is None:
                if problems is not None:
                    problems.append(f"{rel(path, root)}: uses: .{target}: no action.yml/action.yaml "
                                    "or workflow there in the repository")
                continue
            if found not in seen:
                seen.add(found)
                files.append(found)
                todo.append(found)
    return files


def check_uses(target, comment, where, problems):
    if target.startswith("./"):
        return
    if not PINNED.match(target):
        problems.append(f"{where}: {target} is not pinned by a commit SHA")
    elif not VERSION.search(comment):
        problems.append(f"{where}: {target} has no version comment (# vX.Y.Z)")


def workflows(root, problems):
    files = workflow_files(root, problems)
    if not files:
        problems.append(f"{root.as_posix()}/.github: no workflow files found (the wrong --root?)")
    for path in files:
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            where = f"{rel(path, root)}:{number}"
            found = USES.match(line)
            if found:
                check_uses(found.group(2), found.group(3), where, problems)
                continue
            if line.lstrip().startswith("#"):
                continue
            # (a step in flow style: `- {uses: a/b@sha, with: {...}} # v1`)
            code, _, comment = line.partition(" #")
            for target in FLOW_USES.findall(code):
                check_uses(target, "#" + comment if comment else "", where, problems)
    return len(files)


def gitmodules(text):
    """{submodule name: {key: value}} of a .gitmodules text."""
    sections, current = {}, None
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        head = re.fullmatch(r'\[submodule\s+"([^"]*)"\]', line)
        if head:
            current = sections.setdefault(head.group(1), {})
        elif current is not None and "=" in line:
            key, value = line.split("=", 1)
            current[key.strip().lower()] = value.strip()
    return sections


def submodules(root, rules, problems):
    modules = root / ".gitmodules"
    sections = gitmodules(modules.read_text(encoding="utf-8") if modules.exists() else "")
    for sub in rules:
        path, url = sub["path"], sub["url"]
        if not any(s.get("path") == path and s.get("url") == url for s in sections.values()):
            problems.append(f".gitmodules: {path} is not the submodule of {url}")
        listed = subprocess.run(
            ["git", "-C", str(root), "ls-files", "--stage", "--", path],
            capture_output=True, text=True, check=False,
        ).stdout.split()
        # (mode 160000: a commit of another repository, not files of this one)
        if not listed or listed[0] != "160000":
            problems.append(f"{path} is not a submodule (no gitlink in the index)")


def _dependency_table(table):
    """Whether a Cargo.toml table (its header's text) declares dependencies."""
    parts = [p.strip().strip("'\"") for p in re.findall(r"""'[^']*'|"[^"]*"|[^.]+""", table)]
    return any(p.endswith("dependencies") for p in parts) or parts[:1] in (["patch"], ["replace"])


def cargo_path_deps(root, rules, problems):
    lines = (root / "Cargo.toml").read_text(encoding="utf-8").splitlines()
    for dep in rules:
        name, path = dep["name"], dep["path"]
        exact = re.compile(rf'^"?{re.escape(name)}"?\s*=\s*\{{\s*path\s*=\s*"{re.escape(path)}"\s*\}}$')
        key = re.compile(rf'^(?:"{re.escape(name)}"|{re.escape(name)})\s*([.=])')
        renamed = re.compile(rf'\bpackage\s*=\s*"{re.escape(name)}"')
        table, good = "", 0
        for number, line in enumerate(lines, 1):
            code = line.split("#", 1)[0].strip()
            head = re.fullmatch(r"\[\[?\s*(.+?)\s*\]\]?", code)
            if head:
                table = head.group(1)
                last = re.findall(r"""'[^']*'|"[^"]*"|[^.]+""", table)[-1].strip().strip("'\"")
                if last == name and _dependency_table(table.rsplit(".", 1)[0] if "." in table else ""):
                    problems.append(f"Cargo.toml:{number}: [{table}]: write {name} as "
                                    f'`{name} = {{ path = "{path}" }}`')
                continue
            if not table or not _dependency_table(table):
                continue
            if exact.match(code):
                good += 1
            elif key.match(code) or renamed.search(code):
                problems.append(f"Cargo.toml:{number}: [{table}] {code}: {name} must be "
                                f'`{{ path = "{path}" }}` and nothing else')
        if not good:
            problems.append(f'Cargo.toml: {name} is not `{{ path = "{path}" }}`')


def lock_packages(text):
    """{(name, version, source, checksum)} of a Cargo.lock (None: not given)."""
    out = set()
    text = text.replace("\r\n", "\n")
    for chunk in re.split(r"^\[\[package\]\]\s*$", text, flags=re.M)[1:]:
        chunk = re.split(r"^\[", chunk, 1, flags=re.M)[0]
        fields = dict(re.findall(r'^(name|version|source|checksum) = "([^"]*)"\s*$', chunk, re.M))
        if "name" in fields:
            out.add((fields["name"], fields.get("version"), fields.get("source"), fields.get("checksum")))
    return out


def lock_subset(root, rule, problems):
    baseline = root / rule["baseline"]
    if not baseline.exists():
        hint = rule.get("missing_hint")
        problems.append(f"{rule['baseline']} is missing" + (f" ({hint})" if hint else ""))
        return
    lock = rule.get("lock", "Cargo.lock")
    ours = lock_packages((root / lock).read_text(encoding="utf-8"))
    theirs = lock_packages(baseline.read_text(encoding="utf-8"))
    versions = {(n, v): (s, c) for n, v, s, c in theirs}
    allow = set(rule.get("allow", []))
    for name, version, source, checksum in sorted(ours - theirs, key=lambda p: tuple(x or "" for x in p)):
        if name in allow:
            continue
        if (name, version) in versions:
            their_source, their_checksum = versions[(name, version)]
            what = (f"comes from {source or 'a path'}, the baseline's from {their_source or 'a path'}"
                    if source != their_source else f"has checksum {checksum}, the baseline's {their_checksum}")
            problems.append(f"{lock}: {name} {version} {what} (no reviewed baseline entry covers it)")
        else:
            problems.append(
                f"{lock}: {name} {version} is not in {rule['baseline']} "
                "(no reviewed baseline entry covers it)"
            )


def kotlin_mask(text):
    """(code, masked) of a Kotlin (or Groovy) script, both as long as *text*
    with its line ends kept: *code* has the comments (`//`, nested `/* */`)
    blanked; *masked* also the contents of strings and chars (their quotes
    stay), so braces, `;` and keywords are only matched where they are code.
    String templates (`"${x}"`) are code again inside the string."""
    code, masked = list(text), list(text)
    i, n = 0, len(text)
    stack = []  # open strings ('"' or '\"\"\"') and templates ('{' depth counters)

    def blank(a, b, both=True):
        for k in range(a, b):
            if text[k] != "\n":
                masked[k] = " "
                if both:
                    code[k] = " "

    while i < n:
        top = stack[-1] if stack else None
        if top in ('"', '"""'):
            if text.startswith("${", i):
                blank(i, i + 2, both=False)
                stack.append(0)
                i += 2
            elif top == '"' and text[i] == "\\":
                blank(i, min(i + 2, n), both=False)
                i += 2
            elif text.startswith(top, i):
                stack.pop()
                i += len(top)
            else:
                blank(i, i + 1, both=False)
                i += 1
            continue
        if text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            blank(i, j)
            i = j
        elif text.startswith("/*", i):
            depth, j = 1, i + 2
            while j < n and depth:
                if text.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif text.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            blank(i, j)
            i = j
        elif text.startswith('"""', i):
            stack.append('"""')
            i += 3
        elif text[i] == '"':
            stack.append('"')
            i += 1
        elif text[i] == "'":
            m = re.match(r"'(?:\\.|[^'\\\n])*'", text[i:])
            j = i + (len(m.group(0)) if m else 1)
            blank(i + 1, j - 1 if m else j, both=False)
            i = j
        elif isinstance(top, int) and text[i] == "{":
            stack[-1] += 1
            i += 1
        elif isinstance(top, int) and text[i] == "}":
            if top == 0:
                stack.pop()
                masked[i] = " "
            else:
                stack[-1] -= 1
            i += 1
        else:
            i += 1
    return "".join(code), "".join(masked)


def blocks(text, name):
    """(line number, [(code line, masked line)]) of every `name { ... }`
    block, found and brace-matched on the masked text (a brace or the name
    in a comment or a string does not count)."""
    code, masked = kotlin_mask(text)
    out = []
    for m in re.finditer(rf"\b{name}\s*\{{", masked):
        depth, i = 1, m.end()
        while i < len(masked) and depth:
            depth += {"{": 1, "}": -1}.get(masked[i], 0)
            i += 1
        end = i - 1 if depth == 0 else i
        out.append((masked.count("\n", 0, m.start()) + 1,
                    list(zip(code[m.end():end].split("\n"), masked[m.end():end].split("\n")))))
    return out


def statements(body, braces=False):
    """(code, masked) of each statement of a block body: its lines cut at
    the `;` that are code (not in a string)."""
    for line, mask in body:
        start = 0
        for cut in [k for k, c in enumerate(mask) if c == ";"] + [len(line)]:
            code, masked_code = line[start:cut].strip(), mask[start:cut].strip()
            start = cut + 1
            if code and (braces or code != "}"):
                yield code, masked_code


def repository_findings(body, known):
    """The statements of a repositories { } body that are not a known
    repository: `name()`, or `name { content { include.../exclude... } }`
    (a filter only narrows a repository; a url or credentials would not)."""
    depth = 0
    for code, masked in statements(body, braces=True):
        if depth == 0:
            m = REPOSITORY_ENTRY.match(code)
            if not (m and m.group(1) in known):
                yield code
        elif not CONTENT_FILTER.match(code):
            yield code
        depth += masked.count("{") - masked.count("}")


def gradle(root, rule, rules_name, problems):
    top = root / rule.get("dir", ".")
    allowed = {tuple(pair) for pair in rule.get("allowed_dependencies", [])}
    known = set(rule.get("repositories", REPOSITORIES))
    for path in sorted(top.rglob("*.gradle"), key=lambda p: p.as_posix()):
        problems.append(f"{rel(path, root)}: a Groovy build file: the pin checks read *.gradle.kts only")
    for path in sorted(top.rglob("*.versions.toml"), key=lambda p: p.as_posix()):
        problems.append(f"{rel(path, root)}: a version catalog: the pin checks do not read it "
                        '(name each dependency as conf("group:name:version"))')
    files = sorted(top.rglob("*.gradle.kts"), key=lambda p: p.as_posix())
    if not files:
        problems.append(f"{rel(top, root)}: no *.gradle.kts found (the wrong gradle dir?)")
    for path in files:
        text = path.read_text(encoding="utf-8")
        where = rel(path, root)
        for bad in ("+\"", "latest.", "SNAPSHOT", "["):
            if bad in text:
                problems.append(f"{where}: {bad!r}: versions must be exact, repositories the known ones")
        nocomments, masked = kotlin_mask(text)
        for number, code in enumerate(masked.split("\n"), 1):
            found = FORBIDDEN_REPOSITORIES.search(code)
            if found:
                problems.append(f"{where}:{number}: {found.group(0).strip()}: only the repositories "
                                f"{', '.join(sorted(known))}")
            if re.search(r"\balias\s*\(", code):
                problems.append(f"{where}:{number}: alias(...): a version catalog entry is not checked")
        for v in re.findall(r'version\s+"([^"]+)"', nocomments):
            if not re.fullmatch(r"\d+\.\d+\.\d+", v):
                problems.append(f"{where}: plugin version {v} is not exact")
        for number, body in blocks(text, "repositories"):
            for code in repository_findings(body, known):
                problems.append(f"{where}:{number}: repository `{code}`: only "
                                f"{', '.join(sorted(known))}, as name() or with a content filter")
        for number, body in blocks(text, "dependencies"):
            for code, _ in statements(body):
                pair = DEPENDENCY.match(code)
                if pair:
                    if pair.groups() not in allowed:
                        problems.append(f"{where}: dependency {pair.group(1)}({pair.group(2)}) "
                                        f"is not on the list in {rules_name}")
                elif not PROJECT.match(code):
                    problems.append(f"{where}:{number}: dependency `{code}`: only "
                                    'conf("group:name:version") on the list, or conf(project(":module"))')


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--root", default=".", help="the repository (default: the current folder)")
    ap.add_argument("--rules", metavar="FILE", help="JSON: the repository's opt-in rules")
    a = ap.parse_args(argv)
    root = Path(a.root).resolve()
    rules = {}
    if a.rules:
        rules = json.loads(Path(a.rules).read_text(encoding="utf-8"))
        if not isinstance(rules, dict):
            raise SystemExit(f"{a.rules}: not a JSON object")
        unknown = set(rules) - RULE_KEYS
        if unknown:
            raise SystemExit(f"{a.rules}: unknown rules {', '.join(sorted(unknown))}")
    problems = []
    checked = ["the actions"]
    workflows(root, problems)
    if rules.get("submodules"):
        submodules(root, rules["submodules"], problems)
        checked.append("the submodule" + ("s" if len(rules["submodules"]) > 1 else ""))
    if rules.get("cargo_path_deps"):
        cargo_path_deps(root, rules["cargo_path_deps"], problems)
        checked.append("Cargo.toml's path dependencies")
    if rules.get("lock_subset"):
        lock_subset(root, rules["lock_subset"], problems)
        checked.append("the lock")
    if rules.get("gradle"):
        gradle(root, rules["gradle"], Path(a.rules).as_posix(), problems)
        checked.append("the Gradle build")
    for problem in problems:
        print(problem)
    if problems:
        return 1
    what = checked[0] if len(checked) == 1 else ", ".join(checked[:-1]) + " and " + checked[-1]
    print(f"pins: {what} are as they should be")
    return 0


if __name__ == "__main__":
    sys.exit(main())
