#!/usr/bin/env python3
"""Keep a repository's copies of axross-shared files exactly as upstream.

A consumer repository copies files from axross-shared (the signer, the
release-spec vectors, the ci-kit scripts, the companion protocol fixtures)
and lists each copy in ``kit.lock`` with its SHA-256 and the axross-shared
commit it came from. CI runs ``check``: a copy that was edited in place
fails the build, so every change goes through axross-shared first.

**kit_sync is not a security boundary.** ``check`` compares the copies with
``kit.lock``, and both live in the same repository: whoever can change a copy
can change its line in ``kit.lock`` too. Without ``--upstream`` it catches
accidental and careless edits, an emptied lock and a lock taken from
uncommitted work, nothing more. ``check --upstream DIR`` also proves every
recorded hash against axross-shared itself, at the recorded commit; only that
catches a copy edited together with its ``kit.lock`` line. What protects a
consumer's signer is code review of every diff to it.

    kit_sync.py check   [--lock kit.lock] [--warn]
                        [--upstream AXROSS_SHARED [--branch main] [--previous REV]]
        every listed copy present with its recorded SHA-256; the lock not
        empty and not from uncommitted work; every copy named as its source
        (CI; no network). With --upstream (a full clone of the source): the
        recorded commit is on the source's --branch (no fork or side-branch
        commit), each recorded hash is that of the file at that commit, and
        (axross-shared) each source file is one kit-sync/COPYABLE allows;
        with --previous, the commit descends from the one kit.lock had at
        that revision of this repository (no downgrade)
    kit_sync.py status  --from AXROSS_SHARED [--lock kit.lock]
        which copies differ from that checkout's HEAD (exit 1 when any does)
    kit_sync.py update  --from AXROSS_SHARED [--lock kit.lock] [--force] [--allow-dirty]
                        [--allow-downgrade]
        refresh every copy from that checkout and record its commit (which
        must descend from the recorded one)
    kit_sync.py add     --from AXROSS_SHARED SOURCE DEST [--lock kit.lock]
                        [--source NAME] [--allow-dirty]
        copy one more file (SOURCE in axross-shared, DEST in this repository)
    kit_sync.py remove  DEST [--lock kit.lock]
        stop tracking a copy (the file itself is left alone)

``kit.lock`` (JSON, written by this tool; paths relative to its folder, with
``/``)::

    {
      "kit_lock": 1,
      "source": "axross-shared",      (or another repository, add --source)
      "commit": "<40-hex commit of axross-shared>",
      "files": [
        {"path": "scripts/sign_release.py",
         "from": "sign-release/sign_release.py",
         "sha256": "<64 hex>"}
      ]
    }

Python 3.8+, stdlib only; run it as ``python3 -I``. ``update``, ``add``,
``status`` and ``check --upstream`` need ``git``: files are read from the
commit (``git show <commit>:<path>``), never from the working tree, so an
untracked or modified file is never copied as if it were committed. Hashes are of the exact
bytes: keep the copies out of line-ending conversion (``.gitattributes``:
``<path> -text``).

Exit status: 0 ok, 1 drift or refused, 2 usage.
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path, PurePosixPath

LOCK_VERSION = 1
SOURCE = "axross-shared"
MAX_FILE_BYTES = 16 << 20
_HEX40 = re.compile(r"[0-9a-f]{40}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_SOURCE = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")


class Refused(Exception):
    pass


def annotate(level: str, message: str, path: str = "") -> None:
    """One line for a human, and a GitHub annotation inside Actions."""
    print(f"kit_sync: {level}: {path + ': ' if path else ''}{message}", file=sys.stderr)
    if os.environ.get("GITHUB_ACTIONS") == "true":
        text = message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
        prop = path.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A") \
            .replace(":", "%3A").replace(",", "%2C")
        print(f"::{level} {'file=' + prop + ',' if path else ''}title=kit_sync::{text}")


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    size = 0
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 16), b""):
            size += len(block)
            if size > MAX_FILE_BYTES:
                raise Refused(f"{path}: larger than {MAX_FILE_BYTES} bytes")
            h.update(block)
    return h.hexdigest()


def safe_rel(text: str, what: str) -> str:
    """*text* as a plain relative POSIX path (no ``..``, no absolute path,
    no backslash, no empty part)."""
    if not isinstance(text, str) or not text or "\\" in text or "\0" in text:
        raise Refused(f"{what}: {text!r} is not a relative path")
    pure = PurePosixPath(text)
    if pure.is_absolute() or any(part in ("", ".", "..") for part in text.split("/")) \
            or re.match(r"^[A-Za-z]:", text):
        raise Refused(f"{what}: {text!r} is not a plain relative path")
    return text


def inside(root: Path, rel: str) -> Path:
    """*root*/*rel*, refused when a symbolic link leads it out of *root*."""
    path = root / rel
    real_root = root.resolve()
    real = path.resolve()
    if real != real_root and real_root not in real.parents:
        raise Refused(f"{rel}: leads out of {root} (a symbolic link?)")
    return path


class Lock:
    def __init__(self, path: Path, commit: str = "", files=None, source: str = SOURCE):
        self.path = path
        self.source = source
        self.root = path.resolve().parent
        self.commit = commit
        self.files = files if files is not None else []

    @classmethod
    def read(cls, path: Path, missing_ok: bool = False) -> "Lock":
        if not path.exists():
            if missing_ok:
                return cls(path)
            raise Refused(f"{path}: no such lock file")
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            raise Refused(f"{path}: not a kit.lock ({exc})") from None
        if not isinstance(doc, dict) or doc.get("kit_lock") != LOCK_VERSION:
            raise Refused(f"{path}: not a kit.lock of version {LOCK_VERSION}")
        source = doc.get("source")
        if not isinstance(source, str) or not _SOURCE.fullmatch(source):
            raise Refused(f"{path}: source {source!r} is not a repository name")
        commit = doc.get("commit", "")
        if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}(-dirty)?", commit):
            raise Refused(f"{path}: commit {commit!r} is not a 40-hex git commit")
        files, seen = [], set()
        for i, entry in enumerate(doc.get("files", [])):
            if not isinstance(entry, dict) or set(entry) != {"path", "from", "sha256"}:
                raise Refused(f"{path}: files[{i}] needs exactly path, from and sha256")
            rel = safe_rel(entry["path"], f"{path}: files[{i}].path")
            safe_rel(entry["from"], f"{path}: files[{i}].from")
            if PurePosixPath(rel).name != PurePosixPath(entry["from"]).name:
                raise Refused(f"{path}: files[{i}]: {rel} is not named as its source "
                              f"{entry['from']}: a copy keeps its file name")
            if not isinstance(entry["sha256"], str) or not _HEX64.fullmatch(entry["sha256"]):
                raise Refused(f"{path}: files[{i}].sha256 is not 64 lower-case hex")
            if rel in seen:
                raise Refused(f"{path}: {rel} is listed twice")
            seen.add(rel)
            files.append(dict(entry))
        return cls(path, commit, files, source)

    def write(self) -> None:
        doc = {"kit_lock": LOCK_VERSION, "source": self.source, "commit": self.commit,
               "files": sorted(self.files, key=lambda e: e["path"])}
        text = json.dumps(doc, indent=2) + "\n"
        write_atomically(self.path, text.encode("utf-8"))


def write_atomically(path: Path, data: bytes, mode: int | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".part")
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(data)
        os.chmod(tmp, mode if mode is not None else 0o644)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _git(shared: Path, *args, binary: bool = False, what: str = ""):
    try:
        out = subprocess.run(["git", "-C", str(shared), *args], check=True,
                             capture_output=True).stdout
    except FileNotFoundError:
        raise Refused("git is not installed") from None
    except subprocess.CalledProcessError:
        raise Refused(what or f"{shared}: not a git checkout") from None
    return out if binary else out.decode("utf-8", "replace").strip()


def committed(shared: Path, commit: str, rel: str) -> bytes:
    """The bytes of *rel* at *commit* in *shared* (the working tree's file
    only for a ``-dirty`` commit)."""
    safe_rel(rel, "SOURCE")
    if commit.endswith("-dirty"):
        src = inside(shared, rel)
        if not src.is_file():
            raise Refused(f"{rel}: no such file in {shared}")
        return src.read_bytes()
    data = _git(shared, "show", f"{commit}:{rel}", binary=True,
                what=f"{rel}: not in {shared} at {commit[:12]} (an untracked or new file is "
                     "never copied: commit it first)")
    if len(data) > MAX_FILE_BYTES:
        raise Refused(f"{rel}: larger than {MAX_FILE_BYTES} bytes")
    return data


def upstream_commit(shared: Path, allow_dirty: bool, source: str = SOURCE) -> str:
    def git(*args):
        return _git(shared, *args, what=f"{shared}: not a git checkout of {source}")

    commit = git("rev-parse", "HEAD")
    if not _HEX40.fullmatch(commit):
        raise Refused(f"{shared}: no commit")
    if git("status", "--porcelain", "--untracked-files=no"):
        if not allow_dirty:
            raise Refused(f"{shared} has uncommitted changes: copy from a commit "
                          "(--allow-dirty records it as <commit>-dirty, never for a release)")
        commit += "-dirty"
    return commit


#: axross-shared's list of the files a consumer may copy (path patterns, one
#: per line; ``*`` within one path part, ``**`` for any parts).
COPYABLE = "kit-sync/COPYABLE"


def _glob(pattern: str, path: str) -> bool:
    def match(pp, xs):
        if not pp:
            return not xs
        if pp[0] == "**":
            return any(match(pp[1:], xs[i:]) for i in range(len(xs) + 1))
        return bool(xs) and fnmatch.fnmatchcase(xs[0], pp[0]) and match(pp[1:], xs[1:])
    return match(pattern.split("/"), path.split("/"))


def verify_upstream(lock: Lock, upstream: Path, branch: str, previous: str | None) -> list:
    """Why the lock's commit is not a released state of the source (empty
    list: it is): it must exist in the full clone *upstream*, be on
    *branch*, not go back behind the lock at *previous*, and (axross-shared)
    copy only what kit-sync/COPYABLE allows."""
    def git(*a, what=""):
        return _git(upstream, *a, what=what or f"{upstream}: not a git clone of {lock.source}")

    found = []
    if git("rev-parse", "--is-shallow-repository") != "false":
        return [f"{upstream} is a shallow clone: the ancestry of {lock.commit[:12]} cannot be "
                "checked (clone with full history)"]
    resolved = git("rev-parse", "--verify", "--quiet", f"{lock.commit}^{{commit}}",
                   what=f"{lock.commit[:12]} is no commit of {upstream}")
    if resolved != lock.commit:
        return [f"{lock.commit} names {resolved[:12]} in {upstream}, not itself (a ref?)"]
    ref = None
    for candidate in (f"refs/remotes/origin/{branch}", f"refs/heads/{branch}"):
        if subprocess.run(["git", "-C", str(upstream), "rev-parse", "--verify", "--quiet",
                           candidate], capture_output=True).returncode == 0:
            ref = candidate
            break
    if ref is None:
        return [f"{upstream} has no branch {branch}"]
    if subprocess.run(["git", "-C", str(upstream), "merge-base", "--is-ancestor", lock.commit,
                       ref], capture_output=True).returncode != 0:
        found.append(f"{lock.commit[:12]} is not on {lock.source}'s {branch} (a fork or side "
                     "branch commit)")
    if previous:
        prefix = _git(lock.root, "rev-parse", "--show-prefix",
                      what=f"{lock.root}: not in a git repository (--previous)")
        try:
            old_doc = json.loads(_git(lock.root, "show", f"{previous}:{prefix}{lock.path.name}",
                                      what="(no lock)"))
            old = old_doc.get("commit", "").replace("-dirty", "")
        except (Refused, ValueError, AttributeError):
            old = ""
        if _HEX40.fullmatch(old) and old != lock.commit and subprocess.run(
                ["git", "-C", str(upstream), "merge-base", "--is-ancestor", old, lock.commit],
                capture_output=True).returncode != 0:
            found.append(f"{lock.commit[:12]} does not descend from {old[:12]}, the commit "
                         f"kit.lock had at {previous}: a downgrade")
    if lock.source == SOURCE:
        try:
            rules = [line.strip() for line in committed(upstream, lock.commit, COPYABLE)
                     .decode("utf-8").splitlines() if line.strip() and not line.startswith("#")]
        except Refused:
            return found + [f"{lock.source} at {lock.commit[:12]} has no {COPYABLE}"]
        for entry in lock.files:
            if not any(_glob(rule, entry["from"]) for rule in rules):
                found.append(f"{entry['path']}: {entry['from']} is no file {lock.source} "
                             f"offers for copying ({COPYABLE})")
    return found


def cmd_check(lock: Lock, warn: bool, upstream: Path | None = None, branch: str = "main",
              previous: str | None = None) -> int:
    problems = 0
    level = "error" if not warn else "warning"
    if upstream is not None and not lock.commit.endswith("-dirty"):
        try:
            for finding in verify_upstream(lock, upstream, branch, previous):
                annotate(level, finding)
                problems += 1
        except Refused as exc:
            annotate(level, str(exc))
            problems += 1
    if not lock.files:
        annotate(level, "kit.lock lists no file")
        problems += 1
    if lock.commit.endswith("-dirty"):
        annotate(level, f"kit.lock was taken from uncommitted work ({lock.commit[:12]}-dirty): "
                 "update it from a commit of " + lock.source)
        problems += 1
    for entry in lock.files:
        if upstream is not None and not lock.commit.endswith("-dirty"):
            try:
                data = committed(upstream, lock.commit, entry["from"])
                if hashlib.sha256(data).hexdigest() != entry["sha256"]:
                    annotate(level, f"kit.lock's hash is not that of {lock.source} "
                             f"{entry['from']} at {lock.commit[:12]}: the lock was edited",
                             entry["path"])
                    problems += 1
            except Refused as exc:
                annotate(level, str(exc), entry["path"])
                problems += 1
        rel = entry["path"]
        try:
            path = inside(lock.root, rel)
            if not path.is_file():
                annotate("error" if not warn else "warning", "listed in kit.lock but missing",
                         rel)
                problems += 1
                continue
            have = sha256_of(path)
        except (Refused, OSError) as exc:
            annotate("error" if not warn else "warning", str(exc), rel)
            problems += 1
            continue
        if have != entry["sha256"]:
            annotate("error" if not warn else "warning",
                     f"edited locally: a copy of {lock.source} {entry['from']} "
                     f"(commit {lock.commit[:12]}). Change it in {lock.source} and run "
                     "kit_sync.py update, or restore it", rel)
            problems += 1
    if problems:
        print(f"kit_sync: {problems} finding(s) in {len(lock.files)} copies", file=sys.stderr)
        return 0 if warn else 1
    print(f"kit_sync: {len(lock.files)} copies match kit.lock ({lock.source} {lock.commit[:12]})")
    return 0


def cmd_status(lock: Lock, shared: Path) -> int:
    newer = 0
    head = upstream_commit(shared, True, lock.source).replace("-dirty", "")
    for entry in lock.files:
        try:
            data = committed(shared, head, entry["from"])
        except Refused:
            print(f"gone upstream  {entry['path']} ({entry['from']})")
            newer += 1
            continue
        if hashlib.sha256(data).hexdigest() != entry["sha256"]:
            print(f"newer upstream {entry['path']} ({entry['from']})")
            newer += 1
    print(f"kit_sync: {newer} of {len(lock.files)} copies differ from {shared} {head[:12]}")
    return 1 if newer else 0


def cmd_update(lock: Lock, shared: Path, force: bool, allow_dirty: bool,
               allow_downgrade: bool = False) -> int:
    commit = upstream_commit(shared, allow_dirty, lock.source)
    old, new = lock.commit.replace("-dirty", ""), commit.replace("-dirty", "")
    if lock.files and old != new and not allow_downgrade and subprocess.run(
            ["git", "-C", str(shared), "merge-base", "--is-ancestor", old, new],
            capture_output=True).returncode != 0:
        raise Refused(f"{shared} at {new[:12]} does not descend from {old[:12]}, the commit in "
                      "kit.lock: a downgrade or another branch (--allow-downgrade to go back "
                      "on purpose)")
    plan = []
    for entry in lock.files:
        dest = inside(lock.root, entry["path"])
        if dest.is_file() and sha256_of(dest) != entry["sha256"] and not force:
            raise Refused(f"{entry['path']} was edited locally; an update would drop that "
                          "edit (move it to axross-shared first, or --force)")
        try:
            data = committed(shared, commit, entry["from"])
        except Refused:
            raise Refused(f"{entry['from']}: not in {shared} at {commit[:12]} (kit_sync.py "
                          f"remove {entry['path']} first)") from None
        plan.append((entry, data, dest, inside(shared, entry["from"])))
    changed = 0
    for entry, data, dest, src in plan:
        digest = hashlib.sha256(data).hexdigest()
        if not dest.is_file() or sha256_of(dest) != digest:
            mode = 0o755 if src.is_file() and os.access(src, os.X_OK) and os.name == "posix" \
                else 0o644
            write_atomically(dest, data, mode)
            print(f"updated {entry['path']}")
            changed += 1
        entry["sha256"] = digest
    lock.commit = commit
    lock.write()
    print(f"kit_sync: {changed} of {len(plan)} copies updated; kit.lock at {lock.source} "
          f"{commit[:12]}")
    return 0


def cmd_add(lock: Lock, shared: Path, source: str, dest_rel: str, allow_dirty: bool,
            source_repo: str | None = None) -> int:
    safe_rel(source, "SOURCE")
    safe_rel(dest_rel, "DEST")
    if source_repo is not None:
        if not _SOURCE.fullmatch(source_repo):
            raise Refused(f"--source {source_repo!r} is not a repository name")
        if lock.files and source_repo != lock.source:
            raise Refused(f"kit.lock tracks {lock.source}, not {source_repo}: one lock per "
                          "source repository")
        lock.source = source_repo
    commit = upstream_commit(shared, allow_dirty, lock.source)
    if lock.files and commit != lock.commit:
        raise Refused(f"kit.lock is at {lock.commit[:12]}, {shared} at {commit[:12]}: run "
                      "kit_sync.py update --from it first")
    if any(e["path"] == dest_rel for e in lock.files):
        raise Refused(f"{dest_rel} is already listed")
    if PurePosixPath(dest_rel).name != PurePosixPath(source).name:
        raise Refused(f"{dest_rel}: a copy keeps the file name of its source ({source})")
    src = inside(shared, source)
    data = committed(shared, commit, source)
    dest = inside(lock.root, dest_rel)
    if dest.exists():
        raise Refused(f"{dest_rel} exists: remove it first, then add the copy")
    mode = 0o755 if src.is_file() and os.access(src, os.X_OK) and os.name == "posix" else 0o644
    write_atomically(dest, data, mode)
    lock.files.append({"path": dest_rel, "from": source,
                       "sha256": hashlib.sha256(data).hexdigest()})
    lock.commit = commit
    lock.write()
    print(f"added {dest_rel} (from {source})")
    return 0


def cmd_remove(lock: Lock, dest_rel: str) -> int:
    before = len(lock.files)
    lock.files = [e for e in lock.files if e["path"] != dest_rel]
    if len(lock.files) == before:
        raise Refused(f"{dest_rel} is not listed")
    lock.write()
    print(f"removed {dest_rel} from kit.lock (the file is left alone)")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("check", "status", "update", "add", "remove"):
        p = sub.add_parser(name)
        p.add_argument("--lock", type=Path, default=Path("kit.lock"))
        if name in ("status", "update", "add"):
            p.add_argument("--from", dest="shared", type=Path, required=True,
                           help="a checkout of the source repository (axross-shared)")
        if name in ("update", "add"):
            p.add_argument("--allow-dirty", action="store_true")
        if name == "check":
            p.add_argument("--warn", action="store_true",
                           help="report drift as warnings and exit 0 (the first rollout stage)")
            p.add_argument("--upstream", type=Path, default=None,
                           help="a full clone of the source repository: also prove the "
                                "recorded commit and each recorded hash against it")
            p.add_argument("--branch", default="main",
                           help="the source's branch the commit must be on (default main)")
            p.add_argument("--previous", default=None, metavar="REV",
                           help="a revision of this repository (the PR base, or HEAD~1): "
                                "kit.lock's commit must descend from the one it had there")
        if name == "update":
            p.add_argument("--allow-downgrade", action="store_true",
                           help="take a source commit that does not descend from kit.lock's")
            p.add_argument("--force", action="store_true",
                           help="overwrite copies that were edited locally")
        if name == "add":
            p.add_argument("--source", dest="source_repo", default=None,
                           help=f"the source repository's name for a new lock "
                                f"(default {SOURCE})")
            p.add_argument("source")
            p.add_argument("dest")
        if name == "remove":
            p.add_argument("dest")
    args = parser.parse_args(argv)
    try:
        lock = Lock.read(args.lock, missing_ok=args.cmd == "add")
        if args.cmd == "check":
            return cmd_check(lock, args.warn, args.upstream, args.branch, args.previous)
        if args.cmd == "status":
            return cmd_status(lock, args.shared)
        if args.cmd == "update":
            return cmd_update(lock, args.shared, args.force, args.allow_dirty,
                              args.allow_downgrade)
        if args.cmd == "add":
            return cmd_add(lock, args.shared, args.source, args.dest, args.allow_dirty,
                           args.source_repo)
        return cmd_remove(lock, args.dest)
    except Refused as exc:
        annotate("error", str(exc))
        return 1


if __name__ == "__main__":
    sys.exit(main())
