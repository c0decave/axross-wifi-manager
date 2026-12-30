"""Tests of the install, uninstall and packing scripts, on a scratch folder (AXW_DESTDIR): no root,
no systemd, nothing of this machine is changed.

    python3 -I -m unittest discover -s tests/packaging
"""
import base64
import fnmatch
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
VERSION = re.search(r'^version = "(.*)"', (ROOT / "Cargo.toml").read_text(), re.M).group(1)
PROGRAMS = ("axross-wifi", "axross-wifi-manager", "axross-wifi-helper")


def tree(top):
    """Every file and link below top, with its content."""
    out = {}
    for path in sorted(Path(top).rglob("*")):
        if path.is_symlink():
            out[str(path.relative_to(top))] = "-> " + os.readlink(path)
        elif path.is_file():
            out[str(path.relative_to(top))] = path.read_bytes()
    return out


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="axw-pack-"))
        self.addCleanup(shutil.rmtree, self.tmp)
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        for name in PROGRAMS:
            (self.bin / name).write_text(f"#!/bin/sh\necho {name}\n")
            (self.bin / name).chmod(0o755)
        self.dest = self.tmp / "dest"
        self.dest.mkdir()
        # package managers that own nothing, unless a test says otherwise
        self.fake = self.tmp / "fake"
        self.fake.mkdir()
        for tool in ("dpkg", "rpm", "pacman"):
            self.fake_tool(tool, "exit 1")

    def fake_tool(self, name, body):
        (self.fake / name).write_text(f"#!/bin/sh\n{body}\n")
        (self.fake / name).chmod(0o755)

    def run_script(self, script, *args, lang="en", ok=True, dest=None):
        env = {
            "PATH": f"{self.fake}:/usr/bin:/bin",
            "AXW_DESTDIR": str(dest or self.dest),
            "AXROSS_LANG": lang,
            "TMPDIR": str(self.tmp),
        }
        done = subprocess.run([str(script), *args], env=env, capture_output=True, text=True,
                              stdin=subprocess.DEVNULL, timeout=60)
        if ok:
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        else:
            self.assertNotEqual(done.returncode, 0, done.stdout + done.stderr)
        return done.stdout + done.stderr

    def install(self, *args, **kw):
        return self.run_script(ROOT / "dist/install.sh", *args, str(self.bin), **kw)

    def uninstall(self, *args, **kw):
        script = self.dest / "usr/share/axross-wifi-manager/uninstall.sh"
        return self.run_script(script, *args, **kw)


class Install(Base):
    def test_dry_run_lists_and_writes_nothing(self):
        out = self.install("--dry-run")
        self.assertIn("/usr/libexec/axross-wifi-helper", out)
        self.assertIn("Nothing was changed", out)
        self.assertEqual(tree(self.dest), {})

    def test_without_yes_and_without_a_terminal_nothing_is_written(self):
        out = self.install(ok=False)
        self.assertIn("--yes", out)
        self.assertEqual(tree(self.dest), {})

    def test_install_and_uninstall_leave_the_system_as_it_was(self):
        (self.dest / "etc/keep").parent.mkdir(parents=True)
        (self.dest / "etc/keep").write_text("mine")
        before = tree(self.dest)
        self.install("--yes")
        helper = self.dest / "usr/libexec/axross-wifi-helper"
        self.assertEqual(helper.stat().st_mode & 0o777, 0o755)
        unit = self.dest / "usr/lib/systemd/system/axross-wifi-helper.service"
        self.assertEqual(unit.stat().st_mode & 0o777, 0o644)
        self.install("--yes")  # over itself
        self.uninstall("--yes")
        self.assertEqual(tree(self.dest), before)

    def test_a_source_build_without_the_window_installs_the_rest(self):
        (self.bin / "axross-wifi-manager").unlink()
        self.install("--yes")
        names = tree(self.dest)
        self.assertIn("usr/libexec/axross-wifi-helper", names)
        self.assertFalse([n for n in names if "axross-wifi-manager." in n])
        self.uninstall("--yes")
        self.assertEqual(tree(self.dest), {})

    def test_a_foreign_file_is_never_overwritten_and_nothing_else_is_written(self):
        theirs = self.dest / "usr/share/polkit-1/actions/io.github.c0decave.axross-wifi.policy"
        theirs.parent.mkdir(parents=True)
        theirs.write_text("not ours")
        before = tree(self.dest)
        out = self.install("--yes", ok=False)
        self.assertIn("will not be overwritten", out)
        self.assertEqual(tree(self.dest), before)

    def test_a_link_in_the_way_is_refused(self):
        target = self.dest / "usr/bin/axross-wifi"
        target.parent.mkdir(parents=True)
        target.symlink_to("/nonexistent")
        self.install("--yes", ok=False)
        self.assertTrue(target.is_symlink())
        self.assertFalse((self.dest / "usr/libexec").exists())

    def test_a_packaged_installation_is_left_alone(self):
        self.install("--yes")
        self.fake_tool("dpkg", "exit 0")
        out = self.install("--yes", ok=False)
        self.assertIn("belongs to a package", out)

    def test_a_changed_file_is_kept_by_uninstall_and_refused_by_reinstall(self):
        self.install("--yes")
        unit = self.dest / "usr/lib/systemd/system/axross-wifi-helper.service"
        unit.write_text("edited by the admin")
        self.assertIn("will not be overwritten", self.install("--yes", ok=False))
        self.assertIn("Kept because it was changed", self.uninstall("--yes"))
        self.assertEqual(unit.read_text(), "edited by the admin")
        self.assertFalse((self.dest / "usr/libexec/axross-wifi-helper").exists())

    def test_a_new_version_replaces_its_own_files(self):
        self.install("--yes")
        (self.bin / "axross-wifi").write_text("#!/bin/sh\necho newer\n")
        self.install("--yes")
        self.assertIn("newer", (self.dest / "usr/bin/axross-wifi").read_text())
        self.uninstall("--yes")
        self.assertEqual(tree(self.dest), {})

    def test_a_file_no_longer_shipped_goes_away(self):
        self.install("--yes")
        old = self.dest / "usr/share/axross-wifi-manager/gone"
        old.write_text("old")
        digest = subprocess.run(["sha256sum", str(old)], capture_output=True, text=True).stdout.split()[0]
        with open(self.dest / "var/lib/axross-wifi-install/manifest", "a") as manifest:
            manifest.write(f"{digest}  /usr/share/axross-wifi-manager/gone\n")
        self.install("--yes")
        self.assertFalse(old.exists())

    def test_the_autostart_profile_stays_unless_purged(self):
        state = self.dest / "var/lib/axross-wifi/autostart.toml"
        self.install("--yes")
        state.parent.mkdir(parents=True)
        state.write_text("secret")
        self.assertIn("--purge", self.uninstall("--yes"))
        self.assertTrue(state.exists())
        self.install("--yes")
        self.uninstall("--yes", "--purge")
        self.assertFalse(state.exists())

    def test_autostart_that_is_off_is_said_after_installing_and_removing(self):
        state = self.dest / "var/lib/axross-wifi/autostart.toml"
        state.parent.mkdir(parents=True)
        state.write_text("stored")
        self.assertIn("autostart enable NAME", self.install("--yes"))
        link = self.dest / "etc/systemd/system/multi-user.target.wants/axross-wifi-autostart.service"
        link.parent.mkdir(parents=True)
        link.symlink_to("/nonexistent")
        self.assertNotIn("autostart enable NAME", self.install("--yes"))
        self.assertIn("autostart enable NAME", self.uninstall("--yes"))
        for script in ("dist/deb/postinst", "dist/rpm/axross-wifi-manager.spec"):
            self.assertIn("/notice.sh", (ROOT / script).read_text(), script)

    def test_the_marker_of_a_running_boot_profile_goes_with_the_removal(self):
        self.install("--yes")
        marker = self.dest / "run/axross-wifi/boot-up"
        marker.parent.mkdir(parents=True)
        marker.write_text("")
        self.uninstall("--yes")
        self.assertFalse(marker.exists())

    def test_uninstall_without_an_installation_does_nothing(self):
        out = self.run_script(ROOT / "dist/uninstall.sh", "--yes", ok=False)
        self.assertIn("installed nothing", out)

    def test_apparmor_rules_are_added_and_taken_out_exactly(self):
        profiles = self.dest / "etc/apparmor.d"
        (profiles / "local").mkdir(parents=True)
        (profiles / "usr.sbin.dnsmasq").write_text("include if exists <local/usr.sbin.dnsmasq>\n")
        (profiles / "local/usr.sbin.dnsmasq").write_text("# the admin's own\n")
        before = tree(self.dest)
        self.install("--yes")
        self.assertIn("axross-wifi", (profiles / "local/usr.sbin.dnsmasq").read_text())
        self.assertTrue((profiles / "local/usr.sbin.dnsmasq.d/axross-wifi").exists())
        self.uninstall("--yes")
        self.assertEqual(tree(self.dest), before)


class Texts(Base):
    def test_apparmor_says_in_the_language_what_it_cannot_do(self):
        profiles = self.dest / "etc/apparmor.d"
        profiles.mkdir(parents=True)
        (profiles / "usr.sbin.dnsmasq").write_text("profile dnsmasq {}\n")
        self.assertIn("nie ma lokalnego", self.install("--yes", lang="pl"))

    def keys(self, lang):
        text = (ROOT / "dist/i18n.sh").read_text()
        return {m.group(1): m.group(2) for m in re.finditer(rf'^    {lang}:(\w+)\) axw_t="(.*)" ;;$', text, re.M)}

    def test_every_message_is_in_four_languages_with_the_same_places(self):
        english = self.keys("en")
        for lang in ("de", "pl", "es"):
            other = self.keys(lang)
            self.assertEqual(set(other), set(english), lang)
            for key, text in other.items():
                self.assertEqual(text.count("%s"), english[key].count("%s"), f"{lang}:{key}")

    def test_every_message_used_exists(self):
        used = set()
        for name in ("install.sh", "uninstall.sh", "apparmor.sh", "notice.sh"):
            used |= set(re.findall(r"\b(?:msg|die) (\w+)", (ROOT / "dist" / name).read_text()))
        self.assertLessEqual(used - {"KEY"}, set(self.keys("en")))

    def test_the_language_follows_the_setting_and_is_german_otherwise(self):
        for lang, word in (("de", "geändert"), ("pl", "zmieniono"), ("es", "cambiado"), ("fr", "geändert"),
                           ("en", "changed")):
            self.assertIn(word, self.install("--dry-run", lang=lang), lang)


class Outside(Base):
    """What lies beside an unpacked archive is never run."""

    def archive(self):
        out = self.tmp / "out"
        subprocess.run([str(ROOT / "scripts/pack/pack_tar.sh"), str(self.bin), VERSION, str(out)], check=True,
                       capture_output=True)
        where = self.tmp / "unpacked"
        where.mkdir()
        subprocess.run(["tar", "-C", str(where), "-xzf", str(out / f"axross-wifi-manager-{VERSION}-linux-x86_64.tar.gz")],
                       check=True)
        planted = where / "scripts/stage_files.sh"
        planted.parent.mkdir()
        self.marker = self.tmp / "ran"
        planted.write_text(f"#!/bin/sh\ntouch {self.marker}\n")
        planted.chmod(0o755)
        (where / "Cargo.toml").write_text("planted")
        return where / f"axross-wifi-manager-{VERSION}-linux-x86_64"

    def test_an_argument_to_the_archive_is_refused(self):
        top = self.archive()
        self.run_script(top / "install.sh", "--dry-run", str(self.bin), ok=False)
        self.run_script(top / "install.sh", "--yes", "yes", ok=False)
        self.assertFalse(self.marker.exists())
        self.assertEqual(tree(self.dest), {})

    def test_an_archive_without_its_files_runs_nothing_beside_it(self):
        top = self.archive()
        shutil.rmtree(top / "root")
        (top.parent / "Cargo.toml").unlink()
        self.run_script(top / "install.sh", "--yes", str(self.bin), ok=False)
        self.assertFalse(self.marker.exists())


class Packing(Base):
    def stage(self):
        root = self.tmp / "stage"
        subprocess.run([str(ROOT / "scripts/stage_files.sh"), str(self.bin), str(root)], check=True)
        return root

    def test_the_rpm_lists_every_staged_file(self):
        spec = (ROOT / "dist/rpm/axross-wifi-manager.spec").read_text()
        listed = spec.split("%files\n")[1].split("\n%pre\n")[0].split("\n")
        owned = [line.split()[-1] for line in listed if line.startswith("%dir ")]
        listed = [line.split()[-1] for line in listed if line and not line.startswith("%dir ")]
        dropped = {"/usr/share/axross-wifi-manager/uninstall.sh"}
        for name in tree(self.stage()):
            path = "/" + name
            if path in dropped:
                continue
            self.assertTrue(
                any(fnmatch.fnmatch(path, p) or (p.endswith("/") and path.startswith(p)) for p in listed), path)

        # every folder of the package's own is owned, or rpm leaves it behind
        for folder in self.stage_folders():
            self.assertTrue(folder in owned or folder + "/" in listed, f"%dir {folder}")

    def stage_folders(self):
        root = self.tmp / "stage"
        return ["/" + str(p.relative_to(root)) for p in root.rglob("*axross*") if p.is_dir()]

    def test_the_archive_installs_on_its_own(self):
        out = self.tmp / "out"
        subprocess.run([str(ROOT / "scripts/pack/pack_tar.sh"), str(self.bin), VERSION, str(out)], check=True,
                       capture_output=True)
        archive = out / f"axross-wifi-manager-{VERSION}-linux-x86_64.tar.gz"
        with tarfile.open(archive) as tar:
            self.assertTrue(all(m.uid == 0 and m.gid == 0 for m in tar.getmembers()))
        (self.tmp / "unpacked").mkdir()
        subprocess.run(["tar", "-C", str(self.tmp / "unpacked"), "-xzf", str(archive)], check=True)
        top = self.tmp / "unpacked" / f"axross-wifi-manager-{VERSION}-linux-x86_64"
        self.run_script(top / "install.sh", "--yes")
        self.assertTrue((self.dest / "usr/libexec/axross-wifi-helper").exists())
        self.run_script(self.dest / "usr/share/axross-wifi-manager/uninstall.sh", "--yes")
        self.assertEqual(tree(self.dest), {})

    @unittest.skipUnless(shutil.which("dpkg-deb"), "no dpkg-deb")
    def test_the_deb_holds_the_files_and_its_scripts(self):
        out = self.tmp / "out"
        subprocess.run([str(ROOT / "scripts/pack/pack_deb.sh"), str(self.bin), VERSION, str(out)], check=True,
                       capture_output=True)
        deb = out / f"axross-wifi-manager_{VERSION}_amd64.deb"
        unpacked = self.tmp / "deb"
        subprocess.run(["dpkg-deb", "-R", str(deb), str(unpacked)], check=True)
        control = (unpacked / "DEBIAN/control").read_text()
        self.assertIn(f"Version: {VERSION}\n", control)
        self.assertNotIn("@", control.replace("@users.noreply", ""))
        for script in ("preinst", "postinst", "prerm", "postrm"):
            subprocess.run(["sh", "-n", str(unpacked / "DEBIAN" / script)], check=True)
        self.assertTrue((unpacked / "usr/libexec/axross-wifi-helper").exists())
        self.assertFalse((unpacked / "usr/share/axross-wifi-manager/uninstall.sh").exists())

    def test_every_shell_script_parses(self):
        for path in [*ROOT.glob("dist/*.sh"), *ROOT.glob("scripts/**/*.sh")]:
            shell = "bash" if "bash" in path.read_text().split("\n", 1)[0] else "sh"
            subprocess.run([shell, "-n", str(path)], check=True)

    def test_the_helper_keeps_its_journal_folder_over_a_restart(self):
        unit = (ROOT / "dist/systemd/axross-wifi-helper.service").read_text()
        self.assertIn("\nRuntimeDirectoryPreserve=yes\n", unit)

    def test_release_toml_names_the_files_the_scripts_make(self):
        toml = (ROOT / "release.toml").read_text()
        names = [
            f"axross-wifi-manager-{VERSION}-linux-x86_64.tar.gz",
            f"axross-wifi-manager_{VERSION}_amd64.deb",
            f"axross-wifi-manager-{VERSION}-1.x86_64.rpm",
        ]
        for name in names:
            self.assertIn(name.replace(VERSION, "{version}"), toml)
            self.assertIn(name.replace(VERSION, "${VERSION}"),
                          (ROOT / ".github/workflows/release.yml").read_text())


class ReleaseNotes(unittest.TestCase):
    def test_the_recovery_command_has_sudo(self):
        notes = (ROOT / "CHANGELOG.md").read_text()
        self.assertIn("`sudo axross-wifi down`", notes)
        self.assertNotIn("network: `axross-wifi down`", notes)


class PreRelease(unittest.TestCase):
    """0.1.0 is published as a pre-release, by gh: the shared signer's --publish would not."""

    def test_the_draft_is_a_pre_release_and_the_doc_publishes_it_as_one(self):
        workflow = (ROOT / ".github/workflows/release.yml").read_text()
        self.assertIn("--draft --prerelease", workflow)
        doc = (ROOT / "docs/RELEASING.md").read_text()
        self.assertIn("gh release edit vX.Y.Z --draft=false --prerelease --latest=false", doc)
        self.assertNotRegex(doc, r"sign_release\.py release [^\n]*--publish")
        self.assertIn("publish_latest = false", (ROOT / "release.toml").read_text())

    def test_signing_alone_changes_nothing_but_the_signature(self):
        source = (ROOT / "scripts/sign_release.py").read_text()
        body = source[source.index("\ndef release("):source.index("\ndef cmd_verify(")]
        # the one change of the release itself is made under `if publish:`
        self.assertEqual(body.count('"PATCH"'), 1)
        self.assertGreater(body.index('"PATCH"'), body.index("\n    if publish:"))


class ReleaseKey(unittest.TestCase):
    def check(self, pins, fields):
        with tempfile.TemporaryDirectory() as top:
            (Path(top) / "security").mkdir()
            (Path(top) / "security/release-keys.txt").write_text(pins)
            (Path(top) / "release.toml").write_text(f"field_keys = [{fields}]\n")
            return subprocess.run(["python3", "-I", str(ROOT / "scripts/ci/check_release_key.py"), top],
                                  capture_output=True).returncode

    def test_the_repository_pins_a_key(self):
        done = subprocess.run(["python3", "-I", str(ROOT / "scripts/ci/check_release_key.py"), str(ROOT)],
                              capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout)

    def test_a_pinned_key_passes_and_placeholders_do_not(self):
        key = base64.b64encode(bytes(range(1, 33))).decode()
        other = base64.b64encode(bytes(range(2, 34))).decode()
        zero = base64.b64encode(bytes(32)).decode()
        self.assertEqual(self.check(key + "\n", f'"{key}"'), 0)
        self.assertEqual(self.check("# none yet\n", '"REPLACE_WITH_BASE64_PUBLIC_KEY"'), 1)
        self.assertEqual(self.check(zero + "\n", f'"{zero}"'), 1)
        self.assertEqual(self.check(key + "\n", f'"{other}"'), 1)


if __name__ == "__main__":
    unittest.main()
