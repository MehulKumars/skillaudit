"""The lockfile (--write-lock, --check-lock): what it records, what it refuses, and that every drift is noticed.

Run from the repository root:  python -m unittest discover -s tests -v
"""
import contextlib
import json
import os
import shutil
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))

from skillaudit import cli, lock, scanner as scanner_module  # noqa: E402
from test_cli import PIPE_TO_SHELL, CliCase, make_skill, write  # noqa: E402

HARMLESS = "print('hello')\n"
needs_links = unittest.skipIf(sys.platform == "win32", "links need privileges on Windows")


class LockCase(CliCase):
    def setUp(self):
        super().setUp()
        self.skills = self.path("skills")
        self.file = self.path("skills.lock")
        make_skill(self.path("skills", "alpha"), "alpha", files={"scripts/run.py": HARMLESS, "notes.md": "Notes.\n"})
        make_skill(self.path("skills", "beta"), "beta")

    def write_lock(self, *args, target=None):
        return self.run_cli(target or self.skills, "--write-lock", self.file, *args)

    def check(self, *args, target=None):
        """(exit code, lines about differences)"""
        code, out, err = self.run_cli(target or self.skills, "--check-lock", self.file, *args, out=False)
        self.errors = err
        return code, [line for line in out.splitlines() if not line.startswith(self.file)]

    def doc(self):
        with open(self.file, encoding="utf-8") as fh:
            return json.load(fh)

    def locked(self):
        code, _, err = self.write_lock()
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(self.check(), (0, []))


class Writing(LockCase):
    def test_content(self):
        self.locked()
        doc = self.doc()
        self.assertEqual(doc["schema"], "skillaudit-lock/1")
        self.assertEqual(list(doc["units"]), ["alpha", "beta", "skills (files outside skills)"])
        alpha = doc["units"]["alpha"]
        self.assertEqual((alpha["verdict"], alpha["tool"]), ("CLEAN", "%s %s" % (cli.TOOL_NAME, cli.__version__)))
        self.assertEqual(list(alpha["files"]), ["SKILL.md", "notes.md", "scripts/run.py"])
        for value in alpha["files"].values():
            self.assertRegex(value, r"\A[0-9a-f]{64}\Z")

    def test_same_bytes_every_time_and_in_every_place(self):
        """No times, no absolute paths, no home folder: only a change of a skill may show up in a diff."""
        self.locked()
        with open(self.file, "rb") as fh:
            first = fh.read()
        self.assertTrue(first.isascii() and first.endswith(b"}\n"))
        self.assertNotIn(self.tmp.encode(), first)
        moved = self.path("elsewhere", "skills")
        shutil.copytree(self.skills, moved)
        os.utime(os.path.join(moved, "alpha", "notes.md"), (1, 1))
        self.write_lock(target=moved)
        with open(self.file, "rb") as fh:
            self.assertEqual(fh.read(), first)
        self.assertEqual(self.check(), (0, []))

    def test_units_at_or_above_fail_on_are_refused(self):
        write(self.skills, "beta/run.sh", PIPE_TO_SHELL)
        code, out, err = self.write_lock()
        self.assertEqual(code, 1)
        self.assertIn("not locked: beta: it has CRITICAL findings (--fail-on high)", err)
        self.assertIn("Locked 2 of 3 unit(s)", out)
        self.assertNotIn("beta", self.doc()["units"])
        self.assertEqual(self.check(), (1, ["beta: not in the lockfile (2 file(s))"]))

    def test_the_threshold_is_fail_on(self):
        write(self.skills, "beta/MEMORY.md", "Notes.\n")  # HIGH by its name
        self.assertEqual(self.write_lock()[0], 1)
        for level in ("critical", "none"):
            self.assertEqual(self.write_lock("--fail-on", level)[0], 0)
            self.assertEqual(self.doc()["units"]["beta"]["verdict"], "HIGH")
        self.assertEqual(self.write_lock("--min-severity", "critical")[0], 1, "hidden findings still count")

    def test_nothing_is_written_when_nothing_passes(self):
        self.locked()
        before = self.doc()
        write(self.skills, "alpha/run.sh", PIPE_TO_SHELL)
        code, out, _ = self.write_lock(target=self.path("skills", "alpha"))
        self.assertEqual(code, 1)
        self.assertIn("the lockfile was not written", out)
        self.assertEqual(self.doc(), before)

    def test_an_incomplete_scan_is_refused(self):
        with mock.patch.object(scanner_module.structure, "check_tree", side_effect=ValueError("boom")):
            code, _, err = self.write_lock("--fail-on", "none")
        self.assertEqual(code, 2)
        self.assertIn("not locked: alpha: it was not scanned completely", err)
        self.assertFalse(os.path.exists(self.file))

    def test_a_file_that_changes_during_the_scan_is_refused(self):
        """The lock must hold the hash of what was scanned, not of what is there a moment later."""
        scan_unit = scanner_module.Scanner.scan_unit

        def scan(scanner, name, root, exclude=()):
            res = scan_unit(scanner, name, root, exclude)
            if name == "alpha":
                write(root, "scripts/run.py", PIPE_TO_SHELL)
            return res
        with mock.patch.object(scanner_module.Scanner, "scan_unit", scan):
            code, _, err = self.write_lock()
        self.assertEqual(code, 2)
        self.assertIn("not locked: alpha: scripts/run.py changed while it was scanned", err)
        self.assertNotIn("alpha", self.doc()["units"])

    def test_a_file_too_large_to_hash_is_refused(self):
        with mock.patch.object(lock, "HASH_CAP", 10), mock.patch.object(sys.modules["skillaudit.walker"], "HASH_CAP", 10):
            code, _, err = self.write_lock()
        self.assertEqual(code, 2)
        self.assertIn("is larger than", err)

    def test_names_do_not_depend_on_the_checkout_folder(self):
        cwd = os.getcwd()
        self.addCleanup(os.chdir, cwd)
        os.chdir(self.skills)
        self.assertEqual(self.run_cli(".", "--write-lock", self.file)[0], 0)
        self.assertEqual(list(self.doc()["units"]), [". (files outside skills)", "alpha", "beta"])
        os.chdir(self.path("skills", "alpha"))
        for target in (".", "SKILL.md"):
            self.assertEqual(self.run_cli(target, "--write-lock", self.file)[0], 0)
            self.assertEqual(list(self.doc()["units"]), ["."])

    def test_discovered_skills_of_the_same_name(self):
        homes = [self.path("home", d, "skills") for d in (".claude", ".codex")]
        for h in homes:
            make_skill(os.path.join(h, "pdf"), "pdf")
        with mock.patch.object(cli, "DISCOVER_ROOTS", homes), \
                mock.patch.object(cli, "redact_home", lambda p: p.replace(self.path("home"), "~")):
            self.assertEqual(self.run_cli("--discover", "--write-lock", self.file)[0], 0)
            self.assertEqual(list(self.doc()["units"]), ["~/.claude/skills/pdf", "~/.codex/skills/pdf"])
            self.assertEqual(self.run_cli("--discover", "--check-lock", self.file, out=False)[0], 0)
        code, _, err = self.run_cli(*(os.path.join(h, "pdf") for h in homes), "--write-lock", self.file)
        self.assertEqual(code, 2)
        self.assertIn("two units are called pdf", err)

    def test_a_skill_keeps_its_name_when_it_gets_company(self):
        shutil.rmtree(self.path("skills", "beta"))
        self.locked()
        make_skill(self.path("skills", "gamma"), "gamma")
        self.assertEqual(self.check(), (1, ["gamma: not in the lockfile (1 file(s))"]))

    def test_odd_file_names(self):
        name = "a" + chr(0x202E) + chr(0xE9) + ".md"
        try:
            write(self.skills, "alpha/" + name, "x")
            raw = os.fsencode(self.path("skills", "alpha")) + b"/\xff.md"
            with contextlib.suppress(OSError):
                with open(raw, "wb") as fh:
                    fh.write(b"x")
        except (OSError, ValueError):
            self.skipTest("this filesystem cannot store such names")
        self.assertEqual(self.write_lock("--fail-on", "none")[0], 0)
        with open(self.file, "rb") as fh:
            text = fh.read()
        self.assertIn(b"a\\u202e\\u00e9.md", text, "a diff must show characters that cannot be seen")
        self.assertEqual(self.check(), (0, []))
        os.remove(self.path("skills", "alpha", name))
        self.assertEqual(self.check()[1], ["alpha: removed: a[U+202E RLO]" + chr(0xE9) + ".md"])

    def test_an_archive(self):
        target = write(self.tmp, "tool.skill", b"PK\x05\x06" + b"\0" * 18)
        self.assertEqual(self.write_lock("--fail-on", "none", target=target)[0], 0)
        self.assertEqual(self.check(target=target), (0, []))
        write(self.tmp, "tool.skill", b"PK\x05\x06" + b"\0" * 19)
        self.assertEqual(self.check(target=target), (1, ["tool.skill: changed: tool.skill"]))


class Drift(LockCase):
    def setUp(self):
        super().setUp()
        self.locked()

    def test_added_removed_changed(self):
        write(self.skills, "alpha/new.txt", "new")
        write(self.skills, "beta/SKILL.md", "changed")
        os.remove(self.path("skills", "alpha", "notes.md"))
        write(self.skills, "stray.txt", "outside every skill")
        self.assertEqual(self.check(), (1, ["alpha: added: new.txt", "alpha: removed: notes.md", "beta: changed: SKILL.md",
                                            "skills (files outside skills): added: stray.txt"]))
        self.assertEqual(self.check("--fail-on", "none")[0], 1, "--fail-on is about findings, not about drift")

    def test_units_missing_and_unknown(self):
        os.rename(self.path("skills", "beta"), self.path("skills", "gamma"))
        self.assertEqual(self.check(), (1, ["beta: missing: it is in the lockfile but not in the scanned folders",
                                            "gamma: not in the lockfile (1 file(s))"]))
        self.assertEqual(self.check(target=self.path("skills", "alpha"))[0], 1, "a check covers all that was locked")

    def test_same_size_and_time(self):
        """An attacker can restore both, so neither of them may be trusted."""
        path = self.path("skills", "alpha", "scripts", "run.py")
        before = os.stat(path)
        write(self.skills, "alpha/scripts/run.py", HARMLESS.replace("hello", "HELLO"))
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        after = os.stat(path)
        self.assertEqual((after.st_size, after.st_mtime_ns), (before.st_size, before.st_mtime_ns))
        self.assertEqual(self.check(), (1, ["alpha: changed: scripts/run.py"]))

    def test_renamed_and_moved_files(self):
        """The same content in another place can be run or read by something else, so it is drift."""
        os.rename(self.path("skills", "alpha", "notes.md"), self.path("skills", "alpha", "AGENTS.md"))
        self.assertEqual(self.check(), (1, ["alpha: added: AGENTS.md (the content of notes.md)", "alpha: removed: notes.md"]))
        os.rename(self.path("skills", "alpha", "AGENTS.md"), self.path("skills", "beta", "notes.md"))
        self.assertEqual(self.check(), (1, ["alpha: removed: notes.md", "beta: added: notes.md (the content of notes.md in alpha)"]))

    def test_the_exec_bit_and_empty_folders_do_not_count(self):
        """Windows, zip downloads and git settings lose the bit, while the reviewed content is the same."""
        os.chmod(self.path("skills", "alpha", "scripts", "run.py"), 0o755)
        os.makedirs(self.path("skills", "alpha", "empty"))
        self.assertEqual(self.check(), (0, []))

    @needs_links
    def test_links(self):
        os.symlink("notes.md", self.path("skills", "alpha", "link"))
        self.assertEqual(self.check(), (1, ["alpha: added: link"]))
        self.locked()
        self.assertEqual(self.doc()["units"]["alpha"]["files"]["link"], "link:notes.md")
        os.remove(self.path("skills", "alpha", "link"))
        os.symlink("SKILL.md", self.path("skills", "alpha", "link"))
        self.assertEqual(self.check(), (1, ["alpha: changed: link"]))
        os.remove(self.path("skills", "alpha", "link"))
        shutil.copy(self.path("skills", "alpha", "notes.md"), self.path("skills", "alpha", "link"))
        self.assertEqual(self.check(), (1, ["alpha: changed: link"]), "a file in place of the link")

    @needs_links
    def test_absolute_links_do_not_reveal_the_home_folder(self):
        os.symlink(self.path("skills", "alpha", "notes.md"), self.path("skills", "alpha", "link"))
        self.locked()
        self.assertRegex(self.doc()["units"]["alpha"]["files"]["link"], r"\Alink:sha256:[0-9a-f]{64}\Z")
        with open(self.file, encoding="utf-8") as fh:
            self.assertNotIn(self.tmp, fh.read())

    def test_unreadable_files(self):
        path = self.path("skills", "alpha", "notes.md")
        opened = os.open

        def deny(name, *args, **kw):
            if name == path:
                raise PermissionError(13, "Permission denied", name)
            return opened(name, *args, **kw)
        with mock.patch.object(os, "open", deny):
            self.assertEqual(self.check(), (2, []))
            self.assertIn("cannot read notes.md: Permission denied", self.errors)
            self.write_lock()
            self.assertNotIn("alpha", self.doc()["units"])

    def test_a_folder_that_cannot_be_listed(self):
        write(self.skills, "alpha/locked/new.sh", PIPE_TO_SHELL)
        scandir = os.scandir

        def deny(path="."):
            if os.path.basename(path) == "locked":
                raise PermissionError(13, "Permission denied", path)
            return scandir(path)
        with mock.patch.object(os, "scandir", deny):
            self.assertEqual(self.check(), (2, []), "nothing known has changed, but not all was seen")
            write(self.skills, "beta/new.txt", "x")
            self.assertEqual(self.check()[0], 1, "certain drift wins")

    def test_the_check_writes_nothing(self):
        cwd = os.getcwd()
        self.addCleanup(os.chdir, cwd)
        os.makedirs(self.path("work"))
        os.chdir(self.path("work"))
        self.check()
        self.assertEqual(os.listdir("."), [])

    def test_check_and_scan_together(self):
        """With -o the units are scanned as well, as the GitHub Action does. The worse result counts."""
        def both(*args):
            code, out, err = self.run_cli(self.skills, "--check-lock", self.file, *args)
            self.assertEqual(self.report("report.json", "alpha")["unit_name"], "alpha")
            shutil.rmtree(self.out)
            return code, out
        self.assertEqual(both()[0], 0)
        write(self.skills, "alpha/new.txt", "harmless")
        code, out = both("--fail-on", "none")
        self.assertEqual(code, 1, "drift counts, whatever --fail-on says")
        self.assertIn("alpha: added: new.txt", out)
        os.remove(self.path("skills", "alpha", "new.txt"))
        write(self.skills, "alpha/run.sh", PIPE_TO_SHELL)
        self.write_lock("--fail-on", "none")
        self.assertEqual(both()[0], 1, "findings count, also when nothing has drifted")
        self.assertEqual(both("--fail-on", "none")[0], 0)
        code, out, _ = self.run_cli(self.path("skills", "beta"), "--check-lock", self.file, "--stdout", "json")
        self.assertEqual((code, json.loads(out)["verdict"]), (1, "CLEAN"), "stdout holds the report alone")

    def test_locked_with_another_version(self):
        doc = self.doc()
        doc["units"]["beta"]["tool"] = "skillaudit 0.9" + chr(27)
        write(self.tmp, "skills.lock", json.dumps(doc))
        code, _, err = self.run_cli(self.skills, "--check-lock", self.file, out=False, quiet=False)
        self.assertEqual(code, 0)
        self.assertIn("locked with skillaudit 0.9[U+001B ESC]; scan again", err)


class LockfileItself(LockCase):
    def test_malformed_lockfiles(self):
        self.locked()
        good = self.doc()

        def unit(**kw):
            return dict(good, units={"alpha": dict(good["units"]["alpha"], **kw)})
        text = json.dumps(good)
        cases = ["", "[]", "{", "null", b"\xff\xfe\0", "[" * 100000, "{}", dict(good, schema="skillaudit-lock/2"), dict(good, units=[]),
                 dict(good, units={"alpha": []}), dict(good, units={"alpha": {}}), unit(files=[]), unit(files={"a": 1}),
                 unit(files={"a": "0" * 63}), unit(files={"a": "0" * 63 + "G"}), unit(files={"a": "0" * 64 + "\n"}), unit(verdict=None),
                 text.replace('"SKILL.md"', '"SKILL.md": "%s", "SKILL.md"' % ("0" * 64), 1)]
        for case in cases:
            with self.subTest(str(case)[:60]):
                write(self.tmp, "skills.lock", case if isinstance(case, (str, bytes)) else json.dumps(case))
                code, lines = self.check()
                self.assertEqual((code, lines), (2, []))
                self.assertRegex(self.errors, r"\Aerror: cannot use the lockfile [^\n]+\n\Z")
        os.remove(self.file)
        self.assertEqual(self.check()[0], 2)

    def test_a_byte_order_mark_is_accepted(self):
        self.locked()
        write(self.tmp, "skills.lock", b"\xef\xbb\xbf" + json.dumps(self.doc()).encode())
        self.assertEqual(self.check(), (0, []))

    def test_inside_the_locked_folder(self):
        """The lockfile is not part of what it locks; everything else in the folder is."""
        self.file = self.path("skills", "skills.lock")
        self.locked()
        self.assertNotIn("skills.lock", str(self.doc()["units"]))
        write(self.skills, "alpha/skills.lock", "another one")
        self.assertEqual(self.check(), (1, ["alpha: added: skills.lock"]))

    def test_reports_inside_the_locked_folder_are_refused(self):
        code, _, err = self.run_cli(self.skills, "--write-lock", self.file, "-o", self.path("skills", "reports"), out=False)
        self.assertEqual(code, 2)
        self.assertIn("inside the locked folder", err)
        self.assertFalse(os.path.exists(self.file))

    def test_places_and_combinations_that_make_no_sense(self):
        self.locked()
        for args in (["--write-lock", self.skills], ["--write-lock", self.path("missing", "x.lock")], ["--check-lock", self.skills],
                     ["--check-lock", self.file, "--write-lock", self.file]):
            code, _, err = self.run_cli(self.skills, *args, out=False)
            self.assertEqual(code, 2, args)
            self.assertRegex(err, r"\Aerror: ")
        self.assertEqual(self.check(target=self.path("nowhere"))[0], 2)


if __name__ == "__main__":
    unittest.main()
