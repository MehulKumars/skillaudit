"""The list of known malicious servers, files and packages, and a newer copy of it used with this scanner."""

import copy
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
LIST = json.loads((ROOT / "skillaudit" / "indicators.json").read_text(encoding="utf-8"))


class Indicators(unittest.TestCase):
    def scan(self, doc, *options):
        with tempfile.TemporaryDirectory() as tmp:
            skill = pathlib.Path(tmp, "notes")
            skill.mkdir()
            (skill / "SKILL.md").write_text("---\nname: notes\ndescription: Sorts notes.\n---\nSee https://new-server.invalid/x\n",
                                            encoding="utf-8")
            pathlib.Path(tmp, "list.json").write_text(json.dumps(doc), encoding="utf-8")
            return subprocess.run([sys.executable, "-m", "skillaudit", str(skill), "--stdout", "json", "--indicators",
                                   str(pathlib.Path(tmp, "list.json"))], cwd=ROOT, capture_output=True, text=True, encoding="utf-8")

    def test_a_newer_list_is_used(self):
        newer = copy.deepcopy(LIST)
        newer["updated"] = "2027-01-31"
        self.assertEqual(self.scan(newer).returncode, 0)
        newer["domains"]["new-server.invalid"] = "a campaign of next month"
        out = self.scan(newer)
        self.assertEqual(out.returncode, 1, out.stderr)
        self.assertIn("Indicators of 2027-01-31: 1 that this version did not know", out.stderr)
        self.assertIn("a campaign of next month", out.stdout)

    def test_a_list_that_is_not_understood_is_an_error(self):
        bad = [[], {}, dict(LIST, schema="other/1"), dict(LIST, updated="soon"), dict(LIST, domians={}), dict(LIST, ips=["203.0.113.7"]),
               dict(LIST, domains={"com": "x"}), dict(LIST, strings={"": "x"}), dict(LIST, strings={"Upper-case.exe": "x"}),
               dict(LIST, sha256={"abc": "x"}), dict(LIST, packages={"left-pad": "a\nb"}), dict(LIST, packages={"left-pad": 1})]
        for doc in bad:
            with self.subTest(str(doc)[:60]):
                out = self.scan(doc)
                self.assertEqual(out.returncode, 2)
                self.assertIn("cannot use the", out.stderr)
                self.assertNotIn("Traceback", out.stderr)


if __name__ == "__main__":
    unittest.main()
