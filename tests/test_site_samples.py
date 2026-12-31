"""The website's own samples: the attacks it explains are caught by the rule it names, and its good page is CLEAN."""

import json
import os
import pathlib
import re
import tempfile
import unittest

from skillaudit.scanner import Scanner, ScanOptions

WEB = pathlib.Path(__file__).resolve().parents[1] / "web" / "src"
HEAD = "---\nname: demo\ndescription: Sorts notes by topic. Use when the user has notes.\n---\n\n"


def scan(files):
    with tempfile.TemporaryDirectory() as tmp:
        for path, text in files.items():
            target = pathlib.Path(tmp, "demo", path)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")
        return Scanner(ScanOptions(embed="none")).scan_unit("demo", os.path.join(tmp, "demo"))


class SiteSamples(unittest.TestCase):
    def test_the_attacks_on_the_front_page_are_caught_as_it_says(self):
        for attack in json.loads((WEB / "ui" / "attacks.json").read_text(encoding="utf-8")):
            with self.subTest(attack["title"]):
                text = attack["before"] + attack["line"] + "\n"
                files = {"SKILL.md": HEAD + text} if attack["file"] == "SKILL.md" else {
                    "SKILL.md": HEAD + "Run `%s` first.\n" % attack["file"], attack["file"]: text}
                result = scan(files)
                self.assertIn(attack["caught"], {f.rule_id for f in result.findings})
                self.assertIn(result.verdict, ("HIGH", "CRITICAL"))

    def test_the_editor_starts_with_a_good_page_and_offers_a_bad_one(self):
        source = (WEB / "write" / "starts.ts").read_text(encoding="utf-8")
        good, repair = [t.replace("\\`", "`") for t in re.findall(r"text: `(.*?)(?<!\\)`,", source, re.S)][:2]
        # Only the page itself is in the editor, so the files it names are missing. The editor leaves that out as well.
        found = {f.rule_id for f in scan({"SKILL.md": good}).findings if f.severity != "info"}
        self.assertEqual({r for r in found if not r.startswith("META-MISSING-") and r != "META-NAME-DIR-MISMATCH"}, set())
        self.assertEqual(scan({"SKILL.md": repair}).verdict, "CRITICAL")


if __name__ == "__main__":
    unittest.main()
