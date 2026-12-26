"""The HTML report: its drawing of the attack, its wording for each verdict, and that nothing in it can act."""

import os
import re
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import fixtures  # noqa: E402
from skillaudit import report_html  # noqa: E402
from skillaudit.attack_path import STAGE_OF, attack_map, find_evidence, parts_of  # noqa: E402
from skillaudit.model import Finding  # noqa: E402
from skillaudit.rules import CATEGORY_INFO  # noqa: E402
from skillaudit.scanner import Scanner, discover_units  # noqa: E402


class HtmlReport(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="skillaudit-html-")
        cls.addClassCleanup(shutil.rmtree, cls.tmp, ignore_errors=True)
        fixtures.build_all(cls.tmp)
        cls.results = {name: Scanner().scan_unit(name, root, excl) for name, root, excl in discover_units(cls.tmp)}

    def test_every_category_but_the_chain_itself_has_a_stage(self):
        self.assertEqual(set(CATEGORY_INFO) - set(STAGE_OF), {"correlation"})

    def test_the_line_goes_from_the_skill_through_the_script(self):
        m = attack_map(self.results["code-reviewer"].findings)
        self.assertEqual([path for path, _ in m.rows], ["SKILL.md", "scripts/validate.py"])
        self.assertTrue(m.starts_in_skill)
        self.assertEqual(m.route, [(0, 0), (1, 3), (1, 4)])     # lure, then reach and send in the script

    def test_each_chain_names_findings_that_exist(self):
        for res in self.results.values():
            for chain in res.findings:
                if chain.rule_id.startswith("CHAIN-") and chain.evidence:
                    self.assertTrue(parts_of(chain, res.findings), "%s in %s" % (chain.rule_id, res.unit_name))

    def test_evidence_is_matched_by_rule_line_and_file(self):
        f = Finding(rule_id="NET-X", title="t", severity="low", confidence="high", category="network", path="a b:1.py", line=7)
        for line in ("NET-X [low] a b:1.py:7 - t", "NET-X line 7 - t", "NET-X [low] a b:1.py:7"):
            self.assertIs(find_evidence(line, [f]), f, line)
        for line in ("NET-X [low] other.py:7 - t", "NET-X line 8 - t", "NET-Y line 7 - t", "words"):
            self.assertIsNone(find_evidence(line, [f]), line)

    def test_headline_says_what_to_do(self):
        self.assertIn("<h1>Do not install.</h1>", report_html.render(self.results["code-reviewer"]))
        page = report_html.render(self.results["csv-formatter"])
        self.assertIn("<h1>No known malicious pattern was found.</h1>", page)
        self.assertIn("What this scan cannot tell you", page)

    def test_a_partial_scan_never_reads_as_a_clean_one(self):
        res = Scanner().scan_unit("csv-formatter", os.path.join(self.tmp, "csv-formatter"))
        res.coverage["incomplete"] = ["1 file could not be read"]
        page = report_html.render(res)
        self.assertNotIn("No known malicious pattern was found", page)
        self.assertIn("Scan incomplete", page)

    def test_every_page_is_closed_and_loads_nothing(self):
        void = {"meta", "input", "br", "path", "circle"}
        for page in [report_html.render(r) for r in self.results.values()] + [
                report_html.render_index(list(self.results.values()), "skillaudit", "0")]:
            self.assertIn("default-src 'none'", page)
            self.assertNotRegex(page, r"<(link|img|iframe|object)\b|\ssrc=|url\(|@import")
            body = re.sub(r"<(style|script)>.*?</\1>", "", page, flags=re.S)
            stack = []
            for close, tag, empty in re.findall(r"<(/?)([a-z][a-z0-9]*)\b(?:'[^']*'|\"[^\"]*\"|[^'\">])*?(/?)>", body):
                if close:
                    self.assertEqual(stack.pop(), tag)
                elif not empty and tag not in void:
                    stack.append(tag)
            self.assertEqual(stack, [])
            ids = re.findall(r"\sid='([^']+)'", body)
            self.assertEqual(len(ids), len(set(ids)), "an id is used twice: %s" % sorted(i for i in ids if ids.count(i) > 1))


if __name__ == "__main__":
    unittest.main()
