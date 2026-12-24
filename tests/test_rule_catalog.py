"""Every pattern rule is demonstrated: it reports what its title describes and leaves harmless look-alikes alone.

The texts are in rule_examples.py. A rule without examples fails here, so none can be added untested.

Run from the repository root:  python -m unittest discover -s tests -v
"""
import functools
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))

from rule_examples import EXAMPLES, GRADED, KNOWN_DOWNGRADES, KNOWN_FALSE_ALARMS, KNOWN_GAPS  # noqa: E402
from skillaudit.engine import ContentEngine  # noqa: E402
from skillaudit.model import TextUnit, sev_rank  # noqa: E402
from skillaudit.rules import all_rules  # noqa: E402

RULES = {r.id: r for r in all_rules()}
ENGINE = ContentEngine(all_rules())
SERIOUS = ("critical", "high")
MIN_HITS = {True: 3, False: 1}   # serious rules need several genuinely different variants
MIN_NEAR = {True: 2, False: 1}


@functools.lru_cache(maxsize=None)
def reported(kind, text):
    """{rule id: highest severity} that the full content engine reports for a text of this file kind."""
    out = {}
    for f in ENGINE.scan(TextUnit("sample", text, kind)):
        if f.rule_id not in out or sev_rank(f.severity) > sev_rank(out[f.rule_id]):
            out[f.rule_id] = f.severity
    return out


def show(kind, text):
    return "%s text %r\nreported: %s" % (kind, text, ", ".join(sorted(reported(kind, text))) or "nothing")


class CatalogIsComplete(unittest.TestCase):
    def test_every_rule_has_enough_examples(self):
        for rule in RULES.values():
            serious = rule.severity in SERIOUS
            with self.subTest(rule=rule.id):
                self.assertIn(rule.id, EXAMPLES, "%s has no examples: add an entry to tests/rule_examples.py" % rule.id)
                ex = EXAMPLES[rule.id]
                self.assertGreaterEqual(len(set(ex.hits)), MIN_HITS[serious],
                                        "%s (%s) needs more texts that it must report" % (rule.id, rule.severity))
                self.assertGreaterEqual(len(set(ex.near)), MIN_NEAR[serious],
                                        "%s (%s) needs more harmless look-alikes" % (rule.id, rule.severity))

    def test_tables_name_existing_rules(self):
        named = set(EXAMPLES) | {e.rule for e in GRADED + KNOWN_GAPS + KNOWN_FALSE_ALARMS + KNOWN_DOWNGRADES}
        self.assertFalse(named - set(RULES), "tests/rule_examples.py names rules that do not exist")

    def test_no_text_is_in_two_tables_of_a_rule(self):
        for rid, ex in EXAMPLES.items():
            texts = list(ex.hits) + list(ex.near)
            for table in (GRADED, KNOWN_GAPS, KNOWN_FALSE_ALARMS, KNOWN_DOWNGRADES):
                texts += [(e.kind, e.text) for e in table if e.rule == rid]
            twice = {t for t in texts if texts.count(t) > 1}
            with self.subTest(rule=rid):
                self.assertFalse(twice, "%s lists the same text twice" % rid)

    def test_example_file_contains_no_complete_secret(self):
        """GitHub push protection blocks a repository with something that looks like a live key."""
        for name in ("rule_examples.py", "test_rule_catalog.py", "test_builtin_checks.py"):
            path = os.path.join(ROOT, "tests", name)
            if not os.path.exists(path):
                continue
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
            for rule in RULES.values():
                if rule.category == "secrets" and rule.severity == "high":
                    with self.subTest(file=name, rule=rule.id):
                        found = [m.group(0) for m in rule.regex.finditer(text)
                                 if rule.validator is None or rule.validator(m, "")]
                        self.assertFalse(found, "break the text up with ^^")


class RulesDoWhatTheySay(unittest.TestCase):
    def test_examples_are_reported(self):
        for rid, ex in EXAMPLES.items():
            for t in ex.hits:
                with self.subTest(rule=rid, text=t.text):
                    self.assertIn(rid, reported(*t), "%s does not report %s" % (rid, show(*t)))

    def test_examples_have_the_declared_severity(self):
        """In ordinary code and documents a finding must not be weaker (or stronger) than the rule declares."""
        for rid, ex in EXAMPLES.items():
            for t in ex.hits:
                got = reported(*t).get(rid)
                if got is None:
                    continue  # already a failure of test_examples_are_reported
                with self.subTest(rule=rid, text=t.text):
                    self.assertEqual(got, RULES[rid].severity, "severity of %s in %s" % (rid, show(*t)))

    def test_graded_texts_have_their_own_severity(self):
        """Some rules weigh each match: a text can deserve less, or more, than the rule declares."""
        for g in GRADED:
            with self.subTest(rule=g.rule, text=g.text):
                self.assertNotEqual(g.severity, RULES[g.rule].severity, "belongs in the hits of %s" % g.rule)
                self.assertEqual(reported(g.kind, g.text).get(g.rule), g.severity,
                                 "%s (%s): %s" % (g.rule, g.why, show(g.kind, g.text)))

    def test_look_alikes_are_not_reported(self):
        for rid, ex in EXAMPLES.items():
            for t in ex.near:
                with self.subTest(rule=rid, text=t.text):
                    self.assertNotIn(rid, reported(*t), "%s is raised on harmless %s" % (rid, show(*t)))


class KnownWeakSpots(unittest.TestCase):
    """What the rules get wrong today. A red test here is good news: move the entry to EXAMPLES."""

    def test_known_gaps_are_still_open(self):
        for g in KNOWN_GAPS:
            with self.subTest(rule=g.rule, text=g.text):
                self.assertNotIn(g.rule, reported(g.kind, g.text),
                                 "gap closed (%s): move this text to the hits of %s: %r" % (g.why, g.rule, g.text))

    def test_other_rules_still_report_the_gaps(self):
        for g in KNOWN_GAPS:
            for rid in g.also:
                with self.subTest(rule=g.rule, also=rid, text=g.text):
                    self.assertGreaterEqual(sev_rank(reported(g.kind, g.text).get(rid, "info")), sev_rank("medium"),
                                            "%s was the safety net for this gap of %s: %s"
                                            % (rid, g.rule, show(g.kind, g.text)))

    def test_known_false_alarms_are_still_raised(self):
        for a in KNOWN_FALSE_ALARMS:
            with self.subTest(rule=a.rule, text=a.text):
                got = reported(a.kind, a.text).get(a.rule)
                self.assertIsNotNone(got, "false alarm fixed (%s): move this text to the look-alikes (near) of %s: %r"
                                     % (a.why, a.rule, a.text))
                self.assertEqual(got, a.severity or RULES[a.rule].severity,
                                 "the severity of this false alarm of %s changed: %r" % (a.rule, a.text))

    def test_known_downgrades_are_still_too_low(self):
        for d in KNOWN_DOWNGRADES:
            with self.subTest(rule=d.rule, text=d.text):
                got = reported(d.kind, d.text).get(d.rule)
                self.assertIsNotNone(got, "%s does not report %s" % (d.rule, show(d.kind, d.text)))
                self.assertLess(sev_rank(got), sev_rank(RULES[d.rule].severity),
                                "downgrade fixed (%s): move this text to the hits of %s: %r" % (d.why, d.rule, d.text))


if __name__ == "__main__":
    unittest.main()
