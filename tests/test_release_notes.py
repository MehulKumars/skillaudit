"""The text of a release: every wrapped line joined, every link complete, and nothing for a version without a date."""

import importlib.util
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("release_notes", ROOT / "tools" / "release_notes.py")
release_notes = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release_notes)

CHANGELOG = """# Changelog

## [2.0.0] - unreleased

Not yet.

## [1.2.0] - 2026-12-31

**Update.** One paragraph
over two lines.

### Added

- **A thing** that needs
  two lines, see [docs](docs/X.md) and [the web](https://example.com/a).
- Another.

## [1.1.0] - 2026-12-25

Older.

[1.2.0]: https://example.com
"""


class ReleaseNotes(unittest.TestCase):
    def test_lines_are_joined_and_links_completed(self):
        text = release_notes.notes(CHANGELOG, "1.2.0")
        self.assertIn("**Update.** One paragraph over two lines.\n\n### Added\n\n- **A thing** that needs two lines, see", text)
        self.assertIn("[docs](https://github.com/MehulKumars/skillaudit/blob/v1.2.0/docs/X.md)", text)
        self.assertIn("[the web](https://example.com/a).\n- Another.\n", text)
        self.assertNotIn("Older", text)

    def test_the_last_section_ends_before_the_link_list(self):
        self.assertTrue(release_notes.notes(CHANGELOG, "1.1.0").endswith("\n\nOlder.\n"))

    def test_a_version_without_a_date_or_an_entry_is_refused(self):
        for version in ("2.0.0", "3.0.0", "1.2"):
            with self.subTest(version), self.assertRaises(SystemExit):
                release_notes.notes(CHANGELOG, version)

    def test_the_real_changelog(self):
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        for version in re.findall(r"^## \[([\d.]+)\] - \d", changelog, re.M):
            with self.subTest(version):
                text = release_notes.notes(changelog, version)
                self.assertNotRegex(text, r"\]\((?!https?://|#)")
                self.assertNotRegex(text, r"(?m)^  \S")


if __name__ == "__main__":
    unittest.main()
