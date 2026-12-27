"""The documentation: every link between the pages leads somewhere, and the drawings are those of their source."""

import importlib.util
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PAGES = [ROOT / n for n in ("README.md", "SECURITY.md", "CONTRIBUTING.md", "CHANGELOG.md", "benchmark/README.md")] + \
    sorted((ROOT / "docs").glob("*.md")) + \
    [ROOT / "web" / n for n in ("README.md", "tools/demo/README.md", "vendor/skillaudit/README.md")] + \
    sorted((ROOT / "web" / "docs").rglob("*.md"))
FENCE = re.compile(r"^( *)```.*?^\1```", re.M | re.S)


def anchors(page):
    """The addresses that GitHub gives the headings of a page."""
    out = set()
    for title in re.findall(r"^#{1,6} (.+)$", FENCE.sub("", page.read_text(encoding="utf-8")), re.M):
        title = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", title).lower().strip()
        name = re.sub(r"[^\w\s-]", "", title).replace(" ", "-")
        out.add(name if name not in out else name + "-1")
    return out


class Docs(unittest.TestCase):
    def test_every_link_leads_somewhere(self):
        checked = 0
        for page in PAGES:
            text = re.sub(r"`[^`\n]*`(?!\])", "", FENCE.sub("", page.read_text(encoding="utf-8")))
            for link in re.findall(r"\]\(([^)\s]+)\)|(?:src|srcset|href)=\"([^\"]+)\"", text):
                link = link[0] or link[1]
                if re.match(r"[a-z]+:", link):
                    continue
                checked += 1
                name, _, place = link.partition("#")
                target = (page.parent / name).resolve() if name else page
                with self.subTest(page=page.name, link=link):
                    self.assertTrue(target.exists(), "no such file")
                    if place and target.suffix == ".md":
                        self.assertIn(place, anchors(target), "no such heading")
        self.assertGreater(checked, 100)

    def test_every_page_is_in_the_index(self):
        index = (ROOT / "docs" / "README.md").read_text(encoding="utf-8")
        for page in (ROOT / "docs").glob("*.md"):
            if page.name != "README.md":
                self.assertIn("(%s)" % page.name, index)

    def test_the_drawings_are_up_to_date(self):
        spec = importlib.util.spec_from_file_location("make_diagrams", ROOT / "tools" / "make_diagrams.py")
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        for name, draw in tool.DIAGRAMS.items():
            for theme in tool.THEMES:
                with self.subTest(name, theme=theme):
                    saved = (ROOT / "docs" / "images" / ("%s-%s.svg" % (name, theme))).read_text(encoding="utf-8")
                    self.assertEqual(draw().svg(theme), saved, "run: python tools/make_diagrams.py")


if __name__ == "__main__":
    unittest.main()
