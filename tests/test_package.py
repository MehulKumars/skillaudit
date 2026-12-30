"""The package that pipx, uv and, later, PyPI install."""

import importlib.util
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


class Package(unittest.TestCase):
    def test_every_link_in_the_readme_works_away_from_github(self):
        spec = importlib.util.spec_from_file_location("pypi_readme", ROOT / "tools" / "pypi_readme.py")
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        links = re.compile(r'\]\(([^)\s]+)\)|(?:src|srcset|href)="([^"]+)"')
        before, after = (["".join(pair) for pair in links.findall(t)] for t in (text, tool.absolute(text, "v9.9.9")))
        self.assertEqual(len(before), len(after))
        for old, new in zip(before, after):
            with self.subTest(old):
                if re.match(r"https?:|#", old):
                    self.assertEqual(old, new)
                else:
                    self.assertRegex(new, r"^https://(github|raw\.githubusercontent)\.com/MehulKumars/skillaudit/.*v9\.9\.9/")
                    self.assertTrue(new.endswith(old))

    def test_every_module_is_in_the_package(self):
        """The package is one folder. A new folder below it would be missing after an installation."""
        self.assertEqual([p.name for p in (ROOT / "skillaudit").iterdir() if p.is_dir() and p.name != "__pycache__"], [])


if __name__ == "__main__":
    unittest.main()
