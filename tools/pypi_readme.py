"""Makes the README fit for PyPI, where a link to "docs/USAGE.md" leads nowhere: every link gets its full address.

    python tools/pypi_readme.py v1.2.0     changes README.md in place, just before the package is built
"""

import pathlib
import re
import sys

README = pathlib.Path(__file__).resolve().parents[1] / "README.md"
PAGE = "https://github.com/MehulKumars/skillaudit/blob/%s/"
FILE = "https://raw.githubusercontent.com/MehulKumars/skillaudit/%s/"


def absolute(text, tag):
    def full(match):
        before, link, after = match.groups()
        if re.match(r"[a-z]+:|#", link):
            return match.group(0)
        picture = re.search(r"\.(?:png|gif|svg|jpg)$", link)
        return before + (FILE if picture else PAGE) % tag + link + after

    return re.sub(r'(\]\(|(?:src|srcset|href)=")([^)\s"]+)([)"])', full, text)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    README.write_text(absolute(README.read_text(encoding="utf-8"), sys.argv[1]), encoding="utf-8", newline="\n")
