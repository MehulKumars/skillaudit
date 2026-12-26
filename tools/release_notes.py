"""Write the text of a GitHub release from CHANGELOG.md: python tools/release_notes.py 1.1.0 > notes.md

GitHub shows every line break of a release text, and a relative link there leads nowhere. So the wrapped lines of the
changelog are joined, and links into the repository become full ones to the tagged version.
"""

import pathlib
import re
import sys

REPO = "https://github.com/MehulKumars/skillaudit"
INTRO = """Download **`skillaudit.pyz`** below (one file, no dependencies) and run it with Python 3.9 or newer:

```bash
python skillaudit.pyz path/to/skill    # one skill: a folder, a SKILL.md, a .zip or a .skill
python skillaudit.pyz --discover       # every skill installed on this machine
```

[How to use it]({repo}/blob/v{version}/docs/USAGE.md) · \
[GitHub Action]({repo}/blob/v{version}/docs/GITHUB-ACTION.md)

To check the download, compare it with `SHA256SUMS`, or run `gh attestation verify skillaudit.pyz -R MehulKumars/skillaudit`.

"""


def section(changelog: str, version: str) -> str:
    """The text under '## [version] - DATE', without the heading. A version without a date is not released: ''."""
    found = re.search(rf"^## \[{re.escape(version)}\] - \d{{4}}-\d\d-\d\d$\n(.*?)(?=^## |^\[[^\]]+\]: |\Z)", changelog, re.M | re.S)
    return found.group(1).strip() if found else ""


def unwrap(text: str) -> str:
    """Join the lines of a paragraph or a list item. Headings, list items and blank lines start a new one."""
    lines = []
    for line in text.splitlines():
        new = not line.strip() or re.match(r"\s*(?:[-*>|]|#+|\d+\.)\s", line)
        if new or not lines or not lines[-1].strip() or lines[-1].startswith("#"):
            lines.append(line.rstrip())
        else:
            lines[-1] += " " + line.strip()
    return "\n".join(lines)


def full_links(text: str, version: str) -> str:
    return re.sub(r"\]\((?![a-z]+:|#)([^)\s]+)\)", rf"]({REPO}/blob/v{version}/\1)", text)


def notes(changelog: str, version: str) -> str:
    body = section(changelog, version)
    if not body:
        raise SystemExit(f"CHANGELOG.md has no text under a dated heading for {version}, like '## [{version}] - 2026-12-31'.")
    return INTRO.format(repo=REPO, version=version) + full_links(unwrap(body), version) + "\n"


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    print(notes((pathlib.Path(__file__).parents[1] / "CHANGELOG.md").read_text(encoding="utf-8"), sys.argv[1]), end="")
