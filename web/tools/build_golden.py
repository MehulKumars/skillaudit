"""Build the golden files: demo skills, and what the skillaudit command line reports for them.

    npm run golden                 rebuild them
    npm run golden -- --check      only say whether the committed ones are up to date

Only this script needs the scanner's tests/fixtures.py: the one in this repository, or that of the clone
in SKILLAUDIT_REPO. Tests and builds use the files it wrote, which are
committed. Run it after changing the release in vendor/skillaudit/, and look at the diff: every
changed line is a change in what visitors will be told.

It writes
  tests/golden/demo-skills.json          ten demo skills (defanged attacks and one clean skill)
                                         and one packaged .skill file, as one folder
  tests/golden/demo-skills.reports.json  the command line's report.json for each unit in it
  tests/golden/archives.json             a zip and a tar.gz, for the archive route
  tests/golden/archives.reports.json     the command line's report.json for each
  tests/golden/made-with.json            what all this was made with, so a test can tell it is stale
  src/input/examples/*.json              the skills the page offers as examples

Files are stored as JSON, with text as escaped ASCII and anything else as base64. That keeps
invisible characters visible in a diff, and keeps antivirus software from deleting them.

One demo file is always left out: its name hides .exe behind a right-to-left override, and Windows
Security deletes it the moment it is written.
"""
from __future__ import annotations

import base64
import gzip
import hashlib
import importlib.util
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path
from types import SimpleNamespace
from typing import Dict, List, Tuple
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
GOLDEN = Path("tests/golden")
EXAMPLES = Path("src/input/examples")
# The skills offered on the page. Their titles and descriptions are in src/input/examples.ts.
EXAMPLE_SKILLS = ("csv-formatter", "solana-wallet-tracker", "code-reviewer", "markdown-helper")
DEMO_NAME = "demo-skills"  # also part of a unit's name: "demo-skills (files outside skills)"
DIRECTION_OVERRIDE = re.compile("[\u202a-\u202e\u2066-\u2069]")
FIXED_TIME = (2026, 1, 1, 0, 0, 0)
# When and where a scan ran, not what it found.
VOLATILE_REPORT_FIELDS = ("started", "finished", "duration_s", "target")
VOLATILE_FILE_FIELDS = ("mtime", "mode")

Files = Dict[str, bytes]


def find_skillaudit() -> Tuple[Path, Path]:
    """(tests/fixtures.py in the clone, the one released .pyz in vendor/)."""
    fixtures = Path(os.environ.get("SKILLAUDIT_REPO") or ROOT.parent, "tests", "fixtures.py")
    if not fixtures.is_file():
        sys.exit("cannot find %s" % fixtures)
    released = sorted((ROOT / "vendor" / "skillaudit").glob("skillaudit-*.pyz"))
    if len(released) != 1:
        sys.exit("vendor/skillaudit/ must hold exactly one skillaudit-<version>.pyz")
    return fixtures, released[0]


def demo_files(fixtures_path: Path) -> Tuple[Files, List[str]]:
    """The demo skills as {path: bytes}, the same on every machine, and the names left out."""
    spec = importlib.util.spec_from_file_location("skillaudit_fixtures", fixtures_path)
    fixtures = importlib.util.module_from_spec(spec)
    sys.dont_write_bytecode = True  # no __pycache__ in the clone
    spec.loader.exec_module(fixtures)

    contents: Files = {}
    left_out: List[str] = []

    def keep_in_memory(folder, rel, data, mode="w"):
        path = Path(folder, *rel.split("/"))
        name = path.relative_to(root).as_posix()
        if DIRECTION_OVERRIDE.search(name):
            left_out.append(name)
        else:
            contents[name] = data if isinstance(data, bytes) else data.encode("utf-8")
        return str(path)

    root = Path(tempfile.gettempdir(), DEMO_NAME)  # only a name: nothing is written there
    # The fixtures add Windows-only files on Windows, and zipfile stamps the time and the system.
    linux = SimpleNamespace(platform="linux")
    clock = SimpleNamespace(time=lambda: 0, localtime=lambda _=0: (*FIXED_TIME, 0, 1, 0))
    with mock.patch.object(fixtures, "_w", keep_in_memory), mock.patch.object(fixtures, "sys", linux), \
            mock.patch.object(zipfile, "sys", linux), mock.patch.object(zipfile, "time", clock):
        for build in (fixtures.benign, fixtures.clawhavoc, fixtures.skillject, fixtures.unicode_smuggling,
                      fixtures.hidden_content, fixtures.persistence_agent, fixtures.obfuscated, fixtures.mcp_poison,
                      fixtures.reviewer_manipulation, fixtures.binary_tricks):
            build(str(root))
    contents["packaged.skill"] = make_zip(one_skill(contents, "solana-wallet-tracker"))
    return dict(sorted(contents.items())), left_out


def one_skill(contents: Files, skill: str) -> Files:
    """The files of one demo skill, inside its folder."""
    return {path: data for path, data in contents.items() if path.startswith(skill + "/")}


def make_zip(files: Files) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:  # stored, not compressed: compressors differ between machines
        for path, data in files.items():
            info = zipfile.ZipInfo(path, FIXED_TIME)
            info.create_system, info.external_attr = 3, 0o100644 << 16
            z.writestr(info, data)
    return out.getvalue()


def make_tar_gz(files: Files, modes: Dict[str, int]) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.USTAR_FORMAT) as t:
        for path, data in files.items():
            info = tarfile.TarInfo(path)
            info.size, info.mode = len(data), modes.get(path, 0o644)
            t.addfile(info, io.BytesIO(data))
    return gzip.compress(out.getvalue(), compresslevel=0, mtime=0)


def bundle(name: str, files: Files) -> dict:
    def stored(path: str, data: bytes) -> dict:
        try:
            return {"path": path, "text": data.decode("utf-8")}
        except UnicodeDecodeError:
            return {"path": path, "base64": base64.b64encode(data).decode("ascii")}
    return {"name": name, "files": [stored(path, data) for path, data in files.items()]}


def command_line_reports(pyz: Path, folder: Path, targets: List[str]) -> Dict[str, dict]:
    """{unit name: report} from `python -m skillaudit`, without what differs from run to run."""
    env = dict(os.environ, PYTHONPATH=str(pyz), PYTHONDONTWRITEBYTECODE="1")
    out = folder / "reports"
    subprocess.run([sys.executable, "-m", "skillaudit", *targets, "-o", str(out), "-f", "json", "--fail-on", "none",
                    "--no-color", "-q"], check=True, env=env, cwd=folder, stdout=subprocess.DEVNULL)
    reports = {}
    for path in sorted(out.rglob("report.json")):
        report = json.loads(path.read_text(encoding="utf-8"))
        for key in VOLATILE_REPORT_FIELDS:
            del report[key]
        for record in report["files"]:
            for key in VOLATILE_FILE_FIELDS:
                del record[key]
        reports[report["unit_name"]] = report
    return reports


def scan_on_disk(pyz: Path, files: Files, targets: List[str]) -> Dict[str, dict]:
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        for path, data in files.items():
            (folder / path).parent.mkdir(parents=True, exist_ok=True)
            (folder / path).write_bytes(data)
            (folder / path).chmod(0o644)  # whatever this machine's umask is
        reports = command_line_reports(pyz, folder, targets)
        for path, data in files.items():
            if not (folder / path).is_file() or (folder / path).read_bytes() != data:
                sys.exit("%s changed on disk while it was being scanned (antivirus?), so the reports are wrong" % path)
    return reports


def build() -> Dict[Path, object]:
    fixtures, pyz = find_skillaudit()
    demo, left_out = demo_files(fixtures)
    reviewer = one_skill(demo, "code-reviewer")
    archives = {
        "theme-pack.zip": make_zip(one_skill(demo, "theme-pack")),
        # Real permissions, which only an archive can carry into a browser: one setuid script.
        "code-reviewer.tar.gz": make_tar_gz(reviewer, {"code-reviewer/scripts/validate.py": 0o4755}),
    }
    built: Dict[Path, object] = {
        GOLDEN / "demo-skills.json": bundle(DEMO_NAME, demo),
        GOLDEN / "demo-skills.reports.json": scan_on_disk(
            pyz, {"%s/%s" % (DEMO_NAME, path): data for path, data in demo.items()}, [DEMO_NAME]),
        GOLDEN / "archives.json": bundle("archives", archives),
        GOLDEN / "archives.reports.json": scan_on_disk(pyz, archives, sorted(archives)),
        GOLDEN / "made-with.json": {
            "skillaudit": pyz.name[len("skillaudit-"):-len(".pyz")],
            "skillaudit_sha256": hashlib.sha256(pyz.read_bytes()).hexdigest(),
            "fixtures_sha256": hashlib.sha256(fixtures.read_bytes().replace(b"\r\n", b"\n")).hexdigest(),
            "left_out": left_out,
        },
    }
    for skill in EXAMPLE_SKILLS:
        inside = {path[len(skill) + 1:]: data for path, data in one_skill(demo, skill).items()}
        built[EXAMPLES / (skill + ".json")] = bundle(skill, inside)
    return built


def main() -> int:
    check = "--check" in sys.argv[1:]
    stale = []
    for path, content in build().items():
        text = json.dumps(content, indent=1) + "\n"
        target = ROOT / path
        if target.is_file() and target.read_text(encoding="ascii") == text:
            continue
        stale.append(path.as_posix())
        if not check:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="ascii", newline="\n")
    if not stale:
        print("the golden files are up to date")
        return 0
    print("%s:\n  %s" % ("out of date: run `npm run golden`" if check else "rewrote", "\n  ".join(stale)))
    return 1 if check else 0


if __name__ == "__main__":
    sys.exit(main())
