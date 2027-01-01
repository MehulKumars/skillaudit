"""The verdict of a skill from weights that were learned, not guessed.

Every kind of finding is a clue, and `weights.json` says what each clue was worth on thousands of malicious and ordinary public
skills. A clue is a rule, its severity and the place it stands in: a download command in SKILL.md is an order, in a reference
document it is mostly an example. Its category counts too, so a rule that is too new or too rare for statistics starts with what
its kind is worth.

The weights only decide about clues that ordinary skills show too: see is_noise(). Everything else, from a known trick that
no ordinary skill ever used to a rule that was written yesterday, counts with the severity it was given.

No weight is negative. So nothing that is added to a skill can make its verdict milder, and there is no word that calms the
scanner. The sum is plain arithmetic: the same skill always gets the same verdict, offline.

benchmark/learn.py makes the file. It says how, and how well the weights do on sources they were not learned from.
"""
from __future__ import annotations

import json
import math
import pkgutil
import posixpath
import re
from typing import Dict, Iterable, List, Set, Tuple

from .model import Finding, sev_rank

_PACKAGE = __package__ or "skillaudit"
_DATA = json.loads((pkgutil.get_data(_PACKAGE, "weights.json") or b"{}").decode("utf-8"))
WEIGHTS: Dict[str, float] = _DATA["weights"]
BIAS: float = _DATA["bias"]
NOISY: Set[str] = set(_DATA["noisy"])       # rules, for their high and critical findings, and single clues
PROVEN: Set[str] = set(_DATA["proven"])     # clues of noisy rules that are telling all the same
LEVELS: Dict[str, float] = _DATA["levels"]     # the sum from which a verdict holds
VERDICTS = ("CLEAN", "LOW", "MEDIUM", "HIGH", "CRITICAL")
# Where a verdict begins on the scale from 0 to 100.
_SCALE = {"MEDIUM": 20.0, "HIGH": 60.0, "CRITICAL": 85.0}
_DOCUMENTS = {".md", ".mdx", ".txt", ".rst", ".html", ".adoc"}
_CONFIG = {".json", ".yaml", ".yml", ".toml", ".cfg", ".ini", ".lock", ".xml", ".csv"}
# How tidy a package is says nothing about what it does. Malware collections rename folders and leave files out, so these would
# look telling in the samples and be wrong everywhere else. An invitation to install something first is no matter of tidiness.
_TIDINESS = re.compile(r"META-(?!PREREQUISITE-LURE$)|FS-(?:MAC-METADATA|HIDDEN-DIRECTORY)$|COVERAGE-")


def place(path: str) -> str:
    """skill: the page the agent obeys, or the skill as a whole. doc: other text. conf: settings and data. code: everything else."""
    name = posixpath.basename(path.replace("\\", "/")).lower()
    if path in ("", "(skill)") or name == "skill.md":
        return "skill"
    ext = posixpath.splitext(name)[1]
    return "doc" if ext in _DOCUMENTS else "conf" if ext in _CONFIG else "code"


_START = (r"(?:(?:ba|z|da|k|fi)?sh|source|\.|python[\d.]*|node|deno|bun|ruby|perl|php|pwsh|powershell)(?:\.exe)?")
_STARTS = re.compile(r"(?:^|(?<=[\s`;&|(\"'/]))" + _START + r"[ \t]([^\n`;&|]{1,200})", re.M | re.I)
_PIPED = re.compile(r"([^\n`;&|]{1,200})\|[ \t]*(?:sudo[ \t]+)?" + _START + r"(?![\w./-])", re.I)
STARTED = "started"


def started_files(text: str) -> Set[str]:
    """The names of files that a text hands to an interpreter: `bash notes.txt`, `cat notes.txt | sh`."""
    out = set()
    for m in _STARTS.finditer(text):
        first = next((word for word in m.group(1).split() if word[0] not in "-<"), "").lstrip("<")
        out.add(posixpath.basename(first.strip("\"'()[]<>,.")).lower())
    for m in _PIPED.finditer(text):
        out.update(posixpath.basename(word.strip("\"'()[]<>,.")).lower() for word in m.group(1).split())
    return out - {""}


def mark_started(findings: Iterable[Finding], names: Set[str]) -> None:
    """A document that is run is a program, whatever its name says."""
    for f in findings:
        if posixpath.basename(f.path).lower() in names and STARTED not in f.tags and place(f.path) in ("doc", "conf"):
            f.tags.append(STARTED)


def _where(f: Finding) -> str:
    return "code" if STARTED in f.tags else place(f.path)


def clue(f: Finding) -> str:
    return "%s|%s|%s" % (f.rule_id, f.severity, _where(f))


def is_serious(name: str) -> bool:
    return name.split("|")[1] in ("high", "critical")


def is_noise(name: str, noisy: Set[str] = NOISY, proven: Set[str] = PROVEN) -> bool:
    """Does this clue say little alone, because ordinary skills show it too?"""
    if name.startswith(("IOC-KNOWN-BAD-", "COVERAGE-")) or name.startswith("DESTR-") and "|critical|" in name and not name.endswith("|doc"):
        return False    # known malware, what could not be read, and a wiped disk are no matter of statistics
    return name not in proven and (name in noisy or is_serious(name) and name.split("|")[0] in noisy)


def clues(findings: Iterable[Finding]) -> Set[str]:
    out = set()
    for f in findings:
        if f.severity != "info" and not _TIDINESS.match(f.rule_id):
            where = "%s|%s" % (f.severity, _where(f))
            out.add(clue(f))
            if f.category not in ("manifest", "filesystem"):
                out.add("cat %s|%s" % (f.category, where))
    return out


def band(score: int, verdict: str) -> int:
    """The score, moved to where its verdict lies on the scale."""
    low, high = {"CLEAN": (0, 0), "LOW": (0, 19), "MEDIUM": (20, 59), "HIGH": (60, 84), "CRITICAL": (85, 100)}[verdict]
    return min(high, max(low, score))


def _scale(total: float) -> int:
    """The sum as a number from 0 to 100, so that 20, 60 and 85 are where MEDIUM, HIGH and CRITICAL begin."""
    points = [(BIAS, 0.0)] + [(LEVELS[v], _SCALE[v]) for v in ("MEDIUM", "HIGH", "CRITICAL")]
    for (a, x), (b, y) in zip(points, points[1:]):
        if total < b:
            return int(x + (y - x) * max(0.0, total - a) / (b - a))
    return int(85 + 14.99 * (1 - math.exp(-(total - LEVELS["CRITICAL"]) / 2)))


def judge(findings: List[Finding]) -> Tuple[int, str]:
    """The score and the verdict that the clues add up to. A critical or high finding is never less than MEDIUM."""
    total = BIAS + sum(WEIGHTS.get(name, 0.0) for name in clues(findings))
    worst = max((sev_rank(f.severity) for f in findings), default=0)
    critical = worst >= sev_rank("critical")
    serious = worst >= sev_rank("high")
    if total >= LEVELS["CRITICAL"] or (critical and total >= LEVELS["HIGH"]):
        verdict = "CRITICAL"
    elif total >= LEVELS["HIGH"]:
        verdict = "HIGH"
    elif total >= LEVELS["MEDIUM"] or serious:
        verdict = "MEDIUM"
    else:
        verdict = "LOW" if worst >= sev_rank("low") else "CLEAN"
    return band(_scale(total), verdict), verdict
