"""Where each finding stands in an attack, and the way a chain takes through the files. For the drawing in the HTML report."""
from __future__ import annotations

import re
from typing import Dict, List, NamedTuple, Optional, Sequence, Tuple

from .model import Finding, sev_rank

# The stages of an attack, in the order in which they happen: name, meaning, categories.
STAGES = (
    ("Lure", "Wins your trust, or the agent's",
     ("social-engineering", "prompt-injection", "manifest", "known-ioc", "supply-chain")),
    ("Hide", "Keeps itself out of sight",
     ("hidden-content", "unicode", "obfuscation", "concealment", "defense-evasion", "sandbox-evasion", "binary", "archive",
      "filesystem")),
    ("Run", "Starts a command or a program",
     ("remote-exec", "dynamic-exec", "autorun", "reverse-shell", "excessive-agency", "privilege-escalation")),
    ("Reach", "Gets at keys, secrets or your machine", ("credential-access", "secrets", "recon", "crypto-theft")),
    ("Send", "Takes data out, or does damage", ("exfiltration", "network", "destructive", "cryptomining", "financial")),
    ("Stay", "Comes back later", ("persistence", "agent-tampering")),
)
STAGE_OF = {category: i for i, (_, _, categories) in enumerate(STAGES) for category in categories}
MAX_ROWS = 8
EVIDENCE = re.compile(r"([A-Z][A-Z0-9-]+)(?: \[[a-z]+\])? (?:line (\d+)|(.+?):(\d+))(?= - | via |$)", re.S)
Stop = Tuple[int, int]      # row, stage


class AttackMap(NamedTuple):
    rows: List[Tuple[str, List[List[Finding]]]]     # one file: its path and, for each stage, its findings, worst first
    route: List[Stop]                               # the stops of the first chain that can be drawn, from left to right
    starts_in_skill: bool                           # the first stop is the SKILL.md that has the agent run a script
    more_files: int


def is_skill_md(path: str) -> bool:
    return path.rsplit("/", 1)[-1].lower() == "skill.md"


def find_evidence(line: str, findings: Sequence[Finding]) -> Optional[Finding]:
    """The finding that one line of a chain's evidence names, or None."""
    m = EVIDENCE.match(line)
    if not m:
        return None
    at = int(m.group(2) or m.group(4))
    return next((f for f in findings if f.rule_id == m.group(1) and f.line == at and m.group(3) in (None, f.path)), None)


def parts_of(chain: Finding, findings: Sequence[Finding]) -> List[Finding]:
    """The findings of a chain in the order of the attack, each once."""
    found = [f for f in (find_evidence(line, findings) for line in chain.evidence) if f is not None]
    unique = list({id(f): f for f in found}.values())
    return sorted(unique, key=lambda f: (STAGE_OF.get(f.category, len(STAGES)), f.path, f.line))


def attack_map(findings: Sequence[Finding]) -> AttackMap:
    staged = sorted((f for f in findings if f.category in STAGE_OF), key=lambda f: -sev_rank(f.severity))
    files: Dict[str, List[Finding]] = {}
    for f in staged:
        files.setdefault(f.path, []).append(f)
    chains = []
    for chain in (f for f in findings if f.category == "correlation"):
        parts = parts_of(chain, staged)
        # This chain begins with a SKILL.md that has the agent run a script. The page itself can look harmless.
        start = chain.path if chain.rule_id == "CHAIN-SKILLJECT" and parts and all(p.path != chain.path for p in parts) else ""
        if start:
            files.setdefault(start, [])
        chains.append((parts, start))
    linked = {p.path for parts, _ in chains for p in parts} | {start for _, start in chains if start}
    paths = sorted(files, key=lambda p: (not is_skill_md(p), p not in linked, -sev_rank(files[p][0].severity) if files[p] else 0,
                                         -len(files[p]), p))
    shown = paths[:MAX_ROWS]
    rows = [(p, [[f for f in files[p] if STAGE_OF[f.category] == stage] for stage in range(len(STAGES))]) for p in shown]
    for parts, start in chains:
        stops = {(STAGE_OF[p.category], shown.index(p.path)) for p in parts if p.path in shown}
        route = [(row, stage) for stage, row in sorted(stops)]
        first = [(shown.index(start), 0)] if start in shown else []
        if len(route) + len(first) >= 2:        # a line needs two ends
            return AttackMap(rows, first + route, bool(first), len(paths) - len(shown))
    return AttackMap(rows, [], False, len(paths) - len(shown))
