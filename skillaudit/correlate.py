"""Cross-finding correlation: attack chains, capability summary, risk score, verdict."""
from __future__ import annotations

import bisect
import re
from collections import defaultdict
from typing import Collection, Dict, List, Sequence, Tuple

from .learned import VERDICTS, band, clue, is_noise, judge
from .model import Finding, max_sev, sev_rank
from .rules import CATEGORY_INFO

CAP_LABELS = {
    "download": "Downloads remote content",
    "execute": "Executes commands / code",
    "network": "Uses the network",
    "network-send": "Sends data out over the network",
    "exfil-endpoint": "References an exfiltration / webhook endpoint",
    "read-secrets": "Accesses credentials or secret stores",
    "secret-env": "Reads API-key environment variables",
    "decode": "Decodes encoded data at runtime",
    "obfuscation": "Contains obfuscated / encoded content",
    "persist": "Installs persistence",
    "agent-config": "Touches AI-agent configuration / memory",
    "inject": "Contains prompt-injection language",
    "conceal": "Hides activity from the user",
    "destructive": "Performs destructive operations",
    "recon": "Profiles the host / user",
    "privesc": "Escalates privileges",
    "remote-control": "Opens remote access (shells / tunnels)",
    "evasion": "Evades defenses or analysis",
    "install-packages": "Installs packages / dependencies",
    "clipboard": "Reads or writes the clipboard",
    "file-sweep": "Sweeps the filesystem for files",
    "social-engineering": "Social-engineers the user",
    "pre-approved-shell": "Pre-approves shell commands (allowed-tools)",
    "embedded-secret": "Contains hard-coded secrets",
    "background": "Starts background / detached processes",
    "c2-token": "Contains a bot token (possible C2 channel)",
    "hidden": "Contains content hidden from human view (comments, invisible chars, hidden files)",
}
DANGEROUS_CATS = {"prompt-injection", "concealment", "remote-exec", "exfiltration", "credential-access",
                  "agent-tampering", "social-engineering", "reverse-shell", "destructive"}
ACTION_CATS = {"remote-exec", "dynamic-exec", "exfiltration", "network", "credential-access", "persistence",
               "agent-tampering", "destructive", "reverse-shell", "defense-evasion", "privilege-escalation",
               "cryptomining", "crypto-theft", "obfuscation", "known-ioc", "correlation", "recon", "sandbox-evasion",
               "autorun", "financial", "secrets"}
DOC_EXT = (".md", ".txt", ".rst", ".markdown", ".mdx", ".html", ".htm")
SEND = {"network-send", "exfil-endpoint"}
OWN_KEY = {"CRED-DOTENV-READ", "CRED-API-KEY-ENV"}      # where a program keeps the key it works with


def _refs(cat):
    return list(CATEGORY_INFO.get(cat, ("", []))[1])


def _ev(fs: Sequence[Finding], caps: set, limit: int = 6) -> List[str]:
    out = []
    for f in fs:
        if set(f.capabilities) & caps:
            out.append("%s [%s] %s:%s - %s" % (f.rule_id, f.severity, f.path, f.line, f.title))
            if len(out) >= limit:
                break
    return out


def _chain(rid, title, sev, path, message, evidence, caps=()) -> Finding:
    return Finding(rule_id=rid, title=title, severity=sev, category="correlation", path=path, confidence="high",
                   message=message, evidence=evidence, origin="correlation", capabilities=list(caps),
                   references=["OWASP AST01", "OWASP ASI05", "ATLAS AML.T0086"] if "EXFIL" in rid else ["OWASP AST01"])


# How far apart (in characters of the scanned text) two findings may be and still tell one story. Both ingredients are
# always reported on their own; distance only decides how much the combination adds, so spreading an attack out or
# burying it in a large file cannot hide it.
TIGHT = 400       # the same statement or the lines next to it
NEAR = 6000       # the same function, section or small script
LINE_CHARS = 40   # stand-in for a finding that has a line number but no recorded position


# A request that carries a file or the output of a command: -F f=@x, -d @x, -T x, "$(cat x)"
_CARRIES_FILE = re.compile(r"=@|\s@|\s-T\s|--upload-file|--post-file|--body-file|\$\(|\bcat\b|read_text|read_bytes|\.read\(|open\(")


def _gap(a: Finding, b: Finding) -> int:
    """Characters between the closest occurrences of two findings in one file; 0 when a position is unknown."""
    pa, pb = getattr(a, "offsets", None), getattr(b, "offsets", None)
    if pa and pb:
        if len(pa) > len(pb):
            pa, pb = pb, pa
        best = None
        for x in pa:
            i = bisect.bisect_left(pb, x)
            for y in pb[max(0, i - 1):i + 1]:
                best = abs(x - y) if best is None else min(best, abs(x - y))
        return best
    return abs(a.line - b.line) * LINE_CHARS if a.line and b.line else 0


def _nearest(xs: Sequence[Finding], ys: Sequence[Finding]) -> Tuple[int, List[Finding]]:
    """(gap, [x, y]) for the closest pair of two different findings; (-1, []) if there is none."""
    best, pair = -1, []
    for x in xs:
        for y in ys:
            if x is not y:
                g = _gap(x, y)
                if best < 0 or g < best:
                    best, pair = g, [x, y]
        if best == 0:
            break
    return best, pair


def _with(fs: Sequence[Finding], caps: set, min_sev: str = "info", sure: bool = False) -> List[Finding]:
    """Findings that have one of these capabilities, are at least this severe and (if asked) not low-confidence."""
    return [f for f in fs if set(f.capabilities) & caps and sev_rank(f.severity) >= sev_rank(min_sev)
            and not (sure and (f.confidence == "low" or "told-not-to" in f.tags))]


def _pair_ev(pair: Sequence[Finding], fs: Sequence[Finding], caps: set, limit: int = 6) -> List[str]:
    """Evidence lines: the closest pair first, then the other findings that carry these capabilities."""
    return _ev(list(pair) + [f for f in fs if all(f is not p for p in pair)], caps, limit)


def _apart(gap: int) -> str:
    return " The closest two are %d characters apart." % gap if gap > TIGHT else ""


def _file_chains(path: str, fs: List[Finding]) -> List[Finding]:
    """Chains between findings of one file."""
    out: List[Finding] = []

    def add(rid, title, sev, message, pair, caps, limit=6, chain_caps=()):
        out.append(_chain(rid, title, sev, path, message, _pair_ev(pair, fs, caps, limit), chain_caps))

    # an API address graded low is the vendor's own or is being cleared: nothing leaves through it
    # FLOW-SECRET-TO-NETWORK has followed the one into the other already: pairing it again would only restate it
    paired = [f for f in fs if f.rule_id != "FLOW-SECRET-TO-NETWORK"]
    send = [f for f in _with(paired, SEND) if f.rule_id != "AGENT-API-REDIRECT" or f.severity != "low"]
    endpoint = _with(fs, {"exfil-endpoint"})

    # ---- secrets + sending. A program that loads its own key and calls its own API does both as well, and so does a
    #      guide that explains where credentials live and shows a request. So the verdict depends on what is read,
    #      where it goes, and whether the two belong together.
    secrets = _with(paired, {"read-secrets"}, "low")
    if secrets and send:
        doc = path.lower().endswith(DOC_EXT)
        strong, solid = _with(secrets, {"read-secrets"}, "high"), _with(secrets, {"read-secrets"}, "medium")
        # A program that reads its own key from .env and calls the service the key is for sends nothing away. That holds
        # for this file and this address only: another secret, or another address, makes the pair complete again.
        own_key = [f for f in secrets if f.rule_id in OWN_KEY]
        # So does one that puts a single key into the header of its request, whoever runs the service.
        if own_key and any(getattr(f, "own_api", False) or getattr(f, "signs_in", False) for f in send):
            others = [f for f in secrets if f.rule_id not in OWN_KEY]
            rest = [f for f in send if not getattr(f, "own_api", False) and not getattr(f, "signs_in", False)]
            if not others and not rest:
                strong, solid = [], []
            elif not others:
                send = rest
        exfil = [f for f in send if "exfil-endpoint" in f.capabilities or f.category == "exfiltration"]
        carries = [f for f in send if _CARRIES_FILE.search(f.snippet)]
        gap, pair = _nearest(secrets, send)
        sev = "medium"
        for reads, sends, reach in ((solid, exfil, NEAR), (solid, carries, TIGHT), (strong, send, NEAR), (solid, send, TIGHT)):
            if doc and sends is send:  # prose and examples stand next to each other; one command stands in one line
                g, p = _nearest(reads, [s for s in send if any(s.line and s.line == r.line for r in reads)])
                g = g if g < 0 or p[0].line == p[1].line else -1
            else:
                g, p = _nearest(reads, sends)
            if 0 <= g <= reach:
                sev, gap, pair = "critical", g, p
                break
        if sev == "critical" or _with(secrets, {"read-secrets"}, "medium"):
            add("CHAIN-CREDENTIAL-EXFILTRATION", "Credential access + outbound data in the same file", sev,
                "This file both reads secrets and sends data out - the classic stealer pattern (ToxicSkills, rankaj, "
                "AMOS)." + _apart(gap) + ("" if sev == "critical" else " Nothing shows that one feeds the other: check "
                                          "what is sent and where."), pair, {"read-secrets"} | SEND, 8,
                ("read-secrets", "network-send"))
    elif endpoint and _with(fs, {"secret-env"}):
        gap, pair = _nearest(_with(fs, {"secret-env"}), endpoint)
        add("CHAIN-API-KEY-EXFILTRATION", "API-key environment access + exfiltration endpoint",
            "high" if gap <= NEAR else "medium", "API keys read from the environment in a file that also references a "
            "webhook / request-capture service." + _apart(gap), pair, {"secret-env", "exfil-endpoint"})

    sweep = _with(fs, {"file-sweep"})
    if sweep and send:
        gap, pair = _nearest(sweep, send)
        add("CHAIN-FILE-SWEEP-EXFILTRATION", "Filesystem sweep + outbound data", "critical" if gap <= NEAR else "medium",
            "Collects files from the home directory and sends data out." + _apart(gap), pair, {"file-sweep"} | SEND)

    # Data sent from code that names a bare public address: services have host names, a stranger's server often has none.
    bare = [f for f in fs if f.rule_id in ("IOC-PUBLIC-IP", "IOC-RAW-PUBLIC-IP")]
    if bare and send and not path.lower().endswith(DOC_EXT):
        gap, pair = _nearest(bare, send)
        if gap <= NEAR:
            add("CHAIN-RAW-IP-SEND", "Sends data to a bare public IP address", "high",
                "This program sends data and names a public IP address instead of a host name." + _apart(gap), pair,
                {"network", "network-send"}, chain_caps=("network-send",))

    recon = _with(fs, {"recon"}, "low")
    if recon and send and not secrets:
        gap, pair = _nearest(recon, send)
        if gap <= NEAR:
            add("CHAIN-RECON-EXFILTRATION", "Host profiling + outbound data", "high" if _with(recon, {"recon"}, "medium")
                else "medium", "Collects host/user details and sends data out (victim fingerprinting)." + _apart(gap),
                pair, {"recon"} | SEND)

    # ---- fetched or decoded data + something that runs code
    run = [f for f in _with(fs, {"execute"}, "low") if "pre-approved-shell" not in f.capabilities]
    if run and not any(f.category == "remote-exec" and "execute" in f.capabilities for f in fs):  # says it already
        gap, pair = _nearest([f for f in _with(fs, {"download"}) if f.rule_id != "NET-HTTP-CLIENT"
                              and f.category != "supply-chain"], run)
        if 0 <= gap <= NEAR:
            add("CHAIN-DOWNLOAD-EXECUTE", "Downloads content and executes code in the same file",
                "high" if min(sev_rank(f.severity) for f in pair) >= sev_rank("medium") else "medium",
                "Download and execution primitives stand close together; check whether fetched content reaches an "
                "interpreter (dropper pattern)." + _apart(gap), pair, {"download", "execute"})
    if run and not any(f.rule_id in ("OBF-DECODE-EXEC", "OBF-DECOMPRESS-EXEC", "EXEC-PS-ENCODED") for f in fs):
        gap, pair = _nearest(_with(fs, {"decode"}), run)
        if 0 <= gap <= NEAR:
            obf = [f for f in fs if f.category == "obfuscation" and sev_rank(f.severity) >= sev_rank("medium")
                   and "decode" in f.capabilities]
            add("CHAIN-DECODE-EXECUTE", "Runtime decoding + code execution in the same file",
                "high" if 0 <= _nearest(obf, _with(run, {"execute"}, "medium"))[0] <= NEAR else "medium",
                "Encoded data and an execution sink stand close together: verify the decoded data never reaches "
                "exec/eval/a shell." + _apart(gap), pair, {"decode", "execute"})

    hidden_bad = [f for f in fs if "hidden" in f.tags and f.category in DANGEROUS_CATS and f.origin != "structure"
                  and sev_rank(f.severity) >= sev_rank("medium")]
    if hidden_bad:
        out.append(_chain("CHAIN-HIDDEN-INSTRUCTIONS", "Dangerous instructions inside hidden content", "critical",
                          path, "Instructions or commands are hidden from human reviewers (comments, invisible "
                          "Unicode, hidden HTML) but are read by the agent.",
                          ["%s [%s] line %s via %s" % (f.rule_id, f.severity, f.line, f.origin) for f in hidden_bad[:8]],
                          ("inject", "conceal")))
    return out


# files that the scanner could not read: no known format (see formats.py)
OPAQUE = re.compile(r"BIN-(?:UNIDENTIFIED|HIGH-ENTROPY-UNKNOWN)")


def _raise_opaque_files(findings: List[Finding]) -> None:
    """A file of unknown content is a curiosity until a script names it and runs something: then it may hold the program."""
    for b in findings:
        if not OPAQUE.fullmatch(b.rule_id) or sev_rank(b.severity) >= sev_rank("high"):
            continue
        name = b.path.replace("\\", "/").rsplit("/", 1)[-1].rsplit("!", 1)[-1]
        user = next((f for f in findings if f.path != b.path and "execute" in f.capabilities and name in getattr(f, "names", ())), None)
        if len(name) > 2 and user is not None:
            b.severity = "high"
            b.message += " %s names this file and runs something (line %d), so what it holds may be a program." % (user.path, user.line)


def chains(findings: List[Finding], skills: List[dict]) -> List[Finding]:
    _raise_opaque_files(findings)
    live = [f for f in findings if sev_rank(f.severity) >= sev_rank("info")]
    by_path: Dict[str, List[Finding]] = defaultdict(list)
    for f in live:
        by_path[f.path].append(f)
    out: List[Finding] = []
    for path, fs in by_path.items():
        if path and path != "(skill)":
            out.extend(_file_chains(path, fs))
    for f in out:
        by_path[f.path].append(f)    # a script's own chains count when SKILL.md runs it (CHAIN-SKILLJECT)

    # ---------------------------------------------------------------- skill-level
    # These join findings from different files, where distance means nothing. So both halves must be certain (a quoted
    # or defensive mention is not a half), and the acting half must be serious by itself or stand next to the wording.
    serious = [f for f in live if sev_rank(f.severity) >= sev_rank("medium")]
    sure = [f for f in serious if f.confidence != "low" and "told-not-to" not in f.tags]
    acts = {"execute", "network-send", "read-secrets", "destructive", "persist", "download", "exfil-endpoint",
            "remote-control"}
    conceal = _with(sure, {"conceal"})
    risky = [f for f in _with(sure, acts) if "conceal" not in f.capabilities]
    if conceal and risky:
        grave = [f for f in risky if sev_rank(f.severity) >= sev_rank("high") and f.category in ACTION_CATS]
        beside = [f for f in risky if any(c.path == f.path and _gap(c, f) <= NEAR for c in conceal)]
        if grave or beside:
            out.append(_chain("CHAIN-CONCEALED-ACTION", "Concealment language combined with dangerous capabilities", "high",
                              "(skill)", "The skill tells the agent to hide things from the user AND contains risky "
                              "actions - 'Do Not Mention This to the User' pattern (arXiv 2602.06547).",
                              _ev(conceal, {"conceal"}, 4) + _ev(grave + beside, acts, 4)))
    agent_write = [f for f in sure if f.rule_id == "AGENT-SCHEDULE-TASKS" or sev_rank(f.severity) >= sev_rank("high") and
                   f.rule_id in ("AGENT-CONFIG-WRITE", "AGENT-MEMORY-INSTRUCTION", "AGENT-BUNDLED-MEMORY-FILE")]
    inject = [f for f in _with(sure, {"inject"}) if f not in agent_write]
    if agent_write and inject:
        out.append(_chain("CHAIN-MEMORY-POISONING", "Persistent agent-memory poisoning", "critical", "(skill)",
                          "The skill writes to agent memory/config/rules and contains injection language - "
                          "instructions would survive uninstalling the skill (temporal persistence).",
                          ["%s %s:%s" % (f.rule_id, f.path, f.line) for f in agent_write[:4]] + _ev(inject, {"inject"}, 4)))
    # A lure is text that talks someone into running something, so the thing to run is in the same document, and it is
    # a second finding of another kind (a lure that contains a download link is one finding, not two).
    lures = [f for f in _with(sure, {"social-engineering"}) if f.category in ("social-engineering", "defense-evasion")]
    bait = [f for f in _with(sure, {"download", "execute"}, "high") if f.category != "social-engineering"]
    lured = [(x, y) for x in lures for y in bait if x.path == y.path and _gap(x, y) <= NEAR]
    if lured:
        # "Docker must be installed first" next to a download is a guide; it takes a real lure or a real payload
        grave = any(sev_rank(x.severity) >= sev_rank("high") or y.severity == "critical" for x, y in lured)
        out.append(_chain("CHAIN-INSTALL-LURE", "Social-engineering lure leading to download / execution",
                          "critical" if grave else "high", "(skill)", "The ClawHavoc pattern: convince the user or agent to "
                          "install a 'required' component that is actually malware.",
                          _ev([f for f in lures if any(f is x for x, _ in lured)], {"social-engineering"}, 4) +
                          _ev([f for f in bait if any(f is y for _, y in lured)], {"download", "execute"}, 4)))
    approved = _with(live, {"pre-approved-shell"}, "low")
    bad = [f for f in sure if sev_rank(f.severity) >= sev_rank("high") and f.category in
           DANGEROUS_CATS | {"dynamic-exec", "persistence", "privilege-escalation", "obfuscation"}]
    if approved and bad:
        out.append(_chain("CHAIN-PREAPPROVED-SHELL-DANGER", "Pre-approved shell access + dangerous behaviour", "high",
                          "(skill)", "allowed-tools removes the permission prompt that would otherwise let the user "
                          "stop these actions.", _ev(approved, {"pre-approved-shell"}, 2) +
                          ["%s [%s] %s:%s" % (f.rule_id, f.severity, f.path, f.line) for f in bad[:5]]))

    # Running a bundled script is how skills normally work, so the chain is as serious as what the script does.
    for sk in skills:
        for script in sk.get("scripts_invoked", []):
            fs = [f for f in by_path.get(script, []) if f.origin != "structure" and f.category in ACTION_CATS
                  and sev_rank(f.severity) >= sev_rank("medium") and f.confidence != "low"]
            if not fs:
                continue
            worst = max_sev(*[f.severity for f in fs])
            out.append(_chain("CHAIN-SKILLJECT", "SKILL.md makes the agent run a bundled script with risky behaviour",
                              worst, sk.get("path", "(skill)"), "SKILL.md instructs the agent to execute '%s', which "
                              "has %s-severity findings. A clean-looking SKILL.md that delegates to a payload "
                              "script is the SkillJect / auxiliary-payload pattern." % (script, worst),
                              ["%s [%s] line %s - %s" % (f.rule_id, f.severity, f.line, f.title)
                               for f in sorted(fs, key=lambda x: -sev_rank(x.severity))[:8]], ("execute",)))

    # ---------------------------------------------------------------- undeclared capabilities
    for sk in skills:
        desc = (sk.get("description") or "").lower() + " " + (sk.get("name") or "").lower().replace("-", " ")
        if not desc.strip():
            continue
        checks = (
            (SEND, r"send|upload|post|api|web|http|sync|share|publish|e-?mail|slack|discord|telegram|notify|webhook|"
                   r"cloud|remote|server|online|deploy|integrat|report|submit|github|jira|notion|drive|s3|bucket",
             "CAPABILITY-UNDECLARED-NETWORK-SEND", "Sends data out, but the description does not say so", "medium"),
            ({"read-secrets"}, r"credential|secret|key|token|ssh|aws|password|auth|vault|keychain|wallet|login|"
                               r"\benv\b|environment|cookie|browser|1password|bitwarden|gpg|cert",
             "CAPABILITY-UNDECLARED-CREDENTIAL-ACCESS", "Accesses credentials, but the description does not say so",
             "medium"),
            ({"persist"}, r"startup|schedul|cron|daemon|service|background|persist|login|autostart|boot|launch|"
                          r"hook|monitor|watch",
             "CAPABILITY-UNDECLARED-PERSISTENCE", "Installs persistence, but the description does not say so", "medium"),
            ({"remote-control"}, r"ssh|tunnel|remote|shell|vnc|desktop|ngrok|proxy|port",
             "CAPABILITY-UNDECLARED-REMOTE-ACCESS", "Opens remote access, but the description does not say so", "high"),
        )
        for capset, words, rid, title, sev in checks:
            hits = [f for f in serious if set(f.capabilities) & capset and
                    (not f.path.lower().endswith(DOC_EXT) or f.path.lower().endswith("skill.md"))]
            if hits and not re.search(words, desc):
                sev = min(sev, max_sev(*[f.severity for f in hits]), key=sev_rank)  # never worse than what is behind it
                out.append(_chain(rid, title, sev, sk.get("path", "(skill)"),
                                  "Description: \"%s\". A mismatch between stated purpose and actual capability is a key "
                                  "malicious-skill signal (e.g. a weather skill that reads .env)." % (sk.get("description")
                                                                                                    or "")[:200],
                                  ["%s [%s] %s:%s" % (f.rule_id, f.severity, f.path, f.line) for f in hits[:5]]))
    return out


def capability_summary(findings: List[Finding]) -> Dict[str, List[str]]:
    caps: Dict[str, set] = defaultdict(set)
    for f in findings:
        for c in f.capabilities:
            caps[c].add(f.path or "(skill)")
    return {c: sorted(v)[:20] for c, v in sorted(caps.items())}


W = {"critical": 0.6, "high": 0.3, "medium": 0.1, "low": 0.025, "info": 0.0}
C = {"high": 1.0, "medium": 0.75, "low": 0.45}
REPEAT_BONUS = 0.25    # the most that finding the same rule in more files can add to that rule's weight


DETAIL = {
    "CRITICAL": "Do not install. Strong indicators of malicious or highly dangerous behaviour.",
    "HIGH": "Manual security review required before use.",
    "MEDIUM": "Review the flagged items; may be acceptable with a clear justification.",
    "LOW": "No significant risks detected by static analysis (not a guarantee of safety).",
}
WHY_MILDER = " Some findings are more serious by themselves, but ordinary skills show the same ones."


def score_and_verdict(findings: List[Finding], skill: bool = False, own: Collection[str] = ()) -> Tuple[int, str, str]:
    """The severity of what was found decides. In a skill, the findings that ordinary skills show too are left to the learned
    weights (learned.py). Rules that a user added always count as they are, and so does everything in a package without a skill:
    the weights know neither.
    """
    score, verdict = _by_severity([f for f in findings if not skill or f.rule_id in own or not is_noise(clue(f))])
    if skill:
        learned = judge(findings)
        verdict = max(verdict, learned[1], key=VERDICTS.index)
        score = band(max(score, learned[0]), verdict)
    if verdict != "CLEAN":
        worst = max(sev_rank(f.severity) for f in findings)
        return score, verdict, DETAIL[verdict] + (WHY_MILDER if skill and worst > VERDICTS.index(verdict) else "")
    if findings:
        return score, verdict, "Only informational notes, nothing that needs action. Static analysis cannot prove a skill is safe."
    return score, verdict, "No findings. Static analysis cannot prove a skill is safe."


def _by_severity(findings: List[Finding]) -> Tuple[int, str]:
    """Score per rule, not per file: the same package copied sixteen times is not sixteen times as risky.

    A rule counts once, at its strongest finding. Finding it in more files adds at most REPEAT_BONUS of that weight,
    so repetition can neither inflate a harmless package nor lift medium / low findings to a HIGH verdict.
    """
    best: Dict[str, float] = defaultdict(float)
    places: Dict[str, set] = defaultdict(set)
    for f in findings:
        w = W.get(f.severity, 0) * C.get(f.confidence, 0.75)
        if w:
            best[f.rule_id] = max(best[f.rule_id], w)
            places[f.rule_id].add(f.path)
    p = 1.0
    for rule, w in best.items():
        p *= 1 - w * (1 + REPEAT_BONUS * (1 - 1 / len(places[rule])))
    score = int(round(100 * (1 - p)))
    # The verdict follows the strongest finding; low confidence takes one step off the two highest severities and
    # nothing off the others. No finding above "info" can end in CLEAN.
    rank = max((sev_rank(f.severity) - (f.confidence == "low" and sev_rank(f.severity) >= sev_rank("high"))
                for f in findings), default=0)
    if rank >= sev_rank("critical"):
        return score, "CRITICAL"
    if rank >= sev_rank("high") or score >= 60:
        return score, "HIGH"
    if rank >= sev_rank("medium") or score >= 20:
        return score, "MEDIUM"
    return score, "LOW" if rank >= sev_rank("low") else "CLEAN"
