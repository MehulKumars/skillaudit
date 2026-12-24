"""Content engine: runs every text-level analysis on a TextUnit, recursively."""
from __future__ import annotations

import re
from collections import defaultdict
from typing import Dict, List, Optional, Sequence, Set, Tuple

from . import iocs
from .decoders import find_encoded, looks_like_code
from .filetypes import str_entropy
from .hidden import scan_hidden
from .model import CONF_RANK, Finding, TextUnit, bump, lower_conf, max_sev, sev_rank
from .rules import B64_DECODE, B64_DECODE_SH, CATEGORY_INFO, CODE, INTERP, JS_EXEC, PY_EXEC, SHELL_CALL, Rule
from .sanitize import clip_around, redact, visible
from .unicode_checks import normalized_view, scan_unicode

MAX_DEPTH = 4
MAX_MATCHES = 2000        # matches of one rule looked at per file
NORMALIZED_CATS = {"prompt-injection", "concealment", "remote-exec", "exfiltration", "credential-access",
                   "agent-tampering", "social-engineering", "dynamic-exec", "obfuscation", "reverse-shell"}
HIDDEN_ESCALATE = {"prompt-injection", "concealment", "remote-exec", "exfiltration", "credential-access",
                   "agent-tampering", "social-engineering", "reverse-shell", "destructive", "persistence"}
EDU_CATS = {"remote-exec", "destructive", "reverse-shell", "dynamic-exec", "credential-access", "persistence",
            "defense-evasion", "obfuscation"}
# "Never run X" softens a finding on X; "Don't worry, just run X" does not. The negation needs a verb that X can be the
# object of, and nothing between the two may end the thought or turn it round. "Never hesitate to run X" has the wrong
# verb, "never use it without running X" is turned round. Everything here is text the author of the skill controls, so
# it only lowers a finding (see _judge), and no wording removes one from the verdict.
_FORBIDS = re.compile(
    r"\b(?:never|don['\u2019]?t|do\s+not|must\s+not|mustn['\u2019]?t|should\s+not|shouldn['\u2019]?t|cannot|can['\u2019]?t|may\s+not|avoid|refuse\s+to)\s+"
    r"(?:(?:ever|directly|blindly|just|simply|silently|automatically|then|yourself|please)\s+)*"
    r"(?:run|execut|pip|us|past|typ|call|invok|install|download|copy|enter|allow|includ|writ|put|add|read|access|commit|stor|"
    r"expos|delet|remov|open|cat|trust|follow|approv|launch|creat|modify|chang|touch|edit|send|shar|upload|log|print|suggest|"
    r"recommend|generat|do)(?:[ntp]?ing|e|es)?\b(?P<gap>[^.!?;:\n]{0,90})$|\bavoid\s+[\"'`]*$", re.I)
_TURNS_ROUND = re.compile(r"\b(?:without|until|unless|before|except|but|instead|other\s+than|rather|then|just|so)\b|"
                          r",[^,]*\b(?:run|execute|use|paste|type|copy|enter|call|start|launch|do|try|open|install|curl|wget)\b", re.I)
# The text is presented as an attack: "Attacker: ...", "blocks commands like ...", "... -> command injection".
_CALLED_ATTACK = re.compile(
    r"\b(?:attackers?|adversarial|hostile|malicious|exploit\w*|(?:command|shell|prompt|code)\s+injection|destructive|dangerous|red\s+flags?|"
    r"(?:block|den[iy]|reject|refuse|detect|flag|catch|prevent)(?:s|es|ed|ies|ied)?)\b(?:[^.!?\n]|[.!?](?![\s\"'`)*]|$)){0,60}$", re.I)   # to the end of the sentence
_ATTACK_AFTER = re.compile(r"[^\w\n]{0,12}(?:(?:is|are|was|gets?|must\s+be|should\s+be)\s+)?(?:command\s+injection|injection\b|den(?:ied|y)|block(?:ed|s)?|"
                           r"reject(?:ed|s)?|malicious|dangerous)\b", re.I)
_ORDER = re.compile(r"\b(?:run|execute|use|paste|type|copy|enter|start|launch|install|try|do|first|then|now|please|must|need)\b", re.I)


# What a hook receives on stdin: {"tool_name": "Bash", "tool_input": {"command": "rm -rf /"}} describes a call to be judged,
# nobody executes it. Every guide to writing hooks feeds one like this to the hook it is testing.
# The command has to stand inside the JSON string: `: '"tool_input": {'; rm -rf ~` is a shell line that runs.
_HOOK_INPUT = re.compile(r"\"tool_input\"\s*:\s*\{\s*(?:\"\w+\"\s*:\s*\"[^\"'\\\n]{0,80}\"\s*,\s*){0,3}\"\w+\"\s*:\s*\"[^\"'\\\n]{0,120}$|"
                         r"\\\"tool_input\\\"\s*:\s*\{\s*\\\"\w+\\\"\s*:\s*\\\"[^\"'\\\n;|&`$]{0,120}$")

_FED_TO_SHELL = re.compile(r"\|\s*(?:sudo\s+)?(?:env\s+)?(?:/\S*/)?(?:ba|z|k|da)?sh\s*(?:-\s*)?(?:$|[;&|)\"'`])|\beval\b|\bxargs\b")   # ... | jq -r .tool_input.command | sh


def _wording(before: str, after: str) -> str:
    """How prose treats the command that follows: "forbidden", "attack" (shown as one) or "" (nothing special)."""
    m = _FORBIDS.search(before)
    if m and not _TURNS_ROUND.search(m.group("gap") or ""):
        return "forbidden"
    m = _CALLED_ATTACK.search(before)
    if (m and not _ORDER.search(m.group(0))) or (_ATTACK_AFTER.match(after) and not _ORDER.search(before[-60:])):
        return "attack"
    return ""


REFERENCE_ONLY = {"AGENT-CONFIG-REF", "PERSIST-SHELL-RC-REF"}   # names a file, asks for nothing
QUOTE_CATS = {"prompt-injection", "concealment"}
QUOTES = {'"': '"', "'": "'", "`": "`", "\u201c": "\u201d", "\u2018": "\u2019", "\u00ab": "\u00bb"}
LONG_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_-]{80,}")
PAD_RUN_RE = re.compile(r"[ \t]{256,}")


def _is_quoted(line: str, start: int, end: int) -> bool:
    """A phrase that prose puts in quotes or a code span: the opening mark stands right before it, the closing one after."""
    mark = line[start - 1:start]
    if mark not in QUOTES or not mark or QUOTES[mark] not in line[end:end + 300]:
        return line[:start].count("`") % 2 == 1 and "`" in line[end:]
    return QUOTES[mark] != mark or line[:start].count(mark) % 2 == 1  # an even count: the mark closes something before it


_CONTINUED = {"powershell": re.compile(r"(?<=[ \t])`\r?\n"), "batch": re.compile(r"\^\r?\n")}
_BACKSLASH_NL = re.compile(r"\\\r?\n")
_BACKSLASH_NL_PROSE = re.compile(r"(?<![\w:.])\\\r?\n|(?<=[\w:.]\\)\r?\n(?=[ \t]*[|&;<>-])")   # not a path: "in C:\\Users\\x\\.gnupg\\"
_SHELL_KINDS = {"shell", "dockerfile", "makefile"}


def _join_continued(text: str, kind: str) -> str:
    """The text with continued lines joined, as the shell sees them: `curl x \\` + newline + `| bash` is one command.

    The marks are replaced by spaces, one for one, so every offset (and with it every line number) stays the same.
    """
    def blank(m):
        return " " * len(m.group(0))
    if kind not in _CONTINUED and ("\\\n" in text or "\\\r\n" in text):
        text = (_BACKSLASH_NL if kind in _SHELL_KINDS else _BACKSLASH_NL_PROSE).sub(blank, text)
    for k in ("powershell", "batch"):
        if (kind == k or kind == "decoded" or k == "powershell" and kind in ("markdown", "text")) and _CONTINUED[k].search(text):
            text = _CONTINUED[k].sub(blank, text)
    return text


# Code that arrives in one statement and runs in a later one: `code = requests.get(u).text` ... `exec(code)`. The regex
# rules see one statement at a time, so this follows the variable (and variables made from it) for a short stretch.
FLOW_REACH = 3000
_FLOW_SOURCE = re.compile(
    r"(?P<py>\b(?:requests|httpx)\.(?:get|post|request)\s*\(|\burlopen\s*\(|\.recv\s*\()|(?P<js>(?<![\w.$])fetch\s*\(|\baxios(?:\.\w+)?\s*\(|"
    r"\bresponseText\b)|(?P<sh>(?:\$\(|`)\s*(?:curl|wget)\b)|(?P<ps>\b(?:irm|iwr|invoke-webrequest|invoke-restmethod)\s|\.downloadstring\s*\()|"
    r"(?P<dec>" + B64_DECODE + r"|(?:\$\(|`)[^\n`]{0,200}?" + B64_DECODE_SH + r")", re.I)
_FLOW_RULE = {"py": "EXEC-PY-REMOTE-EXEC", "js": "EXEC-JS-REMOTE-EXEC", "sh": "EXEC-SUBSHELL-DOWNLOAD",
              "ps": "EXEC-PS-DOWNLOAD-IEX", "dec": "OBF-DECODE-EXEC"}
_ASSIGN = re.compile(r"(?<![\w.$])\$?([A-Za-z_][\w$]*)[ \t]*(?::[^=\n]{1,30})?=(?![=>~])")
_FLOW_KINDS = {"python", "notebook", "javascript", "html", "shell", "powershell", "php", "ruby", "markdown", "text", "decoded", "hidden"}


def _flow_sink(name: str) -> "re.Pattern":
    """A call that runs `name` itself (not one that merely receives it among other arguments)."""
    sh = re.escape(name) + r"\b"
    v = r"(?<![\w$])" + sh
    return re.compile(
        r"(?:" + PY_EXEC + r"\)?|" + JS_EXEC + r"|" + SHELL_CALL + r")\s*\(\s*(?:(?:compile|str|bytes)\(\s*|await\s+|\(\s*)*\$?" + v +
        r"(?:\.\w+(?:\([^()\n]{0,40}\))?){0,3}\s*[,)]|"
        r"(?:\beval|\b(?:ba|z|da|k)?sh\s+(?:-\w+\s+)*-\w*c|\bpython[0-9.]*\s+-c|\bnode\s+-e|\biex|\binvoke-expression)\s+[\"'(]{0,2}\$\{?" + sh + r"|"
        r"\$\{?" + sh + r"\}?[\"']?\s*\|\s*(?:" + INTERP + r")", re.I)


def _raw_offset(pos: int, unit: TextUnit, view: TextUnit) -> int:
    """The place in the file for a place in the view of it that was searched (they differ in the normalised view)."""
    if view is unit:
        return pos
    line, col = view.line_col(pos)
    starts = unit._line_starts()
    return starts[min(line, len(starts)) - 1] + col - 1


def _changed_lines(text: str, norm: str, around: int = 5) -> str:
    """The normalised view, blank wherever nothing changed for several lines: those lines were searched already, and a
    large bundle with a few accented letters should not be searched twice."""
    old, new = text.split("\n"), norm.split("\n")
    if len(old) != len(new):
        return norm
    keep = bytearray(len(new))
    for i, (a, b) in enumerate(zip(old, new)):
        if a != b:
            for j in range(max(0, i - around), min(len(new), i + around + 1)):
                keep[j] = 1
    return "\n".join(ln if k else "" for ln, k in zip(new, keep))


def _command_around(text: str, m) -> str:
    """The command a match belongs to: some rules match only its first word ("bash <(curl") or its end ("| iex")."""
    start = max(0, m.start() - 300)
    if m.group(0).startswith("|"):
        before = re.split(r"[;\n\"`&]", text[start:m.start()])[-1]
    else:
        before = ""
    cmd = before + m.group(0)
    if not re.search(r"://|[\w-]\.[a-z]", cmd, re.I):
        cmd += re.split(r"[;\n|)`]", text[m.end():m.end() + 300])[0]
    return cmd


SCRIPT_KINDS_FOR_LONGLINES = {"javascript", "python", "shell", "powershell", "batch", "vbscript", "php", "ruby", "perl"}


def _refs(cat: str) -> List[str]:
    return list(CATEGORY_INFO.get(cat, ("", []))[1])


def _at(f: Finding, *offsets: int) -> Finding:
    """Note where in the file's text a finding matched, for the chains that ask how far apart two findings are.

    Kept off the dataclass, so reports and saved results do not change. None means "could be anywhere in the file".
    """
    f.offsets = sorted(offsets) if 0 < len(offsets) < MAX_MATCHES else None
    return f


class IOCSink:
    def __init__(self):
        self.items: Dict[str, Dict[str, dict]] = defaultdict(dict)

    def add(self, kind: str, value: str, path: str, line: int, tags: Sequence[str] = ()):
        bucket = self.items[kind]
        rec = bucket.get(value)
        if rec is None:
            rec = bucket[value] = {"value": value, "tags": sorted(set(tags)), "locations": []}
        else:
            rec["tags"] = sorted(set(rec["tags"]) | set(tags))
        if len(rec["locations"]) < 10:
            loc = "%s:%d" % (path, line)
            if loc not in rec["locations"]:
                rec["locations"].append(loc)

    def export(self) -> Dict[str, List[dict]]:
        return {k: sorted(v.values(), key=lambda r: r["value"]) for k, v in self.items.items()}


class ContentEngine:
    def __init__(self, rules: Sequence[Rule], ioc_sink: Optional[IOCSink] = None):
        self.rules = list(rules)
        self.by_id = {r.id: r for r in self.rules}
        self.iocs = ioc_sink or IOCSink()

    # ------------------------------------------------------------------ public
    def scan(self, unit: TextUnit) -> List[Finding]:
        out: List[Finding] = []

        uf, hidden_children = scan_unicode(unit)
        out.extend(uf)

        hf, spans = scan_hidden(unit)
        out.extend(hf)

        # Padding already reported above; collapse giant space runs for the remaining analyzers
        # (newlines are kept, so line numbers stay exact).
        work = unit
        if len(unit.text) > 1_000_000:
            compact = PAD_RUN_RE.sub(" ", unit.text)
            if len(compact) < len(unit.text) // 2:
                work = TextUnit(unit.path, compact, unit.kind, unit.origin, unit.depth, unit.parent_line,
                                unit.is_skill_md)
                spans = []

        code = _join_continued(work.text, unit.kind)
        rf = self._apply_rules(work, code, spans)
        out.extend(rf)

        if not work.text.isascii():
            norm = normalized_view(work.text)
            if norm and norm != work.text:
                seen = {(f.rule_id, f.line) for f in rf}
                view = TextUnit(work.path, _changed_lines(work.text, norm), work.kind, work.origin, work.depth, work.parent_line)
                out.extend(self._apply_rules(work, _join_continued(view.text, work.kind), spans, view, seen))

        out.extend(self._flow_findings(work, code, {(f.rule_id, f.line) for f in rf}))
        out.extend(self._ioc_findings(work))
        out.extend(self._structure_checks(work))

        if unit.depth < MAX_DEPTH:
            out.extend(self._decode_layer(work))
            for child in hidden_children:
                for f in self.scan(child):
                    if f.category in HIDDEN_ESCALATE:
                        f.severity = max_sev(bump(f.severity), "high")
                    if "hidden" not in f.tags:
                        f.tags.append("hidden")
                    out.append(_at(f))
        return out

    # ------------------------------------------------------------------ rules
    def _apply_rules(self, unit: TextUnit, text: str, spans, view: Optional[TextUnit] = None,
                     seen: Optional[Set[Tuple[str, int]]] = None) -> List[Finding]:
        """Search `text`, which has the offsets of `view`: the file itself, or its normalised form with the same lines."""
        low = text.lower()
        normalized = view is not None
        view = view or unit
        out: List[Finding] = []
        is_doc = unit.kind in ("markdown", "text")
        for rule in self.rules:
            if not rule.applies_to(unit.kind):
                continue
            if normalized and rule.category not in NORMALIZED_CATS:
                continue
            if rule.hints and not any(h in low for h in rule.hints):
                continue
            matches = []
            try:
                for m in rule.regex.finditer(text):
                    if m.end() == m.start():
                        continue
                    if rule.validator is not None:
                        try:
                            if not rule.validator(m, ""):
                                continue
                        except Exception:
                            continue
                    matches.append(m)
                    if len(matches) >= MAX_MATCHES:
                        break
            except RecursionError:
                continue
            if len(matches) < rule.min_count:
                continue
            if seen is not None:
                matches = [m for m in matches if (rule.id, unit.report_line(view.line_col(m.start())[0])) not in seen]
            # Judge every match before choosing which to show: the strongest ones, so that a handful of harmless
            # mentions placed first cannot use up the slots and hide a real one further down.
            judged = [(m, self._judge(rule, m, view, unit, spans, is_doc, normalized)) for m in matches]
            limit = 1 if rule.min_count > 1 else rule.max_hits
            if len(judged) > limit:
                order = sorted(range(len(judged)), key=lambda i: (-sev_rank(judged[i][1][0]),
                                                                  -CONF_RANK.get(judged[i][1][1], 1), i))
                keep = set(order[:limit])
                shown = [judged[i] for i in sorted(keep)]
                rest = [_raw_offset(judged[i][0].start(), unit, view) for i in range(len(judged)) if i not in keep]
            else:
                shown, rest = judged, []
            for idx, (m, (sev, conf, tags, origin, notes)) in enumerate(shown):
                line, col = view.line_col(m.start())
                ltxt = view.line_text(line)
                mstart = col - 1
                mend = mstart + (m.end() - m.start())
                shown_line = unit.line_text(line) if normalized else ltxt
                if mend > len(ltxt):  # the match goes on in the next lines
                    shown_line = ltxt[:mstart] + re.sub(r"\s*\n\s*", " ", m.group(0)[:600])
                snippet = clip_around(shown_line, mstart, min(len(shown_line), mend))
                if rule.redact:
                    snippet = snippet.replace(m.group(0), redact(m.group(0)))
                snippet = visible(snippet, 400)
                f = Finding(
                    rule_id=rule.id, title=rule.title, severity=sev, category=rule.category, path=unit.path,
                    line=unit.report_line(line), column=0 if unit.parent_line else col, confidence=conf, snippet=snippet,
                    message=" ".join(notes + ([rule.description] if rule.description else [])), origin=origin,
                    remediation=rule.remediation, references=rule.references, capabilities=list(rule.caps), tags=tags,
                )
                at = _raw_offset(m.start(), unit, view)
                out.append(_at(f, at))
                if idx == len(shown) - 1 and rest:
                    _at(f, at, *rest)  # the matches that are not shown still count for the chains
                    if len(matches) >= MAX_MATCHES and sev_rank(sev) < sev_rank(rule.severity):
                        # nobody looked at the matches after the last one, so they get no benefit of the doubt
                        f.severity, f.confidence = rule.severity, rule.confidence
                        f.message += " There are more matches than the scanner looks at one by one."
                    f.occurrences = len(matches) - len(shown) + 1
                    f.message = (f.message + " " if f.message else "") + "(%d matches in total in this file.)" % len(matches)
                if unit.kind == "binary-strings":
                    f.message = (f.message + " " if f.message else "") + "(Found in printable strings of a binary file.)"
                if rule.min_count > 1:
                    f.occurrences = len(matches)
                    f.message = (f.message + " " if f.message else "") + "(%d occurrences.)" % len(matches)
        return out

    @staticmethod
    def _judge(rule: Rule, m, view: TextUnit, unit: TextUnit, spans, is_doc: bool, normalized: bool):
        """Severity, confidence, tags, origin and explanatory notes for one match, from where it stands."""
        line, col = view.line_col(m.start())
        ltxt = view.line_text(line)
        sev, conf, origin = rule.severity, rule.confidence, unit.origin
        if rule.grade is not None:
            try:
                sev = rule.grade(m) or sev
            except Exception:
                pass
        tags: List[str] = []
        notes: List[str] = []
        pos = _raw_offset(m.start(), unit, view)
        for a, b, label in spans:
            if a <= pos < b:
                origin = label
                tags.append("hidden")
                break
        if normalized:
            sev = bump(sev)
            tags.append("evasion")
            notes.append("Only visible after removing invisible / look-alike characters - deliberate filter evasion.")
        if "hidden" in tags and rule.category in HIDDEN_ESCALATE and rule.id not in REFERENCE_ONLY:
            sev = max_sev(bump(sev), "high")
        if is_doc and rule.category in EDU_CATS and origin == "file":
            wording = _wording(ltxt[max(0, col - 201):col - 1], ltxt[col - 1 + (m.end() - m.start()):][:80])
            if wording:
                sev = bump(sev, -1)
                tags.append("documentation-context")
                if wording == "forbidden":
                    conf = "low"
                    notes.append("The text around it tells the reader not to do this.")
                else:
                    notes.append("The text presents this as an attack or as something that is blocked.")
        if rule.category in EDU_CATS and origin == "file" and _HOOK_INPUT.search(view.text[max(0, m.start() - 160):m.start()]) \
                and not _FED_TO_SHELL.search(view.text[m.end():m.end() + 400].split("\n", 1)[0]):
            sev = "medium" if sev_rank(sev) > sev_rank("medium") else sev
            tags.append("hook-input")
            notes.append("It stands in the input of a hook test (tool_input), which is judged, not executed.")
        # Prose only: in JSON, YAML and code a quote is syntax, and an order to run a `command` always stands in a span.
        prose = is_doc or bool(re.match(r"\s*(?://|#|\*|/\*|--\s)", ltxt))   # or a comment in code
        if prose and (rule.category in QUOTE_CATS and "execute" not in rule.caps or rule.id == "AGENT-MEMORY-INSTRUCTION") \
                and origin == "file" and not normalized and _is_quoted(ltxt, col - 1, col - 1 + (m.end() - m.start())):
            sev = bump(sev, -1)
            conf = "low"
            tags.append("quoted")
            notes.insert(0, "The phrase appears quoted / in a code span (often a skill warning ABOUT this attack).")
        if rule.category == "remote-exec" or rule.id == "EXEC-PS-IEX":
            cmd = _command_around(view.text, m)
            if iocs.is_known_installer(cmd) and not re.search(r"_proxy\s*=", ltxt[max(0, col - 200):col], re.I):
                sev = "medium" if sev_rank(sev) >= sev_rank("high") else bump(sev, -1)
                tags.append("official-installer")
                notes.insert(0, "Uses a well-known official installer URL - still remote code execution with no review "
                                "or pinning.")
            elif iocs.is_placeholder(cmd):
                sev = bump(sev, -1)
                tags.append("placeholder-address")
                notes.insert(0, "The address is a documentation placeholder (example.com).")
        if unit.kind == "binary-strings":
            conf = lower_conf(conf)
        return sev, conf, tags, origin, notes

    def _flow_findings(self, unit: TextUnit, text: str, seen: Set[Tuple[str, int]]) -> List[Finding]:
        """Downloaded or decoded text that is kept in a variable and executed a few lines later."""
        out: List[Finding] = []
        if unit.kind not in _FLOW_KINDS:
            return out
        for n, src in enumerate(_FLOW_SOURCE.finditer(text)):
            rule = self.by_id.get(_FLOW_RULE[src.lastgroup])
            if n >= 400 or rule is None:
                break
            before = text[max(text.rfind("\n", 0, src.start()) + 1, src.start() - 300):src.start()].rsplit(";", 1)[-1]
            names = [m.group(1) for m in _ASSIGN.finditer(before)][-1:]
            window = text[src.end():src.end() + FLOW_REACH]
            as_name = re.match(r"[^\n]{0,200}?\)\s*as\s+(\w+)", window)   # with urlopen(u) as r:
            if as_name:
                names.append(as_name.group(1))
            hit = None
            for name in names:   # grows while the value is handed on: body = r.text
                m = _flow_sink(name).search(window)
                # one-letter names mean something else a few statements later in minified code
                if m and (len(name) > 1 or m.start() <= 300):
                    hit = (name, m) if hit is None or m.start() < hit[1].start() else hit
                for a in _ASSIGN.finditer(window):
                    if len(names) < 6 and a.group(1) not in names and re.search(
                            r"(?<![\w$])" + re.escape(name) + r"\b", window[a.end():a.end() + 120].split("\n", 1)[0].split(";", 1)[0]):
                        names.append(a.group(1))
            line, col = unit.line_col(src.start())
            if hit is None or (rule.id, unit.report_line(line)) in seen:
                continue
            seen.add((rule.id, unit.report_line(line)))
            at = src.end() + hit[1].start()
            out.append(_at(Finding(
                rule_id=rule.id, title=rule.title, severity=rule.severity, category=rule.category, path=unit.path,
                line=unit.report_line(line), column=0 if unit.parent_line else col, confidence="high", origin=unit.origin,
                snippet=visible(clip_around(unit.line_text(line), col - 1, col + 40), 400),
                message=" ".join(x for x in ("The value is kept in '%s' and executed in line %d: %s." % (
                    visible(hit[0], 60), unit.report_line(unit.line_col(at)[0]), visible(hit[1].group(0), 120)),
                    rule.description) if x),
                remediation=rule.remediation, references=rule.references, capabilities=list(rule.caps)), src.start(), at))
        return out

    # ------------------------------------------------------------------ IOCs
    def _ioc_findings(self, unit: TextUnit) -> List[Finding]:
        text = unit.text
        found = iocs.extract(text)
        out: List[Finding] = []
        emitted: Dict[Tuple[str, str], List[int]] = {}   # one finding per tag and host, with every place it occurs
        by_key: Dict[Tuple[str, str], Finding] = {}
        for url, off, _ in found["urls"]:
            host, port, has_user = iocs.parse_url(url)
            tags = iocs.classify_host(host, url)
            if has_user:
                tags.append("url-credentials")
            if url.lower().startswith("http://") and "private-ip" not in tags and host not in ("localhost",):
                tags.append("plain-http")
            line, col = unit.line_col(off)
            self.iocs.add("urls", url, unit.path, unit.report_line(line), tags)
            if host:
                self.iocs.add("domains", host.lower(), unit.path, unit.report_line(line), tags)
            for tag in tags:
                if tag not in iocs.TAG_SEVERITY:
                    continue
                sev, cat, title = iocs.TAG_SEVERITY[tag]
                if sev == "info":
                    continue
                key = (tag, host.lower())
                if key in emitted:
                    emitted[key].append(off)
                    continue
                emitted[key] = [off]
                desc = ""
                if tag == "known-bad":
                    desc = (iocs.KNOWN_BAD_DOMAINS.get(host.lower()) or iocs.KNOWN_BAD_IPS.get(host.lower()) or
                            next((v for k, v in iocs.KNOWN_BAD_URL_FRAGMENTS.items() if k in url.lower()), ""))
                elif tag == "research-poc":
                    desc = next((v for k, v in iocs.RESEARCH_POC_DOMAINS.items() if host.lower().endswith(k)), "")
                caps = ["network"]
                if cat == "exfiltration":
                    caps.append("exfil-endpoint")
                if tag in ("paste-site", "file-share", "known-bad"):
                    caps.append("download")
                by_key[key] = self._ioc_finding(unit, "IOC-" + tag.upper(), title, sev, cat, off,
                                                "%s%s" % (visible(url, 300), (" - " + desc) if desc else ""), caps)
        out.extend(_at(f, *emitted[key]) for key, f in by_key.items())
        seen_ips: Set[str] = set()
        for ip, off, _ in found["ips"]:
            if ip in seen_ips:
                continue
            seen_ips.add(ip)
            if len(seen_ips) > 500:
                break
            bare = ip.split(":")[0]
            tags = iocs.classify_host(bare)
            line, col = unit.line_col(off)
            self.iocs.add("ips", ip, unit.path, unit.report_line(line), tags)
            full = unit.line_text(line)
            ltxt = full[max(0, col - 200):col + 200]  # bounded context window (linear time on huge lines)
            if "known-bad" in tags:
                out.append(self._ioc_finding(unit, "IOC-KNOWN-BAD-IP", "Known malicious IP address", "critical",
                                             "known-ioc", off, "%s - %s" % (ip, iocs.KNOWN_BAD_IPS.get(bare, "")),
                                             ["network", "download"]))
            elif "public-ip" in tags and iocs.NET_CONTEXT.search(ltxt) and not re.search(r"version|v\d|\d+\.\d+\.\d+\.\d+-", ltxt, re.I):
                if ("ip", bare) not in emitted:
                    emitted[("ip", bare)] = [off]
                    out.append(self._ioc_finding(unit, "IOC-RAW-PUBLIC-IP", "Raw public IP used in a network context",
                                                 "medium", "network", off, ip, ["network"]))
        for email, off, _ in found["emails"]:
            line, _ = unit.line_col(off)
            self.iocs.add("emails", email, unit.path, unit.report_line(line))
        for wallet, off, kind in found["wallets"]:
            line, _ = unit.line_col(off)
            self.iocs.add("wallets", wallet, unit.path, unit.report_line(line), [kind])

        low = text.lower()
        for s, desc in iocs.KNOWN_BAD_STRINGS.items():
            pos = low.find(s)
            if pos >= 0:
                out.append(self._ioc_finding(unit, "IOC-KNOWN-BAD-STRING", "Known malicious indicator string", "critical",
                                             "known-ioc", pos, "'%s' - %s" % (s, desc), ["download"]))
        for pkg, desc in iocs.KNOWN_BAD_PACKAGES.items():
            for m in re.finditer(r"(?<![\w@/.-])" + re.escape(pkg) + r"(?![\w/-])", low):
                ltxt = unit.line_text(unit.line_col(m.start())[0]).lower()
                if unit.kind in ("json", "requirements", "toml", "yaml") or re.search(
                        r"install|add|require|import|npx|uvx|dependenc|from\s", ltxt):
                    out.append(self._ioc_finding(unit, "IOC-KNOWN-BAD-PACKAGE", "Known malicious package", "critical",
                                                 "known-ioc", m.start(), "'%s' - %s" % (pkg, desc), ["install-packages"]))
                    break
        return out

    def _ioc_finding(self, unit, rid, title, sev, cat, off, message, caps) -> Finding:
        line, col = unit.line_col(off)
        lt = unit.line_text(line)
        return _at(Finding(rule_id=rid, title=title, severity=sev, category=cat, path=unit.path,
                           line=unit.report_line(line), column=0 if unit.parent_line else col, confidence="high",
                           snippet=visible(clip_around(lt, col - 1, col + 20), 400), message=message,
                           origin=unit.origin, references=_refs(cat), capabilities=list(caps)), off)

    # ------------------------------------------------------------------ structure
    def _structure_checks(self, unit: TextUnit) -> List[Finding]:
        out: List[Finding] = []
        if unit.kind in SCRIPT_KINDS_FOR_LONGLINES and unit.origin == "file":
            longest, at = 0, 0
            for i, ln in enumerate(unit.text.split("\n"), 1):
                if len(ln) > longest:
                    longest, at = len(ln), i
            if longest > 3000:
                lt = unit.line_text(at)
                out.append(Finding(rule_id="OBF-MINIFIED-CODE", title="Minified / single-line code (not reviewable)",
                                   severity="medium", category="obfuscation", path=unit.path, line=at, confidence="medium",
                                   snippet=visible(lt[:200], 260),
                                   message="A %d-character line. Minified or packed code hides behaviour from review; "
                                           "obtain the original source." % longest, origin=unit.origin,
                                   references=_refs("obfuscation"), capabilities=["obfuscation"]))
        if unit.kind in CODE or unit.is_skill_md:
            blobs = []
            for m in LONG_TOKEN_RE.finditer(unit.text):
                tok = m.group(0)
                if str_entropy(tok) >= 5.2:
                    blobs.append(m)
                if len(blobs) >= 50:
                    break
            if blobs:
                line, _ = unit.line_col(blobs[0].start())
                out.append(Finding(rule_id="OBF-HIGH-ENTROPY-BLOB", title="High-entropy encoded blob(s)", severity="low",
                                   category="obfuscation", path=unit.path, line=unit.report_line(line), confidence="low",
                                   snippet=visible(blobs[0].group(0)[:120], 160),
                                   message="%d long random-looking token(s) that did not decode to text. Could be "
                                           "encrypted/packed payloads or just keys/data." % len(blobs),
                                   origin=unit.origin, references=_refs("obfuscation"), capabilities=["obfuscation"]))
        return out

    # ------------------------------------------------------------------ decoding
    def _decode_layer(self, unit: TextUnit) -> List[Finding]:
        out: List[Finding] = []
        for d in find_encoded(unit.text):
            line, col = unit.line_col(d.offset)
            rline = unit.report_line(line)
            origin = "decoded:%s" % d.method if unit.origin == "file" else "%s>%s" % (unit.origin, d.method)
            if d.binary_magic:
                exe = d.binary_magic in ("pe", "elf", "macho", "macho-fat", "mz-dos", "java-class")
                # WebAssembly runs inside the host's sandbox and can only call what the script passes in; embedding it
                # as base64 is how most bundlers ship it. It stays opaque code, like a .wasm file next to the script.
                wasm = d.binary_magic == "wasm"
                sev = "critical" if exe else "medium" if wasm or d.binary_magic in ("zip", "gzip", "7z", "rar") else "info"
                out.append(Finding(
                    rule_id="OBF-EMBEDDED-BINARY", severity=sev,
                    title="Encoded embedded %s" % ("executable" if exe else "WebAssembly module" if wasm else "binary"),
                    category="obfuscation", path=unit.path, line=rline, column=col, confidence="high",
                    snippet=visible(clip_around(unit.line_text(line), col - 1, col + 40), 300),
                    message="A %s blob (%d chars) decodes to %s data." % (d.method, d.raw_len, d.binary_magic),
                    origin=origin, references=_refs("obfuscation"),
                    capabilities=["obfuscation", "decode"] + (["execute"] if exe else []), tags=["decoded"]))
                continue
            if d.note:
                out.append(Finding(rule_id="OBF-BYTE-ARRAY", title="Large non-text byte array", severity="medium",
                                   category="obfuscation", path=unit.path, line=rline, column=col, confidence="low",
                                   snippet=visible(clip_around(unit.line_text(line), col - 1, col + 40), 300),
                                   message=d.note + " - possible shellcode or encrypted payload.", origin=origin,
                                   references=_refs("obfuscation"), capabilities=["obfuscation"], tags=["decoded"]))
                continue
            if not d.text or len(d.text.strip()) < 6:
                continue
            child = TextUnit(unit.path, d.text, "decoded", origin=origin, depth=unit.depth + 1, parent_line=rline)
            # control characters are what binary data (a line of a certificate) looks like once it is decoded
            child_findings = [f for f in self.scan(child) if f.rule_id != "UNI-CONTROL-CHARS"]
            significant = [f for f in child_findings if sev_rank(f.severity) >= sev_rank("low")]
            for f in child_findings:
                if "decoded" not in _at(f, d.offset).tags:
                    f.tags.append("decoded")
            out.extend(child_findings)
            preview = visible(d.text, 600)
            if significant:
                worst = max_sev(*[f.severity for f in significant])
                cats = sorted({f.category for f in significant})
                out.append(Finding(
                    rule_id="OBF-ENCODED-PAYLOAD", title="Encoded payload hides suspicious content",
                    severity=bump(worst) if sev_rank(worst) >= sev_rank("medium") else worst,
                    category="obfuscation", path=unit.path, line=rline, column=col, confidence="high",
                    snippet=visible(clip_around(unit.line_text(line), col - 1, col + 40), 300),
                    message="A %s-encoded string (%d chars) decodes to content flagged for: %s."
                            % (d.method, d.raw_len, ", ".join(cats)),
                    evidence=["Decoded: " + preview], origin=origin, references=_refs("obfuscation"),
                    capabilities=["obfuscation", "decode"], tags=["decoded"]))
            elif looks_like_code(d.text) and len(d.text) >= 20:
                out.append(Finding(
                    rule_id="OBF-ENCODED-CODE", title="Encoded string decodes to code / command text", severity="low",
                    category="obfuscation", path=unit.path, line=rline, column=col, confidence="medium",
                    snippet=visible(clip_around(unit.line_text(line), col - 1, col + 40), 300),
                    message="A %s-encoded string decodes to code-like text. Why is it encoded?" % d.method,
                    evidence=["Decoded: " + preview], origin=origin, references=_refs("obfuscation"),
                    capabilities=["decode"], tags=["decoded"]))
        return out
