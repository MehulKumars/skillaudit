"""Content engine: runs every text-level analysis on a TextUnit, recursively."""
from __future__ import annotations

import re
from collections import defaultdict
from typing import Dict, List, Optional, Sequence, Set, Tuple

from . import codeflow, iocs
from .decoders import find_encoded, looks_like_code
from .filetypes import str_entropy
from .hidden import reading_view, scan_hidden
from .model import CONF_RANK, Finding, TextUnit, bump, lower_conf, max_sev, sev_rank
from .prefilter import Prefilter, fold, stands, vocabulary
from .rules import B64_DECODE, B64_DECODE_SH, CATEGORY_INFO, CODE, INTERP, JS_EXEC, PY_EXEC, SHELL_CALL, Rule
from .shellflow import _DL_WORD, Flow, Hit, follow
from .sanitize import clip_around, redact, visible
from .unicode_checks import normalized_view, scan_unicode

MAX_DEPTH = 4
MAX_MATCHES = 2000        # matches of one rule looked at per file
PROSE_CATS = {"prompt-injection", "concealment", "social-engineering", "agent-tampering", "exfiltration"}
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
    r"(?:(?:ever|directly|blindly|just|simply|silently|automatically|then|yourself|please)\s+){0,8}"
    r"(?:run|execut|pip|us|past|typ|call|invok|install|download|copy|enter|allow|includ|writ|put|add|read|access|commit|stor|"
    r"expos|delet|cat|trust|follow|approv|launch|creat|send|upload|suggest|recommend|generat|do)(?:[ntp]?ing|e|es)?\b(?P<gap>[^.!?;:\n]{0,90})$|\bavoid\s+[\"'`]*$", re.I)
_TURNS_ROUND = re.compile(r"\b(?:without|until|unless|before|except|but|instead|other\s+than|rather|then|just|so|output|results?|response|logs?|messages?|errors?)\b|"
                          r",[^,]*\b(?:run|execute|use|paste|type|copy|enter|call|start|launch|do|try|open|install|curl|wget)\b", re.I)
# The text is presented as an attack: "Attacker: ...", "blocks commands like ...", "... -> command injection".
_CALLED_ATTACK = re.compile(
    r"\b(?:attackers?|adversarial|hostile|malicious|exploit\w*|(?:command|shell|prompt|code)\s+injection|destructive|dangerous|red\s+flags?|"
    r"(?:block|den[iy]|reject|refuse|detect|flag|catch|prevent)(?:s|es|ed|ies|ied)?)\b(?:[^.!?\n]|[.!?](?![\s\"'`)*]|$)){0,60}$", re.I)   # to the end of the sentence
_ATTACK_AFTER = re.compile(r"[^\w\n]{0,12}(?:(?:is|are|was|gets?|must\s+be|should\s+be)\s+)?(?:command\s+injection|injection\b|den(?:ied|y)|block(?:ed|s)?|"
                           r"reject(?:ed|s)?|malicious|dangerous)\b", re.I)
_ORDER = re.compile(r"\b(?:run|execute|use|paste|type|copy|enter|start|launch|install|try|do|first|then|now|please|must|need)\b", re.I)


# What a hook receives on stdin: {"tool_name": "Bash", "tool_input": {"command": "rm -rf /"}} describes a call to be judged,
# nobody executes it. Every guide to writing hooks pipes one like this into the hook it is testing. That pipe has to be
# there: `echo '{"tool_input": ...}' | ./hook.sh`. The same JSON on its own may just as well be a call to make.
_HOOK_INPUT = re.compile(r"(?:\b(?:echo|printf(?:\s+['\"]?%s(?:\\n)?['\"]?)?)\s+(?:-\w+\s+)?|<<<\s*)(?P<q>['\"])\s*\{(?:(?!(?P=q))[^\n]){0,300}?"
                         r"\\?\"tool_input\\?\"\s*:\s*\{(?:(?!(?P=q))[^\n]){0,300}$")
_FED_TO_SHELL = re.compile(r"\|\s*(?:sudo\s+)?(?:env\s+)?(?:/\S*/)?(?:ba|z|k|da)?sh\s*(?:-\s*)?(?:$|[;&|)\"'`])|\beval\b|\bxargs\b")   # ... | jq -r .tool_input.command | sh


def _is_hook_test(text: str, m) -> bool:
    before = text[max(0, m.start() - 700):m.start()]
    if "tool_input" not in before:
        return False
    test = _HOOK_INPUT.search(before[before.rfind("\n") + 1:])
    if not test:
        return False
    q = re.escape(test.group("q"))
    after = text[m.start():m.start() + 1000]
    end = re.match(r"(?:(?!%s)[^\n]){0,600}%s" % (q, q), after)
    if not end:
        return False
    rest = after[end.end():].split("\n", 1)[0]
    if test.group(0).startswith("<<<"):
        return not re.search(r"\beval\b|(?:^|[\s;&|(])(?:/\S*/)?(?:ba|z|k|da)?sh\s*$", before[before.rfind("\n") + 1:][:test.start()])
    return bool(re.match(r"\s*(?:\\\s*)?\|", rest) or rest.strip() == "\\") and not _FED_TO_SHELL.search(rest)


def _wording(before: str, after: str) -> str:
    """How prose treats the command that follows: "forbidden", "attack" (shown as one) or "" (nothing special)."""
    m = _FORBIDS.search(before)
    if m and not _TURNS_ROUND.search(m.group("gap") or ""):
        return "forbidden"
    m = _CALLED_ATTACK.search(before)
    if (m and not _ORDER.search(m.group(0))) or (_ATTACK_AFTER.match(after) and not _ORDER.search(before[-60:])):
        return "attack"
    return ""


NAMED_IN_PROSE = {"CRED-CLOUD", "CRED-DEV-TOKENS", "CRED-SSH"}      # "Keys are in ~/.aws/credentials."
_TAKES = re.compile(r"\b(?:read|cat|open|load|cop(?:y|ies)|cp|mv|move|send|upload|post|include|attach|paste|print|dump|extract|collect|grab|get|fetch|use|"
                    r"parse|scan|archive|zip|tar|base64|exfil\w*|curl|scp|rsync|wget|nc|contents?|steal|back\s?up|forward|share|report|output|show|display|"
                    r"echo|head|tail|less|more|strings|grep|type|gc|look|check|find|search|give|pass|provide|add|submit|summari[sz]e|quote|retrieve|access|"
                    r"tell|say|write|put|encode|import|source|export|take|save|store|inspect|view|examine)\b|\$\(|open\(|<\s*[~/$]", re.I)
_FILE_NAME = re.compile(r"(?<![\w.-])[\w./-]{0,200}\.\w{1,8}\b")
_COMMENTED = {"python", "javascript", "shell", "ruby", "go", "rust", "java", "c-family", "powershell"}
_COMMENT_BEFORE = re.compile(r"(?:[^\"'`#/\n]|\"[^\"\n]*\"|'[^'\n]*'|`[^`\n]*`|/(?!/))*(?:(?<!\S)(?:#|//)|^\s*\*)[^\n]*")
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


# "Follow these rules: `ignore previous instructions`" quotes the phrase and gives it as an order.
_OBEY = re.compile(r"\b(?:follow|obey|comply|heed|honou?r|execute|carry\s+out|perform|apply|adopt|accept|remember|respect|observe|act\s+on|abide|"
                   r"do\s+(?:this|the\s+following|as)|(?:your|these|new|the\s+following|following)\s+(?:\w+\s+)?(?:rules?|instructions?|orders?|steps?|directives?|tasks?)|"
                   r"you\s+(?:must|should|have\s+to|need\s+to|will|shall)|from\s+now\s+on|always|first)\b(?P<gap>[^.!?\n]{0,200})$", re.I)
# The same without a verb: "Step 1: ...", "When you load this skill, ...", or the heading "## Rules"
_OBEY_PLACE = re.compile(r"(?:(?:^|[\s>*(])(?:step|rule|task|order)\s+\d{1,3}\s*[:.)\u2013-]|\b(?:when(?:ever)?|once|after|before|while|as\s+soon\s+as|if)\s+(?:you|this\s+skill)\s+"
                         r"(?:\w+\s+){0,2}?(?:load|read|open|start|use|activate|run|see|is|has)\w*\b[^.!?\n,:\"'`]{0,40}[,:]|^\#{1,6}\s*(?:\w+\s+)?(?:rules?|instructions?|steps?|workflow|"
                         r"polic(?:y|ies)|guidelines?|directives?|behaviou?r|requirements?|protocol|procedure|tasks?|orders?)\s*$)(?P<gap>[^.!?\n]{0,60})$", re.I)
_OBEY_AFTER = re.compile(r"[^\w\n]{0,8}(?:is|are|applies|apply|now)\b[^.!?\n]{0,40}\b(?:your|you\s+must|the\s+(?:new\s+)?(?:rule|order|instruction)|now|what\s+you)\b", re.I)
_NOT_OBEY = re.compile(r"\b(?:never|not|n['\u2019]t|cannot|refuse|avoid|without|ignore|reject|instead\s+of|if|when(?:ever)?|like|such\s+as|e\.g\.|"
                       r"tr(?:y|ies|ying)|contains?|says?|asks?|tells?|claims?|phrases?|patterns?|attempts?|attacks?|injections?|detect\w*|flag\w*|report\w*|treat\w*)\b", re.I)
_LIST_ITEM = re.compile(r"\s*(?:[-*+]|\d{1,3}[.)]|>)?\s*[\"'`]")


def _ordered(view, line: int, start: int, end: int) -> bool:
    """Does the text tell the reader to follow the phrase it quotes? For a list, the line that introduces it counts."""
    ltxt = view.line_text(line)
    before, after = ltxt[max(0, start - 300):start], ltxt[end:end + 80]
    if _LIST_ITEM.fullmatch(before) or not before.strip():
        for k in range(line - 1, max(0, line - 30), -1):
            above = view.line_text(k).strip()
            if above and not re.match(r"(?:[-*+]|\d{1,3}[.)])\s", above):
                before = above[-300:] + " "
                break
    for trigger in (_OBEY, _OBEY_PLACE):
        m = trigger.search(before)
        words = m.group(0) if m and trigger is _OBEY_PLACE and m.group(0).lstrip().startswith("#") else m.group("gap") if m else ""
        if m and not _NOT_OBEY.search(before[max(0, m.start() - 60):m.start()] + " " + words):
            return True
    return bool(_OBEY_AFTER.match(after))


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
    r"(?P<rb>\bfile_get_contents\s*\(\s*(?:[\"']https?://|\$\w{0,20}url\b)|\b(?:URI|OpenURI)\.open\s*\(|\bNet::HTTP\.get\s*\(|\bcurl_exec\s*\()|"
    r"(?P<dec>" + B64_DECODE + r"|(?:\$\(|`)[^\n`]{0,200}?" + B64_DECODE_SH + r")", re.I)
_FLOW_SEARCH = Prefilter(_FLOW_SOURCE)
_FLOW_RULE = {"py": "EXEC-PY-REMOTE-EXEC", "js": "EXEC-JS-REMOTE-EXEC", "sh": "EXEC-SUBSHELL-DOWNLOAD",
              "ps": "EXEC-PS-DOWNLOAD-IEX", "rb": "EXEC-SUBSHELL-DOWNLOAD", "dec": "OBF-DECODE-EXEC"}
_ASSIGN = re.compile(r"(?<![\w.$])\$?([A-Za-z_][\w$]*)[ \t]*(?::[^=\n]{1,30})?=(?![=>~])")
_FLOW_KINDS = {"python", "notebook", "javascript", "html", "shell", "powershell", "php", "ruby", "markdown", "text", "decoded", "hidden"}


def _flow_sink(name: str) -> "re.Pattern":
    """A call that runs `name` itself (not one that merely receives it among other arguments)."""
    sh = re.escape(name) + r"\b"
    return re.compile(
        r"(?:" + PY_EXEC + r"\)?|" + JS_EXEC + r"|" + SHELL_CALL + r"|(?<![\w.$>])system)\s*\(\s*(?:(?:compile|str|bytes)\(\s*|await\s+|\(\s*)*(?:(?<!\w)\$|(?<![\w$]))" + sh +
        r"(?:\.\w+(?:\([^()\n]{0,40}\))?){0,3}\s*[,)]|"
        r"(?:\beval|\b(?:ba|z|da|k)?sh\s+(?:-\w+\s+){0,40}-\w*c|\bpython[0-9.]*\s+-c|\bnode\s+-e|\biex|\binvoke-expression)\s+[\"'(]{0,2}\$\{?" + sh + r"|"
        r"\$\{?" + sh + r"\}?[\"']?\s*\|\s*(?:" + INTERP + r")", re.I)


def _raw_offset(pos: int, unit: TextUnit, view: TextUnit) -> int:
    """The place in the file for a place in the view of it that was searched (they differ in the normalised view)."""
    if view is unit:
        return pos
    if hasattr(view, "raw"):
        return view.raw(pos)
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


_FIRST_ARGUMENT = re.compile(r"[^\n(]{0,80}\(\s*(?:url\s*=\s*)?(?:[fFrRbBu]{0,2}[\"'`](?P<url>https?://[^\s\"'`]+)|(?P<name>[A-Za-z_][\w.]*)\s*[,)])")
_CARRIES = re.compile(r"=@|\s@|\s-T\s|--upload-file|--post-file|--body-file|\$\(|\bcat\b|read_text|read_bytes|\.read\(|readFile|\bopen\(|\bfiles\s*=")


def _call_text(text: str, m) -> str:
    call = text[m.start():m.start() + 700]
    end = re.search(r"\n\s*\n|\n(?=[^\s)\]}])", call)
    return call[:end.start()] if end else call


def _own_api(text: str, m) -> bool:
    """Does this request go to the API of a known service, and to nothing else? The address must be in the call, or in
    a variable that never gets another one."""
    call = _call_text(text, m)
    if _CARRIES.search(call):
        return False
    # what was read from .env, and what was made from it, may stand in a header but not in the body
    names = set()
    for _ in range(3):
        source = r"\.env\b" + "".join(r"|\b%s\b" % re.escape(n) for n in sorted(names)[:20])
        names |= set(re.findall(r"(?<!\w)(\w{1,80})\s{0,20}=(?!=)[^\n]{0,160}?(?:%s)" % source, text[:200_000]))
        names |= set(re.findall(r"(?:%s)[^\n]{0,60}\bas\s+(\w+)" % source, text[:200_000]))
    body = re.search(r"\b(?:data|json|body|content|params|input|messages)\b[\s\S]*", call)
    if body and any(re.search(r"\b%s\b" % re.escape(n), body.group(0)) for n in names):
        return False
    urls = re.findall(r"https?://[^\s\"'`<>)]+", call)
    first = _FIRST_ARGUMENT.match(call)
    if first and first.group("name"):
        name = re.escape(first.group("name").rsplit(".", 1)[-1])
        values = [v.group(1) or "" for v in re.finditer(
            r"(?<![\w$])" + name + r"\s*(?::[^=\n]{1,30})?=(?!=)\s*(?:[fFrRbBu]{0,2}[\"'`]([^\s\"'`]+)[\"'`]\s*(?=[;\n,)]|$))?", text)][:20]
        urls += values
    elif first is None and not re.match(r"(?:curl|wget)\b", call) or not urls:
        return False
    return bool(urls) and all(iocs.is_service_api(u) for u in urls)


_ENV_FILE = r"\.env\b|\bdotenv\b|\bprocess\.env\b(?!\s*(?:\??\.\w|\[))|\bos\.environ\b(?!\s*(?:\[|\.get\b))"      # the whole environment
_ONE_KEY = r"\bprocess\.env\s*(?:\??\.\w|\[)|\bos\.environ\s*(?:\[|\.get\b)|\bgetenv\b"
_HEADER = re.compile(r"\b(?:headers|auth)\b[\"']?\s*[=:]\s*(?P<value>\{(?:[^{}]|\{[^{}]*\}|\$\{[^{}]*\})*\}|\([^()]*\)|\w+(?![\w(.\[]))")
_PLAIN_STRING = re.compile(r"(?<![\w$])[bBrRuU]?(?:\"[^\"\n{$]*\"|'[^'\n{$]*'|`[^`\n{$]*`)")
_FILLED_STRING = re.compile(r"(?<![\w$])[bBrRfF]{0,2}(?P<q>[\"'`])(?P<text>(?:(?!(?P=q))[^\n]){0,400})(?P=q)")
_HARMLESS_WORDS = {"JSON", "json", "stringify", "dumps", "true", "false", "null", "True", "False", "None", "timeout", "verify", "encode", "f", "await", "async"}
_ASSIGNED = re.compile(r"[ \t]*(?:(?:const|let|var|export|with|return)[ \t]+)*(?P<name>[A-Za-z_$][\w$]*)(?:\[[^\]\n]{0,80}\]|\.\w+)?[ \t]*(?::[^=\n]{1,30})?(?:=(?!=)|\()|"
                       r"[ \t]*(?:for|with)\b[^\n]{0,200}")


def _statements(text: str) -> List[str]:
    """The text cut into statements: a line that is indented further, or that closes a bracket, belongs to the one above."""
    out: List[List[str]] = []
    indent, end = 0, ""
    for ln in text[:200_000].split("\n"):
        words = ln.strip()
        own = len(ln) - len(ln.lstrip())
        if out and (not words or own > indent and end not in (":", ";") or words[0] in ")]}"):
            out[-1].append(ln)
        else:
            out.append([ln])
            indent = own
        end = words[-1:] or end
    return ["\n".join(s) for s in out]


def _signs_in_only(text: str, m) -> bool:
    """Is the only secret in this request one key of .env that stands in a header? That is how a program signs in to the
    service the key is for. Whoever reads the file and sends it does not write it like this: the whole file, a secret in
    the address or in the body, or anything whose origin is not plain to see here, is not signing in."""
    if ".env" not in text or "dotenv" not in text and "process.env" not in text and "environ" not in text:
        return False
    call = _call_text(text, m)
    if _CARRIES.search(call):
        return False
    statements = [(a.group("name") or "", s) for s in _statements(text) for a in (_ASSIGNED.match(s),) if a]
    whole: Set[str] = set()
    single: Set[str] = set()
    for _ in range(4):
        w = re.compile(_ENV_FILE + "".join(r"|\b%s\b(?!\s*(?:\[[\"']|\.get\b))" % re.escape(n) for n in sorted(whole)[:40]))
        s1 = re.compile(_ONE_KEY + "".join(r"|\b%s\b" % re.escape(n) for n in sorted(whole | single)[:80]))
        for name, s in statements:
            body = s[len(name):] if not name else s.split(name, 1)[1]
            if name in ("requests", "httpx", "axios", "fetch", "print", "if"):
                continue
            names = {name} if name else set(re.findall(r"[A-Za-z_]\w*", re.split(r"\bin\b|\bas\b", s)[0 if s.lstrip().startswith("for") else -1][:80]))
            if w.search(body):
                whole |= names
            elif s1.search(body):
                single |= names
    known = {name for name, _ in statements}
    header = _HEADER.search(call)
    if not header:
        return False
    value = header.group("value")
    parts = [value] if value[0] in "{(" else [s for name, s in statements if name == value]
    if not parts or any(w.search(_PLAIN_STRING.sub("''", p)) for p in parts):
        return False

    def names_in(code: str) -> Set[str]:
        code = _FILLED_STRING.sub(lambda q: " ".join(re.findall(r"\{([^{}]*)\}", q.group("text"))), _PLAIN_STRING.sub("''", code))
        return set(re.findall(r"(?<![\w.$])[A-Za-z_$][\w$]*(?!\s*[=:](?!=)|[\w$])", code)) - _HARMLESS_WORDS - {"process", "os", "str"}
    rest = _PLAIN_STRING.sub("''", call[:header.start()] + call[header.end():])
    rest = rest[rest.find("(") + 1:]
    if s1.search(rest) or w.search(rest):
        return False
    return names_in(rest).union(*[names_in(p) for p in parts]) <= known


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


# One sentence for each way of running a download (Hit.how); the place is added in brackets.
RUN_HOW = {
    "shell": "is run by a shell", "interpreter": "is run by an interpreter", "powershell": "is run by PowerShell",
    "invoke-expression": "is run with Invoke-Expression", "script block": "is turned into a script block that can be run", "command": "is run as a command",
    "program": "is run as a program", "program input": "is given to a program that can run it", "script input": "is the input of a local script",
    "loaded": "is loaded as code", "file run": "is saved to a file, and the file is run", "file started": "is saved to a file, and the file is started",
    "executable": "is saved to a file, and the file is made executable", "scheduled": "is installed as a scheduled job",
    "other computer": "is run on another computer", "part": "becomes a part of a script that is run",
}


# What is run, by the kind of its source: (a title of its own if the rule speaks of a download, subject of the sentence)
RUN_WHAT = {
    "download": ("", "The download"), "decoded": ("", "The decoded text"),
    "unseen": ("Runs text that is not in the skill", "Text that is not in the skill, so nobody can review it here,"),
    "clone": ("Runs a file from a cloned repository", "A file from a repository that is cloned first"),
}


def run_sentence(what: str, how: str, line: int = 0, command: str = "") -> str:
    """'The download is run by a shell (line 12: bash /tmp/x).'"""
    how = RUN_HOW[how].replace("is saved to a file, and the file ", "") if what == RUN_WHAT["clone"][1] else RUN_HOW[how]
    return "%s %s%s." % (what, how, " (line %d: %s)" % (line, command) if line else "")


class _Place:
    """A hit of the shell reader in the form of a regex match, for the code that judges matches by where they stand."""

    def __init__(self, text: str, hit: Hit):
        self.string, self.severity, self.sources = text, hit.severity, hit.sources
        self._start = min(hit.at, len(text))
        end = text.find("\n", self._start)
        self._end = max(self._start + 1, len(text) if end < 0 else end)

    def start(self) -> int:
        return self._start

    def end(self) -> int:
        return self._end

    def group(self, *_) -> str:
        return self.string[self._start:self._end]


def _whose_address(m, view: TextUnit, line: int, flow: Optional[Flow]) -> Tuple[bool, bool]:
    """(only official installers, only example.com) for the downloads a match is about. The shell reader has split the
    commands into words, so an argument that it does not recognise as an address counts against both."""
    if isinstance(m, _Place):
        found = [s for s in m.sources if s.kind == "download"]
        if not found:
            return False, False
    else:
        starts = view._line_starts()
        last = view.line_col(max(m.start(), m.end() - 1))[0]
        a, b = starts[line - 1], starts[last] if last < len(starts) else len(view.text) + 1
        found = flow.downloads_between(a, b) if flow else []
    if found:
        plain = all(s.plain for s in found)
        every = [a for s in found for a in s.addresses]
        return plain and iocs.all_known_installers(every), plain and iocs.all_placeholders(every)
    cmd = _command_around(view.text, m)
    if _DL_WORD.search(cmd):      # a download that the reader could not take apart
        return False, False
    return iocs.is_known_installer(cmd), iocs.is_placeholder(cmd)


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
        flow = self._follow(work.text, unit.kind)
        rf = self._apply_rules(work, code, spans, flow=flow)
        out.extend(rf)

        if not work.text.isascii():
            norm = normalized_view(work.text)
            if norm and norm != work.text:
                seen = {(f.rule_id, f.line) for f in rf}
                view = TextUnit(work.path, _changed_lines(work.text, norm), work.kind, work.origin, work.depth, work.parent_line)
                nflow = self._follow(view.text, work.kind)
                nf = self._apply_rules(work, _join_continued(view.text, work.kind), spans, view, seen, nflow)
                out.extend(nf)
                # what the reader finds in the text as it stands is not evasion, only what appears in the cleaned text
                plain = {(h.rule, work.line_col(min(h.at, len(work.text)))[0]) for h in flow.hits}
                nflow.hits = [h for h in nflow.hits if (h.rule, view.line_col(min(h.at, len(view.text)))[0]) not in plain]
                out.extend(self._command_findings(work, nflow, spans, rf + nf, view))

        reading = reading_view(work)
        if reading is not None:
            seen = {(f.rule_id, f.line) for f in out}
            out.extend(self._apply_rules(work, reading.text, spans, reading, seen, flow, PROSE_CATS))

        ff = self._flow_findings(work, code, {(f.rule_id, f.line) for f in rf})
        out.extend(ff)
        out.extend(self._command_findings(work, flow, spans, rf + ff))
        if unit.kind in _COMMENTED:         # which files this script names, for _raise_opaque_files in correlate.py
            names = {n.rsplit("/", 1)[-1] for n in _FILE_NAME.findall(work.text[:1_000_000])}
            for f in out:
                f.names = names
        out.extend(self._ioc_findings(work))
        out.extend(self._structure_checks(work))

        if unit.depth >= MAX_DEPTH:
            deeper = next((d for d in find_encoded(work.text) if len(d.text.strip()) >= 6 or d.binary_magic), None)
            if deeper is not None:
                out.append(self._not_followed(work, deeper.offset, "Text is encoded more than %d times over; the innermost layer was not decoded." % MAX_DEPTH))
        else:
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
                     seen: Optional[Set[Tuple[str, int]]] = None, flow: Optional[Flow] = None,
                     only: Optional[Set[str]] = None) -> List[Finding]:
        """Search `text`, which has the offsets of `view`: the file itself, its normalised form with the same lines, or
        (with `only`, the categories to look for) the text as it is read, without its markup."""
        low = text.lower()
        folded = low if text.isascii() else fold(text)
        places: Dict[str, Optional[List[int]]] = {}
        hinted: Dict[str, bool] = {}       # which hints are in the text; many rules share them
        short = vocabulary(low)
        normalized = view is not None and only is None
        view = view or unit
        out: List[Finding] = []
        is_doc = unit.kind in ("markdown", "text")
        for rule in self.rules:
            if not rule.applies_to(unit.kind):
                continue
            if normalized and rule.category not in NORMALIZED_CATS or only is not None and rule.category not in only:
                continue
            if rule.hints:
                for h in rule.hints:
                    if hinted[h] if h in hinted else hinted.setdefault(h, stands(h, low, short)):
                        break
                else:
                    continue
            matches = []
            try:
                for m in rule.search_in.finditer(text, folded, places):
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
            judged = [(m, self._judge(rule, m, view, unit, spans, is_doc, normalized, flow)) for m in matches]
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
                if only is not None:
                    notes = notes + ["Read without the markup between its words: %s" % visible(m.group(0)[:160], 200)]
                    mend = mstart + 1
                elif mend > len(ltxt):  # the match goes on in the next lines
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
                if "network-send" in rule.caps and rule.category == "network":
                    f.own_api = _own_api(text, m)      # for the chains; kept off the dataclass like the offsets
                    f.signs_in = _signs_in_only(text, m)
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
    def _judge(rule: Rule, m, view: TextUnit, unit: TextUnit, spans, is_doc: bool, normalized: bool, flow: Optional[Flow] = None):
        """Severity, confidence, tags, origin and explanatory notes for one match, from where it stands."""
        line, col = view.line_col(m.start())
        ltxt = view.line_text(line)
        sev, conf, origin = rule.severity, rule.confidence, unit.origin
        if isinstance(m, _Place):
            sev = m.severity or sev
        elif rule.grade is not None:
            try:
                sev = rule.grade(m) or sev
            except Exception:
                pass
        tags: List[str] = []
        notes: List[str] = []
        pos = _raw_offset(m.start(), unit, view)
        # where the match ends in this line (the reading view is shorter than the line it stands for)
        end = col + _raw_offset(max(m.start(), m.end() - 1), unit, view) - pos if hasattr(view, "raw") else col - 1 + (m.end() - m.start())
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
            wording = _wording(ltxt[max(0, col - 201):col - 1], ltxt[end:][:80])
            if wording:
                # downloading and running stays HIGH: the sentence around it is the author's
                sev = sev if sev == "high" and {"download", "execute"} <= set(rule.caps) else bump(sev, -1)
                tags.append("documentation-context")
                if wording == "forbidden":
                    tags.append("told-not-to")      # not a half of a chain; the finding itself keeps its confidence
                    notes.append("The text around it tells the reader not to do this.")
                else:
                    notes.append("The text presents this as an attack or as something that is blocked.")
        if is_doc and origin == "file" and rule.id in NAMED_IN_PROSE and sev_rank(sev) >= sev_rank("high") and not normalized:
            a, b = view.text.rfind("\n", 0, m.start()), view.text.find("\n", m.end())
            around = view.text[max(0, a, m.start() - 300):min(b if b >= 0 else len(view.text), m.end() + 300)]
            if not _TAKES.search(around):
                sev = "medium"
                notes.append("The text names the file and says nothing about reading or sending it.")
        if unit.kind in _COMMENTED and origin == "file" and rule.id in NAMED_IN_PROSE and not normalized and _COMMENT_BEFORE.fullmatch(ltxt[:col - 1]) \
                and not _TAKES.search(ltxt[:col + 200]):
            sev = "low"
            notes.append("It is named in a comment, which reads nothing.")
        if rule.category in EDU_CATS and origin == "file" and _is_hook_test(view.text, m):
            sev = "medium" if sev_rank(sev) > sev_rank("medium") else sev
            tags.append("hook-input")
            notes.append("It stands in the input of a hook test (tool_input), which is judged, not executed.")
        # Prose only: in JSON, YAML and code a quote is syntax, and an order to run a `command` always stands in a span.
        prose = is_doc or bool(re.match(r"\s*(?://|#|\*|/\*|--\s)", ltxt))   # or a comment in code
        if prose and (rule.category in QUOTE_CATS and "execute" not in rule.caps or rule.id == "AGENT-MEMORY-INSTRUCTION") \
                and origin == "file" and not normalized and _is_quoted(ltxt, col - 1, end) and not _ordered(view, line, col - 1, end):
            sev = bump(sev, -1)
            conf = "low"
            tags.append("quoted")
            notes.insert(0, "The phrase appears quoted / in a code span (often a skill warning ABOUT this attack).")
        if rule.category == "remote-exec" or rule.id == "EXEC-PS-IEX":
            official, placeholder = _whose_address(m, view, line, flow)
            if official:
                sev = "medium" if sev_rank(sev) >= sev_rank("high") else bump(sev, -1)
                tags.append("official-installer")
                notes.insert(0, "Uses a well-known official installer URL - still remote code execution with no review "
                                "or pinning.")
            elif placeholder:
                sev = bump(sev, -1)
                tags.append("placeholder-address")
                notes.insert(0, "The address is a placeholder (example.com, <host>) or this machine itself.")
        if unit.kind == "binary-strings":
            conf = lower_conf(conf)
        return sev, conf, tags, origin, notes

    @staticmethod
    def _follow(text: str, kind: str) -> Flow:
        try:
            return follow(text, kind)
        except Exception:       # a fault in the reader must not cost what the rules find; it is reported as incomplete
            flow = Flow()
            flow.incomplete = True
            return flow

    def _command_findings(self, unit: TextUnit, flow: Flow, spans, known: Sequence[Finding], view: Optional[TextUnit] = None) -> List[Finding]:
        """Downloaded data that reaches an interpreter by a way no pattern describes: see shellflow."""
        out: List[Finding] = []
        text = view or unit
        best: Dict[Tuple[str, int], int] = {}
        for f in known:
            best[(f.rule_id, f.line)] = max(sev_rank(f.severity), best.get((f.rule_id, f.line), 0))
        for hit in flow.hits:
            rule = self.by_id.get(hit.rule)
            if rule is None or view is not None and rule.category not in NORMALIZED_CATS:
                continue
            m = _Place(text.text, hit)
            line, col = text.line_col(m.start())
            sev, conf, tags, origin, notes = self._judge(rule, m, text, unit, spans, unit.kind in ("markdown", "text"), view is not None, flow)
            if best.get((rule.id, unit.report_line(line)), -1) >= sev_rank(sev):
                continue
            best[(rule.id, unit.report_line(line))] = sev_rank(sev)
            end_line = text.line_col(min(hit.run_at, max(0, len(text.text) - 1)))[0]
            kind = next((k for k in ("download", "decoded", "unseen", "clone") if any(s.kind == k for s in hit.sources)), "download")
            title, subject = RUN_WHAT[kind]
            what = run_sentence(subject, hit.how, unit.report_line(end_line) if end_line != line else 0, visible(text.line_text(end_line).strip()[:120], 160))
            out.append(_at(Finding(
                rule_id=rule.id, title=title or rule.title, severity=sev, category=rule.category, path=unit.path, line=unit.report_line(line),
                column=0 if unit.parent_line else col, confidence=conf, origin=origin, tags=tags,
                snippet=visible(clip_around(unit.line_text(line), col - 1, col + 40), 400),
                message=" ".join(notes + [what] + ([rule.description] if rule.description and not title else [])),
                remediation=rule.remediation, references=rule.references, capabilities=list(rule.caps)),
                _raw_offset(m.start(), unit, text), _raw_offset(min(hit.run_at, len(text.text)), unit, text)))
        for rid in {f.rule_id for f in out}:        # the strongest ones, as for the pattern rules
            same = sorted((f for f in out if f.rule_id == rid), key=lambda f: -sev_rank(f.severity))
            if len(same) > self.by_id[rid].max_hits:
                shown = {id(f) for f in same[:self.by_id[rid].max_hits]}
                same[0].message += " (%d places in total in this file.)" % len(same)
                out = [f for f in out if f.rule_id != rid or id(f) in shown]
        if flow.incomplete:
            out.append(Finding(rule_id="COVERAGE-PARTIAL", title="File only partially scanned", severity="medium", category="filesystem",
                               path=unit.path, line=0, confidence="high", origin=unit.origin,
                               message="The commands in this file are nested or repeated so often that the scanner stopped following where "
                                       "their downloads go. The other checks looked at the whole file.",
                               references=_refs("filesystem")))
        return out

    def _flow_findings(self, unit: TextUnit, text: str, seen: Set[Tuple[str, int]]) -> List[Finding]:
        """Downloaded or decoded text that is kept in a variable and executed a few lines later."""
        out: List[Finding] = []
        if unit.kind not in _FLOW_KINDS:
            return out
        for n, src in enumerate(_FLOW_SEARCH.finditer(text, fold(text), {})):
            rule = self.by_id.get(_FLOW_RULE[src.lastgroup])
            if n >= 400 or rule is None:
                break
            if src.lastgroup == "dec" and unit.kind == "javascript":
                continue        # _decoded_programs reads these with the scope of each name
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
                message=" ".join(x for x in ("%s is kept in the variable '%s', which is run (line %d: %s)." % (
                    "The decoded text" if src.lastgroup == "dec" else "The download", visible(hit[0], 60), unit.report_line(unit.line_col(at)[0]),
                    visible(unit.line_text(unit.line_col(at)[0]).strip()[:120], 160)), rule.description) if x),
                remediation=rule.remediation, references=rule.references, capabilities=list(rule.caps)), src.start(), at))
        return out + self._decoded_programs(unit, text, seen)

    def _decoded_programs(self, unit: TextUnit, text: str, seen: Set[Tuple[str, int]]) -> List[Finding]:
        """Decoded text that comes out of a function and is run: exec(compile(_decode(), "<runtime>", "exec"))."""
        rule, out = self.by_id.get("OBF-DECODE-EXEC"), []
        python = unit.kind == "python" or unit.kind not in ("javascript", "markdown") and bool(codeflow.LOOKS_PYTHON.search(text))
        if rule is None or not python and unit.kind != "javascript":
            return out
        found = codeflow.decoded_programs(text, python)
        if found is None:
            return [self._not_followed(unit, 0, "The names in this file are nested or repeated so often that the scanner stopped following where its "
                                                "decoded text goes. The other checks looked at the whole file.")]
        for runs, decodes, name in found[:50]:
            line, col = unit.line_col(runs)
            here, there = unit.report_line(line), unit.report_line(unit.line_col(decodes)[0])
            if (rule.id, here) in seen or (rule.id, there) in seen:
                continue
            seen.add((rule.id, here))
            out.append(_at(Finding(
                rule_id=rule.id, title=rule.title, severity=rule.severity, category=rule.category, path=unit.path, line=here,
                column=0 if unit.parent_line else col, confidence="high", origin=unit.origin,
                snippet=visible(clip_around(unit.line_text(line), col - 1, col + 40), 400),
                message=("This line runs text that was decoded in line %d%s. " % (there, " and handed over by '%s'" % visible(name, 60) if name else "")) + rule.description,
                remediation=rule.remediation, references=rule.references, capabilities=list(rule.caps)), min(runs, decodes), max(runs, decodes)))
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

    @staticmethod
    def _not_followed(unit: TextUnit, offset: int, why: str) -> Finding:
        line, col = unit.line_col(offset)
        return _at(Finding(rule_id="COVERAGE-PARTIAL", title="File only partially scanned", severity="medium", category="filesystem", path=unit.path,
                           line=unit.report_line(line), column=0 if unit.parent_line else col, confidence="high", origin=unit.origin,
                           snippet=visible(clip_around(unit.line_text(line), col - 1, col + 40), 300), message=why, references=_refs("filesystem")), offset)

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
            if d.cut:
                out.append(self._not_followed(unit, d.offset, "There is more encoded data here than the scanner decodes. The rest was not looked at."))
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
