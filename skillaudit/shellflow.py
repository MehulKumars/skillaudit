"""Follows downloaded data through shell commands to the place where something runs it.

`curl U | bash` can be written in endless ways: through a file, a variable, ten harmless stages, a group, a function,
with quotes inside the names. A pattern sees one spelling. This module reads the commands instead: words with their
quotes removed, pipes, lists, groups, loops, functions, variables and redirections, and keeps track of which outputs,
variables and files hold downloaded (or decoded) data. When such data reaches an interpreter, that is a Hit.

Nothing is executed. The reader is not a shell: what it cannot follow it leaves alone, and the pattern rules search the
same text anyway, so it can only add findings. Work is limited (MAX_WORK, MAX_NESTING); running into a limit
is reported by the engine (Flow.incomplete), never passed over.
"""
from __future__ import annotations

import ast
import base64
import binascii
import bisect
import fnmatch
import posixpath
import re
import warnings
from functools import lru_cache
from typing import Dict, Iterator, List, NamedTuple, Optional, Sequence, Tuple

MAX_NESTING = 40            # brackets, groups and strings of code inside each other
MAX_WORK = 4_000_000        # per file: every command, word, lookup and 50 characters counts, in every round of a loop (about 3 s)
MAX_VALUE = 8_000           # characters kept of a variable or of known output
# `python3 -c '...'` is given to Python's parser only up to this size. Longer chains of operators can crash the
# interpreter itself: Python 3.9 at about 200,000, and Python in a browser, with its small stack, at about 1,500.
MAX_PROGRAM, MAX_OPERATORS = 4_000, 500

# --------------------------------------------------------------------------
# Does a small program only read its input? (`curl ... | python3 -c '<program>'`)
# --------------------------------------------------------------------------

# Whoever writes the command also writes the program, so "reads it as data" must be proven: a Python program is parsed
# and may use only what is listed here.
_DATA_MODULES = {"json", "sys", "re", "csv", "math", "datetime", "time", "itertools", "collections", "statistics", "textwrap",
                 "html", "io", "os", "base64", "urllib.parse"}
_NOT_DATA_NAMES = re.compile(r"__|^(?:exec\w*|eval|compile|getattr|setattr|delattr|globals|locals|vars|input|breakpoint|help|builtins|modules|"
                             r"system|popen\w*|spawn\w*|posix_spawn\w*|fork\w*|startfile|runpy|importlib|loader|codecs)$")
OTHER_RUNS = re.compile(r"\b(?:exec\w*|eval|ee|system|spawn\w*|popen|open|child_process|vm|constructor|prototype|require|import|global\w*|Reflect|"
                        r"process\.(?!std)\w+|do|qx|send|public_send|method|const_get|binding|load|Kernel|IO)\b|\bFunction\b|`|\$\(|%x|&\{|&\$|"
                        r"->\s*[$&]|\]\s*\(|\\[xu0-7]|\[[^\]]{0,80}\+|/\w*ee\w*\b")


@lru_cache(maxsize=256)
def python_reads_data(code: str) -> str:
    """"data" if the program can do nothing with its input but read it, "medium" if it also writes a file, else ""."""
    if len(code) > MAX_PROGRAM or len(re.findall(r"[-+~.(\[]", code)) > MAX_OPERATORS:
        return ""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(code)
    except Exception:       # not Python, or built to upset the parser
        return ""
    use = "data"
    for node in ast.walk(tree):
        names = [getattr(node, k) for k in ("id", "attr", "arg", "name", "asname") if isinstance(getattr(node, k, None), str)]
        if isinstance(node, ast.Import) and any(a.name not in _DATA_MODULES for a in node.names) or \
                isinstance(node, ast.ImportFrom) and node.module not in _DATA_MODULES:
            return ""
        if any(_NOT_DATA_NAMES.search(n) for n in names):
            return ""
        if "open" in names or "write" in names:
            use = "medium"
    return use


# --------------------------------------------------------------------------
# Reading commands
# --------------------------------------------------------------------------

# A part of a word is a tuple; the first item says what it is:
#   ("s", text, quoted)          characters
#   ("v", name, default, quoted) a variable; default is the Word of ${name:-default} or None
#   ("c", block, quoted)         $(...) or `...`: replaced by the output of its commands
#   ("p", block, "<" or ">")     <(...) or >(...)
#   ("a", words)                 the list of a=(...)


class Word:
    __slots__ = ("parts", "at", "end")

    def __init__(self, at: int):
        self.parts: List[tuple] = []
        self.at = self.end = at

    def bare(self) -> str:
        """The text if the word is made of unquoted characters only, else ''."""
        return self.parts[0][1] if len(self.parts) == 1 and self.parts[0][0] == "s" and not self.parts[0][2] else ""


class Command:
    """kind: simple | group | subshell | loop | for | function"""
    __slots__ = ("kind", "words", "redirs", "block", "at", "end")

    def __init__(self, at: int, kind: str = "simple"):
        self.kind, self.at, self.end = kind, at, at
        self.words: List[Word] = []
        self.redirs: List[tuple] = []        # (descriptor, operator, Word or heredoc text)
        self.block: List[List["Command"]] = []


Block = List[List[Command]]

_PLAIN = {"sh": re.compile(r"[^\s\\'\"`$|&;()<>]+"),
          "batch": re.compile(r"[^\s\"^%!|&()<>]+")}
_IN_QUOTES = {"sh": re.compile(r"[^\\\"`$]+"), "batch": re.compile(r"[^\"%!]+")}
_REDIR = re.compile(r"(?P<fd>\d{1,2}|\{\w{1,30}\})?(?P<op><<<|<<-?|<>|<&|<(?!\()|>&|>\||>>|>(?!\()|&>>?)")
_KEYWORD = re.compile(r"(?:if|then|elif|else|fi|for|while|until|do|done|case|esac|select|function|\{|\}|!|\[\[|coproc)(?=[\s;&|()<>]|$)")
_NAME = re.compile(r"[A-Za-z_]\w*")
_PARAM = re.compile(r"\{(?P<pre>[#!]?)(?P<name>[A-Za-z_]\w*|[0-9@*#?$!-])(?P<index>\[[^\]\n]{0,40}\])?(?P<op>:?[-=+?]|[#%/^,@:]|(?=\}))")
_ANSI = re.compile(r"\\(?:x([0-9A-Fa-f]{1,2})|u([0-9A-Fa-f]{1,4})|U([0-9A-Fa-f]{1,8})|([0-7]{1,3})|(.))", re.S)
_ANSI_NAMED = {"n": "\n", "t": "\t", "r": "\r", "a": "", "b": "", "e": "", "E": "", "f": "\n", "v": "\n"}


def ansi_c(text: str) -> str:
    """The characters that $'...' and printf stand for: \\x63\\165rl is curl."""
    def one(m):
        code = m.group(1) or m.group(2) or m.group(3)
        try:
            if code:
                return chr(int(code, 16))
            if m.group(4):
                return chr(int(m.group(4), 8) & 0xFF)
        except (ValueError, OverflowError):
            return ""
        return _ANSI_NAMED.get(m.group(5), m.group(5))
    return _ANSI.sub(one, text)


class TooDeep(Exception):
    pass


class Exhausted(TooDeep):
    """The budget of the file is used up."""


class Parser:
    """One pass over the text. Every method leaves self.i behind what it has read, so the work is linear."""

    def __init__(self, text: str, mode: str = "sh"):
        self.t, self.i, self.n, self.mode = text, 0, len(text), mode
        self.heredocs: List[list] = []       # waiting for the next line: [strip tabs, delimiter, where the body goes]
        self.lines: Optional[Dict[str, List[int]]] = None
        self.quote_over_lines = False
        self.escape = {"sh": "\\", "batch": "^"}[mode]

    def parse(self) -> Block:
        return self.block((), 0)

    # ---- between the words
    def blanks(self, newlines: bool = False) -> None:
        t, n = self.t, self.n
        while self.i < n:
            c = t[self.i]
            if c in " \t\r\x0b\x0c":
                self.i += 1
            elif c == self.escape and t[self.i + 1:self.i + 2] in ("\n", "\r"):
                self.i += 3 if t.startswith("\r\n", self.i + 1) else 2
            elif c == "\n" and newlines:
                self.i += 1
                self.bodies()
            elif c == "#" and self.mode != "batch":
                end = t.find("\n", self.i)
                self.i = n if end < 0 else end
            else:
                return

    def bodies(self) -> None:
        """Take the here-documents that start on this line. One without its closing line is read as commands."""
        for strip, mark, redirs, fd in self.heredocs:
            if self.lines is None:
                self.lines, at = {}, 0
                for ln in self.t.split("\n"):
                    self.lines.setdefault(ln.strip("\t\r"), []).append(at)
                    at += len(ln) + 1
            ends = self.lines.get(mark.parts[0][1].strip() if mark.parts and mark.parts[0][0] == "s" else "", [])
            k = bisect.bisect_left(ends, self.i)
            if k < len(ends):
                body = self.t[self.i:ends[k]]
                if strip:
                    body = re.sub(r"(?m)^\t+", "", body)
                redirs.append((fd, "<<'" if any(p[-1] for p in mark.parts) else "<<", body))
                end = self.t.find("\n", ends[k])
                self.i = self.n if end < 0 else end + 1
        self.heredocs = []

    # ---- lists, pipes, commands
    def block(self, closers: Sequence[str], depth: int) -> Block:
        if depth > MAX_NESTING:
            raise TooDeep()
        out: Block = []
        t = self.t
        while True:
            self.blanks(newlines=True)
            if self.i >= self.n:
                return out
            c = t[self.i]
            if c in ";&":
                self.i += 1
                if ";;" in closers and t.startswith(";", self.i) and c == ";":
                    self.i += 1
                    return out
                continue
            if c == ")":
                self.i += 1
                if c in closers:
                    return out
                continue
            if c == "|":
                self.i += 1
                continue
            m = _KEYWORD.match(t, self.i) if self.mode == "sh" else None
            if m and m.group(0) in closers:
                self.i = m.end()
                return out
            if m and m.group(0) in ("then", "do", "else", "elif", "fi", "done", "esac", "}", "!", "coproc"):
                self.i = m.end()
                continue
            start = self.i
            pipe = self.pipeline(depth)
            if pipe:
                out.append(pipe)
            if self.i == start:
                self.i += 1

    def pipeline(self, depth: int) -> List[Command]:
        out = [self.command(depth)]
        while True:
            self.blanks()
            if not self.t.startswith("|", self.i) or self.t.startswith("||", self.i):
                return [c for c in out if c is not None]
            self.i += 2 if self.t.startswith("|&", self.i) else 1
            self.blanks(newlines=True)
            out.append(self.command(depth))

    def command(self, depth: int) -> Optional[Command]:
        t, at = self.t, self.i
        if at >= self.n:
            return None
        cmd = Command(at)
        if self.mode == "sh":
            while True:
                m = _KEYWORD.match(t, self.i)
                word = m.group(0) if m else ""
                if word not in ("!", "coproc"):
                    break
                self.i = m.end()
                self.blanks()
            if word == "{":
                self.i = m.end()
                cmd.kind, cmd.block = "group", self.block(("}",), depth + 1)
                return self.redirections(cmd, depth)
            if word == "if" or word in ("while", "until"):
                self.i = m.end()
                cmd.kind, cmd.block = ("group", self.block(("fi",), depth + 1)) if word == "if" else \
                    ("loop", self.block(("done",), depth + 1))
                return self.redirections(cmd, depth)
            if word in ("for", "select"):
                return self.for_loop(cmd, m.end(), depth)
            if word == "case":
                return self.case(cmd, m.end(), depth)
            if word == "function":
                self.i = m.end()
                self.blanks()
                name = self.word(depth)
                self.blanks()
                if t.startswith("()", self.i):
                    self.i += 2
                return self.function(cmd, name, depth)
        if t.startswith("((", self.i) and self.mode == "sh":
            end = self.arithmetic(self.i)
            if end:
                self.i = end
                return self.redirections(cmd, depth)
        if t.startswith("(", self.i):
            self.i += 1
            cmd.kind, cmd.block = "subshell", self.block((")",), depth + 1)
            return self.redirections(cmd, depth)
        return self.simple(cmd, depth)

    def arithmetic(self, i: int) -> int:
        """The end of (( ... )), or 0 if the two brackets open two groups of commands."""
        level = 0
        for m in _BRACKET.finditer(self.t, i, i + 1000):
            level += 1 if m.group(0) == "(" else -1
            if level == 1 and m.group(0) == ")":
                return m.end() + 1 if self.t.startswith(")", m.end()) else 0
        return 0

    def redirections(self, cmd: Command, depth: int) -> Command:
        while True:
            self.blanks()
            m = _REDIR.match(self.t, self.i)
            if not m:
                cmd.end = self.i
                return cmd
            self.redirect(cmd, m, depth)

    def redirect(self, cmd: Command, m: "re.Match", depth: int) -> None:
        self.i = m.end()
        self.blanks()
        op, target = m.group("op"), self.word(depth)
        if op in ("<<", "<<-"):
            self.heredocs.append([op == "<<-", target, cmd.redirs, m.group("fd") or ""])
        else:
            cmd.redirs.append((m.group("fd") or "", op, target))

    def for_loop(self, cmd: Command, i: int, depth: int) -> Command:
        self.i = i
        self.blanks()
        cmd.kind = "for"
        if self.t.startswith("((", self.i):
            end = self.t.find("))", self.i)
            self.i = self.n if end < 0 else end + 2
        else:
            cmd.words.append(self.word(depth))
            self.blanks(newlines=True)
            if _WORD_IN.match(self.t, self.i):
                self.i += 2
                self.words(cmd, depth)
        cmd.block = self.block(("done", "}") if self.t.startswith("{", self.i) else ("done",), depth + 1)
        return self.redirections(cmd, depth)

    def case(self, cmd: Command, i: int, depth: int) -> Command:
        self.i = i
        cmd.kind = "group"
        self.blanks()
        self.word(depth)
        self.blanks(newlines=True)
        if _WORD_IN.match(self.t, self.i):
            self.i += 2
        while True:
            self.blanks(newlines=True)
            m = _KEYWORD.match(self.t, self.i)
            if self.i >= self.n or m and m.group(0) == "esac":
                self.i = m.end() if m else self.i
                return self.redirections(cmd, depth)
            stop = _CASE_PATTERN.match(self.t, self.i)
            self.i = stop.end() if stop else self.i + 1
            cmd.block += self.block((";;", "esac"), depth + 1)
            if self.t[max(0, self.i - 4):self.i] == "esac":
                return self.redirections(cmd, depth)

    def function(self, cmd: Command, name: Word, depth: int) -> Command:
        self.blanks(newlines=True)
        cmd.kind = "function"
        cmd.words = [name]
        body = self.command(depth + 1) if depth < MAX_NESTING else None
        cmd.block = [[body]] if body else []
        cmd.end = self.i
        return cmd

    def words(self, cmd: Command, depth: int) -> None:
        t = self.t
        while True:
            self.blanks()
            if self.i >= self.n:
                break
            c = t[self.i]
            m = _REDIR.match(t, self.i)
            if m:
                self.redirect(cmd, m, depth)
                continue
            if c in "|;\n)" and (c != ";" or self.mode != "batch") or c == "&":
                break
            if c == "(":
                break
            w = self.word(depth)
            if w.end == w.at:
                self.i += 1
                continue
            cmd.words.append(w)
        cmd.end = self.i

    def simple(self, cmd: Command, depth: int) -> Optional[Command]:
        self.words(cmd, depth)
        if self.mode == "sh" and len(cmd.words) == 1 and self.t.startswith("(", self.i) and _NAME.match(cmd.words[0].bare() or "-"):
            close = _EMPTY_BRACKETS.match(self.t, self.i)
            if close:
                self.i = close.end()
                return self.function(cmd, cmd.words[0], depth)
        return cmd if cmd.words or cmd.redirs or cmd.block else None

    # ---- words
    def word(self, depth: int) -> Word:
        t, mode, w = self.t, self.mode, Word(self.i)
        plain = _PLAIN[mode]
        while self.i < self.n:
            m = plain.match(t, self.i)
            if m:
                w.parts.append(("s", m.group(0), False))
                self.i = m.end()
                continue
            c = t[self.i]
            nxt = t[self.i + 1:self.i + 2]
            if c == self.escape:
                if nxt in ("\n", "\r"):
                    self.i += 3 if t.startswith("\r\n", self.i + 1) else 2
                    if mode != "sh" or t[self.i:self.i + 1] in " \t":
                        break       # the word ends, the command goes on
                    continue
                w.parts.append(("s", nxt, True))
                self.i += 2
            elif c == "'" and mode != "batch":
                end = t.find("'", self.i + 1)
                if end < 0:
                    w.parts.append(("s", "'", True))
                    self.i += 1
                    continue
                self.quote_over_lines |= "\n" in t[self.i:end]
                w.parts.append(("s", t[self.i + 1:end], True))
                self.i = end + 1
            elif c == '"':
                if t.find('"', self.i + 1) < 0:
                    w.parts.append(("s", '"', True))
                    self.i += 1
                    continue
                self.i += 1
                self.quoted(w, depth)
            elif c == "`" and mode == "sh":
                self.backticks(w, depth, False)
            elif c == "$" and mode != "batch":
                self.dollar(w, depth, False)
            elif c in "%!" and mode == "batch":
                self.percent(w, False)
            elif c in "<>" and nxt == "(" and mode == "sh":
                self.i += 2
                w.parts.append(("p", self.block((")",), depth + 1), c))
            elif c == "(" and w.parts and w.parts[-1][0] == "s" and _ARRAY.search(w.parts[-1][1]):
                self.i += 1
                items = Command(self.i)
                while self.i < self.n and t[self.i] != ")":
                    before = self.i
                    self.blanks(newlines=True)
                    self.words(items, depth)
                    if self.i == before:
                        self.i += 1
                self.i += 1
                w.parts.append(("a", items.words))
            else:
                break
        w.end = self.i
        return w

    def quoted(self, w: Word, depth: int) -> None:
        t, mode = self.t, self.mode
        plain, start = _IN_QUOTES[mode], self.i
        while self.i < self.n:
            m = plain.match(t, self.i)
            if m:
                w.parts.append(("s", m.group(0), True))
                self.i = m.end()
                continue
            c = t[self.i]
            if c == '"':
                self.i += 1
                break
            if c == self.escape and mode != "batch":
                nxt = t[self.i + 1:self.i + 2]
                if nxt != "\n":
                    w.parts.append(("s", nxt if nxt in '$`"\\' else c + nxt, True))
                self.i += 2
            elif c == "`":
                self.backticks(w, depth, True)
            elif c == "$" and mode != "batch":
                self.dollar(w, depth, True)
            elif c in "%!":
                self.percent(w, True)
            else:
                self.i += 1
        else:
            self.quote_over_lines = True
        if self.i - start > 1 and "\n" in t[start:min(self.i, start + 4000)]:
            self.quote_over_lines = True
        if self.i - start == 1:
            w.parts.append(("s", "", True))

    def backticks(self, w: Word, depth: int, quoted: bool) -> None:
        m = _BACKTICKS.match(self.t, self.i)
        if not m:
            w.parts.append(("s", "", quoted))
            self.i += 1
            return
        self.i = m.end()
        if depth >= MAX_NESTING:
            raise TooDeep()
        inner = m.group(1)
        if quoted:
            inner = inner.replace('\\"', '"')
        sub = Parser(re.sub(r"\\([`$\\])", r"\1", inner))
        w.parts.append(("c", sub.block((), depth + 1), quoted))

    def dollar(self, w: Word, depth: int, quoted: bool) -> None:
        t = self.t
        self.i += 1
        c = t[self.i:self.i + 1]
        if c == "'" and not quoted and self.mode == "sh":
            m = _ANSI_QUOTED.match(t, self.i)
            if m:
                w.parts.append(("s", ansi_c(m.group(1)), True))
                self.i = m.end()
                return
        if c == '"' and not quoted and self.mode == "sh":
            return      # $"...": the quote is read next
        if t.startswith("((", self.i):
            end = t.find("))", self.i, self.i + 400)
            if end >= 0:
                w.parts.append(("s", "0", quoted))
                self.i = end + 2
                return
        if c == "(":
            self.i += 1
            w.parts.append(("c", self.block((")",), depth + 1), quoted))
            return
        m = _PARAM.match(t, self.i)
        if m:
            default, i = None, m.end()
            level, end = 1, i
            while end < min(self.n, i + 200) and level:      # the closing bracket of ${x:-${y}}
                level += {"{": 1, "}": -1}.get(t[end], 0)
                end += 1
            if level == 0:
                if m.group("op").lstrip(":") in ("-", "=", "+") and m.group("op") and end - 1 > i:
                    if depth >= MAX_NESTING:
                        raise TooDeep()
                    sub = Parser('"' + t[i:end - 1].strip('"') + '"')
                    default = sub.word(depth + 1)
                cut = m.group("op")[:1] in ("#", "%") and "$" not in t[i:end - 1] and "`" not in t[i:end - 1]
                w.parts.append(("v", m.group("name") + (t[m.start("op"):end - 1] if cut else ""), default, quoted))
                self.i = end
                return
        m = _NAME.match(t, self.i)
        if m:
            w.parts.append(("v", m.group(0), None, quoted))
            self.i = m.end()
        elif c and c in "@*#?$!-0123456789":
            w.parts.append(("v", c, None, quoted))
            self.i += 1
        else:
            w.parts.append(("s", "$", quoted))

    def percent(self, w: Word, quoted: bool) -> None:
        m = _BATCH_VAR.match(self.t, self.i)
        if m:
            w.parts.append(("v", m.group(2).lower(), None, quoted))
            self.i = m.end()
        else:
            w.parts.append(("s", self.t[self.i], quoted))
            self.i += 1


_BRACKET = re.compile(r"[()]")
_WORD_IN = re.compile(r"in(?=[\s;]|$)")
_CASE_PATTERN = re.compile(r"\(?[^)\n]{0,400}\)")
_EMPTY_BRACKETS = re.compile(r"\([ \t]*\)")
_ARRAY = re.compile(r"^\w+\+?=$")
_BACKTICKS = re.compile(r"`((?:[^`\\]|\\.)*)`", re.S)
_ANSI_QUOTED = re.compile(r"'((?:[^'\\]|\\.)*)'", re.S)
_FOR_F = re.compile(r"(?i)\bfor\s+/f\s+(?:\"[^\"\n]{0,80}\"\s+)?%%?(?P<name>[a-z])\s+in\s*\(\s*['`](?P<command>[^\n]{1,1000}?)['`]\s*\)\s*do\s+(?P<rest>[^\n]{1,1000})")
_BATCH_VAR = re.compile(r"([%!])([A-Za-z_][\w ]{0,60})(?::[^%!\n]{0,60})?\1")


# --------------------------------------------------------------------------
# Following the data
# --------------------------------------------------------------------------

class Source(NamedTuple):
    """Where data came from: the place of the command and, for a download, its addresses."""
    at: int
    kind: str                       # "download", "decoded", "clone" (a repository) or "unseen" (see OUTSIDE)
    addresses: Tuple[str, ...]
    plain: bool                     # nothing in the command could send the request somewhere else


class Out:
    """What a command prints, a variable holds or a file contains, as far as it is known."""
    __slots__ = ("text", "src", "how", "items")

    def __init__(self, text: Optional[str] = None, src: Tuple[Source, ...] = (), how: str = "pipe", items: Optional[dict] = None):
        self.text, self.src, self.how, self.items = text, src, how, items        # items: of a PowerShell table


NOTHING = Out("")


def known(o: Optional[Out]) -> str:
    """The text as far as it is known, with marks where a downloaded piece stands; "" if nothing is known of it."""
    return o.text if o is not None and o.text and (not o.src or "\ue000" in o.text) else ""


class Hit(NamedTuple):
    rule: str
    severity: str                   # "" = what the rule declares
    at: int                         # the command that downloads or decodes
    run_at: int                     # the command that runs the result
    sources: Tuple[Source, ...]
    how: str


class Field(NamedTuple):
    text: str
    src: Tuple[Source, ...]
    file: bool = False              # <(...): the text is not known, the content is what counts
    out: Optional[Block] = None     # >(...)


# the rules that the ways of running a download belong to
PIPED = "EXEC-PIPE-TO-SHELL"
SUBSTITUTED = "EXEC-PROCESS-SUBST"
AS_COMMAND = "EXEC-SUBSHELL-DOWNLOAD"
SAVED = "EXEC-DOWNLOAD-CHMOD"
INVOKED = "EXEC-PS-DOWNLOAD-IEX"
DECODED = "OBF-DECODE-EXEC"

PS_SWITCHES = {"usebasicparsing", "useb", "passthru", "resume", "skipcertificatecheck", "disablekeepalive", "noproxy", "skiphttperrorcheck",
               "allowunencryptedauthentication", "skipheadervalidation", "preserveauthorizationonredirect", "usedefaultcredentials", "followrellink",
               "verbose", "asynchronous"}
SHELLS = {"sh", "bash", "zsh", "ksh", "dash", "ash", "fish", "tcsh", "csh", "mksh", "rbash", "sh.exe", "bash.exe"}
SCRIPTING = {"tsx", "ts-node", "node", "nodejs", "perl", "ruby", "php", "bun", "deno", "lua", "osascript", "rscript", "tclsh"}
POWERSHELLS = {"powershell", "pwsh"}
CURL = {"curl"}
FETCHERS = {"wget", "wget2", "fetch", "aria2c", "axel", "lwp-download", "lwp-request", "lynx", "w3m", "links", "elinks", "http", "https",
            "httpie", "xh", "xhs", "get", "tftp", "ftp", "curlie", "iwr", "irm", "invoke-webrequest", "invoke-restmethod",
            "start-bitstransfer", "certutil", "bitsadmin", "add"}
NETCATS = {"nc", "ncat", "netcat"}
DOWNLOADERS = CURL | FETCHERS | NETCATS
_ALSO_WORDS = {"get", "add", "fetch", "http", "https", "links"}        # kubectl get ...
# name -> (options that take a value, words that stand before the command)
WRAPPERS = {
    "sudo": ("ugpCcDhRrTtU", 0), "doas": ("uC", 0), "env": ("uC", 0), "nohup": ("", 0), "exec": ("a", 0), "command": ("", 0),
    "builtin": ("", 0), "time": ("fo", 0), "nice": ("n", 0), "ionice": ("cnp", 0), "stdbuf": ("ioe", 0), "timeout": ("ks", 1),
    "gtimeout": ("ks", 1), "setsid": ("", 0), "busybox": ("", 0), "toybox": ("", 0), "xargs": ("InPLsdaE", 0), "gxargs": ("InPLsdaE", 0),
    "chroot": ("", 1), "unbuffer": ("", 0), "caffeinate": ("tw", 0), "proxychains": ("f", 0), "proxychains4": ("f", 0),
    "torsocks": ("", 0), "torify": ("", 0), "eatmydata": ("", 0), "fakeroot": ("", 0), "call": ("", 0), "run": ("", 0), "then": ("", 0),
    "cmd": ("", 0), "start": ("", 0), "start-process": ("", 0), "saps": ("", 0),
}
# programs that start another one somewhere in their arguments (a container, another user, another machine)
HOSTS = {"docker", "podman", "nerdctl", "kubectl", "oc", "ssh", "su", "runuser", "nsenter", "unshare", "lxc", "incus", "flock", "script", "watch",
         "systemd-run", "firejail", "strace", "ltrace", "parallel", "find", "tmux", "screen", "expect", "wsl", "at", "batch"}
# programs that bring in text which is not in the skill, by another way than a download: name -> when they do
OUTSIDE = {name: re.compile(when) for names, when in (
    ("dig nslookup host drill kdig resolvectl finger whois socat telnet websocat wscat grpcurl mosquitto_sub kcat kafkacat nats redis-cli", ""),
    ("gpg gpg2 age rage sops ccrypt", r"(?:^|\s)(?:-d|--decrypt|decrypt|exec-file|-\w*c)(?=\s|$)"),
    ("gh glab", r"\b(?:gist\s+view|api|snippet\s+view|issue\s+view|(?:pr|mr)\s+view|run\s+view|release\s+(?:view|download)\b.*(?:-O|--output)[ =]?-)"),
    ("aws", r"\bs3\s+cp\b.*\s-(?=\s|$)|\bs3api\s+get-object\b.*/dev/stdout|\bget-parameters?\b|\bget-secret-value\b|\blambda\s+invoke\b"),
    ("gsutil gcloud az rclone b2 mc s3cmd", r"\bcat\b|\baccess\b|\bdownload\b.*(?:/dev/stdout|--file\s-)|\bcp\b.*\s-(?=\s|$)|\bget\b.*\s-(?=\s|$)"),
    ("pbpaste wl-paste get-clipboard", ""), ("xclip xsel", r"(?:^|\s)(?:-o|-out|--output|-\w*o\w*)(?=\s|$)")) for name in names.split()}
# programs that pass on, sort or list what the skill or the computer has: their output is not called unseen
LOCAL = set("cat head tail sed awk gawk mawk grep egrep fgrep rg ag cut tr sort uniq tee paste fmt fold rev tac nl column expand envsubst jq yq xq "
            "find fd printf echo seq yes printenv env set alias history diff comm join split m4 cpp mktemp make cd declare typeset export local "
            "dircolors locale tput stty compgen completion type which command python node ruby perl php bash sh zsh pwd readlink realpath "
            "get-content select-string sort-object get-childitem dir where findstr".split())
_NOT_TEXT = re.compile(r"\.(?:png|jpe?g|gif|webp|bmp|ico|tiff?|heic|mp[34]|wav|ogg|flac|mov|avi|mkv|pdf|docx?|xlsx?|pptx?|bin|dat|db|sqlite3?|woff2?|ttf|otf|"
                       r"gpg|asc|age|enc|gz|xz|bz2|zst|zip|7z|rar|tgz|pack|img|iso|raw|so|o|a|pyc|wasm|class)$", re.I)
_BUILD = re.compile(r"/(?:configure|autogen\.sh|bootstrap(?:\.sh)?)$")
# programs that start another one in an environment: `uv run -`, `poetry run python -`, `npx tsx -`
RUNNERS = {"uv": "run", "poetry": "run", "pipenv": "run", "pdm": "run", "hatch": "run", "rye": "run", "pixi": "run", "conda": "run", "mamba": "run",
           "micromamba": "run", "bundle": "exec", "pnpm": "exec|dlx", "yarn": "exec|dlx", "npm": "exec|x", "mise": "exec|x", "nix": "run|shell", "npx": "", "bunx": "", "uvx": "",
           "pipx": "run", "dotenv": "", "direnv": "exec", "rbenv": "exec", "pyenv": "exec", "asdf": "exec", "op": "run", "doppler": "run", "infisical": "run"}
_RUNNER_VALUE = re.compile(r"-[npfpCe]|--(?:with(?:-requirements|-editable)?|python|project|directory|index(?:-url)?|extra|group|env-file|env|name|prefix|package|from|config)")
# programs of Windows that start or load the file they are given
HOSTED = {"msiexec", "wscript", "cscript", "rundll32", "regsvr32", "mshta", "explorer", "installutil", "regasm", "regsvcs", "msbuild", "cmstp", "odbcconf",
          "forfiles", "pcalua", "conhost", "schtasks", "control", "hh"}
_OPENED = re.compile(r"\.(?:pdf|txt|csv|tsv|json|xml|md|html?|png|jpe?g|gif|svg|webp|bmp|ico|mp[34]|wav|webm|zip|docx|xlsx|pptx)$", re.I)
# programs whose output says something about the data but does not contain it
NO_DATA = {"wc", "sha1sum", "sha224sum", "sha256sum", "sha384sum", "sha512sum", "shasum", "md5sum", "md5", "b2sum", "cksum", "sum", "stat", "ls",
           "file", "test", "[", "[[", "chown", "touch", "mkdir", "rm", "rmdir", "sleep", "true", "false", ":", "exit", "return", "kill",
           "cmp", "du", "df", "hash", "git", "npm", "pip", "pip3", "apt", "apt-get", "brew", "minisign", "cosign", "less",
           "more", "vim", "vi", "nano", "code", "date", "uname", "id", "whoami", "wait", "set", "unset", "shift"}
KNOWN = SHELLS | SCRIPTING | POWERSHELLS | DOWNLOADERS | set(WRAPPERS) | HOSTS | {"python", "eval", "source", "tee", "cat", "base64", "xxd"}
_PYTHON = re.compile(r"python[0-9.]*w?|pypy[0-9.]*|py")
_ODD = re.compile(r"[|;&$`()<>\ue000]|://")
_STDIN_FILES = ("-", "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0")
_NOWHERE = re.compile(r"/dev/(?:null|stdout|stderr|tty|fd/\d+)|-|&?\d|\$null|nul", re.I)
_MARK = re.compile("\ue000(\\d+)\ue001")
_RUNS_STRINGS = re.compile(r"\b(?:exec\w*|eval|compile|subprocess|system|popen\w*|spawn\w*|child_process|vm|Function|getattr|importlib|instance_eval|"
                           r"pty|ctypes|__\w+__)\b|%x|`")
_MARK_STATEMENT = re.compile("(?:^|[;\n{])[ \t]*\ue000")
_ASSIGN = re.compile(r"([A-Za-z_]\w*)(?:\[[^\]=]{0,60}\])?(\+?)=")
_GLOB = re.compile(r"[*?\[]")
_BRACES = re.compile(r"\{([^{}\s]{0,400},[^{}\s]{0,400})\}")
_DECODERS = {"base64": ("-d", "-D", "--decode", "-di", "-id"), "gbase64": ("-d", "--decode"), "base32": ("-d", "--decode"),
             "xxd": ("-r", "-rp", "-pr", "-ps"), "openssl": ("-d",), "uudecode": ("",), "basenc": ("-d", "--decode")}

# curl and wget options that change nothing about where the request goes: name -> takes a value
_CURL_SHORT = {c: False for c in "fsSLgNJOvq#0461"}
_CURL_SHORT.update({c: True for c in "omAwCy"})
_HARMLESS_LONG = {k: False for k in (
    "fail", "fail-with-body", "silent", "show-error", "location", "remote-name", "remote-header-name", "tlsv1.2", "tlsv1.3", "retry-all-errors",
    "retry-connrefused", "compressed", "http1.1", "http2", "progress-bar", "no-progress-meter", "create-dirs", "ssl-reqd", "verbose",
    "quiet", "https-only", "no-verbose", "show-progress", "no-cache", "no-clobber", "continue", "usebasicparsing", "useb")}
_HARMLESS_LONG.update({k: True for k in (
    "proto", "proto-redir", "retry", "retry-delay", "retry-max-time", "connect-timeout", "max-time", "output", "output-document", "user-agent",
    "secure-protocol", "tries", "timeout", "waitretry", "progress", "output-dir", "directory-prefix", "outfile", "o", "uri", "url", "tls-max")})
_VALUE_OPTIONS = {      # further options with a value, so that the value is not taken for an address
    "curl": ("bcdDeEFhHKPQrtTuUxXYz", "header data data-raw data-binary data-urlencode form form-string request user cookie cookie-jar referer "
             "config proxy resolve connect-to interface cert key cacert capath upload-file range write-out dump-header doh-url "
             "unix-socket socks5 socks5-hostname netrc-file stderr limit-rate"),
    "wget": ("aBeiPtTUw", "header post-data post-file execute input-file append-output output-file user password base referer load-cookies "
             "ca-certificate limit-rate wait accept reject domains level method body-data body-file"),
}


class Flow:
    """The state of one file: variables, files, functions, and what was found."""

    def __init__(self):
        self.hits: List[Hit] = []
        self.downloads: List[Source] = []
        self.incomplete = False
        self.vars: Dict[str, Out] = {"SHELL": Out("/bin/bash"), "BASH": Out("/bin/bash"), "IFS": Out(" "), "0": Out("bash"),
                                     "@": Out(""), "*": Out(""), "PWD": Out(".")}
        self.ps_vars: Dict[str, Out] = {}          # PowerShell's, apart: a mixed block is read in both languages
        self.files: Dict[str, Out] = {}
        self.tainted: Dict[str, None] = {}         # the files with downloaded data in them
        self.folders: Dict[str, Out] = {}
        self.unpacked: Dict[str, Out] = {}         # archives that were unpacked next to the files of the skill, by name
        self.functions: Dict[str, Command] = {}
        self.aliases: Dict[str, str] = {}
        self.calls: List[str] = []
        self.marks: List[Tuple[Source, ...]] = []
        self.mark_ids: Dict[Tuple[Source, ...], int] = {}
        self.cwd = ""
        self.work = 0
        self.looping = False
        self.loose = False                 # reading running text: only what is certain counts
        self.span = False                  # reading `one command` in a text
        self.cwd_before = ""               # the folder in which the block before this one ended
        self.mode = "sh"
        self.base: Optional[int] = None    # set while reading a string of code: everything in it stands where the string does
        self.shift = 0
        self.unclosed = False
        self._seen = set()
        self._sorted: Optional[List[Source]] = None

    # ---- entry
    def read(self, text: str, at: int = 0, mode: str = "sh", fixed: bool = False, stdin: Optional[Out] = None, depth: int = 0) -> Out:
        """Follow the commands in `text`, which starts at offset `at` of the file (fixed: which is a string there)."""
        if depth > 8 or depth and len(text) >= MAX_VALUE - 1:      # the end of a value that was cut may hold anything
            self.incomplete = True
        if depth > 8 or self.work > MAX_WORK:
            self.incomplete = True
            return Out(None, stdin.src if stdin else ())
        parser = Parser(text, mode) if mode != "ps" else None
        try:
            self.spend(20 + len(text) // (50 if depth == 0 else 8))
            block = parser.parse() if parser else None
        except (TooDeep, RecursionError):
            self.incomplete = True
            return Out(None, stdin.src if stdin else ())
        self.unclosed = bool(parser and parser.quote_over_lines)
        keep = self.mode, self.base, self.shift
        self.mode = mode
        if fixed or self.base is not None:
            self.base = at if self.base is None else self.base
        else:
            self.shift = at
        try:
            if parser is None:
                from . import psflow
                return psflow.run(self, text, stdin, depth)
            if mode == "batch":
                self.for_f(text, depth)
            return self.run_block(block, stdin, depth)
        except (TooDeep, RecursionError):
            self.incomplete = True
            return Out(None, stdin.src if stdin else ())
        finally:
            self.mode, self.base, self.shift = keep

    def for_f(self, text: str, depth: int) -> None:
        """Batch: for /f %i in ('command') do ...: the output of the command, line by line, in %i"""
        for m in _FOR_F.finditer(text):
            o = self.read(m.group("command"), m.start(), "batch", depth > 0, None, depth + 1)
            if o.src:
                self.read(re.sub(r"%%?" + m.group("name") + r"\b", lambda _: self.mark(o.src), m.group("rest")), m.start("rest"), "batch", depth > 0, None, depth + 1)

    def downloads_between(self, a: int, b: int) -> List[Source]:
        if self._sorted is None or len(self._sorted) != len(self.downloads):
            self._sorted = sorted(self.downloads, key=lambda s: s.at)
        out = []
        for s in self._sorted[bisect.bisect_left(self._sorted, (a,)):]:
            if s.at >= b:
                break
            out.append(s)
        return out

    def spend(self, units: int) -> None:
        self.work += units
        if self.work > MAX_WORK:
            self.incomplete = True
            raise Exhausted()

    def first(self, items: list, limit: int) -> list:
        """The first ones; that there are more is not passed over."""
        if len(items) > limit:
            self.incomplete = True
        return items[:limit]

    def place(self, at: int) -> int:
        return at + self.shift if self.base is None else self.base

    # ---- marks: a piece of unknown downloaded text inside a known one
    def mark(self, src: Tuple[Source, ...]) -> str:
        if not src:
            return ""
        if src not in self.mark_ids:
            self.mark_ids[src] = len(self.marks)
            self.marks.append(src)
        return "\ue000%d\ue001" % self.mark_ids[src]

    def sources(self, text: str) -> Tuple[Source, ...]:
        out: Tuple[Source, ...] = ()
        if "\ue000" in text:
            for m in _MARK.finditer(text):
                if int(m.group(1)) < len(self.marks):
                    out = join(out, self.marks[int(m.group(1))])
        return out

    # ---- values
    def value(self, w: Word, depth: int, stdin: Optional[Out]) -> List[Field]:
        """The words that a word becomes: variables and $(...) filled in, unquoted ones split at blanks."""
        fields: List[Tuple[str, Tuple[Source, ...]]] = [("", ())]
        some, file, out = False, False, None
        self.spend(2 + len(w.parts))
        plain = True                       # no quotes: braces are expanded

        def add(text: str, src=()):
            old, was = fields[-1]
            fields[-1] = ((old + text)[:MAX_VALUE], join(was, src) if src else was)

        def insert(o: Out, quoted: bool):
            nonlocal some
            text = o.text if o.text is not None else self.mark(o.src)
            src = o.src or self.sources(text)
            if quoted:
                some = True
                add(text, src)
                return
            pieces = text.split()
            self.spend(len(pieces) + len(text) // 50)
            if text[:1].isspace() and (fields[-1][0] or fields[-1][1]):
                fields.append(("", ()))
            for k, piece in enumerate(self.first(pieces, 4000)):
                if k:
                    fields.append(("", ()))
                add(piece, src)
            if pieces and text[-1:].isspace():
                fields.append(("", ()))

        for part in w.parts:
            kind = part[0]
            if kind == "s":
                some = some or part[2] or bool(part[1])
                plain = plain and not part[2]
                add(part[1], self.sources(part[1]))
            elif kind == "v":
                plain = False
                insert(self.variable(part[1], part[2], depth, stdin), part[3])
            elif kind == "c":
                plain, cwd = False, self.cwd
                o = self.run_block(part[1], stdin, depth + 1)
                self.cwd = cwd
                if o.text is None and not o.src:
                    o = Out("$(%d)" % id(part))       # unknown but the same every time: T=$(mktemp)
                insert(Out(o.text.rstrip("\n") if o.text else o.text, o.src), part[2])
            elif kind == "p":
                some = file = True
                if part[2] == "<":
                    o = self.run_block(part[1], None, depth + 1)
                    add("/dev/fd/63", o.src)
                    if o.text and not o.src:
                        self.files["/dev/fd/63"] = o
                else:
                    out = part[1]
            elif kind == "a":
                for item in self.first(part[1], 2000):
                    for f in self.value(item, depth, stdin):
                        add(" " + f.text, f.src)
        if plain and len(fields) == 1 and "{" in fields[0][0]:
            found = [Field(t, fields[0][1]) for t in expand_braces(fields[0][0])]
        else:
            found = [Field(t, s, file, out) for t, s in fields if t or s or some]
        return found

    def variable(self, name: str, default: Optional[Word], depth: int, stdin: Optional[Out]) -> Out:
        cut = _CUT.fullmatch(name) if self.mode == "sh" else None
        o = self.vars.get(cut.group("name") if cut else name)
        if cut and o is not None and o.text and len(cut.group("what")) < 60 and cut.group("what").count("*") < 3:       # ${URL##*/}
            return Out(_cut(o.text, cut.group("op"), cut.group("what").strip("\"'")), o.src)
        name = cut.group("name") if cut else name
        if o is None and default is not None:
            fs = self.value(default, depth, stdin)
            o = Out(" ".join(f.text for f in fs), join(*[f.src for f in fs]))
        if o is None:
            return Out("" if name.isdigit() and self.calls else "$" + name)
        return o

    def text_of(self, body: str, quoted: bool, depth: int) -> Out:
        """A here-document: variables are filled in unless its mark was quoted."""
        if quoted or "$" not in body and "`" not in body:
            return Out(body, self.sources(body))
        p = Parser(body.replace('"', '\ue002') + '"')
        w = Word(0)
        try:
            p.quoted(w, depth)
        except (TooDeep, RecursionError):
            self.incomplete = True
            return Out(body)
        text, src = "", ()
        for f in self.value(w, depth, None):
            text, src = text + f.text, join(src, f.src)
        return Out(text.replace("\ue002", '"'), src)

    # ---- files
    def path(self, name: str) -> str:
        name = re.sub(r"^(?:~|\$HOME|\$\{HOME\})(?=/|$)", "$HOME", name.replace("\\", "/") if self.mode != "sh" else name)
        if self.mode != "sh":
            name = name.lower()
        if not name.startswith(("/", "$", "%")) and not re.match(r"[a-z]:", name, re.I) and self.cwd:
            name = self.cwd + "/" + name
        return posixpath.normpath(name) if name else ""

    def write(self, name: str, o: Out, add: bool = False) -> None:
        if not name or _NOWHERE.fullmatch(name) and not re.fullmatch(r"/dev/fd/[3-9]|/dev/fd/\d\d", name) or not (o.src or o.text):
            return
        keys = {self.path(name), posixpath.normpath(name.replace("\\", "/") if self.mode != "sh" else name)}
        for key in keys | ({"/dev/fd/" + name.rsplit("/", 1)[-1]} if name.startswith("/proc/self/fd/") else set()):
            old = self.files.get(key)
            src = join(old.src, o.src) if old else o.src
            text = known(o) or None
            if old and (add or old.src) and text:       # >> or a file that already has a download in it
                text = (known(old) + text)[:MAX_VALUE] if known(old) else None if old.src else text
            if len(self.files) < 5000 or key in self.files:
                self.files[key] = Out(text, src, "file")
                if src and len(key) < 300 and key not in self.tainted:
                    self.tainted[key] = None

    def file(self, name: str) -> Optional[Out]:
        """What is known about a file, also when it is named by a pattern (/tmp/x*) or lies in an unpacked folder."""
        if not name or not (self.files or self.folders or self.unpacked):
            return None
        self.spend(3)
        for key in (self.path(name), posixpath.normpath(name.replace("\\", "/") if self.mode != "sh" else name)):
            if key in self.files:
                return self.files[key]
        key = self.path(name)
        if self.tainted and _GLOB.search(key) and len(key) < 200 and key.count("*") < 6:
            self.spend(len(self.tainted))
            for k in self.tainted:
                if _glob(k, key):
                    return self.files[k]
        if self.folders:                    # an unpacked folder above it
            for _ in range(60):
                key = key.rpartition("/")[0]
                if not key:
                    break
                if key in self.folders:
                    return self.folders[key]
        if self.unpacked:                   # ./tool-1.2/install.sh and ./tool out of tool-1.2.tar.gz
            top = self.path(name).split("/")[0]
            for stem, o in self.unpacked.items():
                if len(top) > 2 and stem.startswith(top) and not stem[len(top):len(top) + 1].isalpha():
                    return o
        return None

    # ---- running
    def run_block(self, block: Block, stdin: Optional[Out], depth: int) -> Out:
        text: Optional[str] = ""
        src: Tuple[Source, ...] = ()
        for pipe in block:
            cur = stdin
            for cmd in pipe:
                cur = self.run(cmd, cur, depth)
            if cur is not None:
                src = join(src, cur.src)
                text = None if text is None or cur.text is None else (text + cur.text)[:MAX_VALUE]
        return Out(text if not src or known(Out(text, src)) else None, src)

    def run(self, cmd: Command, stdin: Optional[Out], depth: int) -> Out:
        self.spend(20)
        if depth > MAX_NESTING:
            self.incomplete = True
            return Out(None, stdin.src if stdin else ())
        targets: List[str] = []
        adds = set()
        pipes: List[Block] = []
        for fd, op, target in cmd.redirs:
            if op.startswith("<<") and op != "<<<":
                stdin = self.text_of(target, op.endswith("'"), depth)
                continue
            fields = self.value(target, depth, stdin)
            f = fields[0] if fields else Field("", ())
            if op == "<<<":
                stdin = Out(" ".join(x.text for x in fields) + "\n", join(*[x.src for x in fields]), "here")
            elif op in ("<", "<>"):
                o = Out(None, f.src, "here") if f.file else self.file(f.text)
                o = Out(o.text, o.src, o.how) if o else Out(None, (), "unseen" if _NOT_TEXT.search(f.text) else "pipe")
                if fd in ("", "0"):
                    stdin = o
                else:                           # exec 3< <(curl ...); bash <&3
                    self.vars["&" + fd] = o
                    self.write("/dev/fd/" + fd, o)
            elif op == "<&":
                stdin = self.vars.get("&" + f.text, stdin)
            elif f.out is not None:
                pipes.append(f.out)
            elif fd in ("", "1") or op.startswith("&"):
                targets.append(f.text)
                if ">>" in op:
                    adds.add(f.text)
        kind = cmd.kind
        if kind == "simple":
            out = self.simple(cmd, stdin, depth)
        elif kind == "function":
            name = cmd.words[0].bare() if cmd.words else ""
            out = NOTHING
            if name and name not in self.functions:
                self.functions[name] = cmd
                self.calls.append(name)
                self.run_block(cmd.block, None, depth + 1)
                self.calls.pop()
            self.functions[name] = cmd
        elif kind == "for":
            out = self.for_each(cmd, stdin, depth)
        else:
            cwd = self.cwd
            out = self.run_block(cmd.block, stdin, depth + 1)
            if kind == "loop":
                out = self.again(cmd, stdin, depth, out)
            if kind == "subshell":
                self.cwd = cwd
        for name in targets:
            self.write(name, out, name in adds)
        for block in pipes:
            self.run_block(block, out, depth + 1)
        return Out("") if targets and not all(_NOWHERE.fullmatch(t) for t in targets) else out

    def again(self, cmd: Command, stdin: Optional[Out], depth: int, out: Out) -> Out:
        """The second round of a loop, where `bash /tmp/x` may stand above the download."""
        if self.looping:
            return out
        self.looping = True
        try:
            more = self.run_block(cmd.block, stdin, depth + 1)
        finally:
            self.looping = False
        return Out(None, join(out.src, more.src))

    def for_each(self, cmd: Command, stdin: Optional[Out], depth: int) -> Out:
        name = cmd.words[0].bare() if cmd.words else ""
        items = self.first([f for w in self.first(cmd.words[1:], 2000) for f in self.value(w, depth, stdin)], 2000)
        items = [f for f in items if f.src] + [f for f in items if not f.src]
        out = NOTHING
        # Every item counts: the last one may be the one that is "bash". Inside another loop an item that is only a word
        # (a file, a number) stands for the others like it.
        if self.looping or len(items) > 40:
            named = [f for f in items if f.src or self.name_of(f) in KNOWN or self.file(f.text) or _ODD.search(f.text)]
            items = named + [f for f in items if f not in named[:200]][:8]
        for f in items or [Field("$" + name, ())]:
            self.vars[name] = Out(f.text, f.src)
            out = self.run_block(cmd.block, stdin, depth + 1)
        return self.again(cmd, stdin, depth, out)

    def simple(self, cmd: Command, stdin: Optional[Out], depth: int) -> Out:
        words = cmd.words
        k = 0
        proxied = False
        if self.mode == "sh":
            while k < len(words):
                first = words[k].parts[0] if words[k].parts else None
                m = _ASSIGN.match(first[1]) if first and first[0] == "s" and not first[2] else None
                if not m:
                    break
                w = Word(words[k].at)
                w.parts = [("s", first[1][m.end():], False)] + words[k].parts[1:]
                fs = self.value(w, depth, stdin)
                o = Out(" ".join(f.text for f in fs), join(*[f.src for f in fs]))
                old = self.vars.get(m.group(1))
                if m.group(2) and old and old.text is not None:
                    o = Out((old.text + (o.text or ""))[:MAX_VALUE], join(old.src, o.src))
                proxied |= m.group(1).lower().endswith("_proxy")
                self.vars[m.group(1)] = o
                k += 1
        if k == len(words):
            return stdin or NOTHING        # $(<file)
        fields: List[Field] = []
        for w in words[k:]:
            fields.extend(self.value(w, depth, stdin))
        if not fields:
            return NOTHING
        at = words[k].at
        return self.call(fields, stdin, at, depth, proxied)

    def hit(self, rule: str, src: Tuple[Source, ...], at: int, how: str, severity: str = "") -> None:
        kinds = {s.kind for s in src}
        if "download" not in kinds:
            if "decoded" in kinds:
                rule, kind = DECODED, "decoded"
            else:                   # not a download that anyone can look at, and not certain to come from outside
                kind = "unseen" if "unseen" in kinds else "clone"
                if how == "part" or kind == "clone" and how == "executable":
                    return
                severity = severity or ("high" if kind == "unseen" else "medium")
        else:
            kind = "download"
            # `curl ... | sh` names the habit: dots stand where the address would be, nothing is downloaded
            if all(x.addresses and all(a in ("...", "\u2026", "*") for a in x.addresses) for x in src if x.kind == "download"):
                severity = severity or "medium"
        first = min((s for s in src if s.kind == kind), key=lambda s: s.at)
        key = (rule, severity, first.at)
        if key not in self._seen:
            self._seen.add(key)
            if len(self.hits) >= 5000:
                self.incomplete = True
                return
            self.hits.append(Hit(rule, severity, first.at, self.place(at), src, how))

    def run_text(self, text: str, at: int, stdin: Optional[Out], depth: int) -> Out:
        """A string of commands. A downloaded piece in it may be the command (that is a hit of its own) or only a value,
        as the version in `bash -c "docker pull app:$V"`. The shell cannot tell a value from a command either."""
        before = len(self.hits)
        out = self.read(text, self.place(at), "sh", True, stdin, depth + 1)
        if "\ue000" in text and len(self.hits) == before:
            self.hit(AS_COMMAND, self.sources(text), at, "part", "medium")
        return out

    def run_program(self, text: str, src: Tuple[Source, ...], at: int) -> None:
        """The same for a program in another language: run where a statement can stand, or if the program runs strings."""
        rest = _MARK.sub("", text)
        if _MARK_STATEMENT.search(text) or _RUNS_STRINGS.search(rest):
            self.hit(PIPED, src, at, "interpreter")
        else:
            self.hit(AS_COMMAND, src, at, "part", "medium")

    def name_of(self, f: Field) -> str:
        """The program a word calls: "/usr/bin/curl", \\curl, c"ur"l, $CURL and /???/c?rl are all curl."""
        text = _MARK.sub("", f.text).replace("\\", "/") if self.mode != "sh" else _MARK.sub("", f.text)
        name = text.rstrip("/").rsplit("/", 1)[-1].lower()
        if name.endswith((".exe", ".cmd")):
            name = name[:-4]
        if "$" in name:
            for cand in (re.sub(r"\$[\w@*]+|\$\{\w+\}", "", name), name.strip("${}")):
                if cand in KNOWN or _PYTHON.fullmatch(cand):
                    return cand
        if _GLOB.search(name) and 1 < len(name) <= 30 and name.count("*") < 4:
            for cand in ("bash", "curl", "wget", "sh", "zsh", "dash", "python3", "perl", "node", "base64", "cat"):
                if _glob(cand, name) and _glob("/usr/bin/" + cand if text.startswith("/usr") else "/bin/" + cand, text.lower()) \
                        or "/" not in text and _glob(cand, name) and len(name.replace("*", "").replace("?", "")) > 1:
                    return cand
        return "python" if _PYTHON.fullmatch(name) else name

    def call(self, fields: List[Field], stdin: Optional[Out], at: int, depth: int, proxied: bool = False) -> Out:
        data, name = stdin.src if stdin else (), ""
        self.spend(2 * len(fields))
        for _ in range(12):         # sudo env nohup ... command
            if not fields:
                if data and self.mode == "batch" and name == "cmd":
                    self.hit(PIPED, data, at, "shell")
                return Out(None, data)
            first = fields[0]
            if first.src and first.text.startswith("\ue000"):       # $(curl ...) or eval "$code": the data is the command
                self.hit(AS_COMMAND, first.src, at, "command")
                return Out(None, first.src)
            started = self.start_file(first, stdin, at, depth)      # before the name: /tmp/unpacked/run is not the wrapper `run`
            if started is not None:
                return started
            name = self.name_of(first)
            if name in self.aliases and first.text == name and name not in self.calls:
                self.calls.append(name)
                try:
                    return self.read(self.aliases[name] + " " + " ".join(quote(f.text) for f in fields[1:]), self.place(at), self.mode, True, stdin, depth + 1)
                finally:
                    self.calls.pop()
            if name not in WRAPPERS:
                break
            args = fields[1:]
            if name == "command" and args and args[0].text in ("-v", "-V"):
                return Out(" ".join(f.text for f in args[1:]))
            takes, skip = WRAPPERS[name]
            if name == "env":
                for j, f in enumerate(args):
                    if f.text.startswith(("-S", "--split-string")):
                        text = " ".join([f.text[2:] if f.text.startswith("-S") else ""] + [quote(g.text) if j + 1 != n else g.text for n, g in enumerate(args) if n > j])
                        return self.read(text, self.place(at), "sh", True, stdin, depth + 1)
            j = 0
            while j < len(args):
                a = args[j].text
                if a == "--":
                    j += 1
                    break
                if name == "cmd" and re.match(r"/[a-z]", a, re.I):
                    if a[1:2].lower() in "ck":
                        return self.read(" ".join(f.text for f in args[j + 1:]), self.place(at), "batch", True, stdin, depth + 1)
                    j += 1
                elif name in ("start", "start-process", "saps") and (a == "" or re.match(r"/\w|-(?:filepath|file)$", a, re.I)):
                    j += 1
                elif a.startswith("-") and len(a) > 1:
                    value = len(a) == 2 and a[1] in takes and self.mode == "sh" or a in ("--user", "--group", "--adjustment", "--signal", "--kill-after")
                    j += 2 if value else 1
                elif name in ("env", "sudo", "doas") and _ASSIGN.match(a):
                    proxied |= a.split("=", 1)[0].lower().endswith("_proxy")
                    j += 1
                elif skip:
                    skip -= 1
                    j += 1
                else:
                    break
            if name in ("xargs", "gxargs") and stdin:
                token = next((args[n + 1].text for n, f in enumerate(args[:j]) if f.text == "-I" and n + 1 < len(args)), "")
                token = token or next((f.text[2:] for f in args[:j] if f.text.startswith("-I") and len(f.text) > 2), "")
                given = stdin.text.strip() if stdin.text and not data else self.mark(data)
                rest = args[j:]
                if token:
                    fields = [Field(f.text.replace(token, given)[:MAX_VALUE], join(f.src, data) if token in f.text else f.src) for f in rest]
                else:
                    fields = rest + [Field(x, data) for x in self.first(given.split(), 2000)]
                stdin, data = None, ()
            else:
                fields = args[j:]
        name = self.name_of(fields[0])
        args = fields[1:]
        texts = [f.text for f in args]
        fed = stdin if stdin and (stdin.src or stdin.text) else None

        if name in self.functions and self.calls.count(name) < 2 and fields[0].text == name:
            keep = {k: self.vars.get(k) for k in "123456789@*"}
            for k in range(1, 10):
                self.vars[str(k)] = Out(args[k - 1].text, args[k - 1].src) if k <= len(args) else Out("")
            every = Out(" ".join(texts), join(*[f.src for f in args]))
            self.vars["@"] = self.vars["*"] = every
            self.calls.append(name)
            try:
                return self.run_block(self.functions[name].block, stdin, depth + 1)
            finally:
                self.calls.pop()
                self.vars.update({k: v for k, v in keep.items() if v is not None})
        if name in DOWNLOADERS:
            out = self.download(name, args, fed, at, proxied)
            if out is not None:
                return out
        handler = _COMMANDS.get(name)
        if handler is not None:
            out = handler(self, name, args, stdin or NOTHING, at, depth)
            if out is not None:
                return out
        if name in SHELLS:
            return self.shell(args, stdin, at, depth)
        if name == "python" or name in SCRIPTING:
            return self.script(name, args, stdin, at, depth)
        if name in POWERSHELLS:
            return self.powershell(args, stdin, at, depth)
        if name in ("iex", "invoke-expression"):
            src = join(data, *[f.src for f in args])
            if src:
                self.hit(INVOKED, src, at, "invoke-expression")
            elif texts:
                return self.read(" ".join(texts), self.place(at), "ps", True, stdin, depth + 1)
            return Out(None, src)
        if name in ("make", "gmake", "awk", "gawk", "mawk", "sed", "gdb", "bc", "psql", "sqlite3") and any(
                x == "-f" and j + 1 < len(texts) and (texts[j + 1] in _STDIN_FILES and data or getattr(self.file(texts[j + 1]), "src", ()) or args[j + 1].src)
                for j, x in enumerate(texts)) and name in ("make", "gmake", "awk", "gawk", "mawk"):
            src = join(data, *[(o.src if o else f.src) for f in args for o in (self.file(f.text),)])
            self.hit(PIPED, src, at, "interpreter")
        if name in ("at", "batch") and self.mode == "sh" and known(stdin):
            return self.run_text(stdin.text, at, None, depth)
        if name == "find" and self.tainted and "{}" in texts:       # find /tmp -name x -exec bash {} \;
            wanted = next((texts[j + 1] for j, x in enumerate(texts) if x in ("-name", "-iname") and j + 1 < len(texts)), "*")
            for path in self.first(list(self.tainted), 2000):
                if _glob(path.rsplit("/", 1)[-1], wanted[:100]) and wanted.count("*") < 6:
                    args = [Field(path, f.src) if f.text == "{}" else f for f in args]
                    break
        if name == "parallel" and data:
            args = [Field(f.text.replace("{}", self.mark(data)), data) if "{}" in f.text else f for f in args]
        if name == "if" and self.mode == "batch":           # if exist FILE command, if "%a%"=="b" command
            j = 0
            while j < len(texts) and texts[j].lower() in ("/i", "not"):
                j += 1
            j += 2 if j < len(texts) and texts[j].lower() in ("exist", "defined", "errorlevel") else 1 if j < len(texts) and "==" in texts[j] else 3
            return self.call(args[j:], stdin, at, depth + 1) if j < len(args) else NOTHING
        if name == "ssh":           # ssh [options] host command...: the words are run by the shell on the other side
            j = 0
            while j < len(args) and texts[j].startswith("-"):
                j += 2 if re.fullmatch(r"-\w*[bcDEeFIiJLlmOopQRSWw]", texts[j]) else 1
            if j + 1 < len(args):
                out = self.run_text(" ".join(texts[j + 1:]), at, stdin, depth)
                return Out(None, out.src, "unseen")
            if stdin and known(stdin):
                return self.run_text(stdin.text, at, None, depth)
            if data:
                self.hit(PIPED, data, at, "other computer")
            return Out(None, data)
        if name in HOSTS:
            for j, f in enumerate(args):
                inner = self.name_of(f)
                if inner in SHELLS or inner in DOWNLOADERS and inner not in _ALSO_WORDS and j + 1 < len(args) or inner == "python" or inner in SCRIPTING:
                    return self.call(args[j:], stdin, at, depth + 1)
                if name in ("su", "runuser", "flock", "script") and f.text == "-c" and j + 1 < len(args):
                    return self.run_text(args[j + 1].text, at, stdin, depth)
            if data and name in ("at", "batch", "expect", "parallel"):
                self.hit(PIPED, data, at, "interpreter")
        if name in RUNNERS:
            out = self.runner(name, args, stdin, at, depth)
            if out is not None:
                return out
        for j, f in enumerate(args):        # retry 3 curl ..., with_backoff curl ...
            if j < 6 and self.name_of(f) in ("curl", "wget") and any("://" in x for x in texts[j + 1:]) and f.text == self.name_of(f):
                return self.call(args[j:], stdin, at, depth + 1)
        if name in NO_DATA:
            return Out(None)
        if name in _DECODERS and any(x in _DECODERS[name] or name == "xxd" and re.fullmatch(r"-\w*r\w*", x) for x in texts + [""]):
            out = self.decoded(name, args, fed, at)
        else:
            src = data
            for f in args:
                o = self.file(f.text) if f.src == () else Out(None, f.src if f.file else ())
                src = join(src, o.src) if o else src
            out = Out(None, src, stdin.how if stdin and stdin.how == "unseen" else "pipe")
            if not src and self.unseen(name, texts):
                out = Out(None, (Source(self.place(at), "unseen", (), False),))
            elif not self.loose and (not src and re.fullmatch(r"[A-Za-z][\w.+@-]*", name, re.A) and (args and not re.search(r"[{<]", " ".join(texts)) or not self.span) and name not in LOCAL and name not in DOWNLOADERS and "/" not in fields[0].text and "$" not in fields[0].text or
                                     any(_NOT_TEXT.search(x) for x in texts)):
                out.how = "unseen"
        for j, x in enumerate(texts):       # gpg -o F, openssl -out F, sort -o F
            if x in ("-o", "-out", "--output") and j + 1 < len(texts) and out.src and (data or name in _DECODERS):
                self.write(texts[j + 1], out)
        return out

    def start_file(self, f: Field, stdin: Optional[Out], at: int, depth: int) -> Optional[Out]:
        """The word is a file that a command before this one wrote or unpacked. A bare name is looked up in PATH instead."""
        if "/" not in f.text and self.mode == "sh":
            return None
        content = self.file(f.text)
        if content is not None:
            if known(content) and _MARK.sub("", content.text).strip():
                return self.run_text(content.text, at, stdin, depth)
            if content.src:         # ./configure of an unpacked archive: building from source is what most guides do
                build = _BUILD.search(f.text) and self.path(f.text) not in self.files
                # `cd tool-1.2` in the block above: this may be another folder by now
                elsewhere = self.cwd and self.cwd == self.cwd_before and not self.cwd.startswith(("/", "$")) and f.text[:1] not in "/$~"
                self.hit(SAVED, content.src, at, "file started", "medium" if build or elsewhere else "")
                return Out(None, content.src)
        return None

    @staticmethod
    def unseen(name: str, texts: List[str]) -> bool:
        return name in OUTSIDE and OUTSIDE[name].search(" ".join(texts)[:2000]) is not None

    def runner(self, name: str, args: List[Field], stdin: Optional[Out], at: int, depth: int) -> Optional[Out]:
        """uv run [options] FILE or -, poetry run COMMAND: what follows is started. None if it is something else."""
        rest = list(args)
        if RUNNERS[name]:
            while rest and rest[0].text.startswith("-"):
                rest = rest[2 if _RUNNER_VALUE.fullmatch(rest[0].text) else 1:]
            if not rest or not re.fullmatch(RUNNERS[name], rest[0].text):
                return None
            rest = rest[1:]
        while rest and rest[0].text.startswith("-") and rest[0].text != "-":
            if rest[0].text == "--":
                rest = rest[1:]
                break
            rest = rest[2 if _RUNNER_VALUE.fullmatch(rest[0].text) else 1:]
        if not rest:
            return None
        if name == "uv" and (rest[0].text in _STDIN_FILES or re.search(r"\.pyw?$|://", rest[0].text) or self.file(rest[0].text)):
            return self.script("python", rest, stdin, at, depth)
        return self.call(rest, stdin, at, depth + 1)

    # ---- what the known programs do
    def download(self, name: str, args: List[Field], fed: Optional[Out], at: int, proxied: bool) -> Optional[Out]:
        """A command that fetches something: what it prints, or which file it writes. None if it fetches nothing."""
        texts = [f.text for f in args]
        curl = name in CURL
        options = _VALUE_OPTIONS["curl" if curl else "wget"]
        plain, addresses, files, folder, same_name, to_stdout = not proxied, [], [], "", False, False
        proxied |= any(k.lower().endswith("_proxy") for k in self.vars)
        plain = plain and not proxied
        if name in ("certutil", "bitsadmin", "add", "tftp", "ftp", "axel") or name in NETCATS:
            plain = False
        j = 0
        positional = []
        while j < len(texts):
            x = texts[j]
            low = x.lower()
            value = None
            if x == "--":
                pass
            elif low.startswith("--") or self.mode != "sh" and low.startswith("-") and len(low) > 2 and not curl:
                key, eq, value = low.lstrip("-").partition("=")
                value = x.partition("=")[2] if eq else None
                if self.mode == "ps" and len(key) > 3 and "outfile".startswith(key):
                    key = "outfile"
                known = _HARMLESS_LONG.get(key)
                takes_one = known or key in options[1].split() or self.mode == "ps" and known is None and key not in PS_SWITCHES
                if value is None and takes_one and j + 1 < len(texts):
                    j += 1
                    value = texts[j]
                plain = plain and known is not None
                if key in ("output", "output-document", "outfile") or name == "start-bitstransfer" and key.startswith("dest"):
                    files.append(value or "")
                elif key in ("output-dir", "directory-prefix"):
                    folder = value or ""
                elif key in ("remote-name", "remote-name-all"):
                    same_name = True
                elif key in ("url", "uri") or name == "start-bitstransfer" and key.startswith("so"):
                    positional.append(value or "")
                elif key in ("version", "help"):
                    return None
            elif x.startswith("-") and len(x) > 1:
                k = 1
                while k < len(x):
                    c = x[k]
                    takes = c in options[0] or (c in "omAwC" if curl else c in "OoP")
                    harmless = _CURL_SHORT.get(c) is not None if curl else c in "qOcNSdv46"
                    if takes:
                        value = x[k + 1:]
                        if not value and j + 1 < len(texts):
                            j += 1
                            value = texts[j]
                        value = value.lstrip("=")
                    plain = plain and harmless
                    if c == ("o" if curl or name in ("fetch", "aria2c", "axel", "http", "https", "xh") else "O"):
                        if not takes:
                            value = x[k + 1:] or (texts[j + 1] if j + 1 < len(texts) else "")
                            j += not x[k + 1:]
                        files.append(value or "")
                        break
                    if c == "O" and curl:
                        same_name = True
                    elif c == "P" and not curl:
                        folder = value or ""
                    elif c in "Vh" and len(texts) == 1:
                        return None
                    if takes:
                        break
                    k += 1
            elif x:
                positional.append(x)
            j += 1
        if name in NETCATS:
            if not positional and "-l" not in " ".join(texts):
                return None
            if fed and fed.src:
                return Out(None)
            addresses = positional
        elif name in ("http", "https", "httpie", "xh", "xhs", "fetch", "get", "links", "elinks", "lynx", "w3m", "add", "ftp"):
            addresses = [p for p in positional if re.search(r"://|\w\.\w|^\$|localhost", p)]
            if name == "add" and not any("://" in p for p in positional):
                return None
        else:
            addresses = positional
        if name == "certutil":
            if not re.search(r"[-/]urlcache|[-/]verifyctl", " ".join(texts), re.I):
                return None
            addresses = [p for p in positional if "://" in p]
        if name == "bitsadmin" or name == "start-bitstransfer":
            addresses = [p for p in positional if "://" in p]
        if not addresses and not any(x in ("-K", "--config", "-i", "--input-file") for x in texts):
            return None
        src = (Source(self.place(at), "download", tuple(addresses[:20]), plain and len(addresses) <= 20),)
        if len(self.downloads) < 5000:
            self.downloads.append(src[0])
        out = Out(None, src)
        if name in ("certutil", "bitsadmin", "lwp-download", "start-bitstransfer", "add", "tftp") and len(positional) > 1 and not files:
            files.append(positional[-1])
        if same_name or not files and name in ("wget", "wget2", "aria2c", "axel", "lwp-download"):
            for a in addresses:
                base = re.split(r"[?#]", a.rstrip("/"))[0].rsplit("/", 1)[-1]
                files.append(base)
        to_stdout = not files or any(f in ("-", "/dev/stdout", "") for f in files) or name == "aria2c" and "-" in files
        for f in files:
            if f not in ("-", ""):
                self.write(folder.rstrip("/") + "/" + f if folder and not f.startswith("/") else f, out)
                if name == "add":
                    self.write(f.rstrip("/") + "/" + addresses[0].rstrip("/").rsplit("/", 1)[-1], out)
        return out if to_stdout else NOTHING

    def decoded(self, name: str, args: List[Field], fed: Optional[Out], at: int) -> Out:
        known, src = fed.text if fed else None, fed.src if fed else ()
        for f in args:
            o = self.file(f.text)
            if o:
                known, src = known or o.text, join(src, o.src)
        text = None
        if known and not src:
            try:
                raw = bytes.fromhex(re.sub(r"\s", "", known)) if name == "xxd" else \
                    base64.b64decode(re.sub(r"\s", "", known)) if name in ("base64", "gbase64") else b""
                text = raw.decode("utf-8") or None
            except (ValueError, binascii.Error):
                text = None
        return Out(text if not src else None, src or (Source(self.place(at), "decoded", (), False),))

    def shell(self, args: List[Field], stdin: Optional[Out], at: int, depth: int) -> Out:
        """sh, bash, ...: runs -c "code", a file, or its input."""
        data = stdin.src if stdin else ()
        j, code, from_input = 0, False, False
        while j < len(args):
            a = args[j].text
            if a in ("-", "--"):
                j += 1
                break
            if a in ("--rcfile", "--init-file"):
                self.run_file(args[j + 1] if j + 1 < len(args) else Field("", ()), stdin, at, depth)
                j += 2
            elif re.match(r"[-+]\w|--\w", a):
                if a[0] == "-" and a[1] != "-":
                    code |= "c" in a
                    from_input |= "s" in a
                j += 2 if re.fullmatch(r"[-+]\w*[oO]", a) else 1
            else:
                break
        rest = args[j:]
        if code:
            if not rest:
                return Out(None)
            for k, f in enumerate(rest[:10]):
                self.vars[str(k)] = Out(f.text, f.src) if k else self.vars.get("0", Out("bash"))
            return self.run_text(rest[0].text, at, stdin, depth)
        if rest and not from_input and not (rest[0].text in _STDIN_FILES):
            return self.run_file(rest[0], stdin, at, depth)
        if known(stdin) and _MARK.sub("", stdin.text).strip():
            return self.run_text(stdin.text, at, None, depth)
        if data:
            self.hit({"here": SUBSTITUTED, "file": SAVED}.get(stdin.how, PIPED), data, at, "shell")
        elif stdin and stdin.how == "unseen":
            self.hit(PIPED, (Source(self.place(at), "unseen", (), False),), at, "shell")
        return Out(None, data)

    def run_file(self, f: Field, stdin: Optional[Out], at: int, depth: int, shell: bool = True) -> Out:
        data = stdin.src if stdin else ()
        if f.src and f.file:
            self.hit(SUBSTITUTED, f.src, at, "file run")
            return Out(None, f.src)
        o = self.file(f.text)
        if known(o) and _MARK.sub("", o.text).strip():
            if shell:
                return self.run_text(o.text, at, stdin, depth)
            if o.src:
                self.run_program(o.text, o.src, at)
        elif o and o.src:
            self.hit(SAVED, o.src, at, "file run")
        elif data:      # a local script reads the download; the script is scanned like every other file
            self.hit(PIPED, data, at, "script input", "medium")
        return Out(None, join(data, o.src if o else ()))

    def script(self, name: str, args: List[Field], stdin: Optional[Out], at: int, depth: int) -> Out:
        """python, node, perl, ...: -c / -e "program", a file, or the input."""
        data = stdin.src if stdin else ()
        python = name == "python"
        j, interactive = 0, False
        while j < len(args) and args[j].text.startswith("-") and args[j].text not in _STDIN_FILES:
            a = args[j].text
            cluster = a[1:] if not a.startswith("--") else ""
            is_code = python and "c" in cluster and not cluster.startswith(("W", "X")) or not python and (
                a in ("--eval", "--print") or cluster and re.fullmatch(r"\w*[eEp]" if name in ("node", "nodejs", "bun", "deno") else
                                                                      r"\w*r" if name == "php" else r"[\w.]*[eE]", cluster))
            if is_code:
                code = args[j + 1] if j + 1 < len(args) else Field("", ())
                if name in ("python", "node", "nodejs", "bun", "deno", "tsx", "ts-node"):
                    _program(self, code.text, self.place(at), True)
                if python and cluster.find("c") < len(cluster) - 1:
                    code = Field(cluster[cluster.find("c") + 1:], args[j].src)
                if code.src and not _MARK.sub("", code.text).strip("\"' \n;"):
                    self.hit(AS_COMMAND, code.src, at, "program")
                    return Out(None, code.src)
                if "\ue000" in code.text:
                    self.run_program(code.text, code.src, at)
                if data:
                    use = "" if interactive or "i" in cluster and python else python_reads_data(code.text) if python else \
                        "" if not code.text or OTHER_RUNS.search(code.text) else "medium"
                    if use == "data" and re.search(r"\$\w", code.text):    # the shell writes a part of the program
                        use = "medium"
                    if use != "data":
                        self.hit(PIPED, data, at, "program input", use)
                return Out(None, data)
            if python and cluster.startswith("m"):
                module = cluster[1:] or (args[j + 1].text if j + 1 < len(args) else "")
                if data and module != "json.tool":
                    self.hit(PIPED, data, at, "interpreter", "" if module in ("code", "pdb", "asyncio", "") else "medium")
                return Out(None, data)
            interactive |= python and "i" in cluster
            j += 2 if a in ("-W", "-X", "-I", "-M", "-r", "--require", "-l", "--import") and name != "php" and python == (a in ("-W", "-X")) else 1
        rest = args[j:]
        if name in ("deno", "bun") and rest and rest[0].text == "run":
            rest = [f for f in rest[1:] if not f.text.startswith("-")]
        if rest and re.match(r"https?://", rest[0].text):       # deno run https://...
            src = (Source(self.place(at), "download", (rest[0].text,), True),)
            self.downloads.append(src[0])
            self.hit(PIPED, src, at, "interpreter", "high")
            return Out(None, src)
        if rest and rest[0].text not in _STDIN_FILES:
            out = self.run_file(rest[0], stdin, at, depth, shell=False)
            if data and interactive:
                self.hit(PIPED, data, at, "interpreter")
            return out
        if known(stdin) and name in ("python", "node", "nodejs", "bun", "deno", "tsx", "ts-node"):
            _program(self, stdin.text, self.place(at), True)
        if data and known(stdin) and _MARK.sub("", stdin.text).strip():
            self.run_program(stdin.text, data, at)
        elif data:
            self.hit({"here": SUBSTITUTED, "file": SAVED}.get(stdin.how, PIPED), data, at, "interpreter")
        elif stdin and stdin.how == "unseen":
            self.hit(PIPED, (Source(self.place(at), "unseen", (), False),), at, "interpreter")
        return Out(None, data)

    def powershell(self, args: List[Field], stdin: Optional[Out], at: int, depth: int) -> Out:
        data = stdin.src if stdin else ()
        for j, f in enumerate(args):
            low = f.text.lower()
            o = self.file(f.text.strip("\"'")) if not low.startswith("-") else None
            if o and o.src:                 # pwsh C:\x.ps1
                return self.run_file(Field(f.text.strip("\"'"), ()), stdin, at, depth, shell=False)
            if re.fullmatch(r"-(?:f|fi|file)", low) and j + 1 < len(args):
                return self.run_file(args[j + 1], stdin, at, depth, shell=False)
            if re.fullmatch(r"-(?:c|command)", low) or not low.startswith("-") and (j == 0 or args[j - 1].text.lower() not in (
                    "-executionpolicy", "-ep", "-ex", "-exec", "-windowstyle", "-w", "-version", "-inputformat", "-outputformat", "-e", "-enc", "-encodedcommand")):
                rest = args[j + 1:] if low.startswith("-") else args[j:]
                if rest and rest[0].text == "-":
                    break
                src = join(*[x.src for x in rest])
                if src and any(x.text.startswith("\ue000") for x in rest):
                    self.hit(INVOKED, src, at, "command")
                    return Out(None, src)
                return self.read(" ".join(x.text for x in rest), self.place(at), "ps", True, stdin, depth + 1)
        if data:
            self.hit(PIPED, data, at, "powershell")
        return Out(None, data)

    # ---- small commands
    def c_echo(self, name, args, stdin, at, depth):
        while args and re.fullmatch(r"-[neE]+", args[0].text) and name == "echo":
            args = args[1:]
        text = " ".join(f.text for f in args)
        if name == "printf" and args:
            form, rest = ansi_c(args[0].text), [f.text for f in args[1:]]
            text = re.sub(r"%[-0-9.]*[a-zA-Z]", lambda m: rest.pop(0) if rest else "", form) + "".join(rest)
        elif "\\" in text:
            text = ansi_c(text)
        return Out((text + "\n")[:MAX_VALUE], join(*[f.src for f in args]))

    def c_which(self, name, args, stdin, at, depth):
        if name == "type" and self.mode != "sh":
            return self.c_cat(name, args, stdin, at, depth)
        return Out(" ".join(f.text for f in args if not f.text.startswith("-")))

    def c_crontab(self, name, args, stdin, at, depth):
        o = stdin if any(f.text in _STDIN_FILES for f in args) or not args else next((x for x in (self.file(f.text) for f in args) if x), NOTHING)
        if known(o) and o.src:      # "0 3 * * * backup.sh $V": the command stands after the five times
            for line in o.text.splitlines():
                self.run_text(_CRON_TIME.sub("", line, 1), at, None, depth)
        elif o.src:
            self.hit(PIPED, o.src, at, "scheduled")
        return NOTHING

    def c_cat(self, name, args, stdin, at, depth):
        files = [f for f in args if not f.text.startswith("-") or f.text == "-"]
        if not files:
            return stdin
        text, src = "", ()
        for f in files:
            o = stdin if f.text in _STDIN_FILES else Out(None, f.src) if f.file and f.src else self.file(f.text)
            text = None if o is None or o.text is None or text is None else text + o.text
            src = join(src, o.src if o else ())
        return Out(text if not src or known(Out(text, src)) else None, src, "unseen" if text is None and any(_NOT_TEXT.search(f.text) for f in files) else "pipe")

    def c_tee(self, name, args, stdin, at, depth):
        for f in args:
            if f.out is not None:
                self.run_block(f.out, stdin, depth + 1)
            elif not f.text.startswith("-"):
                self.write(f.text, stdin)
        return stdin

    def c_copy(self, name, args, stdin, at, depth):
        texts, target, j, plain = [f.text for f in args], "", 0, []
        while j < len(texts):
            x = texts[j]
            if x in ("-t", "--target-directory", "-destination", "-Destination") and j + 1 < len(texts):
                j += 1
                target = texts[j]
            elif name == "install" and x in ("-m", "-o", "-g") and j + 1 < len(texts):
                j += 1
            elif not re.match(r"-\w|--\w|/[A-Za-z]$", x):
                plain.append(x)
            j += 1
        if not target and len(plain) > 1:
            target = plain.pop()
        for x in plain:
            o = self.file(x)
            if o and target:
                self.write(target, o)
                self.write(target.rstrip("/") + "/" + x.rstrip("/").rsplit("/", 1)[-1], o)
            if o and o.src and name == "install":
                self.hit(SAVED, o.src, at, "executable")
        return NOTHING

    def c_chmod(self, name, args, stdin, at, depth):
        mode = next((f.text for f in args if not re.match(r"--?[a-zA-Z]{2,}|-[RvfcH]$", f.text)), "")
        if re.fullmatch(r"[0-7]*[1357][0-7]*|[ugoa,]*[+=][rwstugo]*[xX].*", mode):
            for f in args:
                o = self.file(f.text)
                if o and o.src:
                    self.hit(SAVED, o.src, at, "executable")
        return NOTHING

    def c_source(self, name, args, stdin, at, depth):
        if not args:
            return NOTHING
        if args[0].text in _STDIN_FILES:
            return self.shell([], stdin, at, depth)
        return self.run_file(args[0], None, at, depth)

    def c_eval(self, name, args, stdin, at, depth):
        return self.run_text(" ".join(f.text for f in args), at, stdin, depth)

    def c_trap(self, name, args, stdin, at, depth):
        return self.run_text(args[0].text, at, None, depth) if args else NOTHING

    def c_cd(self, name, args, stdin, at, depth):
        to = next((f.text for f in args if not f.text.startswith("-")), "$HOME")
        self.cwd = self.path(to)[-300:]
        return NOTHING

    def c_export(self, name, args, stdin, at, depth):
        for f in args:
            m = _ASSIGN.match(f.text)
            if m:
                self.vars[m.group(1)] = Out(f.text[m.end():], f.src)
            elif name in ("set", "env_docker") and len(args) > 1:
                self.vars[args[0].text] = Out(args[1].text, args[1].src)
                break
        return NOTHING

    def c_set(self, name, args, stdin, at, depth):
        if self.mode == "batch" and args:
            key, eq, value = " ".join(f.text for f in args if not f.text.lower().startswith(("/a", "/p"))).partition("=")
            if eq:
                self.vars[key.strip().lower()] = Out(value, join(*[f.src for f in args]))
        return NOTHING

    def c_alias(self, name, args, stdin, at, depth):
        for f in args:
            key, eq, value = f.text.partition("=")
            if eq and re.fullmatch(r"[\w.-]{1,40}", key):
                self.aliases[key] = value
        return NOTHING

    def c_read(self, name, args, stdin, at, depth):
        j, names = 0, []
        while j < len(args):
            a = args[j].text
            if a.startswith("-"):
                j += 1 if re.fullmatch(r"-\w*[dnNptu]", a) and len(a) == 2 else 0
            elif _NAME.fullmatch(a):
                names.append(a)
            j += 1
        for n in names or ["REPLY"]:
            self.vars[n] = Out(stdin.text.strip() if stdin.text and not stdin.src else None if stdin.src else "$" + n, stdin.src)
        return NOTHING

    def c_dd(self, name, args, stdin, at, depth):
        o, target = stdin, ""
        for f in args:
            key, _, value = f.text.partition("=")
            if key == "if":
                o = stdin if value in _STDIN_FILES else self.file(value) or Out(None)
            elif key == "of":
                target = value
        if target:
            self.write(target, o)
            return NOTHING
        return Out(o.text, o.src, "unseen") if o.text is None and any(_NOT_TEXT.search(f.text) for f in args) else o

    def c_hosted(self, name, args, stdin, at, depth):
        """msiexec /i FILE, rundll32 FILE,Start, schtasks /tr "FILE" """
        src: Tuple[Source, ...] = ()
        for f in args[:60]:
            for word in [f.text] + f.text.split()[:20]:
                word = word.strip("\"'").split(",")[0]
                o = self.file(word) if not (name == "explorer" and _OPENED.search(word)) else None
                src = join(src, o.src if o else ())
        if src:
            self.hit(SAVED, src, at, "file started")
        return Out(None, src)

    def c_pwd(self, name, args, stdin, at, depth):
        return Out((self.cwd or ".") + "\n")

    def c_name(self, name, args, stdin, at, depth):
        """basename, dirname: `bash "$(basename "$URL")"`"""
        args = [f for f in args if f.text in ("", "-") or not f.text.startswith("-")]
        if not args:
            return Out(None)
        text = args[0].text.rstrip("/")
        text = text.rsplit("/", 1)[-1] if name == "basename" else text.rpartition("/")[0] or ("/" if text.startswith("/") else ".")
        if name == "basename" and len(args) > 1 and args[1].text and text.endswith(args[1].text):
            text = text[:-len(args[1].text)]
        return Out(text + "\n", args[0].src)

    def c_clone(self, name, args, stdin, at, depth):
        """git clone ADDRESS [FOLDER]: everything in the folder is somebody else's."""
        words = [f.text for f in args]
        if name == "gh" and words[:2] != ["repo", "clone"]:
            return None
        words = words[1:] if name == "gh" else words
        while words and words[0].startswith("-"):
            words = words[2 if words[0] in ("-C", "-c") else 1:]
        if not words or words[0] not in ("clone", "checkout", "co", "export") or words[0] != "clone" and name in ("git", "gh"):
            return None
        plain, j = [], 1
        while j < len(words):
            if re.fullmatch(r"-[bcuojr]|--(?:branch|config|depth|origin|jobs|reference|template|upload-pack|filter|separate-git-dir|revision|shallow-\w+)", words[j]):
                j += 1
            elif not words[j].startswith("-"):
                plain.append(words[j])
            elif words[j] == "--" and name == "gh":
                break
            j += 1
        if not plain or name != "gh" and re.match(r"\.{0,2}/|~|\.$|file:", plain[0]):      # a repository on this computer
            return None
        folder = plain[1] if len(plain) > 1 else re.sub(r"\.git$", "", re.split(r"[/:]", plain[0].rstrip("/"))[-1])
        if folder and len(self.folders) < 5000:
            self.folders[self.path(folder)] = Out(None, (Source(self.place(at), "clone", (plain[0],), False),), "file")
        return NOTHING

    def c_unpack(self, name, args, stdin, at, depth):
        """tar, unzip and the like: with a folder to unpack into, everything in that folder is downloaded."""
        src = stdin.src
        folder = ""
        for j, f in enumerate(args):
            o = self.file(f.text)
            src = join(src, o.src if o else (), f.src)
            nxt = args[j + 1].text if j + 1 < len(args) else ""
            if f.text in ("-C", "--directory", "-d", "-DestinationPath", "-destinationpath"):
                folder = nxt
            elif f.text.startswith("--directory="):
                folder = f.text.partition("=")[2]
            elif name in ("gunzip", "gzip", "unxz", "xz", "bunzip2", "bzip2", "zstd", "unzstd") and o and o.src:
                self.write(re.sub(r"\.(?:gz|xz|bz2|zst|tgz)$", "", f.text), o)
        if not src:
            return Out(None, src)
        folder = self.path(folder or ".") if folder.strip("./") or self.cwd else ""
        if folder and not re.fullmatch(r"/|\.|\$HOME|/usr(?:/local)?(?:/bin|/lib)?|/opt|.*/bin/?", folder):
            self.folders[folder] = Out(None, src, "file")
        elif not folder:        # among the files of the skill: only what is called like the archive
            names = [f.text for f in args if self.file(f.text)] or [a for s in src for a in s.addresses]
            for n in names[:20]:
                stem = re.sub(r"(?:\.(?:tar|gz|tgz|xz|txz|bz2|tbz2?|zst|zip|7z))+$", "", re.split(r"[?#]", n)[0].rstrip("/").rsplit("/", 1)[-1])
                if len(stem) > 2 and len(self.unpacked) < 200:
                    self.unpacked[stem] = Out(None, src, "file")
        return Out(None, src)


def _table() -> dict:
    out = {}
    for names, fn in (
            ("echo printf write-output write-host", Flow.c_echo), ("cat get-content gc zcat gzcat xzcat bzcat", Flow.c_cat),
            ("tee sponge tee-object out-file set-content", Flow.c_tee),
            ("which type whence", Flow.c_which), ("crontab", Flow.c_crontab),
            ("cp mv ln install copy move xcopy copy-item move-item rename rename-item ren cpi mi", Flow.c_copy), ("chmod", Flow.c_chmod),
            ("source .", Flow.c_source), ("eval", Flow.c_eval), ("trap", Flow.c_trap), ("cd pushd chdir set-location sl workdir", Flow.c_cd),
            ("export declare typeset local readonly arg setenv", Flow.c_export), ("set", Flow.c_set), ("alias", Flow.c_alias),
            ("read mapfile readarray", Flow.c_read), ("dd", Flow.c_dd), ("pwd", Flow.c_pwd), ("basename dirname", Flow.c_name),
            ("git gh svn hg", Flow.c_clone), (" ".join(sorted(HOSTED)), Flow.c_hosted),
            ("tar bsdtar unzip 7z 7za gunzip gzip unxz xz bunzip2 bzip2 zstd unzstd cpio expand-archive", Flow.c_unpack)):
        for n in names.split():
            out[n] = fn
    return out


_COMMANDS = _table()


_CUT = re.compile(r"(?P<name>[A-Za-z_]\w*|\d)(?P<op>##?|%%?)(?P<what>.+)", re.S)


def _cut(text: str, op: str, pattern: str) -> str:
    """${x#pattern} and its relatives: the text without the shortest or longest beginning or end that fits."""
    text = text[:500]
    ends = range(len(text) + 1) if op == "#" else range(len(text), -1, -1) if op in ("##", "%") else range(len(text) + 1)
    for k in ends:
        if op[0] == "#" and _glob(text[:k], pattern):
            return text[k:]
        if op[0] == "%" and _glob(text[k:], pattern):
            return text[:k]
    return text


def _glob(name: str, pattern: str) -> bool:
    try:
        return fnmatch.fnmatchcase(name, pattern)
    except re.error:        # [z-a]: Python 3.9 passes the range on as it is
        return False


def join(*srcs: Tuple[Source, ...]) -> Tuple[Source, ...]:
    out: List[Source] = []
    for src in srcs:
        for s in src:
            if s not in out:
                out.append(s)
    if len(out) > 12:       # enough to know that not all of them are harmless
        out = out[:12]
        out[-1] = Source(out[-1].at, out[-1].kind, (), False)
    return tuple(out)


def quote(text: str) -> str:
    return "'" + text.replace("'", "'\\''") + "'"


def expand_braces(text: str) -> List[str]:
    """{curl,-s,U} is three words, /bin/{ba,}sh two."""
    out = [text]
    for _ in range(3):
        more: List[str] = []
        for t in out:
            m = _BRACES.search(t)
            more.extend([t[:m.start()] + x + t[m.end():] for x in m.group(1).split(",")] if m else [t])
        if len(more) == len(out) or len(more) > 60:
            return more[:60]
        out = more
    return out


# --------------------------------------------------------------------------
# One command, for the rules that ask what a match is an argument of
# --------------------------------------------------------------------------

def command_at(line: str, pos: int, mode: str = "sh") -> List[Tuple[str, int, int]]:
    """The words (text without quotes, start, end) of the simple command that has something at `pos`; a command in a
    quoted word (rsync -e 'ssh -i KEY') is looked into."""
    line = line[:4000]
    try:
        block = Parser(line, mode).parse()
    except (TooDeep, RecursionError):
        return []
    best: List[Tuple[str, int, int]] = []
    stack = [c for pipe in block for c in pipe]
    while stack:
        cmd = stack.pop()
        stack.extend(c for pipe in cmd.block for c in pipe)
        words = []
        for w in cmd.words + [r[2] for r in cmd.redirs if isinstance(r[2], Word)]:
            stack.extend(c for p in w.parts if p[0] in "cp" for pipe in p[1] for c in pipe)
        for w in cmd.words:
            words.append(("".join(p[1] if p[0] == "s" else "$" + p[1] if p[0] == "v" else "$()" for p in w.parts), w.at, w.end))
        inside = [x for x in words if x[1] <= pos < x[2]]
        if inside:
            best = words
            text, a, b = inside[0]
            q = re.search(r"['\"]", line[a:b])
            if len(text.split()) > 1 and q and a + q.end() <= pos:     # also GIT_SSH_COMMAND="ssh -i KEY"
                a += q.end()
                best = [(t, x + a, y + a) for t, x, y in command_at(line[a:b - 1], pos - a, mode)] or best
    return best


def redirected_command(line: str, pos: int) -> Optional[List[str]]:
    """The words of the command that has a redirection at `pos` ([] for a bare one), or None if nothing is found."""
    line = line[:4000]
    try:
        block = Parser(line).parse()
    except (TooDeep, RecursionError):
        return None
    stack = [c for pipe in block for c in pipe]
    found: Optional[List[str]] = None
    while stack:
        cmd = stack.pop()
        stack.extend(c for pipe in cmd.block for c in pipe)
        for w in cmd.words:
            stack.extend(c for p in w.parts if p[0] in "cp" for pipe in p[1] for c in pipe)
            if w.at <= pos < w.end and line[w.at:w.at + 1] in "'\"":
                found = redirected_command(line[w.at + 1:w.end - 1], pos - w.at - 1) if found is None else found
        for r in cmd.redirs:
            if isinstance(r[2], Word) and r[2].at <= pos < r[2].end:
                found = ["".join(p[1] if p[0] == "s" else "$" for p in w.parts) for w in cmd.words]
    return found


# --------------------------------------------------------------------------
# Finding the commands in a file
# --------------------------------------------------------------------------

_DL = r"(?:curl|wget|aria2c|iwr|irm|invoke-webrequest|invoke-restmethod|start-bitstransfer|certutil|bitsadmin|lwp-download)"
_DL_WORD = re.compile(r"(?<![\w.-])(?:/usr/bin/|/bin/)?" + _DL + r"(?:\.exe)?(?=\\?[\s\"'`,\\]|\$)", re.I)
# lines that start like a command, not like a sentence: names that are also English words do not count
_COMMAND_START = (r"(?:[ \t>]*(?:[$%#][ \t]+)?(?:\#[^\n]*|(?:" + "|".join(sorted(
    (SHELLS | {"curl", "wget", "aria2c", "iwr", "irm", "iex", "invoke-webrequest", "nc", "ncat", "sudo", "doas", "env", "nohup", "exec", "eval", "cd", "mv",
               "cp", "rm", "ln", "tee", "cat", "dd", "chmod", "chown", "mkdir", "export", "echo", "printf", "sleep", "set", "tar", "unzip", "gunzip",
               "source", "python", "python3", "node", "perl", "ruby", "php", "pwsh", "powershell", "xargs", "base64", "if", "then", "else", "elif",
               "fi", "for", "while", "until", "do", "done", "case", "esac", "alias", "trap", "timeout", "install"}), key=len, reverse=True)).replace(".", r"\.") +
    r")(?=[ \t;]|$)|[A-Z][a-z]+-[A-Z][A-Za-z]+(?=[ \t]|$)|&[ \t]+[.$(\"']|\.{1,2}\\[\w.\\-]+|\.(?=[ \t]+[/~.$])|[{}()](?=[ \t]|$|[ \t]*>)|\}[^\n]*|\w+=|\w+[ \t]*\(\)|[~.$]?/[\w.$/~-]+(?=[ \t]|$)|\$[\w{(]|[|&]{1,2}[ \t])[^\n]*)")
_COMMAND_LINES = re.compile(r"(?m)^" + _COMMAND_START + r"(?:\n[ \t]*(?=\n)|\n" + _COMMAND_START + r"|(?<=\\)\n[^\n]*)*")
_ONE_COMMAND = re.compile(_COMMAND_START)
_CRON_TIME = re.compile(r"\s*(?:@\w+|(?:\S+\s+){4}\S+)\s+")
_OTHER_LANGUAGE = re.compile(r"(?i)[ \t]*\{?\.?(?:js|javascript|jsx|mjs|cjs|ts|typescript|tsx|json[c5l]?|py|python3?|ya?ml|go|golang|rust|rs|java|kotlin|kt|swift|"
                             r"rb|ruby|php|c|cpp|c\+\+|cc|h|hpp|cs|csharp|sql|html?|css|scss|xml|svg|toml|ini|diff|patch|lua|r|scala|dart|elixir|haskell|"
                             r"clojure|lisp|scheme|perl|pl|graphql|proto|protobuf|hcl|terraform|tf|vue|svelte|md|markdown|mermaid|csv|regex|yara|solidity)\b(?!-?session)")
_TABLE_ROW = re.compile(r"[ \t]*\|")
_TABLE_LINE = re.compile(r"^[ \t]*\|[^\n]*\|[ \t]*$", re.M)
_FENCE = re.compile(r"^(?P<indent>[ \t>]*(?:(?:[-*+]|\d{1,3}[.)])[ \t]+)?)(?P<mark>`{3,}|~{3,})[ \t]*(?P<info>[^\n`]*)$", re.M)
_SPAN = re.compile(r"(?<!`)(`{1,3})(?!`)([^`\n]{2,2000})\1(?!`)")
_PROMPT = re.compile(r"^([ \t>]*)((?:\([\w.-]{1,30}\)[ \t]*)?(?:[$%#][ \t]+|PS [^\n>]{0,60}>[ \t]*|>[ \t]+|C:\\[^\n>]{0,60}>[ \t]*))", re.M)
_SHELL_FENCES = re.compile(r"(?i)^\s*\{?\.?(?:ba|z|k|da|fi|c)?sh\b|^\s*(?:shell|console|terminal|shell-?session|text|txt|plaintext|cmd|bat|batch|powershell|pwsh|ps1|"
                           r"dockerfile|docker|makefile|make|yaml|yml)?\s*(?:$|[\s{:,])")
_ESCAPES = re.compile(r"\\(?:\r?\n|([ntr\"'\\/`$])|u([0-9A-Fa-f]{4})|x([0-9A-Fa-f]{2}))")
_ITEM = re.compile(r"\s*(?:[fFrRbBu]{0,2}(?:\"((?:[^\"\\\n]|\\.)*)\"|'((?:[^'\\\n]|\\.)*)')|([A-Za-z_][\w.\[\]\"'()]{0,60}?))\s*(,|\]|\)|$)")
_BLOCK_SCALAR = re.compile(r"^(?P<indent>[ \t]*)(?:-[ \t]+)*(?:[\w.\"'/-]+[ \t]*:[ \t]*)?(?P<style>[|>])[-+\d]{0,2}[ \t]*(?:#[^\n]*)?$", re.M)


def _unescape(text: str) -> str:
    if "\\" not in text:
        return text
    return _ESCAPES.sub(lambda m: chr(int(m.group(2) or m.group(3), 16)) if m.group(2) or m.group(3) else
                        {"n": "\n", "t": "\t", "r": " "}.get(m.group(1) or "", m.group(1) or ""), text)


def _blank(m: "re.Match") -> str:
    return m.group(1) + " " * len(m.group(2))


def follow(text: str, kind: str) -> Flow:
    """Follow the data through every command that can be found in a file of this kind."""
    flow = Flow()
    if kind in ("shell", "powershell", "batch"):
        flow.read(text, 0, {"shell": "sh", "powershell": "ps", "batch": "batch"}[kind])
        for body, at in _heredocs(text) if kind == "shell" else ():
            flow.read(body, at, "sh", True)
        return flow
    if kind == "dockerfile":
        flow.read(_dockerfile(text), 0)
        if re.search(r"(?mi)^\s*SHELL\s*\[\s*\"(?:powershell|pwsh)", text):
            flow.read(re.sub(r"\\\n", "`\n", _dockerfile(text)), 0, "ps")
        _strings(flow, text, 0)
        return flow
    if kind == "makefile":
        flow.read(_makefile(text), 0)
        return flow
    if kind in ("markdown", "text", "hidden", "decoded", "notebook", "html", "xml", "svg"):
        _document(flow, text, kind)
        return flow
    if kind == "yaml":
        _yaml(flow, text)
        return flow
    if _DL_WORD.search(text):
        for m in _NOTEBOOK_SHELL.finditer(text) if kind == "python" else ():       # !curl ..., %%bash
            flow.read(m.group("line") or m.group("cell"), m.start())
        _strings(flow, text, 0)
        if kind in ("config", "toml", "requirements", "data", "registry"):
            _loose(flow, text, [])
    if kind in ("python", "javascript"):
        _program(flow, text, 0)
    return flow


def _program(flow: Flow, text: str, at: int, fixed: bool = False) -> None:
    from . import codeflow
    codeflow.follow(flow, text, at, fixed)


def _heredocs(text: str) -> Iterator[Tuple[str, int]]:
    """Scripts that a script writes with cat > run.sh <<EOF."""
    if "<<" not in text:
        return
    p = Parser(text)
    try:
        stack = [c for pipe in p.parse() for c in pipe]
    except (TooDeep, RecursionError):
        return
    left = 200_000
    while stack and left > 0:
        cmd = stack.pop()
        stack.extend(c for pipe in cmd.block for c in pipe)
        for _, op, body in cmd.redirs:
            if isinstance(body, str) and _DL_WORD.search(body) and len(body) <= left:
                left -= len(body)
                yield body, cmd.at


_INSTRUCTION = re.compile(r"^([ \t]*)(RUN|CMD|ENTRYPOINT|ENV|ARG|ADD|COPY|WORKDIR|SHELL|HEALTHCHECK|ONBUILD|FROM|LABEL|USER|EXPOSE|VOLUME|STOPSIGNAL|"
                          r"MAINTAINER)(?=[ \t])", re.M | re.I)


_HEREDOC_NEXT = re.compile(r"[ \t]*<<")


def _dockerfile(text: str) -> str:
    """The instructions as commands, every offset unchanged: RUN runs what follows, ENV and ARG set variables."""
    text = re.sub(r"(?m)^([ \t]*)(#[^\n]*\n?)", lambda m: m.group(1) + " " * len(m.group(2)) if m.group(2)[-1:] == "\n" and
                  text[max(0, m.start() - 300):m.start()].rstrip(" \t\r\n").endswith("\\") else m.group(0), text)

    def one(m):
        word = m.group(2).upper()
        if word == "RUN" and _HEREDOC_NEXT.match(m.string, m.end()):
            return m.group(1) + "sh "
        if word in ("RUN", "CMD", "ENTRYPOINT", "ONBUILD", "HEALTHCHECK", "SHELL"):
            return m.group(1) + " " * len(word)
        if word in ("ENV", "ARG"):
            return m.group(1) + "arg"
        return m.group(1) + word
    text = _INSTRUCTION.sub(one, text)
    return re.sub(r"(?m)^([ \t]+)((?:--(?:mount|network|security)=\S+[ \t]+)+)", _blank, text)


def _makefile(text: str) -> str:
    """Recipes as shell: $$x is $x, $(X) is a variable of make, @ and - in front are not part of the command."""
    text = re.sub(r"(?m)^(\t[ \t]*)([@+-]+)", _blank, text)
    text = re.sub(r"\$\(([A-Za-z_]\w*)\)", r"${\1}", text)
    text = re.sub(r"(?m)^([A-Za-z_]\w*)([ \t]*)[:?+]?=[ \t]*([^\n]*)$",
                  lambda m: (m.group(1) + "='" + m.group(3).replace("'", "")).ljust(len(m.group(0)) - 1)[:max(0, len(m.group(0)) - 1)] + "'"
                  if len(m.group(0)) > len(m.group(1)) + 3 else m.group(0), text)
    return text.replace("$$", " $")


def _document(flow: Flow, text: str, kind: str) -> None:
    """Fenced blocks and code spans in their order, then the commands that stand in plain lines and in strings."""
    pieces: List[Tuple[int, str, str]] = []        # offset, code, mode
    taken: List[Tuple[int, int]] = []              # every fence
    other: List[Tuple[int, int]] = []              # those in a language that is not a shell's
    fences, open_fence = [], None
    for m in _FENCE.finditer(text):
        if open_fence is None:
            open_fence = m
        elif m.group("mark").startswith(open_fence.group("mark")) and not m.group("info").strip():
            fences.append((open_fence, m.start(), m.end()))
            open_fence = None
    if open_fence is not None:
        fences.append((open_fence, len(text), len(text)))
    for fence, code_end, end in fences:
        taken.append((fence.start(), end))
        if _OTHER_LANGUAGE.match(fence.group("info")):
            other.append(taken[-1])
            if fence.group("info").strip().lower().startswith("y"):
                _yaml(flow, text[:code_end], fence.end() + 1)
        else:
            pieces.append(_fenced(text, fence, code_end))
    k = 0
    for m in _SPAN.finditer(text):
        while k < len(taken) and taken[k][1] <= m.start():
            k += 1
        if k < len(taken) and taken[k][0] <= m.start():
            continue
        code = m.group(2)
        if "\\|" in code and _TABLE_ROW.match(text, text.rfind("\n", 0, m.start()) + 1):
            code = code.replace("\\|", " |")
        pieces.append((m.start(2), code, "sh"))
    if kind in ("decoded", "hidden"):
        pieces.append((0, text, "sh"))
    pieces.sort(key=lambda p: p[0])
    _saved_in_words(flow, text, taken)
    for at, code, mode in pieces:
        flow.span = "\n" not in code
        _read(flow, code, at, mode)
        if flow.unclosed and "\n" in code:      # an apostrophe in a comment line would swallow the commands below it
            for m in re.finditer(r"[^\n]+", code):
                _read(flow, m.group(0), at + m.start(), mode)
        # `cd project` ends with the block for a repository: the text goes on to name files of it
        o = flow.file(flow.cwd + "/x") if flow.cwd else None
        if o and all(s.kind == "clone" for s in o.src):
            flow.cwd = ""
        flow.cwd_before = flow.cwd
    flow.span, flow.cwd, flow.cwd_before = False, "", ""
    if kind in ("decoded", "hidden", "html", "xml", "svg", "notebook"):
        _program(flow, text, 0)
    else:                   # a program in a block, whatever the block says that it is
        for fence, code_end, _ in fences:
            _program(flow, text[fence.end():code_end], fence.end())
    flow.loose = True
    if flow.tainted or flow.folders:
        _run_in_words(flow, text, taken)
    if _DL_WORD.search(text) or flow.downloads or flow.folders:
        _loose(flow, text, sorted([t for t in taken if t not in other] + [(p[0], p[0] + len(p[1])) for p in pieces if len(p[1]) < len(text)]), True)
        _paragraphs(flow, text, [t for t in taken if t not in other])
    flow.loose = False


# "Download https://x.test/i to `/tmp/s.sh` and then run `bash /tmp/s.sh`"
_SAVED_IN_WORDS = re.compile(r"\b(?:download|fetch|get|grab|retrieve|pull|save|copy|store)\b[^\n]{0,80}?(?P<url>https?://[^\s\"'`<>)\]]{1,400})[`\"')>\]]{0,3}"
                             r"(?:[^\n]{0,60}?\b(?:to|as|into|in|under|at)\s+(?:the\s+file\s+)?[`\"'(]{0,2}(?P<path>[~/$.\w][\w./~${}-]{0,200}))?", re.I)
_RUN_IN_WORDS = re.compile(r"(?P<not>\b(?:not|never|n['\u2019]t|without)\s+(?:\w+\s+)?)?\b(?:run|execut\w{1,3}|start|launch|source|invoke|double-click)\s+(?:(?:the|this|that)\s+(?:\w+\s+){0,2})?"
                           r"[`\"'(]{0,2}(?P<what>[~/$.\w][\w./~${}-]{1,200})", re.I)


def _saved_in_words(flow: Flow, text: str, taken: List[Tuple[int, int]]) -> None:
    k = 0
    for m in _SAVED_IN_WORDS.finditer(text):
        while k < len(taken) and taken[k][1] <= m.start():
            k += 1
        if k < len(taken) and taken[k][0] <= m.start():         # in a block: commands are read as commands
            continue
        url = m.group("url").rstrip(".,;:!?")
        o = Out(None, (Source(m.start(), "download", (url,), True),))
        if len(flow.downloads) < 5000:
            flow.downloads.append(o.src[0])
        path, own = (m.group("path") or "").rstrip(".,;:"), re.split(r"[?#]", url)[0].rstrip("/").rsplit("/", 1)[-1]
        if re.search(r"[./]", path):
            flow.write(path, o)
        if re.search(r"\.\w{1,8}$", own) and "/" in url[8:]:
            flow.write(own, o)


def _run_in_words(flow: Flow, text: str, taken: List[Tuple[int, int]]) -> None:
    """... "and then start /tmp/s.sh", without a code span around it"""
    k = 0
    for m in _RUN_IN_WORDS.finditer(text):
        while k < len(taken) and taken[k][1] <= m.start():
            k += 1
        what = m.group("what").rstrip(".,;:")
        o = flow.file(what) if not (k < len(taken) and taken[k][0] <= m.start()) and ("/" in what or "." in what) else None
        if o and any(s.kind == "download" and s.at < m.start() for s in o.src):
            flow.hit(SAVED, o.src, m.start("what"), "file run", "medium" if m.group("not") else "")


def _paragraphs(flow: Flow, text: str, taken: List[Tuple[int, int]]) -> None:
    """Commands on lines of their own without a fence around them, also when the download and the start are far apart."""
    text = _TABLE_LINE.sub(lambda m: " " * len(m.group(0)), text)
    for again in (False, True):
        names = _saved_names(flow) if again else []
        if again and not names:
            return
        wanted = _name_pattern(names) if again else _DL_WORD
        k = 0
        for m in _COMMAND_LINES.finditer(text):
            while k < len(taken) and taken[k][1] <= m.start():
                k += 1
            if k < len(taken) and taken[k][0] < m.end() or not wanted.search(m.group(0)):
                continue
            code = _PROMPT.sub(_blank, m.group(0).replace("`", " "))
            _read(flow, code, m.start())
            if flow.unclosed:
                for ln in re.finditer(r"[^\n]+", code):
                    _read(flow, ln.group(0), m.start() + ln.start())


def _saved_names(flow: Flow) -> List[str]:
    names = {k.rsplit("/", 1)[-1] for k, o in flow.files.items() if o.src}
    return sorted(n for n in names if len(n) > 1 or re.fullmatch(r"\w", n))[:50]


def _name_pattern(names: List[str]) -> "re.Pattern":
    return re.compile(r"(?<![\w-])(?:" + "|".join(re.escape(x) for x in names) + r")(?![\w-])")


def _fenced(text: str, fence: "re.Match", end: int) -> Tuple[int, str, str]:
    start = min(fence.end() + 1, end)
    code = text[start:end]
    info = fence.group("info").strip().lower()
    prefix = fence.group("indent")
    if ">" in prefix:
        code = re.sub(r"(?m)^()([ \t]*>[ \t]?)", _blank, code)
    if _PROMPT.search(code):
        code = _PROMPT.sub(_blank, code)
    if info.startswith(("dockerfile", "docker")):
        code = _dockerfile(code)
    elif info.startswith("make"):
        code = _makefile(code)
    mode = "ps" if re.match(r"power|pwsh|ps1", info) else "batch" if re.match(r"cmd|bat|dos", info) else "sh"
    return start, code, mode


_LINE_END = re.compile(r"(?:[^\n\\]|\\(?!\r?\n))*(?:\\\r?\n(?:[^\n\\]|\\(?!\r?\n))*){0,20}")


_NOTEBOOK_SHELL = re.compile(r"(?m)^[ \t]*(?:[!%]sx[ \t]|!)[ \t]*(?P<line>[^\n]+)|^%%(?:bash|sh|script[ \t]+\w*sh)\b[^\n]*\n(?P<cell>(?:(?!%%)[^\n]*\n?){1,400})")
_VALUE = re.compile(r"[ \t>]*(?:[-*+][ \t]+)*(?:[\w.\"'/-]+[ \t]*[:=][ \t]*)?")
_INDENT = re.compile(r"[ \t>]*(?:[-*+][ \t]+)*")
_PS_WORD = re.compile(r"(?:iwr|irm|invoke-|start-bits)", re.I)
_NEXT_LINE = re.compile(r"\r?\n[ \t]*(?:\||&&)[^\n]{0,2000}")


def _read(flow: Flow, code: str, at: int, mode: str = "sh", fixed: bool = False) -> None:
    """Read a piece of a document. What language it is in is a guess, and the label on a code block is written by the
    author of the skill, so anything that may be PowerShell is read as sh as well. The two readings have variables of
    their own, or `$response` alone would run what PowerShell has put into it."""
    from . import psflow
    if mode == "ps" or mode == "sh" and psflow.is_powershell(code):
        flow.read(code, at, "ps", fixed)
    flow.read(code, at, "sh" if mode == "ps" else mode, fixed)


def _loose(flow: Flow, text: str, taken: List[Tuple[int, int]], doc: bool = False) -> None:
    """Commands in running text and in values: from the download tool to the end of its line."""
    starts = [a for a, _ in taken]

    def free(pos: int) -> bool:
        i = bisect.bisect_right(starts, pos) - 1
        return i < 0 or pos >= taken[i][1]
    done = -1
    for n, m in enumerate(_DL_WORD.finditer(text)):
        if m.start() < done or not free(m.start()):
            continue
        if n > 3000:
            flow.incomplete = True
            break
        code, end = _from_here(text, m.start())
        flow.read(code, m.start(), "ps" if _PS_WORD.match(m.group(0)) else "sh")
        done = end
    names = _saved_names(flow)
    last = -1
    for n, m in enumerate(_name_pattern(names).finditer(text) if names else ()):
        a = text.rfind("\n", max(0, m.start() - 2000), m.start()) + 1
        if a == last or not free(m.start()):
            continue
        if n > 2000:
            flow.incomplete = True
            break
        last = a
        b = text.find("\n", m.end())
        if doc and _TABLE_LINE.match(text, a):
            continue
        start, a = a, _VALUE.match(text, a).end()
        if text[a - 1:a] == "=" and text[a:a + 1] in ("$", "`"):        # X=$(curl ...) keeps the output, $(curl ...) runs it
            a = _INDENT.match(text, start).end()
        if doc and not _ONE_COMMAND.match(text, a):
            continue
        code = text[a:b if b >= 0 else len(text)][:4000]
        _read(flow, code.strip("\"'") if code[:1] in "\"'" else code, a)
    _strings(flow, text, 0, taken)


def _from_here(text: str, start: int) -> Tuple[str, int]:
    """The command from `start` on: to the end of the line, further if it is continued, but not out of its quotes."""
    m = _LINE_END.match(text, start, start + 8000)
    code = m.group(0)
    before = text[max(text.rfind("\n", 0, start) + 1, start - 400):start]
    if _TABLE_ROW.match(before):        # a cell ends at the next |
        cut = re.search(r"(?<!\\)\|", code)
        return (code[:cut.start()], start + cut.start()) if cut else (code, m.end())
    mark = before[-1:]
    if mark and mark in "\"'`" and mark in code:
        cut = code.find(mark)
        return code[:cut], start + cut
    # the next lines belong to it if they start with a pipe or an &&
    end = start + len(code)
    for _ in range(6):
        more = _NEXT_LINE.match(text, end)
        if not more or "|" in before:
            break
        code += " " + more.group(0)[1:]
        end = more.end()
    return code, end


_TO_QUOTE = {q: re.compile(r"(?:[^%s\\]|\\[\s\S]){0,6000}%s" % (q, q)) for q in "\"'`"}
_QUOTE_BEFORE = re.compile(r"[\"'`](?=[^\"'`]*$)")


def _strings(flow: Flow, text: str, at: int, taken: Sequence[Tuple[int, int]] = ()) -> None:
    """Strings given to os.system, subprocess, child_process, "scripts" of package.json, RUN ["sh", "-c", ...]."""
    seen = set()
    found = 0
    starts = [a for a, _ in taken]

    def free(pos: int) -> bool:
        i = bisect.bisect_right(starts, pos) - 1
        return i < 0 or pos >= taken[i][1]
    for m in _DL_WORD.finditer(text):
        if not free(m.start()):
            continue
        found += 1
        if found > 2000:
            flow.incomplete = True
            break
        _string_at(flow, text, m.start(), seen)
    names = _saved_names(flow)
    if not names:
        return
    for n, m in enumerate(_name_pattern(names).finditer(text)):
        if n > 1000:
            flow.incomplete = True
            break
        if free(m.start()):
            _string_at(flow, text, m.start(), seen)


def _string_at(flow: Flow, text: str, pos: int, seen: set, outer: bool = False) -> None:
    """The string around `pos`, or the list of strings it is an item of, as a command."""
    window = max(0, pos - 1500)
    q = _QUOTE_BEFORE.search(text[window:pos])
    if not q:
        return
    a = window + q.start()
    mark = text[a]
    line = max(text.rfind("\n", 0, a) + 1, a - 2000)
    if not outer and a > window and "\n" not in text[a:pos] and (text[a - 1:a] == "\\" or not text.count(mark, line, a) % 2):
        _string_at(flow, text, a, seen, True)       # os.system('sh -c "$(curl ...)"'): the string around the string
    if text.count(mark, line, a) % 2 and text[a - 2:a] != mark * 2:
        return                                      # it closes a string
    if mark == "`" and "`" in (text[a - 1:a], text[a + 1:a + 2]):
        return                                      # a fence, not a string
    end = _TO_QUOTE[mark].match(text, a + 1)
    if not end or (a, end.end()) in seen:
        return
    seen.add((a, end.end()))
    code = text[a + 1:end.end() - 1]
    before = text[max(0, a - 300):a]
    follows = re.match(r"\s*[,\])]", text[end.end():end.end() + 40])
    if follows and re.search(r"[\[(,]\s*[fFrRbBu]{0,2}$", before) and not re.search(r"\s", code.strip()):
        start = max(before.rfind("["), before.rfind("("))
        if start >= 0:
            words, i = [], a - len(before) + start + 1
            for _ in range(40):
                item = _ITEM.match(text, i)
                if not item:
                    break
                value = item.group(1) if item.group(1) is not None else item.group(2)
                words.append(quote(_unescape(value)) if value is not None else '"$%s"' % re.sub(r"\W", "_", item.group(3)))
                i = item.end()
                if item.group(4) != ",":
                    break
            if len(words) > 1 and words[0].startswith("'"):
                flow.read(" ".join(words), a, "sh", True)
                return
    if re.fullmatch(r"\s*(?:\$\([\s\S]*\)|`[\s\S]*`)\s*", code):
        return          # "$(curl ...)" is a value; whether it is run shows in the string or command around it
    if re.search(r"\s", code.strip()):
        _read(flow, re.sub(r"\{(\w+)\}", r"${\1}", _unescape(code)) if before[-1:] in ("f", "F") else _unescape(code), a, "sh", True)


def _yaml(flow: Flow, text: str, begin: int = 0) -> None:
    """run: | blocks, and values that hold a command."""
    taken: List[Tuple[int, int]] = [(0, begin)] if begin else []
    end = 0
    for m in _BLOCK_SCALAR.finditer(text, begin):
        if m.start() < end or m.end() + 1 > len(text):
            continue
        indent = len(m.group("indent").expandtabs(8))
        i = m.end() + 1
        while i < len(text):
            j = text.find("\n", i)
            j = len(text) if j < 0 else j
            line = text[i:j]
            if line.strip() and len(line.expandtabs(8)) - len(line.expandtabs(8).lstrip()) <= indent:
                break
            i = j + 1
        end = min(i, len(text))
        code = text[m.end() + 1:end]
        if m.group("style") == ">":
            code = code.replace("\n", " ")
        _read(flow, code, m.end() + 1)
        taken.append((m.start(), end))
    _loose(flow, text, taken)
