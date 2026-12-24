"""PowerShell for the shell reader (shellflow.py): the same question, another language.

The rule that everything else follows from: PowerShell looks at the first character of a statement to decide how to read
it. A letter, & or a dot starts a *command*, whose words are arguments. $, a quote, a bracket or a number starts an
*expression*, which only has a value. So `$response` prints a variable and `$response | ConvertTo-Json` formats it; to run
what a variable holds takes `& $x`, `. $x`, Invoke-Expression, [scriptblock]::Create($x) and a few others. In bash, by
contrast, `$response` on its own does run.

Nothing is executed. PSParser turns text into nested tuples; Runner follows the downloaded data through them, with the
variables, files and hits of the Flow it belongs to.
"""
from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

from .shellflow import (AS_COMMAND, HOSTED, INVOKED, MAX_NESTING, MAX_VALUE, NOTHING, PIPED, SAVED, _OPENED, Field, Flow, Out, Source, TooDeep, Word, join)

# statement: ("pipe", at, [element]) | ("assign", at, [target], operator, statement) | ("foreach", at, name, statements, statements)
#            | ("function", at, name, [parameter], statements) | ("body", at, statements) | ("loop", at, statements) | ("param", at, [name])
# element:   ("value", at, expression, [redirection]) | ("call", at, how, [argument], [redirection])
# argument:  (at, expression)
# expression: list of ("op", text) and ("operand", base, [suffix])
# base:      ("s", text, quoted) | ("q", [base]) | ("v", name) | ("(", statements) | ("h", [(key, statement)]) | ("{", statements) | ("t", type)
#            | ("@", name)
# suffix:    (".", name) | ("[",) | ("(", [expression])

_BLANK = re.compile(r"(?:[ \t\f\v\r\xa0]+|`\r?\n)+")
_WORD = re.compile(r"[A-Za-z_][\w-]*")
_KEYWORDS = {"if", "elseif", "else", "while", "until", "switch", "for", "foreach", "do", "try", "catch", "finally", "trap", "function", "filter", "param",
             "return", "throw", "exit", "break", "continue", "begin", "process", "end", "dynamicparam", "data", "class", "enum", "using"}
_VARIABLE = re.compile(r"\$(?:\{([^{}\n]{1,80})\}|((?:(?:env|script|global|local|private|using|variable|function):)?[A-Za-z_][\w]*|[$?^_]))", re.I)
_SCOPE = re.compile(r"^(?:script|global|local|private|using|variable):", re.I)
_NUMBER = re.compile(r"\d[\w.]*(?=[\s;|)\]},]|$|[-+*/%])")
_OPERATOR = re.compile(r"-[A-Za-z]{2,12}(?![\w-])|\.\.|\?\?|\+\+|--|[-+*/%!,?:]")
_ASSIGN = re.compile(r"(?:[-+*/%]|\?\?)?=(?!=)")
_REDIRECT = re.compile(r"(?P<fd>[1-6*]?)(?P<op>>>?)(?P<to>&\d)?")
_BARE = re.compile(r"[^\s'\"`$|&;(){},@<>#]+")
_PARAMETER = re.compile(r"-[A-Za-z_?][\w-]*:?")
_TYPE = re.compile(r"\[([A-Za-z_][\w.,\[\]\s+`]{0,120}?)\](?=\s*(?:[$'\"(@\[{\d]|::|[-A-Za-z_]|$))")
_COMPARES = re.compile(r"-(?:[ci]?(?:eq|ne|gt|ge|lt|le|like|notlike|match|notmatch|contains|notcontains|in|notin)|is|isnot|and|or|not|xor)$", re.I)
_NEXT_PIPE = re.compile(r"\s*\n\s*\|(?!\|)")
_HERE = re.compile(r"@(['\"])[ \t]*\r?\n")


class PSParser:
    """Text to statements in one pass; nothing is read twice."""

    def __init__(self, text: str):
        self.t, self.i, self.n = text, 0, len(text)
        self.unclosed = ""          # kinds of here-strings that are known to have no end any more

    # ---- between the tokens
    def blanks(self, lines: bool = False) -> None:
        t = self.t
        while self.i < self.n:
            m = _BLANK.match(t, self.i)
            if m:
                self.i = m.end()
            c = t[self.i:self.i + 1]
            if c == "#":
                end = t.find("\n", self.i)
                self.i = self.n if end < 0 else end
            elif c == "<" and t.startswith("<#", self.i):
                end = t.find("#>", self.i)
                self.i = self.n if end < 0 else end + 2
            elif lines and c == "\n":
                self.i += 1
            else:
                return

    def statements(self, closer: str, depth: int) -> List[tuple]:
        if depth > MAX_NESTING:
            raise TooDeep()
        out: List[tuple] = []
        while True:
            self.blanks(lines=True)
            c = self.t[self.i:self.i + 1]
            if not c:
                return out
            if c == closer:
                self.i += 1
                return out
            if c in ";)}]|":
                self.i += 1
                continue
            start = self.i
            st = self.statement(depth)
            if st is not None:
                out.append(st)
            if self.i == start:
                self.i += 1

    def block(self, depth: int) -> List[tuple]:
        """{ ... } if it comes next, also on a later line."""
        keep = self.i
        self.blanks(lines=True)
        if self.t.startswith("{", self.i):
            self.i += 1
            return self.statements("}", depth + 1)
        self.i = keep
        return []

    def brackets(self, depth: int) -> List[tuple]:
        self.blanks()
        if self.t.startswith("(", self.i):
            self.i += 1
            return self.statements(")", depth + 1)
        return []

    def parameters(self, depth: int) -> List[str]:
        """The names in (  [string]$Name, [int]$Top = 5  )"""
        self.blanks(lines=True)
        start = self.i
        self.brackets(depth)
        return [m.group(1).lower() for m in _PARAMETER_NAME.finditer(self.t, start, min(self.i, start + 4000))][:30]

    # ---- statements
    def statement(self, depth: int) -> Optional[tuple]:
        t, at = self.t, self.i
        m = _WORD.match(t, at)
        word = m.group(0).lower() if m else ""
        if word in _KEYWORDS and t[m.end():m.end() + 1] not in (".", "\\", "/", ":"):
            self.i = m.end()
            if word in ("if", "elseif", "while", "until", "switch", "for"):
                self.blanks()
                while word == "switch" and _PARAMETER.match(t, self.i):
                    self.i = _PARAMETER.match(t, self.i).end()
                    self.blanks()
                inner = self.brackets(depth)
                return ("loop" if word in ("while", "until", "for") else "body", at, inner + self.block(depth))
            if word == "foreach":
                self.blanks()
                if not t.startswith("(", self.i):
                    self.i = at
                    return self.pipeline(depth)
                self.i += 1
                self.blanks()
                v = _VARIABLE.match(t, self.i)
                if v:
                    self.i = v.end()
                    self.blanks()
                    if t[self.i:self.i + 2].lower() == "in":
                        self.i += 2
                items = self.statements(")", depth + 1)
                return ("foreach", at, name_of(v) if v else "_", items, self.block(depth))
            if word in ("function", "filter"):
                self.blanks()
                name = _BARE.match(t, self.i)
                self.i = name.end() if name else self.i
                self.blanks()
                params = self.parameters(depth)
                body = self.block(depth)
                return ("function", at, name.group(0).lower() if name else "", params or parameters_of(body), body)
            if word == "param":
                return ("param", at, self.parameters(depth))
            if word in ("return", "throw", "exit"):
                self.blanks()
                return self.statement(depth) if t[self.i:self.i + 1] not in ("", "\n", ";", "}", ")") else None
            if word in ("break", "continue", "using"):
                end = re.compile(r"[^\n;}]*").match(t, self.i)
                self.i = end.end()
                return None
            if word in ("class", "enum"):
                self.i = re.compile(r"[^{\n]*").match(t, self.i).end()
            self.blanks()
            while word in ("catch", "trap") and t.startswith("[", self.i):
                m = _TYPE_NAME.match(t, self.i)
                self.i = m.end() if m else self.i + 1
                self.blanks()
                if t.startswith(",", self.i):
                    self.i += 1
                    self.blanks()
            return ("loop" if word == "do" else "body", at, self.block(depth))
        return self.pipeline(depth)

    def pipeline(self, depth: int) -> Optional[tuple]:
        at = self.i
        first = self.element(depth)
        if first is None:
            return None
        if first[0] == "assign":
            return first
        out = [first]
        while True:
            self.blanks()
            m = _NEXT_PIPE.match(self.t, self.i)
            if m:
                self.i = m.end() - 1
            if not self.t.startswith("|", self.i) or self.t.startswith("||", self.i):
                if self.t.startswith(("||", "&&"), self.i):
                    self.i += 2         # the next pipeline follows as a statement of its own
                return ("pipe", at, out)
            self.i += 1
            self.blanks(lines=True)
            el = self.element(depth)
            if el is None:
                return ("pipe", at, out)
            if el[0] != "assign":
                out.append(el)

    def element(self, depth: int) -> Optional[tuple]:
        t, at = self.t, self.i
        c = t[at:at + 1]
        if not c or c in "|;)}":
            return None
        if c == "&":
            self.i += 1
            self.blanks()
            return self.call(at, "&", depth)
        if c == "." and re.match(r"\.\s*[\"'$(]|\.[ \t]+[\w.\\/~]", t[at:at + 20]):
            self.i += 1
            self.blanks()
            return self.call(at, ".", depth)
        if c in "$\"'(@{!,+" or c == "-" and not re.match(r"-[A-Za-z]", t[at:at + 2]) or c == "[" or _NUMBER.match(t, at) or \
                re.match(r"-(?:not|join|split)\b", t[at:at + 7], re.I):
            return self.value(at, depth)
        return self.call(at, "", depth)

    # ---- expressions
    def value(self, at: int, depth: int) -> tuple:
        expr, redirs = [], []
        t = self.t
        while True:
            self.blanks()
            c = t[self.i:self.i + 1]
            if not c or c in "|;)}]&":
                break
            if c == "\n":
                if expr and expr[-1][0] == "op" and expr[-1][1] not in ("++", "--"):
                    self.blanks(lines=True)
                    continue
                break
            r = _REDIRECT.match(t, self.i) if c in ">123456*" else None
            if r:
                self.redirect(r, redirs, depth)
                continue
            a = _ASSIGN.match(t, self.i)
            if a:
                targets = [target(x) for x in expr if x[0] == "operand"]
                if any(targets):
                    self.i = a.end()
                    self.blanks(lines=True)
                    return ("assign", at, [x for x in targets if x], a.group(0), self.statement(depth + 1) if depth < MAX_NESTING else None)
                self.i = a.end()
                continue
            m = _OPERATOR.match(t, self.i)
            if m and not (m.group(0) == "-" and _NUMBER.match(t, self.i + 1)):
                expr.append(("op", m.group(0).lower()))
                self.i = m.end()
                continue
            start = self.i
            x = self.operand(depth)
            if x is None:
                w = _BARE.match(t, self.i)
                self.i = w.end() if w else self.i + 1
                if w:
                    expr.append(("operand", ("s", w.group(0), False), []))
            else:
                expr.append(x)
            if self.i == start:
                self.i += 1
        return ("value", at, expr, redirs)

    def operand(self, depth: int) -> Optional[tuple]:
        base = self.base(depth)
        if base is None:
            return None
        return ("operand", base, self.suffixes(depth))

    def base(self, depth: int) -> Optional[tuple]:
        if depth > MAX_NESTING:
            raise TooDeep()
        t = self.t
        c = t[self.i:self.i + 1]
        if c == "$":
            if t.startswith("$(", self.i):
                self.i += 2
                return ("(", self.statements(")", depth + 1))
            m = _VARIABLE.match(t, self.i)
            if m:
                self.i = m.end()
                return ("v", name_of(m))
            self.i += 1
            return ("s", "$", False)
        if c == "'":
            end = self.i + 1
            while True:
                end = t.find("'", end)
                if end < 0:
                    self.i += 1
                    return ("s", "'", False)
                if not t.startswith("''", end):
                    break
                end += 2
            text = t[self.i + 1:end].replace("''", "'")
            self.i = end + 1
            return ("s", text, True)
        if c == '"':
            if t.find('"', self.i + 1) < 0:
                self.i += 1
                return ("s", '"', False)
            self.i += 1
            return self.string('"', depth)
        if c == "@":
            m = _HERE.match(t, self.i)
            if m:
                self.i = m.end()
                end = -1 if m.group(1) in self.unclosed else t.find("\n" + m.group(1) + "@", self.i - 1)
                if end < 0:
                    self.unclosed += m.group(1)
                    return ("s", "", True)
                text = t[self.i:max(self.i, end)]
                self.i = end + 3
                if m.group(1) == "'":
                    return ("s", text, True)
                return PSParser(text + '"').string('"', depth, True)
            if t.startswith("@(", self.i):
                self.i += 2
                return ("(", self.statements(")", depth + 1))
            if t.startswith("@{", self.i):
                self.i += 2
                return ("h", self.table(depth))
            m = _WORD.match(t, self.i + 1)
            if m:
                self.i = m.end()
                return ("@", m.group(0).lower())
            return None
        if c == "(":
            self.i += 1
            return ("(", self.statements(")", depth + 1))
        if c == "{":
            self.i += 1
            return ("{", self.statements("}", depth + 1))
        if c == "[":
            m = _TYPE.match(t, self.i)
            if m:
                self.i = m.end()
                return ("t", re.sub(r"\s", "", m.group(1)).lower())
            return None
        m = _NUMBER.match(t, self.i)
        if m:
            self.i = m.end()
            return ("s", m.group(0), False)
        return None

    def string(self, close: str, depth: int, here: bool = False) -> tuple:
        """The inside of "...": characters, $x and $(...); a dot after $x is a character."""
        t, parts, start = self.t, [], self.i
        while self.i < self.n:
            m = _IN_STRING.match(t, self.i)
            if m:
                parts.append(("s", m.group(0), True))
                self.i = m.end()
                continue
            c = t[self.i]
            if c == '"':
                self.i += 1
                if t.startswith('"', self.i) or here and self.i < self.n:
                    parts.append(("s", '"', True))
                    self.i += 0 if here else 1
                    continue
                break
            if c == "`":
                nxt = t[self.i + 1:self.i + 2]
                parts.append(("s", {"n": "\n", "t": "\t", "r": "\r", "0": ""}.get(nxt, nxt), True))
                self.i += 2
                continue
            x = self.base(depth + 1)
            if x is not None:
                parts.append(x)
        return ("q", parts or [("s", "", True)]) if len(parts) != 1 or parts[0][0] != "s" else parts[0]

    def table(self, depth: int) -> List[tuple]:
        """@{ key = value; ... }"""
        out: List[tuple] = []
        t = self.t
        while True:
            self.blanks(lines=True)
            c = t[self.i:self.i + 1]
            if not c:
                return out
            if c == "}":
                self.i += 1
                return out
            if c in ";,":
                self.i += 1
                continue
            start = self.i
            m = _KEY.match(t, self.i)
            if m:
                self.i = m.end()
                self.blanks(lines=True)
                out.append(((m.group(1) or m.group(2)).lower(), self.statement(depth + 1) if depth < MAX_NESTING else None))
            else:
                st = self.statement(depth + 1) if depth < MAX_NESTING else None
                if st is not None:
                    out.append(("", st))
            if self.i == start:
                self.i += 1

    def suffixes(self, depth: int) -> List[tuple]:
        """.Name, ::Name, (arguments) and [index] directly behind an operand"""
        t, out = self.t, []
        while self.i < self.n and len(out) < 60:
            m = _MEMBER.match(t, self.i)
            if m:
                self.i = m.end()
                name = m.group(1) or m.group(2) or ""
                if name:
                    out.append((".", name.lower()))
                else:               # .$name or .(expression)
                    self.base(depth + 1)
                    out.append((".", "?"))
                if t.startswith("(", self.i):
                    self.i += 1
                    out.append(("(", self.arguments(depth + 1)))
            elif t.startswith("[", self.i):
                self.i += 1
                self.statements("]", depth + 1)
                out.append(("[",))
            else:
                break
        return out

    def arguments(self, depth: int) -> List[list]:
        """(a, b): the expressions between the brackets of a method call"""
        if depth > MAX_NESTING:
            raise TooDeep()
        out: List[list] = [[]]
        while True:
            self.blanks(lines=True)
            c = self.t[self.i:self.i + 1]
            if not c:
                break
            if c == ")":
                self.i += 1
                break
            start = self.i
            el = self.element(depth)
            if el is not None and el[0] == "value":
                for x in el[2]:
                    if x == ("op", ","):
                        out.append([])
                    else:
                        out[-1].append(x)
            elif el is not None:
                out[-1].append(("operand", ("(", [("pipe", el[1], [el])] if el[0] != "assign" else [el]), []))
            if self.i == start:
                self.i += 1
        return [x for x in out if x]

    # ---- commands
    def redirect(self, m: "re.Match", redirs: List[tuple], depth: int) -> None:
        self.i = m.end()
        if m.group("to"):
            return
        self.blanks()
        w = self.argument(depth)
        if w and m.group("fd") in ("", "1", "*"):
            redirs.append(w[1])

    def call(self, at: int, how: str, depth: int) -> tuple:
        args, redirs = [], []
        t = self.t
        while True:
            self.blanks()
            c = t[self.i:self.i + 1]
            if not c or c in "|;\n)}&":
                break
            if c == ",":
                self.i += 1
                self.blanks(lines=True)
                continue
            r = _REDIRECT.match(t, self.i) if c in ">123456*" else None
            if r:
                self.redirect(r, redirs, depth)
                continue
            start = self.i
            w = self.argument(depth)
            if w:
                args.append(w)
            if self.i == start:
                self.i += 1
        return ("call", at, how, args, redirs)

    def argument(self, depth: int) -> Optional[tuple]:
        """One word of a command: letters, "strings", $x.y, (commands), {script blocks} without blanks between them."""
        t, at, parts = self.t, self.i, []
        p = _PARAMETER.match(t, at)
        if p:
            self.i = p.end()
            return (at, [("operand", ("s", p.group(0).rstrip(":"), False), [])])
        while self.i < self.n:
            c = t[self.i]
            if c in " \t\r\n|;)}&,<>" or c in "({" and parts:
                break
            if c == "`":
                if t[self.i + 1:self.i + 2] in ("\n", "\r"):
                    break
                parts.append(("operand", ("s", t[self.i + 1:self.i + 2], True), []))
                self.i += 2
                continue
            if c in "$\"'({" or c == "@" and not parts:
                x = self.operand(depth + 1) if c in "$(" or c == "@" else ("operand", self.base(depth + 1), [])
                if x is None or x[1] is None:
                    parts.append(("operand", ("s", c, False), []))
                    self.i += 1
                else:
                    parts.append(x)
                continue
            m = _BARE.match(t, self.i)
            if m:
                parts.append(("operand", ("s", m.group(0), False), []))
                self.i = m.end()
            else:
                parts.append(("operand", ("s", c, False), []))
                self.i += 1
        return (at, parts) if parts else None


_PARAMETER_NAME = re.compile(r"(?<=[(,\]\s])\$(\w+)(?=\s*(?:[,=)]|$))", re.M)
_TYPE_NAME = re.compile(r"\[[^\]\n]{0,200}\]+")
_IN_STRING = re.compile(r"[^\"`$]+")
_KEY = re.compile(r"(?:([\w.-]+)|['\"]([^'\"\n]{0,200})['\"])[ \t]*=(?!=)")
_MEMBER = re.compile(r"(?:\??\.|::)(?:([A-Za-z_]\w*)|['\"]([^'\"\n]{1,100})['\"]|(?=[$(]))")


def parameters_of(body: List[tuple]) -> List[str]:
    return next((st[2] for st in body[:3] if st[0] == "param"), [])


def name_of(m: "re.Match") -> str:
    return _SCOPE.sub("", m.group(1) or m.group(2)).lower()


def target(x: tuple) -> str:
    """What an assignment sets: "x" for $x, "x.name" for $x.name, "" for something that is no variable."""
    _, base, suffixes = x
    if base[0] != "v":
        return ""
    names = [s[1] for s in suffixes if s[0] == "."]
    return ".".join([base[1]] + names[:1])


# --------------------------------------------------------------------------
# Is this PowerShell? For blocks in documents that do not say what they are.
# --------------------------------------------------------------------------

_VERBS = (r"(?:Add|Clear|Close|Compare|Compress|Connect|Convert|ConvertFrom|ConvertTo|Copy|Debug|Disable|Disconnect|Enable|Enter|Exit|Expand|Export|Find|ForEach|"
          r"Format|Get|Grant|Group|Import|Initialize|Install|Invoke|Join|Limit|Lock|Measure|Mount|Move|New|Open|Out|Ping|Pop|Publish|Push|Read|Receive|Register|"
          r"Remove|Rename|Repair|Request|Reset|Resolve|Restart|Restore|Resume|Revoke|Save|Search|Select|Send|Set|Show|Skip|Sort|Split|Start|Stop|Submit|Suspend|"
          r"Sync|Tee|Test|Trace|Unblock|Uninstall|Unlock|Unregister|Update|Use|Wait|Watch|Where|Write)-[A-Z][A-Za-z]+")
POWERSHELL_LINE = re.compile(
    r"(?m)^[ \t>]*(?:PS[^\n>]{0,60}>[ \t]*)?(?:"
    r"\$[\w:]+(?:\.\w+|\[[^\]\n]{0,40}\])*[ \t]+(?:[-+*/]|\?\?)?=[ \t]|"            # $x = ... (bash allows no $ and no blanks there)
    r"\[[\w.\[\]]{2,60}\][ \t]*(?:\$|::)|"                                            # [string]$x, [Convert]::To...
    r"(?:\$[\w.\[\]]+|[)}\]]|[^\n|#]{0,200})[ \t]*\|[ \t]*(?:%|\?|" + _VERBS + r"|iex|ft|fl)(?=[ \t{(]|$)|"
    r"(?:&[ \t]*)?\(?" + _VERBS + r"\b(?![.\\/-])|(?:iwr|irm|iex)[ \t(]|"
    r"(?:\}?[ \t]*(?:else)?if|while|foreach|switch)[ \t]*\([ \t]*(?:-not\b|!)?[ \t]*\$[^\n]*\)[ \t]*(?:\{|$)|"
    r"param[ \t]*\(|function[ \t]+" + _VERBS + r"|(?:try|catch|finally|do)[ \t]*\{|&[ \t]*[\"'$(.])|"
    r"\$env:\w|\$ExecutionContext\b|(?:^|[;&|\n])[ \t]*\.{1,2}\\[\w.\\-]+|\b(?:curl|wget|bash)\.exe\b|\$\([ \t]*" + _VERBS + r"|[ \t]-(?:eq|ne|like|match)[ \t]+(?:\$(?:true|false|null)\b)|New-Object\b|\]::\w")
_POSIX_LINE = re.compile(r"(?m)^[ \t>]*(?:(?:if|elif|while|until)[ \t]+(?:\[|!|\w)|(?:fi|done|esac|then|do)[ \t]*(?:$|;)|[A-Za-z_]\w*=|export[ \t]|#!/)")


def is_powershell(code: str) -> bool:
    """More lines that only PowerShell has than lines that only a POSIX shell has."""
    code = code[:20_000]
    found = sum(1 for _ in POWERSHELL_LINE.finditer(code))
    return found > 0 and found >= sum(1 for _ in _POSIX_LINE.finditer(code))


# --------------------------------------------------------------------------
# Following the data
# --------------------------------------------------------------------------

_ALIASES = {
    "iex": "invoke-expression", "saps": "start-process", "start": "start-process", "ii": "invoke-item", "icm": "invoke-command", "sajb": "start-job",
    "%": "foreach-object", "foreach": "foreach-object", "?": "where-object", "where": "where-object", "gc": "get-content", "cat": "get-content",
    "type": "get-content", "sc": "set-content", "ac": "add-content", "tee": "tee-object", "echo": "write-output", "write": "write-output",
    "cp": "copy-item", "copy": "copy-item", "cpi": "copy-item", "mv": "move-item", "move": "move-item", "mi": "move-item", "ren": "rename-item",
    "rni": "rename-item", "ipmo": "import-module", "sv": "set-variable", "cd": "set-location", "sl": "set-location", "chdir": "set-location",
    "pushd": "set-location", "push-location": "set-location", "sal": "set-alias", "nal": "set-alias", "new-alias": "set-alias",
}
_DOWNLOADS = {"invoke-webrequest", "iwr", "invoke-restmethod", "irm", "curl", "wget", "curl.exe", "wget.exe", "start-bitstransfer", "certutil", "certutil.exe",
              "bitsadmin", "bitsadmin.exe", "aria2c", "aria2c.exe"}
_SWITCHES = {"usebasicparsing", "useb", "passthru", "resume", "skipcertificatecheck", "disablekeepalive", "noproxy", "allowunencryptedauthentication",
             "skiphttperrorcheck", "skipheadervalidation", "preserveauthorizationonredirect", "usedefaultcredentials", "followrellink", "verbose", "asynchronous",
             "noproxy", "raw", "force", "wait", "nonewwindow", "recurse", "append", "noclobber", "nonewline", "noprofile", "noninteractive", "nologo", "noexit"}
# cmdlets that hand on what they get, changed or not
_NO_OUTPUT = {"measure-object", "test-path", "out-null", "get-filehash", "start-sleep", "write-host", "write-error", "write-warning", "write-verbose", "write-debug",
              "write-information", "export-csv", "new-item", "remove-item", "get-command", "clear-host"}
_SAME_FILE = {"fullname", "path", "pspath", "providerpath"}     # (New-TemporaryFile).FullName is the file as well
# what they are given is started later, or by the system
_STARTS_LATER = {"new-scheduledtaskaction", "register-scheduledjob", "new-service", "set-itemproperty", "new-itemproperty", "invoke-wmimethod", "invoke-cimmethod"}
_FETCH_METHODS = {"downloadstring", "downloaddata", "downloadstringasync", "downloadstringtaskasync", "downloaddatataskasync", "getstringasync",
                  "getbytearrayasync", "getstreamasync", "openread"}
_LINK = re.compile(r"(?:url|uri|link|href|html_url|verification\w*)$", re.I)


class Runner:
    def __init__(self, flow: Flow):
        self.flow = flow

    # ---- statements
    def run(self, stmts: List[tuple], stdin: Optional[Out], depth: int) -> Out:
        text: Optional[str] = ""
        src: Tuple[Source, ...] = ()
        only: Optional[Out] = None
        count = 0
        for st in stmts:
            o = self.statement(st, stdin, depth)
            if o is None or o is NOTHING:
                continue
            count += 1
            only = o
            src = join(src, o.src)
            text = None if text is None or o.text is None else (text + ("\n" if text else "") + o.text)[:MAX_VALUE]
        if count == 1:
            return only
        return Out(text, src)

    def statement(self, st: tuple, stdin: Optional[Out], depth: int) -> Optional[Out]:
        flow = self.flow
        flow.spend(20)
        if depth > MAX_NESTING:
            flow.incomplete = True
            return NOTHING
        kind = st[0]
        if kind == "pipe":
            cur = stdin
            for el in st[2]:
                cur = self.element(el, cur, depth)
            return cur
        if kind == "assign":
            o = (self.statement(st[4], None, depth + 1) if st[4] else None) or NOTHING
            if o.text is None and not o.src and o.items is None:
                o = Out("$(%d)" % st[1])        # unknown, and the same wherever the variable is used: New-TemporaryFile
            for name in st[2][:20]:
                old = flow.ps_vars.get(name)
                if st[3] != "=" and old:       # += adds to what is there
                    o = Out(old.text + o.text if old.text is not None and o.text is not None and len(old.text) < MAX_VALUE else None, join(old.src, o.src))
                if name.startswith("env:"):
                    flow.ps_vars[name] = Out(o.text, o.src)
                flow.ps_vars[name] = o
            return NOTHING
        if kind == "foreach":
            items = self.run(st[3], None, depth + 1)
            flow.ps_vars[st[2]] = Out(None if items.src else "$" + st[2], items.src)
            return self.repeat(st[4], stdin, depth)
        if kind == "loop":
            return self.repeat(st[2], stdin, depth)
        if kind == "param":
            return NOTHING
        if kind == "function":
            flow.functions["ps:" + st[2]] = st
            flow.calls.append("ps:" + st[2])
            self.run(st[4], None, depth + 1)
            flow.calls.pop()
            return NOTHING
        return self.run(st[2], stdin, depth + 1)

    def repeat(self, body: List[tuple], stdin: Optional[Out], depth: int) -> Out:
        flow = self.flow
        o = self.run(body, stdin, depth + 1)
        if not flow.looping:
            flow.looping = True
            try:
                more = self.run(body, stdin, depth + 1)
            finally:
                flow.looping = False
            o = Out(None, join(o.src, more.src))
        return o

    def element(self, el: tuple, stdin: Optional[Out], depth: int) -> Out:
        if el[0] == "value":
            self.at = el[1]
            o = self.expression(el[2], stdin, depth)
        else:
            o = self.call(el, stdin, depth)
        for to in el[-1]:
            self.flow.write(self.expression(to, stdin, depth).text or "", o)
        return NOTHING if el[-1] else o

    # ---- expressions
    def expression(self, expr: List[tuple], stdin: Optional[Out], depth: int) -> Out:
        """The value of an expression. A comparison is only true or false, whatever is compared."""
        self.flow.spend(1 + 3 * len(expr))
        ops = [x[1] for x in expr if x[0] == "op"]
        outs = [self.operand(x, stdin, depth) for x in expr if x[0] == "operand"]
        if any(_COMPARES.match(op) for op in ops):
            return Out("true")
        # [int]$x: the type is no part of the value
        operands = [x for x in expr if x[0] == "operand"]
        if any(x[1][0] == "t" and not x[2] for x in operands):
            outs = [o for o, x in zip(outs, operands) if x[1][0] != "t" or x[2]]
        if len(outs) == 1:
            return outs[0]
        src = join(*[o.src for o in outs])
        if all(op == "+" for op in ops) and all(o.text is not None or o.src for o in outs):
            text = "".join(o.text if o.text is not None else self.flow.mark(o.src) for o in outs)[:MAX_VALUE]
            return Out(text, src)
        if ops and all(op == "," for op in ops):        # a list
            return Out(" ".join(o.text if o.text is not None else self.flow.mark(o.src) for o in outs)[:MAX_VALUE], src)
        if "-f" in ops and outs and outs[0].text is not None:
            rest = [o.text if o.text is not None else self.flow.mark(o.src) for o in outs[1:]]
            return Out(re.sub(r"\{(\d)(?:[,:][^}]{0,40})?\}", lambda m: rest[int(m.group(1))] if int(m.group(1)) < len(rest) else "", outs[0].text)[:MAX_VALUE], src)
        return Out(None if src else "$(%d)" % id(expr), src)

    def words(self, expr: List[tuple], stdin: Optional[Out], depth: int) -> Out:
        """An argument: its parts one after the other"""
        self.flow.spend(1 + 3 * len(expr))
        outs = [self.operand(x, stdin, depth) for x in expr]
        if len(outs) == 1:
            return outs[0]
        return Out("".join(o.text if o.text is not None else self.flow.mark(o.src) for o in outs)[:MAX_VALUE], join(*[o.src for o in outs]))

    def operand(self, x: tuple, stdin: Optional[Out], depth: int) -> Out:
        _, base, suffixes = x
        at = self.at
        o = self.base(base, stdin, depth)
        name = "$" + base[1] if base[0] == "v" else "[" + base[1] + "]" if base[0] == "t" else ""
        member = ""
        for k, s in enumerate(suffixes):
            if s[0] == "[":
                o = Out(None if o.src else (o.text or "") + "[]", o.src)
                continue
            if s[0] == ".":
                member = s[1]
                if k + 1 < len(suffixes) and suffixes[k + 1][0] == "(" or member in _SAME_FILE and o.text and o.items is None and not (
                        base[0] == "v" and base[1] + "." + member in self.flow.ps_vars):
                    continue
                if o.items is not None and "{" not in o.items:
                    o = o.items.get(member, NOTHING)
                elif k == 0 and base[0] == "v" and base[1] + "." + member in self.flow.ps_vars:
                    o = self.flow.ps_vars[base[1] + "." + member]
                else:
                    o = Out(None if o.src else (o.text or name) + "." + member, o.src)
                continue
            args = [self.expression(a, stdin, depth + 1) for a in self.flow.first(s[1], 200)]
            self.at = at
            o = self.method(name if k <= 1 else "", o, member, args, depth)
        return o

    def base(self, base: tuple, stdin: Optional[Out], depth: int) -> Out:
        flow, kind = self.flow, base[0]
        if kind == "s":
            return Out(base[1], flow.sources(base[1]))
        if kind == "q":
            outs = [self.base(b, stdin, depth + 1) for b in base[1]]
            return Out("".join(o.text if o.text is not None else flow.mark(o.src) for o in outs)[:MAX_VALUE], join(*[o.src for o in outs]))
        if kind == "v":
            if base[1] in ("_", "psitem", "input"):
                return Out(stdin.text, stdin.src) if stdin else Out("$_")
            return flow.ps_vars.get(base[1]) or Out("$" + base[1])
        if kind == "(":
            return self.run(base[1], stdin, depth + 1)
        if kind == "h":
            items = {k: (self.statement(v, stdin, depth + 1) if v else None) or NOTHING for k, v in self.flow.first(base[1], 2000)}
            return Out(None, join(*[o.src for o in items.values()]), items=items)
        if kind == "{":
            self.run(base[1], stdin, depth + 1)         # what it would do when it is run
            return Out("{}", items={"{": base[1]})
        if kind == "@":
            return flow.ps_vars.get(base[1]) or Out("@" + base[1])
        return Out("[%s]" % base[1])

    def method(self, name: str, o: Out, member: str, args: List[Out], depth: int) -> Out:
        flow, at = self.flow, self.at
        src = join(*[a.src for a in args])
        first = args[0] if args else NOTHING
        if member in ("create", "invokescript", "newscriptblock") and (name == "[scriptblock]" or member != "create"):
            if src:
                flow.hit(INVOKED, src, at, "script block")
            elif first.text:
                self.nested(first.text, depth)
            return Out(None, src)
        if member in ("load", "loadfile", "loadfrom", "unsafeloadfrom") and name.endswith("assembly]") or member == "start" and (name.endswith("process]") or not args):
            files = join(*[self.of_file(a.text) for a in args], *[self.of_file(v.text) for k, v in flow.ps_vars.items()
                                                                  if member == "start" and k.endswith((".filename", ".arguments"))])
            if src:
                flow.hit(INVOKED, src, at, "loaded")
            elif files:
                flow.hit(SAVED, files, at, "file started")
            elif first.text and member == "start":
                self.start(first, args[1:], at, depth)
            return Out(None, src)
        if member in _FETCH_METHODS or member == "create" and name.endswith("webrequest]"):
            found = (Source(flow.place(at), "download", (first.text or "$",), True),)
            flow.downloads.append(found[0])
            return Out(None, found)
        if member == "downloadfile":
            found = (Source(flow.place(at), "download", (first.text or "$",), True),)
            flow.downloads.append(found[0])
            if len(args) > 1:
                flow.write(args[1].text or "", Out(None, found))
            return NOTHING
        if member == "frombase64string":
            return Out(None, src or (Source(flow.place(at), "decoded", (), False),))
        if member in ("writealltext", "writeallbytes", "writealllines", "appendalltext") and len(args) > 1:
            flow.write(first.text or "", args[1])
            return NOTHING
        if member in ("readalltext", "readallbytes", "readalllines"):
            return flow.file(first.text or "") or Out(None)
        if member in ("run", "exec", "shellexecute", "create") or member == "new" and name.endswith("processstartinfo]"):
            files = join(*[self.of_file(a.text) for a in args])
            if files:
                flow.hit(SAVED, files, at, "file started")
        if member in ("gettempfilename", "getrandomfilename", "newguid"):       # another one each time
            return Out("$(%d)" % at)
        if member == "getfilename" and first.text:
            return Out(re.split(r"[\\/]", first.text)[-1], src)
        if member == "combine" and name.endswith("path]"):
            return Out("/".join(a.text if a.text is not None else flow.mark(a.src) for a in args), src)
        if member == "invoke" and o.src:
            flow.hit(INVOKED, o.src, at, "script block")
        if member in ("tostring", "trim", "trimend", "trimstart") and o.text is not None and not args:
            return Out(o.text.strip(), o.src)
        return Out(None if o.src or src else (o.text or "") + "." + member + "()", join(o.src, src))

    # ---- commands
    def call(self, el: tuple, stdin: Optional[Out], depth: int) -> Out:
        _, at, how, args, _ = el
        self.at = at
        if not args:
            return NOTHING
        flow = self.flow
        head = args[0][1]
        first = self.words(head, stdin, depth)
        self.at = at
        if first.items and "{" in first.items:              # & { ... } and & $block, with arguments
            given = [self.words(e, stdin, depth) for _, e in args[1:30] if not (len(e) == 1 and e[0][1][0] == "s" and e[0][1][1][:1] == "-")]
            return self.bound(first.items["{"], parameters_of(first.items["{"]), {}, given, stdin, depth)
        if first.src and (first.text is None or first.text.startswith("\ue000")) and (how or head[0][1][0] != "s"):
            flow.hit(INVOKED, first.src, at, "command")
            return Out(None, first.src)
        command = (first.text or "").strip()
        name = _ALIASES.get(command.lower(), command.lower())
        if name in flow.aliases:
            name = flow.aliases[name].lower()
            name = _ALIASES.get(name, name)
        fields: List[Field] = []
        blocks: List[List[tuple]] = []
        runs_blocks = name in ("foreach-object", "where-object")
        for _, expr in args[1:400]:
            if len(expr) == 1 and expr[0][1][0] == "{":
                blocks.append(expr[0][1][1])
                fields.append(Field("{}", ()))
                continue
            if len(expr) == 1 and expr[0][1][0] == "@":        # @params: the table's entries are parameters
                table = flow.ps_vars.get(expr[0][1][1])
                for key, value in (table.items or {}).items() if table and "{" not in (table.items or {}) else ():
                    fields += [Field("-" + key, ()), Field(value.text if value.text is not None else flow.mark(value.src), value.src)]
                if not table or not table.items:
                    fields.append(Field("@" + expr[0][1][1], table.src if table else ()))
                continue
            o = self.words(expr, stdin, depth)
            fields.append(Field(o.text if o.text is not None else flow.mark(o.src), o.src))
        self.at = at
        # Start-Process $login.verification_uri opens the browser
        self.is_link = any(x[-1][2] and x[-1][2][-1][0] == "." and _LINK.search(x[-1][2][-1][1]) for _, x in args[1:10] if x[-1][0] == "operand")
        out: Optional[Out] = None
        for b in blocks:
            o = self.run(b, stdin if runs_blocks else None, depth + 1)
            out = o if out is None else Out(None, join(out.src, o.src))
            self.at = at
        if name in ("invoke-command", "start-job", "start-threadjob"):
            named, plain = self.parameters(fields)
            sb = next((o for _, e in args[1:20] for o in (self.words(e, stdin, depth),) if o.items and "{" in o.items), None)
            self.at = at
            given = self.pick(named, plain, 1, "argumentlist")
            if sb and given:
                return self.bound(sb.items["{"], parameters_of(sb.items["{"]), {}, [Out(given.text, given.src)] + [Out(f.text, f.src) for f in plain if f.text != "{}"], stdin, depth)
        if runs_blocks or name in ("invoke-command", "start-job", "measure-command") and out is not None:
            if name == "where-object" or out is None:
                return Out(None, stdin.src) if stdin else NOTHING
            return out
        return self.known(name, command, fields, stdin, at, depth, how)

    def parameters(self, fields: List[Field]) -> Tuple[Dict[str, Field], List[Field]]:
        """-Name value pairs, and the arguments without a name"""
        named: Dict[str, Field] = {}
        plain: List[Field] = []
        k = 0
        while k < len(fields):
            f = fields[k]
            if _PARAMETER.fullmatch(f.text) and not f.src:
                key = f.text[1:].lower()
                if key not in _SWITCHES and k + 1 < len(fields) and not (_PARAMETER.fullmatch(fields[k + 1].text) and not fields[k + 1].src):
                    k += 1
                    named[key] = fields[k]
                else:
                    named[key] = Field("", ())
            else:
                plain.append(f)
            k += 1
        return named, plain

    def pick(self, named: Dict[str, Field], plain: List[Field], place: int, *names: str) -> Optional[Field]:
        """The value of a parameter by its name, a unique beginning of it, or its place"""
        for n in names:
            for key, f in named.items():
                if key == n or len(key) > 1 and n.startswith(key):
                    return f
        return plain[place] if 0 <= place < len(plain) else None

    def known(self, name: str, command: str, fields: List[Field], stdin: Optional[Out], at: int, depth: int, how: str) -> Out:
        flow = self.flow
        data = stdin.src if stdin else ()
        named, plain = self.parameters(fields)
        everything = join(*[f.src for f in fields])
        if name == "invoke-expression":
            f = self.pick(named, plain, 0, "command")
            src = f.src if f else data
            text = f.text if f else stdin.text if stdin else ""
            if text and self.of_file(text) and not re.search(r"\s", text.strip()):
                flow.hit(SAVED, self.of_file(text), at, "file run")
                return NOTHING
            if src and (not text or text.lstrip("\"' ").startswith("\ue000")):
                flow.hit(INVOKED, src, at, "invoke-expression")
                return Out(None, src)
            return self.nested(text, depth) if text else Out(None, src)
        if name in ("curl", "wget") and any(k in ("outfile", "outf", "uri", "usebasicparsing", "useb", "method", "headers", "body") for k in named):
            name = "invoke-webrequest"      # in Windows PowerShell curl is an alias
        if name.startswith("invoke-") or name in ("iwr", "irm"):
            fields = [Field("-outfile", ()) if f.text.lower() in ("-o", "-out") else f for f in fields]
        if name in _DOWNLOADS:
            out = flow.download(name[:-4] if name.endswith(".exe") else name, fields, None, at, False)
            if out is not None:
                return out if out is not NOTHING or "passthru" not in named else Out(None, flow.downloads[-1:] and (flow.downloads[-1],))
            return Out(None, data)
        if name in ("start-process", "invoke-item"):
            f = self.pick(named, plain, 0, "filepath", "path", "literalpath")
            if f is None:
                return NOTHING
            more = [named["argumentlist"]] if "argumentlist" in named else []
            return self.start(Out(f.text, f.src), [Out(x.text, x.src) for x in more + plain[1 if "filepath" not in named else 0:]], at, depth, name)
        if name in ("invoke-command", "start-job", "start-threadjob"):
            f = self.pick(named, plain, 0, "scriptblock", "filepath")
            if f and f.src:
                flow.hit(INVOKED, f.src, at, "script block")
            elif f and flow.file(f.text) and flow.file(f.text).src:
                flow.hit(SAVED, flow.file(f.text).src, at, "file run")
            return Out(None)
        if name in ("add-type", "import-module"):
            f = self.pick(named, plain, 0, "typedefinition", "memberdefinition", "path", "literalpath", "name")
            o = flow.file(f.text) if f and not f.src else None
            if f and f.src or o and o.src:
                flow.hit(INVOKED, f.src or o.src, at, "loaded")
            return NOTHING
        if name in ("set-content", "add-content", "out-file", "tee-object"):
            f = self.pick(named, plain, 0, "path", "filepath", "literalpath")
            value = self.pick(named, plain, 1, "value")
            o = Out(value.text, value.src) if value and name in ("set-content", "add-content") else stdin or NOTHING
            if f:
                flow.write(f.text, o)
            return o if name == "tee-object" else NOTHING
        if name == "get-content":
            f = self.pick(named, plain, 0, "path", "literalpath")
            return (flow.file(f.text) if f else None) or Out(None)
        if name in _STARTS_LATER:
            files = join(*[self.of_file(f.text) for f in fields])
            if files:
                flow.hit(SAVED, files, at, "scheduled")
            return Out(None)
        if name == "new-object":
            files = join(*[self.of_file(f.text) for f in fields[1:]]) if fields and fields[0].text.lower().endswith("processstartinfo") else ()
            if files:
                flow.hit(SAVED, files, at, "file started")
            return Out(None, everything)
        if name in ("resolve-path", "convert-path", "get-item"):
            f = self.pick(named, plain, 0, "path", "literalpath")
            return Out(f.text, f.src) if f else Out(None, data)
        if name in ("get-location", "pwd", "gl"):
            return Out(".")
        if name == "split-path":
            f = self.pick(named, plain, 0, "path", "literalpath")
            parts = re.split(r"[\\/]", f.text.rstrip("\\/")) if f else [""]
            f = named.get("leaf") or f       # split-path -Leaf X
            if "leaf" in named:
                return Out(re.split(r"[\\/]", (f.text or (plain[0].text if plain else "")).rstrip("\\/"))[-1], everything)
            return Out("/".join(parts[:-1]) or ".", everything)
        if name in ("copy-item", "move-item", "rename-item"):
            a, b = self.pick(named, plain, 0, "path", "literalpath"), self.pick(named, plain, 1, "destination", "newname")
            o = flow.file(a.text) if a else None
            if o and b:
                flow.write(b.text, o)
                flow.write(b.text.rstrip("\\/") + "/" + re.split(r"[\\/]", a.text.rstrip("\\/"))[-1], o)
            return NOTHING
        if name == "expand-archive":
            a, b = self.pick(named, plain, 0, "path", "literalpath"), self.pick(named, plain, 1, "destinationpath")
            o = flow.file(a.text) if a else None
            if o and o.src and b:
                flow.folders[flow.path(b.text)] = Out(None, o.src, "file")
            return NOTHING
        if name == "join-path":
            parts = [f.text for f in ([named[k] for k in ("path", "childpath") if k in named] + plain) if f.text]
            return Out("/".join(p.rstrip("\\/") for p in parts), everything)
        if name == "set-variable":
            a, b = self.pick(named, plain, 0, "name"), self.pick(named, plain, 1, "value")
            if a:
                flow.ps_vars[a.text.lower()] = Out(b.text, b.src) if b else stdin or NOTHING
            return NOTHING
        if name == "get-variable":
            return flow.ps_vars.get(plain[0].text.lower(), Out(None)) if plain else Out(None)
        if name == "set-alias":
            a, b = self.pick(named, plain, 0, "name"), self.pick(named, plain, 1, "value")
            if a and b and re.fullmatch(r"[\w.-]{1,60}", a.text):
                flow.aliases[a.text.lower()] = b.text
            return NOTHING
        if name == "set-location":
            return flow.c_cd(name, plain, NOTHING, at, depth)
        if name == "write-output":
            return Out("\n".join(f.text for f in plain), everything)
        if name in ("write-host", "write-error", "write-warning", "write-verbose") or name in _NO_OUTPUT:
            return NOTHING
        if name in ("powershell", "powershell.exe", "pwsh", "pwsh.exe"):
            return flow.powershell(fields, stdin, at, depth)
        # a function of this file
        fn = flow.functions.get("ps:" + name)
        if fn is not None and flow.calls.count("ps:" + name) < 2:
            flow.calls.append("ps:" + name)
            try:
                return self.bound(fn[4], fn[3], {k: Out(f.text, f.src) for k, f in named.items()}, [Out(f.text, f.src) for f in plain], stdin, depth)
            finally:
                flow.calls.pop()
        # a file that is called by its path
        o = flow.file(command)
        if o is not None and (how or re.search(r"[\\/]|\.(?:ps1|exe|bat|cmd|py|js|vbs|msi|com)$", command, re.I)):
            if o.src:
                flow.hit(SAVED, o.src, at, "file started")
                return Out(None, o.src)
            if o.text:
                return self.nested(o.text, depth)
        if "-" in name and not name.endswith(".exe") and "/" not in name:       # some other cmdlet: it hands on what it got through the pipe
            return Out(None, data)
        if name in _OTHER_SHELLS or name.partition(".")[0] in _OTHER_SHELLS:
            return flow.call([Field(command, ())] + fields, stdin, at, depth + 1)
        return Out(None, data)

    def bound(self, body: List[tuple], names: List[str], named: Dict[str, Out], plain: List[Out], stdin: Optional[Out], depth: int) -> Out:
        """Run a function or script block with its parameters set"""
        flow, plain = self.flow, list(plain)
        keep = {p: flow.ps_vars.get(p) for p in names + ["args"]}
        flow.ps_vars["args"] = Out(None if any(o.src for o in plain) else " ".join(o.text or "" for o in plain), join(*[o.src for o in plain]))
        for p in names:
            flow.ps_vars[p] = named.get(p) or (plain.pop(0) if plain else Out("$" + p))
        try:
            return self.run(body, stdin, depth + 1)
        finally:
            flow.ps_vars.update({k: v for k, v in keep.items() if v is not None})

    def start(self, f: Out, args: List[Out], at: int, depth: int, name: str = "start-process") -> Out:
        """Start-Process and its relatives: a program or a file, or a link that opens in the browser"""
        flow = self.flow
        o = flow.file(f.text or "")
        if _OPENED.search(f.text or ""):       # opens in a viewer
            return NOTHING
        if o and o.src:
            flow.hit(SAVED, o.src, at, "file started")
        elif f.src and (f.text or "").startswith("\ue000") and name == "start-process" and not self.is_link:
            flow.hit(INVOKED, f.src, at, "command")
        elif f.text:
            shell = re.split(r"[\\/]", f.text)[-1].lower()
            shell = shell[:-4] if shell.endswith(".exe") else shell
            words = [Field(f.text, ())]
            for a in args:
                words += [Field(p.strip("\"'"), a.src) for p in (a.text or "").split()] if a.text and not a.src and (
                    shell in ("powershell", "pwsh", "cmd") or shell in HOSTED) else [Field(a.text or flow.mark(a.src), a.src)]
            if shell in ("powershell", "pwsh") or shell in _OTHER_SHELLS:
                return flow.powershell(words[1:], None, at, depth) if shell in ("powershell", "pwsh") else flow.call(words, None, at, depth + 1)
        return NOTHING

    def of_file(self, text: Optional[str]) -> Tuple[Source, ...]:
        """The sources of the files that are named in an argument: "/i C:\\x.msi /qn"."""
        out: Tuple[Source, ...] = ()
        for word in [text or ""] + (text or "").split()[:20]:
            o = self.flow.file(word.strip("\"',;")) if word else None
            out = join(out, o.src if o else ())
        return out

    def nested(self, text: str, depth: int) -> Out:
        """A string that is run as code"""
        return self.flow.read(text, self.flow.place(self.at), "ps", True, None, depth + 1)

    at = 0
    is_link = False


_OTHER_SHELLS = {"bash", "sh", "zsh", "python", "python3", "py", "node", "perl", "ruby", "php", "cmd", "docker", "podman", "wsl", "ssh", "deno", "bun", "sudo",
                 "chmod", "tar", "expand"} | HOSTED


def run(flow: Flow, text: str, stdin: Optional[Out], depth: int) -> Out:
    return Runner(flow).run(PSParser(text).statements("", 0), stdin, depth)
