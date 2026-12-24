"""Python and JavaScript for the shell reader (shellflow.py): a download that the same file starts.

Most skills that run something bring a small script in one of these two languages, and a dropper needs only three lines
of it: fetch, save, start. No pattern sees them together, because the lines are joined by names (`r`, `path`, `cmd`).

So this module follows names. It cuts the text into tokens and goes through them once, in order: what an assignment puts
into a name, which file a call writes, and what the calls that start programs are given. The command itself is then read
by the shell reader, which knows that `bash FILE` runs a file and `convert FILE` does not. It is not an interpreter:
objects, imports from other files and most of the libraries are unknown to it, and unknown things carry nothing.
"""
from __future__ import annotations

import bisect
import re
from typing import Dict, FrozenSet, List, NamedTuple, Optional, Set, Tuple

from .shellflow import AS_COMMAND, MAX_VALUE, NOTHING, PIPED, SAVED, SCRIPTING, SHELLS, Flow, Out, Source, TooDeep, join, quote

PY_REMOTE = "EXEC-PY-REMOTE-EXEC"
JS_REMOTE = "EXEC-JS-REMOTE-EXEC"

_TOKEN = re.compile(
    r"(?P<quote>[fFrRbBuU]{0,2}(?:\"\"\"|'''|[\"'`]))|(?P<name>[A-Za-z_$][\w$]*(?:\??\.[A-Za-z_$][\w$]*)*)|(?P<number>\d[\w.]*)|(?P<line>\n[ \t]*)|"
    r"(?P<op>=>|==+|!==?|[<>]=|:=|\+=|//|/\*|/=|[-+*/%,()\[\]{}:=;?|&<>!.@#])|[ \t\r\f\v]+|[\s\S]")
_REST = {"\"": re.compile(r"(?:[^\"\\\n]|\\[\s\S])*\""), "'": re.compile(r"(?:[^'\\\n]|\\[\s\S])*'"), "`": re.compile(r"(?:[^`\\]|\\[\s\S])*`"),
         "\"\"\"": re.compile(r"(?:[^\"\\]|\\[\s\S]|\"(?!\"\"))*\"\"\""), "'''": re.compile(r"(?:[^'\\]|\\[\s\S]|'(?!''))*'''")}
_REGEX = re.compile(r"/(?:[^/\\\n\[]|\\.|\[(?:[^\]\\\n]|\\.){0,200}\]){1,500}/[a-z]{0,8}")
_OPEN, _CLOSE = {"(": ")", "[": "]", "{": "}"}, {")", "]", "}"}
LOOKS_PYTHON = re.compile(r"(?m)^[ \t]*(?:from[ \t]+[\w.]+[ \t]+import\b|import[ \t]+[\w., \t]+$|(?:async[ \t]+)?def[ \t]+\w+[ \t]*\(|(?:with|if|for|while|class|elif|try|except|else)\b[^\n{]*:[ \t]*(?:#[^\n]*)?$)|"
                           r"\b(?:subprocess|urllib|os\.system|sys\.executable)\b")
_LOOKS_JS = re.compile(r"\b(?:const|let|var)[ \t]+[\w{\[]|\brequire[ \t]*\(|=>|\bfunction\b[^\n:]{0,200}\{|\bawait[ \t]+(?:fetch|import)\b|;[ \t]*$", re.M)

# requests.get(...), urlopen(...), fetch(...), axios.get(...), https.get(...)
_FETCH = re.compile(r"(?:[\w.]+\.getresponse|(?:requests|httpx|session|client|sess|http|s|urllib3|scraper)\.(?:get|post|request|stream)|(?:[\w.]+\.)?urlopen|(?:window\.|globalThis\.)?fetch|"
                    r"axios(?:\.(?:get|post|request|default))?|got(?:\.(?:get|stream))?|needle(?:\.get)?|superagent\.get|request(?:\.get)?|nodeFetch|node_fetch|"
                    r"https?\.(?:get|request))$")
_SAVES = re.compile(r"(?:[\w.]+\.)?(?:urlretrieve|URLopener\(\)\.retrieve)$|wget\.download$")
_ANY_FETCH = re.compile(r"\b(?:getresponse|urllib|urlopen|urlretrieve|fetch|axios|got|needle|superagent|requests|httpx|urllib3|aiohttp|wget\.download|https?\.(?:get|request)|nodeFetch|request)\b")
_ANY_START = re.compile(r"\b(?:subprocess|os\.(?:system|popen|exec\w+|spawn\w+|startfile|chmod)|from\s+os\s+import|create_subprocess_\w+|pexpect|pty\.spawn|runpy|spec_from_file_location|"
                        r"CDLL|child_process|execa|Bun\.spawn|Deno\.Command|chmod(?:Sync)?|vm)\b|(?<![\w.$])(?:exec|eval|Function|require|import)\s*\(")
# calls that start a program: the last part of the name -> is the first argument the whole command (a string)?
_PY_START = re.compile(r"(?:subprocess|sp|commands)\.(?:run|call|Popen|check_call|check_output|getoutput|getstatusoutput)$|os\.(?:system|popen|exec[lv]p?e?|spawn[lv]p?e?|posix_spawnp?)$|"
                       r"(?:asyncio\.)?create_subprocess_(?:shell|exec)$|(?:pexpect|pty|wexpect)\.(?:spawn|run)$")
_JS_START = re.compile(r"(?:(?:cp|child_process|childProcess|child|proc|childproc)\.)?(?:exec|spawn|execFile|execSync|spawnSync|execFileSync|fork)$|execa(?:Sync|Command|\.command)?$|Bun\.spawn(?:Sync)?$|Deno\.Command$")
_RENAMED = re.compile(r"(?:\bimport\s+|,\s{0,20})(subprocess|os|requests|httpx|urllib\.request|shutil|runpy)\s+as\s+(\w{1,40})\b|\bfrom\s+urllib\s+import\s+(request)(?:\s+as\s+(\w{1,40}))?")
_IMPORTED = re.compile(r"\bfrom\s+(subprocess|os|urllib\.request|requests|runpy)\s+import\s+([^\n;#]{1,300})")
_RUNS_CODE = re.compile(r"(?:builtins\.)?(?:exec|eval)$|(?:window\.|globalThis\.|global\.)?(?:eval|Function)$|vm\.(?:runIn\w+|Script|compileFunction)$")
_RUNS_FILE = re.compile(r"(?:runpy\.)?run_path$|(?:[\w.]+\.)?spec_from_file_location$|(?:ctypes\.)?(?:cdll\.LoadLibrary|CDLL|WinDLL)$|os\.startfile$|require$|import$|shell\.openPath$")
_JOINS = re.compile(r"(?:[\w.]+\.)?(?:join|resolve|joinpath|Path|PurePath|PosixPath|WindowsPath)$")
_SAME = re.compile(r"(?:[\w.]+\.)?(?:str|String|bytes|fspath|abspath|realpath|normpath|normalize|expanduser|expandvars|quote|dedent|encode|decode|strip|trim|rstrip|lstrip|toString|"
                   r"absolute|as_posix|resolve|split|Buffer\.from|fileURLToPath)$")
_HOME = re.compile(r"(?:[\w.]+\.)?(?:gettempdir|tmpdir|getcwd|cwd|homedir|home)$")
_NUMBERS = re.compile(r"(?:[\w.]+\.)?(?:len|int|float|bool|Number|parseInt|parseFloat|Boolean|sha\d+|md5|hexdigest|isinstance|exists|existsSync|isfile|print|log|info|debug|warn|error|stat|statSync)$")
_ABOUT = {"status_code", "ok", "status", "headers", "reason", "elapsed", "encoding", "statusText", "statusCode", "raise_for_status", "length"}
_SKIP = {"await", "new", "return", "const", "let", "var", "async", "yield", "from", "typeof", "not", "and", "or", "in", "is", "True", "False", "None", "true", "false", "null", "undefined", "if", "else",
         "lambda", "with", "as", "export", "default", "void"}
_KNOWN_NAMES = {"sys.executable": "python3", "process.execPath": "node", "process.argv0": "node", "__dirname": ".", "import.meta.dir": ".", "os.sep": "/", "path.sep": "/"}
_FILLED = re.compile(r"(?<!\\)\$\{([^{}]{0,200})\}|\{([^{}]{0,200})\}")
_ESCAPE = re.compile(r"\\([\s\S])")
_EXECUTABLE = re.compile(r"(?:0?o?[0-7]*[1357][0-7]*$)|S_I(?:EXEC|RWX[UGO]|X(?:USR|GRP|OTH))")
_WRITES = re.compile(r"(?:[\w.$]+\.)?(?:writeFileSync|writeFile|appendFileSync|appendFile|outputFileSync|outputFile)$|Bun\.write$|Deno\.write(?:Text)?File(?:Sync)?$")
_COPIES = re.compile(r"shutil\.(?:copy\w*|move)$|os\.(?:rename|replace|link|symlink)$|(?:[\w.$]+\.)?(?:renameSync|rename|copyFileSync|copyFile|cpSync|linkSync|symlinkSync)$")


class Token(NamedTuple):
    kind: str
    text: str
    at: int


class Function(NamedTuple):
    params: List[str]
    start: int
    end: int


def tokens(text: str, python: bool) -> List[Token]:
    """The text without its comments. A quote that is never closed is a character: if none closes it from here to the end
    of the line, none closes a later one there either, so nothing is searched twice."""
    out: List[Token] = []
    i, n = 0, len(text)
    open_until: Dict[str, int] = {}
    while i < n:
        m = _TOKEN.match(text, i)
        kind, word, end = m.lastgroup, m.group(0), m.end()
        if kind == "quote":
            mark = word.lstrip("fFrRbBuU")
            rest = _REST[mark].match(text, end) if open_until.get(mark, -1) < i else None
            if rest is None:
                if open_until.get(mark, -1) < i:
                    line = text.find("\n", i)
                    open_until[mark] = n if len(mark) == 3 or mark == "`" or line < 0 else line
                i = end
                continue
            kind, end = "string", rest.end()
            word = text[i:end]
        elif kind == "op":
            if word == "#" and python or word == "//" and not python:
                line = text.find("\n", i)
                i = n if line < 0 else line
                continue
            if word == "/*" and not python:
                close = text.find("*/", end)
                i = end if close < 0 else close + 2
                if close < 0:
                    out.append(Token("op", "/", i))
                    text = text.replace("/*", "/ ")
                continue
            if word[0] == "/" and not python and (not out or out[-1].kind in ("op", "line") and out[-1].text not in (")", "]", "}") or out[-1].text == "return"):
                r = _REGEX.match(text, i)
                if r:
                    i = r.end()
                    out.append(Token("number", "0", m.start()))
                    continue
        if kind:
            out.append(Token(kind, word, i))
        i = end
    return out


class Reader:
    """One text in one of the two languages. `shift` is where it starts in the file; with `fixed`, everything in it stands there."""

    def __init__(self, flow: Flow, text: str, shift: int, fixed: bool, python: bool):
        self.flow, self.shift, self.fixed, self.python = flow, shift, fixed, python
        flow.spend(len(text) // 10)
        self.t = tokens(text, python)
        flow.spend(len(self.t))
        # import subprocess as s: s.run is subprocess.run
        renamed = {m.group(2) or m.group(4) or m.group(3): m.group(1) or "urllib.request" for m in _RENAMED.finditer(text)} if python else {}
        if renamed:
            self.t = [Token(t.kind, renamed[t.text.split(".", 1)[0]] + t.text[len(t.text.split(".", 1)[0]):], t.at)
                      if t.kind == "name" and "." in t.text and t.text.split(".", 1)[0] in renamed else t for t in self.t]
        self.pair: Dict[int, int] = {}
        stack: List[int] = []
        for i, t in enumerate(self.t):
            if t.kind != "op":
                continue
            if t.text in _OPEN:
                stack.append(i)
            elif t.text in _CLOSE and stack and _OPEN[self.t[stack[-1]].text] == t.text:
                self.pair[stack.pop()] = i
        self.vars: Dict[str, Out] = {}
        self.opened: Dict[str, str] = {}            # f of `open(path, "w") as f` -> path
        self.shells: Set[str] = set()               # p of p = Popen(["bash"], ...): what is written to it is run
        self.functions: Dict[str, Function] = {}
        self.starts: Set[str] = set()               # names that start programs, by import or by promisify()
        self.fetches: Set[str] = set()
        self.saves: Set[str] = set()
        for m in _IMPORTED.finditer(text):
            names = [re.split(r"\s+as\s+", n.strip(" ()\r")) for n in m.group(2).split(",")]
            for n in names:
                full = m.group(1) + "." + n[0]
                if _PY_START.match(full):
                    self.starts.add(n[-1])
                elif _FETCH.match(full):
                    self.fetches.add(n[-1])
                elif _SAVES.match(full):
                    self.saves.add(n[-1])
        self.child_process = "child_process" in text or "execa" in text or "Bun." in text or "Deno." in text
        self.depth = 0
        self.returned: Tuple[Source, ...] = ()
        self.heads: Set[int] = set()                # tokens where a function starts
        self.cache: Dict[tuple, Out] = {}
        for i in range(len(self.t)):
            if self.t[i].kind == "name" and self.define(i, len(self.t)):
                self.heads.add(i)
        # only functions that fetch, save or start something, or call one that does, are gone through again when they are called
        calls = {name: {self.t[k].text for k in range(f.start, f.end) if self.t[k].kind == "name"} for name, f in self.functions.items()}
        flow.spend(sum(len(c) for c in calls.values()))
        self.active = {name for name, c in calls.items() if any(self.matters(x) for x in c)}
        for _ in range(6):
            more = {name for name, c in calls.items() if name not in self.active and any(x.rsplit(".", 1)[-1] in self.active for x in c)}
            if not more:
                break
            self.active |= more

    def matters(self, name: str) -> bool:
        return bool(name in self.fetches or name in self.saves or _FETCH.match(name) or _SAVES.match(name) or _WRITES.match(name) or self.starts_program(name) or
                    _RUNS_CODE.match(name) or _RUNS_FILE.match(name) or name.rsplit(".", 1)[-1] in ("write", "write_text", "write_bytes", "communicate", "extractall"))

    def place(self, i: int) -> int:
        return self.shift if self.fixed else self.shift + self.t[i].at

    # ---- moving about
    def end_of(self, i: int, stop: int, commas: bool = False) -> int:
        """The end of the expression that starts at token i: a line or ; or , or closing bracket on its own level."""
        first = i
        while i < stop:
            t = self.t[i]
            if t.kind == "op":
                if t.text in _OPEN:
                    i = self.pair.get(i, stop - 1) + 1
                    continue
                if t.text in _CLOSE or t.text == ";" or t.text == "," and commas:
                    return i
            elif t.kind == "line" and i > first:
                nxt = self.t[i + 1] if i + 1 < stop else None
                if not (nxt and nxt.text in (".", "?", "+", "|", "&") or self.t[i - 1].kind == "op" and self.t[i - 1].text in ("=", "+", ",", ".", "=>", "?", ":")):
                    return i
            i += 1
        return min(i, stop)

    def arguments(self, i: int) -> List[Tuple[int, int]]:
        """The arguments of the call whose opening bracket is token i."""
        stop, out, i = self.pair.get(i, min(len(self.t), i + 400)), [], i + 1
        while i < stop:
            start = i
            while i < stop:
                t = self.t[i]
                if t.kind == "op" and t.text in _OPEN:
                    i = self.pair.get(i, stop - 1) + 1
                    continue
                if t.kind == "op" and t.text == ",":
                    break
                i += 1
            while start < i and self.t[start].kind == "line":
                start += 1
            if start < i:
                out.append((start, i))
            i += 1
        return out

    def keyword(self, args: List[Tuple[int, int]], *names: str) -> Optional[Tuple[int, int]]:
        """name=value, or { name: value } in the last argument"""
        for a, b in args:
            if self.t[a].text in names and a + 1 < b and self.t[a + 1].text == "=":
                return a + 2, b
        if args and self.t[args[-1][0]].text == "{":
            for a, b in self.arguments(args[-1][0]):
                if self.t[a].text in names:
                    return (a + 2, b) if a + 1 < b and self.t[a + 1].text == ":" else (a, b)
        return None

    # ---- values
    def look_up(self, name: str) -> Optional[Out]:
        name = name.replace("?.", ".")
        rest: List[str] = []
        while True:
            if name in self.vars:
                o = self.vars[name]
                if o.src and rest and rest[0] in _ABOUT:
                    return Out("@" + name + "." + rest[0])
                return o
            if name in self.opened and rest[:1] in ([], ["name"]):
                return Out(self.opened[name])
            if name in _KNOWN_NAMES and not rest:
                return Out(_KNOWN_NAMES[name])
            name, dot, last = name.rpartition(".")
            if not dot:
                return None
            rest.insert(0, last)

    def string(self, t: Token) -> Out:
        body = t.text
        prefix = re.match(r"[A-Za-z]*", body).group(0).lower()
        body = body[len(prefix):]
        q = 3 if body[:3] in ('"""', "'''") else 1
        mark, body = body[0], body[q:-q]
        if "r" not in prefix and "\\" in body:
            body = _ESCAPE.sub(lambda m: {"n": "\n", "t": "\t", "\n": "", "r": ""}.get(m.group(1), m.group(1)), body)
        src: Tuple[Source, ...] = ()
        if "f" in prefix or mark == "`":
            def fill(m):
                nonlocal src
                inner = m.group(1) if m.group(1) is not None else m.group(2)
                if mark == "`" and m.group(1) is None:
                    return m.group(0)
                n = re.match(r"\s*(?:str\(|String\(|shlex\.quote\()?\s*([A-Za-z_$][\w$]*(?:\??\.[\w$]+)*)", inner or "")
                o = self.look_up(n.group(1)) if n else None
                if o is None:
                    return "@" + re.sub(r"\W+", ".", inner or "")
                src = join(src, o.src)
                return o.text if o.text is not None else self.flow.mark(o.src)
            body = _FILLED.sub(fill, body)
        return Out(body[:MAX_VALUE], src)

    def value(self, i: int, stop: int) -> Out:
        """What an expression stands for: known characters, and the downloads that went into it."""
        self.flow.spend(10 + 3 * (stop - i))
        self.depth += 1
        if self.depth > 40:
            self.depth -= 1
            raise TooDeep()
        try:
            return self._value(i, stop)
        finally:
            self.depth -= 1

    def _value(self, i: int, stop: int) -> Out:
        parts: List[str] = []
        src: Tuple[Source, ...] = ()
        last: Optional[Out] = None          # what a following .name() or [index] belongs to
        path = False

        def add(o: Out) -> None:
            nonlocal src, last
            parts.append(o.text if o.text is not None else self.flow.mark(o.src))
            src, last = join(src, o.src), o

        while i < stop:
            t = self.t[i]
            nxt = self.t[i + 1] if i + 1 < stop else None
            if t.kind == "string":
                add(self.string(t))
            elif t.kind == "name":
                if t.text in _SKIP:
                    i += 1
                    if t.text in ("if", "in") and parts and self.python:       # a if x else b
                        break
                    continue
                after = last is not None and i > 0 and self.t[i - 1].text == "."
                if nxt and nxt.text == "(":
                    path = path or bool(_JOINS.match(t.text)) and not after
                    o = self.call(t.text, i + 1, last if after else None)
                    i = self.pair.get(i + 1, stop - 1)
                    if after:
                        parts.pop()
                    add(o)
                elif after:
                    if t.text.split(".")[0] in _ABOUT and last.src:
                        parts.pop()
                        src = ()
                        add(Out("@" + t.text))
                elif nxt and nxt.text in ("=", ":") and nxt.kind == "op" and self.t[i - 1].text in ("{", ",", "("):
                    i += 1
                elif nxt and nxt.text == "=>":
                    return Out(None, src)
                else:
                    add(self.look_up(t.text) or Out("@" + t.text))
            elif t.kind == "op":
                if t.text == "[" and last is not None and i > 0 and self.t[i - 1].kind in ("name", "op") and self.t[i - 1].text not in ("+", ",", "=", "("):
                    i = self.pair.get(i, stop - 1)          # an index: r.json()["cmd"]
                elif t.text == "[":
                    add(self.items(i))
                    i = self.pair.get(i, stop - 1)
                elif t.text == "(":
                    end = self.pair.get(i, stop - 1)
                    add(self.value(i + 1, end))
                    i = end
                elif t.text == "{":
                    i = self.pair.get(i, stop - 1)
                    last = None
                elif t.text == "/" and (path or parts):
                    parts.append("/")
                elif t.text in ("==", "===", "!=", "!==", ">=", "<=", "=>"):
                    return Out("@test")
                elif t.text != ".":
                    last = None
            i += 1
        return last if len(parts) == 1 and last is not None and last.how == "list" else Out("".join(parts)[:MAX_VALUE], src)

    def items(self, i: int) -> Out:
        """["bash", path]: as the words of a command"""
        out = [self.value(a, b) for a, b in self.flow.first(self.arguments(i), 500)]
        return Out(" ".join(quote(o.text if o.text is not None else self.flow.mark(o.src)) for o in out)[:MAX_VALUE], join(*[o.src for o in out]), "list")

    def call(self, name: str, i: int, of: Optional[Out]) -> Out:
        """The value of name(...); the opening bracket is token i. `of`: what the method belongs to, if it is no name."""
        args = self.arguments(i)
        short = name.rsplit(".", 1)[-1]
        flow = self.flow
        if of is None and (_FETCH.match(name) and (name != "request" and not name.startswith(("s.", "http.", "client.")) or self.child_process or self.python) or name in self.fetches):
            address = self.value(*args[0]) if args else Out("@")
            plain = not any(self.t[a].text in ("proxies", "proxy", "agent") for a, _ in args)
            found = (Source(self.place(i), "download", ((address.text or "@")[:500],), plain),)
            flow.downloads.append(found[0])
            self.callbacks(args[1:], found)
            return Out(None, found)
        base = of if of is not None else self.look_up(name.rpartition(".")[0]) if "." in name else None
        if self.starts_program(name) and self.own_word(i - 1, name):
            return self.start(name, args, i - 1)
        if of is None and (name in self.active or short in self.active) and self.depth < 30 and self.busy < 5:
            return self.enter(name if name in self.active else short, args)
        if name in ("open", "io.open", "tarfile.open", "zipfile.ZipFile", "ZipFile") or short in ("readFileSync", "readFile", "readTextFile", "readTextFileSync"):
            o = self.value(*args[0]) if args else Out(None)
            known = flow.file(o.text or "")
            return Out(None, join(o.src if name[:1] == "Z" or "file" in name else (), known.src if known else ()))
        if short in ("read_text", "read_bytes") and base is not None:
            known = flow.file(base.text or "")
            return Out(None, known.src if known else ())
        if _NUMBERS.match(name) or short in _ABOUT:
            for a, b in args:
                self.value(a, b)
            return Out("@" + short)
        if _HOME.match(name) and not args:
            return Out("@" + short)
        if short == "join" and args and self.t[i - 1].text == "join" and of is not None:       # " ".join(cmd)
            o = self.value(*args[0])
            return Out(o.text, o.src)
        values = [self.value(a, b) for a, b in args[:20]]
        src = join(*[o.src for o in values], base.src if base is not None else ())
        if base is not None and base.src:
            self.callbacks(args, base.src)
        if _JOINS.match(name):
            return Out("/".join(([base.text] if base is not None and base.text and not base.src and short == "joinpath" else []) +
                                [o.text if o.text is not None else flow.mark(o.src) for o in values]), src)
        if _SAME.match(name):
            o = values[0] if values and (base is None or not base.src and base.text is None) else base
            if o is not None:
                return Out(o.text, o.src or src)
        for o in values:                    # io.BytesIO(data), zipfile.ZipFile(path)
            known = flow.file(o.text) if o.text and not o.src else None
            src = join(src, known.src if known else ())
        return Out(None if src else "@%d" % self.t[i].at, src)

    busy = 0

    def callbacks(self, args: List[Tuple[int, int]], src: Tuple[Source, ...]) -> None:
        """fetch(u).then(t => ...), https.get(u, res => ...), res.on("data", d => ...): the parameter is the download."""
        for a, b in args:
            names: List[str] = []
            for k in range(a, min(b, a + 12)):
                if self.t[k].text == "=>":
                    names = [t.text for t in self.t[a:k] if t.kind == "name"]
                    break
                if self.t[k].text == "function":
                    names = [t.text for t in self.t[k + 1:min(b, k + 14)] if t.kind == "name"]
                    break
            for n in names[:6]:
                if n not in _SKIP and n not in ("err", "error", "e", "function"):
                    self.vars[n] = Out(None, src)

    # ---- statements
    def enter(self, name: str, args: List[Tuple[int, int]]) -> Out:
        """A function of this file is called: its body once more, with the parameters set."""
        fn = self.functions[name]
        given = {}
        place = 0
        for a, b in args[:20]:
            if a + 1 < b and self.t[a + 1].text == "=" and self.t[a].kind == "name":
                given[self.t[a].text] = self.value(a + 2, b)
            elif place < len(fn.params):
                given[fn.params[place]] = self.value(a, b)
                place += 1
        key = (name, tuple(sorted((k, o.text, o.src) for k, o in given.items())))
        if key in self.cache:
            return self.cache[key]
        self.cache[key] = NOTHING
        keep, returned = dict(self.vars), self.returned
        self.flow.spend(len(keep) // 10)
        self.vars.update(given)
        self.returned, self.busy = (), self.busy + 1
        try:
            self.run(fn.start, fn.end)
            self.cache[key] = Out(None if self.returned else "@", self.returned)
            return self.cache[key]
        finally:
            keep.update({k: v for k, v in self.vars.items() if k.startswith(("self.", "this."))})
            self.vars, self.returned, self.busy = keep, returned, self.busy - 1

    def define(self, i: int, stop: int) -> bool:
        """Note the function that starts at token i, if one does."""
        t = self.t[i]
        if t.text in ("def", "function") and i + 2 < stop and self.t[i + 1].kind == "name" and self.t[i + 2].text == "(":
            name, bracket = self.t[i + 1].text, i + 2
        elif t.kind == "name" and i + 1 < stop and self.t[i + 1].text == "=":
            k = i + 2 + (i + 2 < stop and self.t[i + 2].text == "async")
            if k >= stop or self.t[k].text != "(" or self.pair.get(k, stop) + 1 >= stop or self.t[self.pair[k] + 1].text != "=>":
                return False
            name, bracket = t.text, k
        else:
            return False
        close = self.pair.get(bracket)
        if close is None:
            return False
        params = [self.t[a].text for a, b in self.arguments(bracket) if self.t[a].kind == "name"]
        k = close + 1
        if t.text == "def":
            while k < stop and self.t[k].text != ":":
                k += 1
            own = self.indent(i)
            end = k + 1
            while end < stop and not (self.t[end].kind == "line" and end + 1 < stop and self.t[end + 1].kind != "line" and len(self.t[end].text) - 1 <= own):
                end = self.pair[end] + 1 if end in self.pair else end + 1
            body = k + 1, end
        else:
            while k < stop and self.t[k].text != "{" and k < close + 8 and self.t[k].kind != "line":
                k += 1
            body = (k + 1, self.pair[k]) if k in self.pair and self.t[k].text == "{" else (close + 2, self.end_of(close + 2, stop))
        self.functions[name] = Function(params, *body)
        return True

    def indent(self, i: int) -> int:
        while i >= 0 and self.t[i].kind != "line":
            i -= 1
        return len(self.t[i].text) - 1 if i >= 0 else 0

    def run(self, i: int, stop: int) -> None:
        """Go through the tokens in order and note what they do."""
        self.flow.spend(stop - i)
        while i < stop:
            t = self.t[i]
            if t.text in ("{", "[") and t.kind == "op" and i in self.pair and self.pair[i] + 1 < stop and self.t[self.pair[i] + 1].text == "=":     # const { data } = ...
                o = self.value(self.pair[i] + 2, self.end_of(self.pair[i] + 2, stop))
                for n in self.t[i + 1:min(self.pair[i], i + 40)]:
                    if n.kind == "name":
                        self.vars[n.text] = Out(None if o.src else "@" + n.text, o.src)
                i = self.pair[i] + 1
                continue
            if t.kind != "name":
                i += 1
                continue
            nxt = self.t[i + 1] if i + 1 < stop else None
            if i in self.heads:
                i += 2
                continue
            if t.text == "return":
                end = self.end_of(i + 1, stop)
                self.returned = join(self.returned, self.value(i + 1, end).src)
            elif t.text == "with" or t.text == "for":
                self.bind(i, stop)
            elif nxt and nxt.kind == "op" and (nxt.text in ("=", "+=", ":=") or nxt.text == ":" and i + 3 < stop and self.t[i + 3].text == "=" and self.t[i + 2].kind == "name"):
                self.assign(i, stop)
            elif nxt and nxt.text == "(" and t.text not in _SKIP:
                if t.text.rsplit(".", 1)[-1] in self.active or t.text in self.fetches or _FETCH.match(t.text) or "." in t.text and (self.look_up(t.text.rpartition(".")[0]) or NOTHING).src:
                    self.value(i, self.end_of(i, stop, True))       # what it calls back, and with what
                self.act(i, stop)
            i += 1

    def bind(self, i: int, stop: int) -> None:
        """with X as name:   for name in X:   for (const name of X)"""
        end = i + 1
        while end < stop and self.t[end].text not in (":", "{", ";") and end < i + 200:
            end = self.pair[end] + 1 if end in self.pair and self.t[i].text == "with" else end + 1
        k = next((k for k in range(i + 1, end) if self.t[k].text in ("in", "of", "as")), 0)
        if self.t[i].text == "with":
            a = i + 1
            while k and k < end:
                name = self.t[k + 1].text if k + 1 < end else ""
                self.keep(name, a, k)
                a = k + 3
                k = next((k for k in range(a, end) if self.t[k].text == "as"), 0)
        elif k:
            o = self.value(k + 1, end)
            for n in self.t[i + 1:k]:
                if n.kind == "name" and n.text not in _SKIP:
                    self.vars[n.text] = Out(None if o.src else "@" + n.text, o.src)

    def assign(self, i: int, stop: int) -> None:
        eq = i + 1 if self.t[i + 1].text != ":" else i + 3
        end = self.end_of(eq + 1, stop)
        names = [self.t[i].text]
        k = i - 1                           # a, b = ...   const { data } = ...
        while k > 0 and self.t[k].text == "," and self.t[k - 1].kind == "name":
            names.append(self.t[k - 1].text)
            k -= 2
        self.keep(names[0], eq + 1, end, self.t[eq].text == "+=")
        for n in names[1:]:
            self.vars[n] = self.vars.get(names[0], NOTHING)

    def keep(self, name: str, a: int, b: int, add: bool = False) -> None:
        """name = expression"""
        if a >= b:
            return
        first = self.t[a + 1] if self.t[a].text in ("await", "new", "(") and a + 1 < b else self.t[a]
        if first.kind == "name" and first.text.rsplit(".", 1)[-1] == "promisify":
            self.starts.add(name)
            return
        k = a + (first is not self.t[a])
        if first.kind == "name" and k + 1 < b and self.t[k + 1].text == "(":
            args = self.arguments(k + 1)
            short = first.text.rsplit(".", 1)[-1]
            if first.text in ("open", "io.open") and args and len(args) > 1 or short in ("createWriteStream", "NamedTemporaryFile"):
                o = self.value(*args[0]) if args and short != "NamedTemporaryFile" else Out("@%d" % first.at)
                self.opened[name] = o.text or ""
                self.vars.pop(name, None)
                return
            if self.starts_program(first.text) and self.interactive(args):
                self.shells.add(name)
        o = self.value(a, b)
        old = self.vars.get(name)
        if add and old is not None:
            o = Out((old.text + (" " if o.how == "list" else "") + o.text)[:MAX_VALUE] if old.text is not None and o.text is not None else None, join(old.src, o.src), old.how)
        self.vars[name] = o

    # ---- calls that do something
    def starts_program(self, name: str) -> bool:
        return name in self.starts or bool(_PY_START.match(name)) or self.child_process and bool(_JS_START.match(name))

    def own_word(self, i: int, name: str) -> bool:
        """`exec` after a dot is a method of anything (/a/.exec(x), db.exec(sql)), unless it is require("child_process").exec"""
        return i == 0 or self.t[i - 1].text != "." or name != "exec" or i > 4 and "child_process" in self.t[i - 3].text

    def interactive(self, args: List[Tuple[int, int]]) -> bool:
        """Popen(["bash"]), spawn("python3"): an interpreter that waits for its input"""
        words = (self.value(*args[0]).text or "").replace("'", "").split() if args else []
        return bool(words) and (words[0].rsplit("/", 1)[-1] in SHELLS | SCRIPTING or words[0].rsplit("/", 1)[-1].startswith("python")) and all(w.startswith("-") for w in words[1:])

    def act(self, i: int, stop: int) -> None:
        """A call as a statement, or anywhere inside one: does it write a file, start a program, run code?"""
        name, flow, at = self.t[i].text, self.flow, self.place(i)
        short = name.rsplit(".", 1)[-1]
        args = self.arguments(i + 1)
        if i > 0 and self.t[i - 1].text == "." and short not in ("write_text", "write_bytes", "extractall", "then", "write", "pipe") and not (
                self.starts_program(name) and self.own_word(i, name)):
            return
        if short in ("append", "extend", "push") and args and "." in name:
            owner = name.rpartition(".")[0]
            old = self.vars.get(owner)
            if old is not None and old.how == "list" and old.text is not None:
                more = [self.value(a, b) for a, b in args[:20]]
                self.vars[owner] = Out((old.text + " " + " ".join(o.text or "" if o.how == "list" else quote(o.text if o.text is not None else flow.mark(o.src)) for o in more))[:MAX_VALUE],
                                       join(old.src, *[o.src for o in more]), "list")
            return
        if _SAVES.match(name) or name in self.saves:
            address = self.value(*args[0]) if args else Out("@")
            found = (Source(at, "download", ((address.text or "@")[:500],), True),)
            flow.downloads.append(found[0])
            to = self.keyword(args, "filename", "out") or (args[1] if len(args) > 1 and self.t[args[1][0] + 1 if args[1][0] + 1 < args[1][1] else args[1][0]].text != "=" else None)
            path = self.value(*to).text if to else re.split(r"[?#]", address.text or "")[0].rstrip("/").rsplit("/", 1)[-1] if name == "wget.download" else ""
            if path:
                flow.write(path, Out(None, found))
            elif i > 1 and self.t[i - 1].text == "=" and self.t[i - 2].kind == "name":          # path, _ = urlretrieve(u)
                k = i - 2
                while k > 1 and self.t[k - 1].text == "," and self.t[k - 2].kind == "name":
                    k -= 2
                self.vars[self.t[k].text] = Out("@%d" % self.t[i].at)
                flow.write("@%d" % self.t[i].at, Out(None, found))
            return
        if _WRITES.match(name) and len(args) > 1:
            path, content = self.value(*args[0]), self.value(*args[1])
            if path.text and content.src:
                flow.write(path.text, content)
            return
        if short in ("write_text", "write_bytes") and args:
            content = self.value(*args[0])
            path = self.before(i)
            if content.src and path:
                flow.write(path, content)
            return
        if short in ("write", "writelines", "end") and args:
            content, owner = self.value(*args[0]), name.rpartition(".")[0]
            if content.src and owner in self.opened:
                flow.write(self.opened[owner], content)
            elif content.src and not owner:                 # open(path, "wb").write(data)
                path = self.before(i)
                if path:
                    flow.write(path, content)
            elif content.src and owner.endswith(".stdin") and owner[:-6] in self.shells:
                flow.hit(PIPED, content.src, at, "interpreter")
            return
        if short == "communicate" and args and name.rpartition(".")[0] in self.shells:
            content = self.value(*(self.keyword(args, "input") or args[0]))
            if content.src:
                flow.hit(PIPED, content.src, at, "interpreter")
            return
        if short in ("copyfileobj", "pipe", "pipeline", "finished") and args:
            src = join(*[self.value(a, b).src for a, b in args], (self.look_up(name.rpartition(".")[0]) or NOTHING).src if "." in name else (), self.chain(i))
            for a, b in args:
                for k in range(a, b):
                    if self.t[k].text in self.opened and src:
                        flow.write(self.opened[self.t[k].text], Out(None, src))
                    if self.t[k].text.endswith("createWriteStream") and k + 1 < b and src:
                        inner = self.arguments(k + 1)
                        flow.write((self.value(*inner[0]).text if inner else "") or "", Out(None, src))
            return
        if short in ("extractall", "unpack_archive", "extractAllTo") and args:
            if short == "unpack_archive":
                known = flow.file(self.value(*args[0]).text or "")
                src, to = known.src if known else (), args[1] if len(args) > 1 else None
            else:
                src, to = (self.look_up(name.rpartition(".")[0]) or NOTHING).src if "." in name else self.chain(i), self.keyword(args, "path") or args[0]
            folder = self.value(*to).text if to and src else ""
            if folder and folder.strip("./"):
                flow.folders[flow.path(folder)] = Out(None, src, "file")
            return
        if _COPIES.match(name) and len(args) > 1:
            known = flow.file(self.value(*args[0]).text or "")
            if known and known.src:
                flow.write(self.value(*args[1]).text or "", known)
            return
        if short in ("chmod", "chmodSync") and len(args) > 1 or short == "chmod" and args:
            path = self.value(*args[0]).text if len(args) > 1 else self.before(i)
            known = flow.file(path or "")
            mode = args[1] if len(args) > 1 else args[0]
            if known and known.src and any(_EXECUTABLE.search(t.text.strip("'\"")) for t in self.t[mode[0]:mode[1]] if t.kind != "op"):
                flow.hit(SAVED, known.src, at, "executable")
            return
        if _RUNS_CODE.match(name) and args and (self.python or name != "exec"):
            for a, b in args[-1:] if short == "Function" else args[:1]:
                o = self.value(a, b)
                if o.src and (o.text is None or o.text.lstrip().startswith("\ue000")):
                    flow.hit(JS_REMOTE if not self.python else PY_REMOTE, o.src, at, "program")
            return
        if _RUNS_FILE.match(name) and args:
            for a, b in args[:2]:
                known = flow.file(self.value(a, b).text or "")
                if known and known.src:
                    flow.hit(SAVED, known.src, at, "file run")
            return
        if self.starts_program(name) and args:
            self.start(name, args, i)

    def before(self, i: int) -> str:
        """The path in front of .write(...): Path(p).write_bytes, p.write_text, open(p, "wb").write"""
        name = self.t[i].text
        if "." in name:
            return (self.look_up(name.rpartition(".")[0]) or NOTHING).text or ""
        k = i - 2
        if k > 0 and self.t[k].text == ")":
            a = next((o for o in range(k - 1, max(-1, k - 400), -1) if self.pair.get(o) == k), 0)
            if a and self.t[a - 1].kind == "name" and self.t[a - 1].text not in ("open", "io.open"):
                return self.value(a - 1, k + 1).text or ""
            args = self.arguments(a)
            if args:
                return self.value(*(args[0] if a and self.t[a - 1].kind == "name" else (a + 1, k))).text or ""
        return ""

    def chain(self, i: int) -> Tuple[Source, ...]:
        """The sources of what stands in front of .pipe(...): (await fetch(u)).body.pipe"""
        k = i - 1
        while k > 0 and self.t[k].kind != "line" and self.t[k].text not in (";", "=", "{", "}"):
            if self.t[k].text == ")":
                a = next((o for o in range(k - 1, max(-1, k - 400), -1) if self.pair.get(o) == k), 0)
                k = a if a else k - 1
            else:
                k -= 1
        return self.value(k + 1, i - 1).src if k + 1 < i - 1 else ()

    def start(self, name: str, args: List[Tuple[int, int]], i: int) -> Out:
        """The command as the shell reader wants it: a string, or the words of a list."""
        plain = [(a, b) for a, b in args if not (a + 1 < b and self.t[a + 1].text == "=" and self.t[a].kind == "name")]
        named = self.keyword(args, "args", "cmd", "command")
        if not plain and not named:
            return NOTHING
        first = self.value(*(plain[0] if plain else named))
        text = first.text if first.text is not None else self.flow.mark(first.src)
        rest = plain[1:]
        if re.search(r"(?:exec|spawn)[lv]|create_subprocess_exec", name):       # os.execl(path, name, more): the second one is only a name
            words = [self.value(a, b) for a, b in rest[0 if "create" in name else 1:]]
            if "exec" in name and rest and self.t[rest[0][0]].text == "[" or words and words[0].how == "list":
                o = self.value(*rest[0])
                text = quote(text) + " " + " ".join((o.text or "").split(" ")[1:])
            else:
                text = " ".join(quote(w) for w in [text] + [w.text if w.text is not None else self.flow.mark(w.src) for w in words])
        elif rest and self.child_process:                  # spawn("bash", [path])
            o = self.value(*rest[0]) if self.t[rest[0][0]].text != "{" else NOTHING
            if o.how == "list" or self.t[rest[0][0]].kind == "name" and o.text and "'" in o.text:
                text = quote(text) + " " + (o.text or "")
        given = self.keyword(args, "input", "stdin")
        stdin = self.value(*given) if given else None
        return self.flow.read(text, self.place(i), "sh", True, stdin if stdin and stdin.src else None, 1)


def follow(flow: Flow, text: str, shift: int = 0, fixed: bool = False) -> None:
    """Follow the downloads of a Python or JavaScript text into `flow`. With `fixed` it stands in a shell command, and what
    it saves may be started there."""
    if not (fixed or _ANY_START.search(text)) or not (_ANY_FETCH.search(text) or flow.tainted or "curl" in text or "wget" in text):
        return
    keep = flow.mode, flow.cwd
    flow.mode = "sh"
    try:
        # What it looks like decides, and what looks like both is read as both: a word in a comment must not hide the rest.
        python, script = bool(LOOKS_PYTHON.search(text)), bool(_LOOKS_JS.search(text))
        for language in [True] * (python or not script) + [False] * script:
            reader = Reader(flow, text, shift, fixed, language)
            reader.run(0, len(reader.t))
    except (TooDeep, RecursionError):
        flow.incomplete = True
    finally:
        flow.mode, flow.cwd = keep


# --------------------------------------------------------------------------
# Decoded text that a function hands back and the same file runs: exec(compile(_decode(), "<x>", "exec"))
# --------------------------------------------------------------------------

_DECODES = re.compile(
    r"(?<![\w$])(?:(?:[\w$]+\.){0,4}(?:(?:urlsafe_|standard_)?b(?:16|32|64|85)decode|a85decode|unhexlify|a2b_(?:base64|hex|uu)|fromhex|decompress|"
    r"inflateSync|gunzipSync|unzipSync|brotliDecompressSync|atob)|marshal\.loads|codecs\.decode)\s{0,9}\(|"
    r"\bBuffer\.from\s{0,9}\([^()\n]{0,200}[\"'](?:base64|hex)[\"']|(?:\bbytes(?:array)?|\bchr|\bfromCharCode)\s{0,9}\([^\n]{0,200}?[\w)\]]\s?\^\s?[\w(]")
_RUNS_TEXT = re.compile(r"(?<![\w.$])(?:builtins\.|__builtins__\.)?(?:exec|eval)\s{0,9}\(|\bos\.(?:system|popen)\s{0,9}\(|"
                        r"\bsubprocess\.(?:run|call|Popen|check_call|check_output|getoutput)\s{0,9}\(")
_RUNS_TEXT_JS = re.compile(
    r"(?<![\w.$])(?:(?:window\.|globalThis\.|global\.|self\.|top\.)?(?:eval|(?:Async)?(?:Generator)?Function)|(?:execSync|spawnSync|execFileSync|spawn)|"
    r"(?:cp|proc|child|childProcess|child_process)\.(?:exec|spawn)(?:File)?(?:Sync)?|vm\.(?:Script|compileFunction))\s{0,9}\(|"
    r"\brunIn(?:New|This)?Context\s{0,9}\(|\brequire\([\"'](?:node:)?child_process[\"']\)\.(?:exec|spawn)(?:File)?(?:Sync)?\s{0,9}\(")
_PY_DEF = re.compile(r"(?m)^([ \t]{0,80})(?:async[ \t]{1,9})?def[ \t]{1,9}(\w{1,80})[ \t]{0,9}\(")
_JS_DEF = re.compile(
    r"(?<![\w.$])(?:(?P<to>[\w$]{1,80})\s{0,9}[=:]\s{0,9})?(?:async\s{1,9})?(?:"
    r"function\s{0,9}\*?\s{0,9}(?P<name>[\w$]{0,80})\s{0,9}\((?P<a>[^()]{0,300})\)\s{0,9}\{|\((?P<b>[^()]{0,300})\)\s{0,9}=>|(?P<c>[\w$]{1,80})\s{0,9}=>|"
    r"(?!(?:if|for|while|switch|catch|with|return|function)\b)(?P<method>[\w$]{1,80})\s{0,9}\((?P<d>[^()]{0,300})\)\s{0,9}\{)")
_GIVES = re.compile(r"(?<![\w.$])((?:self\.|this\.)?[A-Za-z_$][\w$]{0,80})(?:\s{0,9}:\s{0,9}[\w.\[\], ]{1,60})?\s{0,9}(?:=(?![=>])|\+=|:=)")
_USED = re.compile(r"(?<![\w.$])(?:(?:self|this)\.)?[A-Za-z_$][\w$]{0,80}(\s{0,9}\()?|(?<=\)\.)[A-Za-z_$][\w$]{0,80}(\s{0,9}\()")
_LAMBDA = re.compile(r"\s*lambda\b")
_CALLED_AT_ONCE = re.compile(r"\s*\(\s*(?:async\b\s*)?(?:function\b|\()")


class Budget:
    """Characters that decoded_programs may look at. Ordinary files need a few times their length."""
    def __init__(self, text: str):
        self.left = 40 * len(text) + 200_000

    def spend(self, count: int) -> None:
        self.left -= count
        if self.left < 0:
            raise TooDeep


class Scope(NamedTuple):
    start: int
    end: int
    name: str
    params: FrozenSet[str]
    block: bool           # False for the expression after an arrow, x => atob(x), which belongs to the statement around it


def _bare(text: str, python: bool) -> str:
    """The text with its comments and the insides of its strings blanked, every character still in its place."""
    out, at = [], 0
    for t in tokens(text, python) + [Token("line", "", len(text))]:
        gap = text[at:t.at]
        out.append(re.sub(r"[^\n]", " ", gap) if ("#" if python else "/") in gap else gap)
        if t.kind == "string" and t.text.strip("\"'`") not in ("base64", "hex", "child_process", "node:child_process"):
            out.append("\"" + re.sub(r"[^\n]", " ", t.text[1:-1]) + "\"" if len(t.text) > 1 else t.text)
        else:
            out.append(t.text)
        at = t.at + len(t.text)
    return "".join(out)


def _end(code: str, at: int, stops: str, budget: Budget) -> int:
    """The first of `stops` from `at` on that no bracket holds, or the bracket that closes around it."""
    depth, last = 0, min(len(code), at + 4000)
    for i in range(at, last):
        c = code[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth < 0:
                break
        elif depth == 0 and c in stops:
            break
    else:
        i = last
    budget.spend(i - at + 1)
    return i


def _python_scopes(code: str, budget: Budget) -> List[Scope]:
    out = []
    for m in _PY_DEF.finditer(code):
        close = _end(code, m.end(), "", budget)
        line = code.find("\n", close)
        end = line = len(code) if line < 0 else line
        while line < len(code):
            after = code.find("\n", line + 1)
            after = len(code) if after < 0 else after
            body = code[line + 1:after]
            budget.spend(len(body) + 1)
            if body.strip() and len(body) - len(body.lstrip()) <= len(m.group(1)):
                break
            end = line = after
        params = re.findall(r"(?:^|,)\s*\*{0,2}(\w+)", code[m.end():close])
        out.append(Scope(m.start(), end, m.group(2), frozenset(params) - {"self"}, True))
    return out


def _js_scopes(code: str, budget: Budget) -> List[Scope]:
    closing: Dict[int, int] = {}
    opened: List[int] = []
    for m in re.finditer(r"[{}]", code):
        if m.group(0) == "{":
            opened.append(m.start())
        elif opened:
            closing[opened.pop()] = m.end()
    out = []
    for m in _JS_DEF.finditer(code):
        body = m.end() - 1
        if code[body] != "{":
            while body + 1 < len(code) and code[body + 1].isspace():
                body += 1
            body += 1
        block = code[body:body + 1] == "{"
        params = re.findall(r"[\w$]+", m.group("a") or m.group("b") or m.group("c") or m.group("d") or "")
        out.append(Scope(m.start(), closing.get(body, len(code)) if block else _end(code, body, ",;\n", budget),
                         m.group("name") or m.group("method") or m.group("to") or "", frozenset(params), block))
    return out


class _Decoded:
    """Which names of a file hold decoded text, and which functions hand it back. Only what is asked for is worked out:
    a call that runs something names a variable, its value names a function, that function returns ..."""

    def __init__(self, code: str, python: bool, budget: Budget):
        self.code, self.python, self.budget = code, python, budget
        self.scopes = _python_scopes(code, budget) if python else _js_scopes(code, budget)
        self.classes = set(re.findall(r"\bclass\s{1,9}([\w$]{1,80})", code))
        self.named: Dict[str, List[int]] = {}
        for k, s in enumerate(self.scopes):
            self.named.setdefault(s.name, []).append(k)
        self._nest()
        self.given: Dict[Tuple[int, str], List[int]] = {}         # (scope, variable) -> places where its values start
        for m in _GIVES.finditer(code):
            self.given.setdefault((self.scope(m.start()), m.group(1)), []).append(m.end())
        self.returns: Dict[int, List[int]] = {k: [s.start] for k, s in enumerate(self.scopes) if not s.block}
        for m in re.finditer(r"(?<![\w.$])(?:return|yield)\b", code):
            self.returns.setdefault(self.scope(m.start()), []).append(m.end())
        self.known: Dict[int, int] = {}       # start of a value or of what a function returns -> place of the decoding, or -1
        self.depth = 0

    def _nest(self) -> None:
        """Which function is a place in? The innermost one: functions come in the order in which they start."""
        self.parent: List[int] = []
        inside: List[int] = []
        edges: List[Tuple[int, int]] = [(0, -1)]
        for k, s in enumerate(self.scopes):
            while inside and self.scopes[inside[-1]].end <= s.start:
                end = self.scopes[inside.pop()].end
                edges.append((end, inside[-1] if inside else -1))
            self.parent.append(inside[-1] if inside else -1)
            inside.append(k)
            edges.append((s.start, k))
        while inside:
            end = self.scopes[inside.pop()].end
            edges.append((end, inside[-1] if inside else -1))
        self.starts, self.owners = [a for a, _ in edges], [k for _, k in edges]

    def scope(self, at: int) -> int:
        return self.owners[bisect.bisect_right(self.starts, at) - 1]

    def block(self, at: int) -> int:
        k = self.scope(at)
        while k >= 0 and not self.scopes[k].block:
            k = self.parent[k]
        return k

    def _from(self, a: int, end: int = 0) -> int:
        """Where the text that starts here, a value or what a function returns, was decoded; -1 when it was not."""
        if a not in self.known:
            self.known[a] = -1          # so that a name that depends on itself ends here
            if self.depth < 40:
                self.depth += 1
                b = end or _end(self.code, a, "\n;", self.budget)
                self.known[a] = self.source(a, b, bool(_CALLED_AT_ONCE.match(self.code, a, b)))[0]
                self.depth -= 1
        return self.known[a]

    def _call(self, name: str) -> int:
        """Where a function of this name decodes what it returns. Functions that share a name must all do it."""
        found = [max([self._from(a, 0 if self.scopes[k].block else self.scopes[k].end) for a in self.returns.get(k, ())], default=-1)
                 for k in self.named.get(name, ())[:8]]
        if self.python:
            found += [self._from(a) for a in self.given.get((-1, name), ()) if _LAMBDA.match(self.code, a)]
        return min(found, default=-1)

    def _variable(self, name: str, at: int) -> int:
        """Where the text in this variable was decoded. An argument or a variable of the function hides one further out."""
        here = k = self.scope(at)
        while True:
            values = self.given.get((k, name), [])
            before = bisect.bisect_left(values, at) if k == here else len(values)
            values = [v for v in values[max(0, before - 8):before] if k != here or not self._holds(v, at)]
            if before > 5:                  # a name for everything, as in minified code: only its last value counts
                values = values[-1:]
            for v in reversed(values):
                if not (self.python and _LAMBDA.match(self.code, v)) and self._from(v) >= 0:
                    return self._from(v)
            if k < 0 or values or name in self.scopes[k].params:
                return -1
            k = self.parent[k]

    def _holds(self, value: int, at: int) -> bool:
        """Is this place inside the value itself, as in x = x[1:]?"""
        return at - value < 4000 and _end(self.code, value, "\n;", self.budget) > at

    def source(self, a: int, b: int, inner: bool) -> Tuple[int, str]:
        """Where the decoded text in code[a:b] comes from, and under which name; (-1, "") when there is none.
        What stands in the body of another function belongs to that one, unless `inner`."""
        self.budget.spend(b - a + 1)
        home = self.block(a)
        for m in _DECODES.finditer(self.code, a, b):
            if inner or self.block(m.start()) == home:
                return m.start(), ""
        for m in _USED.finditer(self.code, a, b):
            if not inner and self.block(m.start()) != home:
                continue
            word = m.group(0)
            if word.endswith("("):
                plain = word[:-1].rstrip().split(".")[-1]
                if self.code[m.start() - 1:m.start()] == "." and self._maker(m.start() - 2) not in self.classes:
                    continue
                at = self._call(plain)
                if at >= 0:
                    return at, plain
            else:
                at = self._variable(word, m.start())
                if at >= 0:
                    return at, word
        return -1, ""

    def _maker(self, at: int) -> str:
        """The A in A(...).name, given the place of the closing bracket."""
        depth, first = 0, max(0, at - 2000)
        for i in range(at, first, -1):
            depth += (self.code[i] == ")") - (self.code[i] == "(")
            if depth == 0:
                self.budget.spend(at - i + 1)
                return re.search(r"[\w$]{0,80}$", self.code[max(0, i - 81):i]).group(0)
        self.budget.spend(at - first + 1)
        return ""


def decoded_programs(text: str, python: bool) -> Optional[List[Tuple[int, int, str]]]:
    """[(place of the call that runs it, place of the decoding, name of the function or variable)], or None when the file
    is built so that following its names would take too long.

    Names are followed inside their own function and further out; a function counts as decoding when what it returns
    comes from a decoder, or from another function that does."""
    runs = _RUNS_TEXT if python else _RUNS_TEXT_JS
    if not _DECODES.search(text) or not runs.search(text):
        return []
    code, budget, out = _bare(text, python), Budget(text), []
    try:
        names = _Decoded(code, python, budget)
        for m in runs.finditer(code):
            close = _end(code, m.end(), "", budget)
            if not python and re.match(r"\)\s*\{", code[close:close + 20]):
                continue        # eval(x) { ... } in a class or an object is a method of that name
            end = close if "Function" in m.group(0) else _end(code, m.end(), ",", budget)       # new Function("a", body)
            if "subprocess" in m.group(0) and code[m.end():end].lstrip()[:1] in ("[", "("):
                continue        # a list: the decoded text is an argument or the input, not the command
            at, name = names.source(m.end(), end, True)
            if at >= 0:
                out.append((m.start(), at, name))
    except TooDeep:
        return None
    return out
