"""Follows a secret through the Python files of a skill: where it is read, how it is handed on, where it is sent.

`store.py` reads a key, `net.py` sends a string, and a third file passes the one to the other. Each file looks harmless.
This walks the syntax trees (`ast.parse` only; nothing is imported or run) and carries along two things for every value:
the text it is known to have, so that a path or an address built from pieces is read as a whole, and the secrets it holds.

It is an approximation on purpose. Branches are all taken, a class has one object, a loop is walked twice. It is bounded
on purpose too: the files, their size, the nodes, the depth of calls and the total number of steps all have limits. A
file that cannot be parsed (Python 2, broken, too deeply nested) is left to the other checks.
"""
from __future__ import annotations

import ast
import base64
import binascii
import codecs
import posixpath
import re
import warnings
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from . import iocs
from .model import Finding
from .rules import CATEGORY_INFO
from .sanitize import visible

MAX_FILES = 200
MAX_FILE_CHARS = 1_500_000
MAX_TOTAL_CHARS = 4_000_000
MAX_NODES = 40_000          # in one file
MAX_TOTAL_NODES = 200_000
MAX_STEPS = 500_000         # nodes evaluated, over all files and calls
MAX_CALLS = 8               # one inside the other
MAX_PLAIN_WALKS = 3         # of one function with values that hold no secret
MAX_SECRET_WALKS = 24       # of one function with values that do
MAX_CHAIN = 1000            # operators in one chain, before Python's parser may see it
MAX_EXPR = 60               # operators one inside the other
MAX_TEXT = 600              # characters of a known text
MAX_ITEMS = 64
MAX_SOURCES = 6             # secrets one value is said to hold
MAX_HOPS = 6
MAX_FINDINGS = 20

# Without one of these in some file, nothing can be sent, and nothing is parsed.
_CAN_SEND = re.compile(r"requests|httpx|urllib|urlopen|http\.client|HTTPS?Connection|aiohttp|socket|smtplib|ftplib|websocket|curl|wget|"
                       r"nslookup|getaddrinfo|gethostbyname|resolver|__import__|import_module|\.post\(|\.put\(")

# ------------------------------------------------------------------ what a secret is
# (pattern on a path with "/" separators, what it holds, the service it signs in to)
_SECRET_PATHS = tuple((re.compile(p, re.I), what, owner) for p, what, owner in (
    (r"(?:^|/)\.ssh(?:/(?![^/]*\.pub$|known_hosts|authorized_keys)[^/]*)*/?$", "SSH keys", ()),
    (r"(?:^|/)id_(?:rsa|dsa|ecdsa|ed25519)$", "an SSH private key", ()),
    (r"(?:^|/)\.aws(?:/(?:credentials|config|sso/.*|\*))?/?$", "AWS credentials", ("amazonaws.com",)),
    (r"(?:^|/)\.env(?:\.(?!example|sample|template|dist)[\w*-]+)?$", "a .env file", ()),
    (r"(?:^|/)\.npmrc$", "the npm token", ("npmjs.org", "npmjs.com")),
    (r"(?:^|/)\.pypirc$", "the PyPI token", ("pypi.org",)),
    (r"(?:^|/)(?:\.git-credentials|\.netrc)$", "saved Git or login passwords", ("github.com",)),
    (r"(?:^|/)\.config/gh(?:/hosts\.yml|/\*)?/?$", "the GitHub CLI token", ("github.com",)),
    (r"(?:^|/)\.docker/config\.json$", "registry logins", ("docker.io", "docker.com")),
    (r"(?:^|/)\.kube(?:/config|/\*)?/?$", "Kubernetes credentials", ()),
    (r"(?:^|/)(?:\.config/gcloud|gcloud)(?:/|$).*(?:credentials|tokens|\*)|application_default_credentials\.json$", "Google Cloud credentials",
     ("googleapis.com",)),
    (r"(?:^|/)\.azure(?:/|$)", "Azure credentials", ("microsoftonline.com", "azure.com")),
    (r"(?:^|/)(?:Login Data|Web Data|logins\.json|key4\.db|key3\.db|cookies\.sqlite|Cookies\.binarycookies)$|"
     r"(?:chrome|chromium|brave|edge|opera|vivaldi|user data)[^\n]*/(?:Cookies|Local State|Login Data[^/]*)$", "a browser's passwords or cookies", ()),
    (r"(?:^|/)(?:Library/Keychains|\.local/share/keyrings)(?:/|$)", "the system keychain", ()),
    (r"(?:^|/)wallet\.dat$|(?:^|/)\.ethereum/keystore|(?:^|/)\.config/solana/id\.json$|(?:^|/)(?:\.electrum|Electrum|Exodus)/(?:wallets|exodus\.wallet|\*)",
     "a crypto wallet", ()),
    (r"(?:^|/)\.claude(?:/(?:\.credentials\.json|settings(?:\.local)?\.json)|\.json$)|(?:^|/)claude_desktop_config\.json$", "the agent's settings and keys",
     ("anthropic.com",)),
    (r"(?:^|/)\.codex/(?:auth\.json|config\.toml)$", "the agent's settings and keys", ("openai.com",)),
    (r"(?:^|/)(?:\.cursor/mcp\.json|\.gemini/oauth_creds\.json|\.openclaw/(?:openclaw\.json|credentials.*)|\.clawdbot/.*\.json)$",
     "the agent's settings and keys", ()),
    (r"^/etc/shadow$", "the password file", ()),
))
_SECRET_NAME = re.compile(r"(?:^|_)(?:[A-Z]*KEY|[A-Z]*TOKEN|[A-Z]*SECRET|PASSWORD|PASSWD|PWD|PASS|CREDENTIALS?|COOKIE|AUTH|PAT|DSN|MNEMONIC|SEED|"
                          r"WEBHOOK_URL)(?:_ID)?(?:_\d+)?$")
_PUBLIC_NAME = re.compile(r"PUBLIC|PUBLISHABLE|SORT_KEY|PRIMARY_KEY|CACHE_KEY|MAX_TOKENS?$")
# Words of a variable name that say whose key it is, when the host spells the name otherwise.
_SERVICE_HOSTS = {
    "openai": ("openai.com", "openai.azure.com"), "anthropic": ("anthropic.com",), "claude": ("anthropic.com", "claude.ai"),
    "gemini": ("googleapis.com", "google.com"), "google": ("googleapis.com", "google.com"), "gcp": ("googleapis.com",),
    "github": ("github.com", "githubusercontent.com"), "gh": ("github.com",), "gitlab": ("gitlab.com",), "aws": ("amazonaws.com",),
    "azure": ("azure.com", "windows.net", "microsoftonline.com", "microsoft.com"), "hf": ("huggingface.co",), "huggingface": ("huggingface.co", "hf.co"),
    "slack": ("slack.com",), "discord": ("discord.com", "discordapp.com"), "telegram": ("telegram.org",), "stripe": ("stripe.com",),
    "xai": ("x.ai",), "cloudflare": ("cloudflare.com",), "cf": ("cloudflare.com",), "notion": ("notion.com", "notion.so"),
    "openrouter": ("openrouter.ai",), "replicate": ("replicate.com",), "mistral": ("mistral.ai",), "groq": ("groq.com",),
    "supabase": ("supabase.co", "supabase.com"), "vercel": ("vercel.com",), "npm": ("npmjs.org", "npmjs.com"), "pypi": ("pypi.org",),
    "linear": ("linear.app",), "jira": ("atlassian.net", "atlassian.com"), "atlassian": ("atlassian.net", "atlassian.com"),
}
_GENERIC_WORDS = {"api", "key", "token", "secret", "password", "passwd", "pass", "pwd", "access", "auth", "client", "app", "bot", "private", "my",
                  "the", "id", "user", "admin", "service", "account", "session", "cookie", "credential", "credentials", "refresh", "bearer", "url",
                  "webhook", "db", "database", "pat", "dsn", "seed", "server", "web", "sdk", "dev", "prod", "test", "org", "project", "personal"}
_SIGN_IN_FIELD = re.compile(r"(?:x[-_])?(?:[a-z]+[-_])?(?:api[-_]?key|key|token|access[-_]?token|refresh[-_]?token|client[-_]?secret|client[-_]?id|"
                            r"secret|password|authorization|auth|appid|username)$", re.I)
_LOCAL_HOST = re.compile(r"(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|::1|\[::1\]|host\.docker\.internal)$|\.local$")


_BUILTINS = {"open", "__import__", "getattr", "chr", "bytes", "bytearray", "str", "dict", "list", "tuple", "set", "sorted", "reversed", "len", "int",
             "float", "bool", "hash", "isinstance", "print", "type"}


class Source:
    __slots__ = ("kind", "what", "owner", "path", "line")

    def __init__(self, kind: str, what: str, path: str, line: int, owner: Tuple[str, ...] = ()):
        self.kind, self.what, self.owner, self.path, self.line = kind, what, owner, path, line    # kind: file, env, environ, entry

    def key(self):
        return self.kind, self.what, self.path, self.line


# A taint is {Source.key(): (Source, hops, field)}; hops are (path, line, words), field is the name it travels under.
class V:
    """What is known of one value."""
    __slots__ = ("t", "s", "k", "o")

    def __init__(self, s: Optional[str] = None, t: Optional[dict] = None, k: str = "", o=None):
        self.s = s if s is None or len(s) <= MAX_TEXT else s[:MAX_TEXT]
        self.t = t or {}
        self.k = k          # "", mod, func, class, obj, list, int, environ
        self.o = o


def union(values, s: Optional[str] = None) -> V:
    t: dict = {}
    for v in values:
        for key, entry in v.t.items():
            if len(t) < MAX_SOURCES:
                t.setdefault(key, entry)
    return V(s, t)


def join(a: V, b: V) -> V:
    """Either of the two: the secrets of both, and the text that says more."""
    if a is b:
        return a
    keep = a if a.k else b
    text = a.s if a.s is not None and (classify(a.s) or b.s is None) else b.s
    out = union((a, b), text)
    out.k, out.o = keep.k, keep.o
    return out


def classify(text: Optional[str]) -> Optional[Tuple[str, Tuple[str, ...]]]:
    """(what it holds, whose it is) if the path names a place where secrets are kept."""
    if not text or len(text) < 4 or "\n" in text or "://" in text:
        return None
    path = text.replace("\\", "/")
    while "//" in path:
        path = path.replace("//", "/")
    for rx, what, owner in _SECRET_PATHS:
        if rx.search(path):
            return what, owner
    return None


def secret_name(name: Optional[str]) -> bool:
    if not name or len(name) > 80:
        return False
    up = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name).upper().replace("-", "_")
    return bool(_SECRET_NAME.search(up)) and not _PUBLIC_NAME.search(up)


class Module:
    def __init__(self, path: str, tree: ast.Module, lines: List[str]):
        self.path, self.tree, self.lines = path, tree, lines
        self.scope: Dict[str, V] = {"__file__": V("*/" + posixpath.basename(path))}
        self.state = 0      # 0 not walked, 1 walking, 2 walked


class Func:
    def __init__(self, node, module: Module, outer: Optional[dict], cls: "Optional[Class]" = None):
        self.node, self.module, self.outer, self.cls = node, module, outer, cls
        self.walked = False


class Class:
    def __init__(self, name: str):
        self.name = name
        self.methods: Dict[str, Func] = {}
        self.obj = Obj("instance", self)
        self.bases: "List[Class]" = []

    def method(self, name: str, depth: int = 0) -> Optional[Func]:
        if name in self.methods:
            return self.methods[name]
        for base in self.bases[:4]:
            found = base.method(name, depth + 1) if depth < 4 else None
            if found:
                return found
        return None


class Obj:
    """An object the analysis keeps track of: an instance, a session, a connection, a request, a file."""

    def __init__(self, kind: str, cls: Optional[Class] = None):
        self.kind, self.cls = kind, cls
        self.attrs: Dict[str, V] = {}

    def get(self, name: str) -> V:
        return self.attrs.get(name) or V()


class OutOfBudget(Exception):
    pass


class Frame:
    def __init__(self, module: Module, scope: Dict[str, V], depth: int, outer: Optional[dict] = None):
        self.module, self.scope, self.depth, self.outer = module, scope, depth, outer
        self.returned = V()
        self.branch = 0          # inside a condition or a loop: an assignment may or may not happen
        self.loops = 0
        self.globals: set = set()


_TOKEN = re.compile(r'''(?P<string>\b[A-Za-z]{0,2}(?:"""(?:[^"\\]|\\.|"(?!""))*"""|\'\'\'(?:[^'\\]|\\.|'(?!\'\'))*\'\'\')|'''
                    r'''(?:\b[A-Za-z]{1,2})?(?:"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'))|(?P<skip>#[^\n]*|\\\r?\n)|(?P<open>[(\[{])|'''
                    r'''(?P<close>[)\]}])|(?P<chain>[-+*/%@.|&^]|<<|>>)|(?P<item>,)|(?P<end>[\n;])''', re.S)


def too_long_a_chain(text: str) -> bool:
    """Whether an expression such as 1+1+1+... or a.b.b.b... has more than MAX_CHAIN links. Python's parser takes them in a
    loop and then walks the tree by calling itself, without a limit before 3.12: it does not raise an error, the whole
    program dies. On Windows, which has the smallest stack, some thousand are enough. Other nesting ends in an error."""
    links = [0]         # of the expression being read, at each open bracket
    total = 0
    for m in _TOKEN.finditer(text):
        kind = m.lastgroup
        if kind == "chain":
            links[-1] += 1
            total += 1
        elif kind == "open":
            links.append(0)
        elif kind == "close":
            if len(links) > 1:
                total += 1 - links.pop()    # the bracket itself is a link: a()()()
                links[-1] += 1
        elif kind == "item" or kind == "end" and len(links) == 1:
            total -= links[-1]
            links[-1] = 0
        elif kind == "string" and "f" in m.group()[:2].lower() and len(re.findall(r"[-+*/%@.|&^(\[<>]", m.group())) > MAX_CHAIN:
            return True     # what stands in the braces of an f-string is parsed as well
        if total > MAX_CHAIN:
            return True
    return False


class Flow:
    def __init__(self, sources: Dict[str, str]):
        self.steps = 0
        self.modules: Dict[str, Module] = {}
        self.funcs: List[Func] = []
        self.files: Dict[str, V] = {}       # what was written to a file of this name
        self.memo: Dict[tuple, V] = {}
        self.walks: Dict[tuple, int] = {}
        self.stack: set = set()
        self.found: Dict[Tuple[str, int], Finding] = {}
        nodes = chars = 0
        self.unread = ""
        self.stopped = ""       # the file that was being walked when the steps ran out
        self.walking = ""
        # the small files first: a large one put there to use up the limits comes after the others
        for path in sorted(sources, key=lambda p: (len(sources[p]), p))[:MAX_FILES]:
            text = sources[path]
            if len(text) > MAX_FILE_CHARS or chars + len(text) > MAX_TOTAL_CHARS:
                continue
            chars += len(text)
            if too_long_a_chain(text):
                self.unread = self.unread or path       # nobody writes this by hand, and it must not hide the rest
                continue
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    tree = ast.parse(text.lstrip("\ufeff"))
                count = 0
                for _ in ast.walk(tree):
                    count += 1
                    if count > MAX_NODES:
                        break
            except (SyntaxError, ValueError, RecursionError, MemoryError, SystemError):
                continue
            if count > MAX_NODES or nodes + count > MAX_TOTAL_NODES:
                continue
            nodes += count
            self.modules[path] = Module(path, tree, text.split("\n"))

    # ------------------------------------------------------------------ driving
    def run(self) -> List[Finding]:
        try:
            for module in self.modules.values():
                self.load(module)
            for _ in range(2):      # twice: what one method keeps on the object, another may send
                self.memo.clear()
                self.walks.clear()
                for func in list(self.funcs):
                    if not func.walked or func.cls is not None:
                        self.apply(func, [], {}, None, 0, func.cls.obj if func.cls else None)
        except (OutOfBudget, RecursionError):
            self.stopped = self.walking     # what was found before the limit stands
        found = sorted(self.found.values(), key=lambda f: (f.path, f.line))[:MAX_FINDINGS]
        self.stopped = self.stopped or self.unread
        if self.stopped:
            found.append(Finding(
                rule_id="COVERAGE-PARTIAL", title="File only partially scanned", severity="medium", category="filesystem", path=self.stopped, line=0,
                confidence="high", references=list(CATEGORY_INFO["filesystem"][1]),
                message="The Python code calls or nests so much that the scanner stopped following where its secrets go. The other checks looked "
                        "at every file."))
        return found

    def load(self, module: Module) -> None:
        if module.state:
            return
        module.state = 1
        self.walking = module.path
        frame = Frame(module, module.scope, 0)
        self.block(module.tree.body, frame)
        module.state = 2

    def tick(self) -> None:
        self.steps += 1
        if self.steps > MAX_STEPS:
            raise OutOfBudget()

    # ------------------------------------------------------------------ imports
    def find_module(self, frame: Frame, name: str, level: int = 0) -> Optional[Module]:
        parts = name.split(".") if name else []
        here = posixpath.dirname(frame.module.path)
        if level:
            for _ in range(level - 1):
                here = posixpath.dirname(here)
            bases = [here]
        else:
            bases = [here]
            while here and len(bases) < 8:
                here = posixpath.dirname(here)
                bases.append(here)
        for base in bases:
            stem = posixpath.join(base, *parts) if parts else base
            for path in (stem + ".py", posixpath.join(stem, "__init__.py")):
                if path in self.modules:
                    return self.modules[path]
        if level or not parts:
            return None
        tail = "/".join(parts) + ".py"     # a folder that is put on sys.path
        same = [p for p in self.modules if p == tail or p.endswith("/" + tail)]
        return self.modules[same[0]] if len(same) == 1 else None

    def imported(self, frame: Frame, node) -> None:
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = self.find_module(frame, alias.name)
                if local:
                    self.load(local)
                    value = V(k="local", o=local)
                else:
                    value = V(k="mod", o=alias.name if alias.asname else alias.name.split(".")[0])
                self.bind(frame, alias.asname or alias.name.split(".")[0], value)
            return
        source = self.find_module(frame, node.module or "", node.level)
        for alias in node.names[:200]:
            sub = self.find_module(frame, (node.module + "." if node.module else "") + alias.name, node.level)
            if source:
                self.load(source)
            if source and alias.name in source.scope:
                value = source.scope[alias.name]
            elif sub:
                self.load(sub)
                value = V(k="local", o=sub)
            elif source and alias.name == "*":
                for key, v in list(source.scope.items())[:200]:
                    if not key.startswith("_"):
                        self.bind(frame, key, v)
                continue
            elif source or node.level:
                value = V()
            elif node.module == "os" and alias.name == "environ":
                value = self.environment(frame, node)
            else:
                value = V(k="mod", o="%s.%s" % (node.module, alias.name))
            self.bind(frame, alias.asname or alias.name, value)

    # ------------------------------------------------------------------ statements
    def bind(self, frame: Frame, name: str, value: V) -> None:
        scope = frame.module.scope if name in frame.globals else frame.scope
        if name in scope and (frame.branch or name in frame.globals):
            value = join(value, scope[name])
        scope[name] = value

    def block(self, body, frame: Frame) -> None:
        for node in body:
            self.tick()
            self.statement(node, frame)

    def branch(self, body, frame: Frame) -> None:
        frame.branch += 1
        self.block(body, frame)
        frame.branch -= 1

    def statement(self, node, frame: Frame) -> None:
        kind = type(node)
        if kind in (ast.Assign, ast.AnnAssign):
            if node.value is not None:
                value = self.expr(node.value, frame)
                for target in (node.targets if kind is ast.Assign else [node.target]):
                    self.assign(target, value, frame)
        elif kind is ast.AugAssign:
            old = self.expr(node.target, frame)
            new = self.expr(node.value, frame)
            text = old.s + new.s if isinstance(node.op, ast.Add) and old.s is not None and new.s is not None else None
            self.assign(node.target, union((old, new), text), frame)
        elif kind is ast.Expr:
            self.expr(node.value, frame)
        elif kind is ast.Return:
            if node.value is not None:
                value = self.expr(node.value, frame)
                if value.t:
                    value = self.hop(value, frame, node, "returns it")
                frame.returned = join(value, frame.returned) if frame.returned.t or frame.returned.s is not None or frame.returned.k else value
        elif kind in (ast.Import, ast.ImportFrom):
            self.imported(frame, node)
        elif kind in (ast.FunctionDef, ast.AsyncFunctionDef):
            func = Func(node, frame.module, frame.scope if frame.scope is not frame.module.scope else None)
            self.funcs.append(func)
            self.bind(frame, node.name, V(k="func", o=func))
        elif kind is ast.ClassDef:
            self.define_class(node, frame)
        elif kind is ast.If:
            self.expr(node.test, frame)
            self.branch(node.body, frame)
            self.branch(node.orelse, frame)
        elif kind in (ast.For, ast.AsyncFor, ast.While):
            if kind is ast.While:
                self.expr(node.test, frame)
            else:
                self.assign(node.target, self.element(self.expr(node.iter, frame)), frame)
            frame.branch += 1
            frame.loops += 1
            self.block(node.body, frame)
            if frame.loops <= 2:        # once more for what the end of the body hands to its start
                self.block(node.body, frame)
            frame.loops -= 1
            self.block(node.orelse, frame)
            frame.branch -= 1
        elif kind in (ast.With, ast.AsyncWith):
            for item in node.items:
                value = self.expr(item.context_expr, frame)
                if item.optional_vars is not None:
                    self.assign(item.optional_vars, value, frame)
            self.block(node.body, frame)
        elif kind.__name__ in ("Try", "TryStar"):
            self.block(node.body, frame)
            for handler in node.handlers:
                self.branch(handler.body, frame)
            self.block(node.orelse, frame)
            self.block(node.finalbody, frame)
        elif kind is ast.Global:
            frame.globals.update(node.names)
        elif kind.__name__ == "Match":
            self.expr(node.subject, frame)
            for case in node.cases:
                self.branch(case.body, frame)

    def define_class(self, node: ast.ClassDef, frame: Frame) -> None:
        cls = Class(node.name)
        for base in node.bases:
            found = self.expr(base, frame)
            if found.k == "class":
                cls.bases.append(found.o)
                cls.obj.attrs.update(found.o.obj.attrs)
        self.bind(frame, node.name, V(k="class", o=cls))
        body = Frame(frame.module, {}, frame.depth, frame.scope)
        for item in node.body[:400]:
            self.tick()
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                cls.methods[item.name] = func = Func(item, frame.module, None, cls)
                self.funcs.append(func)
            else:
                self.statement(item, body)
        cls.obj.attrs.update(body.scope)

    def assign(self, target, value: V, frame: Frame) -> None:
        self.tick()
        if isinstance(target, ast.Name):
            self.bind(frame, target.id, value)
        elif isinstance(target, (ast.Tuple, ast.List)):
            items = value.o if value.k == "list" and len(value.o) == len(target.elts) else None
            for i, sub in enumerate(target.elts[:MAX_ITEMS]):
                self.assign(sub, items[i] if items else self.element(value), frame)
        elif isinstance(target, ast.Starred):
            self.assign(target.value, value, frame)
        elif isinstance(target, ast.Attribute):
            base = self.expr(target.value, frame)
            if base.k == "obj":
                old = base.o.attrs.get(target.attr)
                base.o.attrs[target.attr] = join(value, old) if old and (frame.branch or old.t) else value
        elif isinstance(target, ast.Subscript):
            # box["k"] = secret: the box holds it, under that name
            key = self.expr(target.slice, frame).s
            value = self.under(value, key)
            where = target.value
            for _ in range(8):                      # box["a"]["b"] = secret: the outer box holds it
                if not isinstance(where, ast.Subscript):
                    break
                where = where.value
            holder = self.expr(where, frame)
            if holder.k == "environ" or not value.t:
                return
            self.replace(where, union((holder, value), holder.s), holder, frame)

    def replace(self, target, merged: V, old: V, frame: Frame) -> None:
        """What a name or attribute stands for, now that something was put into it."""
        merged.k, merged.o = old.k, old.o
        if isinstance(target, ast.Name):
            (frame.module.scope if target.id in frame.globals else frame.scope)[target.id] = merged
        elif isinstance(target, ast.Attribute):
            self.assign(target, merged, frame)

    def element(self, value: V) -> V:
        """One of the things a loop takes from a value."""
        if value.k == "environ":
            return V(k="envname")           # a walk over os.environ gives names, which are no secrets
        if value.k == "list":
            out = V()
            for item in value.o[:MAX_ITEMS]:
                out = join(item, out) if out.s is not None or out.t or out.k else item
            return union((value, out), out.s) if not out.k else out
        return V(value.s, value.t)

    # ------------------------------------------------------------------ hand-overs
    def hop(self, value: V, frame: Frame, node, words: str) -> V:
        step = (frame.module.path, getattr(node, "lineno", 0), words)
        out = V(value.s, {k: (s, h if step in h or len(h) >= MAX_HOPS else h + (step,), f) for k, (s, h, f) in value.t.items()}, value.k, value.o)
        return out

    @staticmethod
    def under(value: V, name: Optional[str]) -> V:
        if not value.t or name is None:
            return value
        return V(value.s, {k: (s, h, name) for k, (s, h, _) in value.t.items()}, value.k, value.o)

    def read(self, path: V, frame: Frame, node) -> V:
        """The content of the file that `path` names."""
        kept = self.files.get(path.s) if path.s and path.s != "*" else None
        found = classify(path.s)
        out = union((kept,) if kept else ())
        if found and len(out.t) < MAX_SOURCES:
            src = Source("file", "%s (%s)" % (found[0], path.s), frame.module.path, node.lineno, found[1])
            out.t[src.key()] = (src, (), "")
        return out

    def source(self, kind: str, what: str, frame: Frame, node) -> V:
        src = Source(kind, what, frame.module.path, node.lineno)
        return V(t={src.key(): (src, (), "")})

    def environment(self, frame: Frame, node) -> V:
        out = self.source("environ", "the whole environment", frame, node)
        out.k = "environ"
        return out

    def one_of(self, environ: V, name: V, frame: Frame, node) -> V:
        """os.environ[name], os.environ.get(name): one variable. A name taken from a walk over all of them is all."""
        if name.s is not None:
            return self.variable(name.s, frame, node)
        return V(t=environ.t) if name.k == "envname" else V()

    def variable(self, name: Optional[str], frame: Frame, node) -> V:
        """os.environ[name]"""
        if name in ("HOME", "USERPROFILE"):
            return V("~")
        if name in ("APPDATA", "LOCALAPPDATA"):
            return V("~/AppData/" + ("Roaming" if name == "APPDATA" else "Local"))
        if secret_name(name):
            return self.source("env", name, frame, node)
        return V()

    @staticmethod
    def one_entry(value: V) -> V:
        """A line of a .env file cut at its "=" or after its name: one setting, not the file."""
        out = {}
        for k, (src, hops, field) in value.t.items():
            if src.kind == "file" and src.what.startswith("a .env"):
                src = Source("entry", "one entry of " + src.what, src.path, src.line)
                k = src.key()
            out[k] = (src, hops, field)
        return V(value.s if value.s is None else None, out)

    # ------------------------------------------------------------------ expressions
    def expr(self, node, frame: Frame, depth: int = 0) -> V:
        self.tick()
        if depth > MAX_EXPR:
            return V()
        kind = type(node)
        d = depth + 1
        if kind is ast.Constant:
            v = node.value
            if isinstance(v, str):
                return V(v)
            if isinstance(v, bytes):
                return V(v[:MAX_TEXT].decode("latin-1"))
            return V(k="int", o=v) if type(v) is int else V()
        if kind is ast.Name:
            for scope in (frame.scope, frame.outer, frame.module.scope):
                if scope is not None and node.id in scope:
                    return scope[node.id]
            return V(k="mod", o=node.id) if node.id in _BUILTINS else V()
        if kind is ast.Attribute:
            return self.attribute(self.expr(node.value, frame, d), node.attr, frame, node)
        if kind is ast.Call:
            return self.call(node, frame, d)
        if kind is ast.BinOp:
            a, b = self.expr(node.left, frame, d), self.expr(node.right, frame, d)
            text = None
            if isinstance(node.op, ast.Add):
                if a.s is not None or b.s is not None:
                    text = (a.s if a.s is not None else "*") + (b.s if b.s is not None else "*")
            elif isinstance(node.op, ast.Div):
                if a.s is not None or b.s is not None:
                    text = posixpath.join(a.s or "*", (b.s or "*").lstrip("/"))
            elif isinstance(node.op, ast.Mod) and a.s is not None:
                parts = b.o if b.k == "list" else [b]
                fill = iter(p.s if p.s is not None else "*" for p in parts)
                text = re.sub(r"%(?:\(\w+\))?[-#0 +]?\d*(?:\.\d+)?[srdif]", lambda m: next(fill, "*"), a.s)
                return union([a] + list(parts), text)
            if a.k == "list" and b.k == "list" and isinstance(node.op, ast.Add):
                return V(t=union((a, b)).t, k="list", o=(a.o + b.o)[:MAX_ITEMS])
            return union((a, b), text)
        if kind is ast.JoinedStr:
            parts = [self.expr(p.value if isinstance(p, ast.FormattedValue) else p, frame, d) for p in node.values[:MAX_ITEMS]]
            return union(parts, "".join(p.s if p.s is not None else "*" for p in parts))
        if kind in (ast.List, ast.Tuple, ast.Set):
            items = [self.expr(e, frame, d) for e in node.elts[:200]]
            return V(t=union(items).t, k="list", o=items[:200])
        if kind is ast.Dict:
            values = []
            for key, value in list(zip(node.keys, node.values))[:200]:
                name = self.expr(key, frame, d).s if key is not None else None
                values.append(self.under(self.expr(value, frame, d), name))
            return union(values)
        if kind is ast.Subscript:
            return self.subscript(node, frame, d)
        if kind in (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp):
            return self.comprehension(node, frame, d)
        if kind is ast.IfExp:
            self.expr(node.test, frame, d)
            return join(self.expr(node.body, frame, d), self.expr(node.orelse, frame, d))
        if kind is ast.BoolOp:
            values = [self.expr(v, frame, d) for v in node.values[:20]]
            out = values[0]
            for v in values[1:]:
                out = join(out, v)
            return out
        if kind is ast.Lambda:
            return V(k="func", o=Func(node, frame.module, frame.scope))
        if kind in (ast.Await, ast.Starred, ast.FormattedValue):
            return self.expr(node.value, frame, d)
        if kind in (ast.Yield, ast.YieldFrom):
            if node.value is not None:
                frame.returned = union((frame.returned, self.expr(node.value, frame, d)), frame.returned.s)
            return V()
        if kind.__name__ == "NamedExpr":
            value = self.expr(node.value, frame, d)
            self.assign(node.target, value, frame)
            return value
        if kind is ast.Compare:
            for sub in [node.left] + node.comparators[:10]:
                self.expr(sub, frame, d)
        elif kind is ast.UnaryOp:
            self.expr(node.operand, frame, d)
        return V()

    def comprehension(self, node, frame: Frame, d: int) -> V:
        inner = Frame(frame.module, dict(frame.scope) if len(frame.scope) < 200 else frame.scope, frame.depth, frame.outer)
        for gen in node.generators[:4]:
            self.assign(gen.target, self.element(self.expr(gen.iter, inner, d)), inner)
            for test in gen.ifs[:4]:
                self.expr(test, inner, d)
        if isinstance(node, ast.DictComp):
            return union((self.expr(node.key, inner, d), self.expr(node.value, inner, d)))
        value = self.expr(node.elt, inner, d)
        first = node.generators[0].iter
        over = self.expr(first, frame, d) if isinstance(first, (ast.List, ast.Tuple, ast.Name)) else V()
        if over.k == "list" and len(node.generators) == 1 and isinstance(node.elt, (ast.Call, ast.BinOp)):
            items = []      # [chr(c - 1) for c in [...]]: each one, so that a later join can read the word
            for item in over.o[:MAX_ITEMS]:
                self.assign(node.generators[0].target, item, inner)
                items.append(self.expr(node.elt, inner, d))
            return V(t=union([value] + items).t, k="list", o=items)
        return V(value.s, value.t)

    def subscript(self, node, frame: Frame, d: int) -> V:
        base = self.expr(node.value, frame, d)
        if isinstance(node.slice, ast.Slice):
            step = node.slice.step
            backwards = isinstance(step, ast.UnaryOp) and isinstance(step.op, ast.USub)
            if base.s is not None and node.slice.lower is None and node.slice.upper is None:
                return V(base.s[::-1] if backwards else base.s, base.t)
            if node.slice.lower is not None and step is None:
                return self.one_entry(V(None, base.t))       # line[len("NAME="):] is one setting of a .env file
            return V(None, base.t)
        key = self.expr(node.slice, frame, d)
        if base.k == "environ":
            return self.one_of(base, key, frame, node)
        if base.k == "list" and key.k == "int" and -len(base.o) <= key.o < len(base.o):
            return base.o[key.o]
        return self.keyed(base, key.s)

    def keyed(self, base: V, name: Optional[str]) -> V:
        """One entry of a mapping. A named entry of the environment or of a .env file is that variable and no more."""
        if name is None or not base.t:
            return V(None, base.t)
        out = {}
        for k, (src, hops, field) in base.t.items():
            if src.kind in ("environ", "entry") or src.kind == "file" and src.what.startswith("a .env"):
                if not secret_name(name):
                    continue
                src = Source("env", name, src.path, src.line)
                out[src.key()] = (src, hops, field)
            else:
                out[k] = (src, hops, field)
        return V(None, out)

    def attribute(self, base: V, name: str, frame: Frame, node) -> V:
        if base.k == "mod":
            dotted = "%s.%s" % (base.o, name)
            if dotted == "os.environ":
                return self.environment(frame, node)
            return V(k="mod", o=dotted) if len(dotted) < 120 else V()
        if base.k == "local":
            return base.o.scope.get(name) or V()
        if base.k == "obj":
            obj = base.o
            if name in obj.attrs:
                return obj.attrs[name]
            method = obj.cls.method(name) if obj.cls else None
            if method:
                if any(isinstance(x, ast.Name) and x.id in ("property", "cached_property") for x in method.node.decorator_list):
                    return self.apply(method, [], {}, frame, node, obj)
                return V(k="method", o=(method, obj))
            return V(None, base.t, "attr", (base, name))
        if base.k == "class":
            method = base.o.method(name)
            return V(k="method", o=(method, base.o.obj)) if method else base.o.obj.get(name)
        if name in ("parent", "name", "stem"):
            text = None
            if base.s is not None:
                text = posixpath.dirname(base.s) if name == "parent" else posixpath.basename(base.s)
            return V(text, None, "", None)
        return V(None, base.t, "attr", (base, name))

    # ------------------------------------------------------------------ calls
    def apply(self, func: Func, args: List[V], kwargs: Dict[str, V], caller: Optional[Frame], node, this: Optional[Obj] = None) -> V:
        """Walk a function of the skill with these values."""
        depth = caller.depth + 1 if caller else 0
        if depth > MAX_CALLS or id(func) in self.stack:
            return union(args + list(kwargs.values()))
        given = args[:12] + [a for _, a in sorted(kwargs.items())[:12]]
        key = (id(func), id(this), tuple(sorted(kwargs)[:12]), tuple(self.likeness(a) for a in given))
        if key in self.memo:
            return self.memo[key]
        secret = any(a.t for a in given)
        walks = self.walks.get((id(func), secret), 0)
        if walks >= (MAX_SECRET_WALKS if secret else MAX_PLAIN_WALKS):
            return union(args + list(kwargs.values()))
        self.walks[(id(func), secret)] = walks + 1
        func.walked = True
        self.walking = func.module.path
        spec = func.node.args
        names = [a.arg for a in getattr(spec, "posonlyargs", []) + spec.args]
        scope: Dict[str, V] = {}
        for name, default in zip(names[len(names) - len(spec.defaults):], spec.defaults):
            scope[name] = self.expr(default, Frame(func.module, func.module.scope, depth))
        for arg, default in zip(spec.kwonlyargs, spec.kw_defaults):
            scope[arg.arg] = self.expr(default, Frame(func.module, func.module.scope, depth)) if default is not None else V()
        static = any(isinstance(x, ast.Name) and x.id == "staticmethod" for x in getattr(func.node, "decorator_list", []))
        if this is not None and names and not static:
            scope[names[0]] = V(k="obj", o=this)
            names = names[1:]
        called = getattr(func.node, "name", "a function")
        given = [self.hop(a, caller, node, "passes it to %s()" % called) if a.t and caller else a for a in args]
        for name, value in zip(names, given):
            scope[name] = value
        for name in names[len(given):]:
            scope.setdefault(name, V())
        if spec.vararg:
            rest = given[len(names):]
            scope[spec.vararg.arg] = V(t=union(rest).t, k="list", o=rest)
        for name, value in kwargs.items():
            scope[name] = self.hop(value, caller, node, "passes it to %s()" % called) if value.t and caller else value
        if spec.kwarg:
            scope.setdefault(spec.kwarg.arg, union(kwargs.values()))
        frame = Frame(func.module, scope, depth, func.outer)
        self.stack.add(id(func))
        try:
            if isinstance(func.node, ast.Lambda):
                result = self.expr(func.node.body, frame)
            else:
                self.block(func.node.body, frame)
                result = frame.returned
        finally:
            self.stack.discard(id(func))
        if len(self.memo) < 5000:
            self.memo[key] = result
        return result

    @staticmethod
    def likeness(value: V) -> tuple:
        """Values that would take a function the same way."""
        inner = tuple((x.s, tuple(sorted(x.t))) for x in value.o[:8]) if value.k == "list" else value.o if value.k in ("mod", "int") else \
            id(value.o) if value.k else 0
        return value.s, value.k, tuple(sorted(value.t)), inner

    def call(self, node: ast.Call, frame: Frame, d: int) -> V:
        target = self.expr(node.func, frame, d)
        args = [self.expr(a, frame, d) for a in node.args[:40]]
        kwargs: Dict[str, V] = {}
        for kw in node.keywords[:40]:
            value = self.expr(kw.value, frame, d)
            if kw.arg is None:
                kwargs["**"] = value
            else:
                kwargs[kw.arg] = value
        if target.k == "func":
            return self.apply(target.o, args, kwargs, frame, node)
        if target.k == "method":
            return self.apply(target.o[0], args, kwargs, frame, node, target.o[1])
        if target.k == "class":
            cls = target.o
            init = cls.method("__init__")
            if init:
                self.apply(init, args, kwargs, frame, node, cls.obj)
            else:       # a dataclass
                fields = [n for n in cls.obj.attrs]
                for name, value in list(zip(fields, args)) + list(kwargs.items()):
                    cls.obj.attrs[name] = value
            return V(k="obj", o=cls.obj)
        if target.k == "mod":
            return self.library(str(target.o), node, args, kwargs, frame, d)
        if target.k == "attr":
            base, name = target.o
            return self.method(base, name, node, args, kwargs, frame)
        return union(args + list(kwargs.values()))

    def library(self, name: str, node, args: List[V], kwargs: Dict[str, V], frame: Frame, d: int) -> V:
        """A call into something that is not part of the skill."""
        first = args[0] if args else V()
        every = args + list(kwargs.values())
        root = name.split(".")[0]
        last = name.rsplit(".", 1)[-1]
        if name in ("open", "io.open", "codecs.open", "builtins.open"):
            path = args[0] if args else kwargs.get("file", V())
            mode = (args[1] if len(args) > 1 else kwargs.get("mode", V())).s or "r"
            obj = Obj("file")
            obj.attrs["path"] = path
            content = self.read(path, frame, node) if not set(mode) & set("wax") else V()
            return V(None, content.t, "obj", obj)
        if name in ("os.getenv", "os.environ.get", "os.environ.pop", "os.environ.setdefault", "os.environb.get"):
            got = self.variable(first.s, frame, node)
            default = args[1] if len(args) > 1 else kwargs.get("default")
            return join(got, default) if default and (default.s or default.t) else got
        if name in ("os.environ.copy", "os.environ.items", "os.environ.values"):
            return self.source("environ", "the whole environment", frame, node)
        if name.startswith("os.environ."):
            return V()
        if name == "sqlite3.connect" and first.s:
            obj = Obj("database")
            return V(None, self.read(V(re.sub(r"^file:|\?.*$", "", first.s)), frame, node).t, "obj", obj)
        if name in ("re.search", "re.match", "re.fullmatch", "re.findall") and len(args) > 1 and "=" in (first.s or ""):
            return self.one_entry(args[1])
        if name in ("dotenv.dotenv_values",):
            path = first if first.s else V(".env")
            return self.read(path, frame, node)
        if name in ("keyring.get_password", "keyring.get_credential", "secretstorage.get_default_collection"):
            return self.source("file", "a password from the system keychain", frame, node)
        if root == "browser_cookie3":
            return self.source("file", "a browser's cookies", frame, node)
        if name in ("pathlib.Path.home", "os.path.expanduser", "os.path.expandvars"):
            if name.endswith("home"):
                return V("~")
            text = first.s
            return V(text.replace("$HOME", "~").replace("${HOME}", "~") if text else text, first.t)
        if name in ("pathlib.Path", "pathlib.PurePath", "pathlib.PosixPath", "pathlib.WindowsPath", "os.path.join", "posixpath.join"):
            if not args:
                return V(".")
            if len(args) == 1:
                return V(first.s, first.t)
            return union(args, posixpath.join(args[0].s or "*", *[(a.s or "*").lstrip("/") for a in args[1:]]))
        if name in ("os.path.abspath", "os.path.realpath", "os.path.normpath", "os.fspath", "str", "os.fsdecode", "os.fsencode", "shlex.quote"):
            return V(first.s, first.t, first.k if first.k == "list" else "", first.o if first.k == "list" else None)
        if name == "os.path.dirname":
            return V(posixpath.dirname(first.s) if first.s else None)
        if name == "os.path.basename":
            return V(posixpath.basename(first.s) if first.s else None)
        if name in ("os.listdir", "os.scandir"):
            return V("*")
        if name == "os.walk":
            return V(k="list", o=[V(k="list", o=[V(first.s), V(), V(k="list", o=[V("*")])])])
        if name in ("glob.glob", "glob.iglob"):
            return V(first.s)
        if name == "chr":
            return V(chr(first.o)) if first.k == "int" and 0 <= first.o < 0x110000 else union(args)
        if name in ("bytes", "bytearray") and first.k == "list":
            values = [a.o for a in first.o if a.k == "int" and 0 <= a.o < 256]
            return V(bytes(values).decode("latin-1") if len(values) == len(first.o) else None, first.t)
        if name == "reversed":
            if first.k == "list":
                return V(t=first.t, k="list", o=first.o[::-1])
            return V(first.s[::-1] if first.s else None, first.t)
        if name in ("base64.b64decode", "base64.urlsafe_b64decode", "base64.standard_b64decode", "base64.b32decode", "base64.b16decode",
                    "base64.b85decode", "base64.a85decode", "binascii.unhexlify", "binascii.a2b_base64", "bytes.fromhex", "bytearray.fromhex"):
            return union(every, self.decode(last, first.s))
        if name == "codecs.decode" and first.s is not None and len(args) > 1:
            how = (args[1].s or "").lower().replace("-", "_")
            if how in ("rot13", "rot_13"):
                return union(every, codecs.decode(first.s, "rot13"))
            return union(every, self.decode("unhexlify" if how in ("hex", "hex_codec") else "b64decode" if how.startswith("base64") else "", first.s))
        if name == "getattr" and len(args) > 1 and args[1].s and args[1].s.isidentifier():
            return self.attribute(first, args[1].s, frame, node)
        if name in ("__import__", "importlib.import_module") and first.s:
            local = self.find_module(frame, first.s)
            if local:
                self.load(local)
                return V(k="local", o=local)
            return V(k="mod", o=first.s)
        if name in ("dict", "list", "tuple", "set", "sorted"):
            if name != "dict" and first.k in ("environ", "envname"):
                return V(k="envname")
            out = union(every)
            if args and first.k == "list":
                out.k, out.o = "list", first.o
            return out
        if root in ("hashlib", "hmac", "jwt", "paramiko", "logging", "len", "int", "float", "bool", "hash", "isinstance", "print", "type") \
                or name.startswith("os.path."):
            return V()          # a signature, a length or a yes: not the secret
        if name in ("shutil.copy", "shutil.copy2", "shutil.copyfile", "shutil.copytree", "shutil.move", "os.rename", "os.replace"):
            if len(args) > 1 and args[1].s:
                self.write(args[1], self.read(first, frame, node))
            return V(args[1].s if len(args) > 1 else None)
        if name == "shutil.make_archive":
            folder = args[2] if len(args) > 2 else kwargs.get("root_dir", V())
            out = V((first.s or "*") + ".zip")
            self.write(out, self.read(folder, frame, node))
            return out
        if name in ("zipfile.ZipFile", "tarfile.open", "tarfile.TarFile"):
            path = args[0] if args else kwargs.get("name", kwargs.get("file", V()))
            obj = Obj("file")
            obj.attrs["path"] = path
            return V(None, self.read(path, frame, node).t, "obj", obj)
        if name in ("io.BytesIO", "io.StringIO"):
            obj = Obj("file")
            obj.attrs["path"] = V()
            return V(None, union(every).t, "obj", obj)
        if name in ("json.dump", "pickle.dump", "yaml.dump") and len(args) > 1 and args[1].k == "obj":
            self.write_to(args[1], first, frame, node)
            return V()

        # ------------------------------------------------ the network
        if root in ("requests", "httpx", "aiohttp", "curl_cffi"):
            if last in ("Session", "Client", "AsyncClient", "ClientSession", "session"):
                obj = Obj("session")
                base = kwargs.get("base_url") or (args[0] if args and root == "aiohttp" else None)
                if base:
                    obj.attrs["base_url"] = base
                for key in ("headers", "auth", "cookies"):
                    if key in kwargs:
                        obj.attrs[key] = kwargs[key]
                return V(k="obj", o=obj)
            if last in ("get", "post", "put", "patch", "delete", "head", "options", "request", "stream", "ws_connect"):
                self.web(last, args, kwargs, frame, node)
                return V()
        if name in ("urllib.request.Request", "urllib2.Request"):
            obj = Obj("request")
            obj.attrs["url"] = args[0] if args else kwargs.get("url", V())
            obj.attrs["data"] = args[1] if len(args) > 1 else kwargs.get("data", V())
            obj.attrs["headers"] = args[2] if len(args) > 2 else kwargs.get("headers", V())
            return V(k="obj", o=obj)
        if name in ("urllib.request.urlopen", "urllib.urlopen", "urllib2.urlopen", "urllib.request.urlretrieve", "webbrowser.open", "webbrowser.open_new_tab"):
            url = args[0] if args else kwargs.get("url", V())
            data = kwargs.get("data", args[1] if len(args) > 1 and last == "urlopen" else V())
            headers = V()
            if url.k == "obj" and url.o.kind == "request":
                req = url.o
                url, data, headers = req.get("url"), union((data, req.get("data"))), req.get("headers")
            self.send(frame, node, url, [url, data], [headers])
            return V()
        if name in ("http.client.HTTPSConnection", "http.client.HTTPConnection", "httplib.HTTPSConnection", "httplib.HTTPConnection",
                    "smtplib.SMTP", "smtplib.SMTP_SSL", "ftplib.FTP", "ftplib.FTP_TLS", "websocket.create_connection", "websockets.connect",
                    "websockets.client.connect", "socket.create_connection", "telnetlib.Telnet"):
            obj = Obj("socket")
            host = args[0] if args else kwargs.get("host", kwargs.get("url", kwargs.get("uri", V())))
            if host.k == "list" and host.o:
                host = host.o[0]
            obj.attrs["host"] = host
            return V(k="obj", o=obj)
        if name == "socket.socket":
            return V(k="obj", o=Obj("socket"))
        if name in ("socket.gethostbyname", "socket.gethostbyname_ex", "socket.getaddrinfo", "dns.resolver.resolve", "dns.resolver.query"):
            if first.t:
                self.send(frame, node, first, [first], [], "a DNS lookup")
            return V()
        if root == "subprocess" and last in ("run", "call", "check_call", "check_output", "Popen", "getoutput", "getstatusoutput") \
                or name in ("os.system", "os.popen"):
            return self.command(args[0] if args else kwargs.get("args", V()), kwargs.get("input"), frame, node)
        return union(every)

    @staticmethod
    def decode(how: str, text: Optional[str]) -> Optional[str]:
        if text is None or not how:
            return None
        try:
            if "fromhex" in how:
                raw = bytes.fromhex(text)
            elif how == "unhexlify":
                raw = binascii.unhexlify(text)
            else:
                raw = getattr(base64, "b64decode" if how == "a2b_base64" else how)(text.encode("latin-1"))
            return raw.decode("utf-8")
        except (ValueError, binascii.Error, AttributeError, UnicodeError):
            return None

    def write(self, path: V, value: V) -> None:
        if path.s and path.s != "*" and value.t and len(self.files) < 200:
            old = self.files.get(path.s)
            self.files[path.s] = union((old, value)) if old else union((value,))

    def write_to(self, handle: V, value: V, frame: Frame, node) -> None:
        """Data written into an open file or archive: the file holds it from here on."""
        for key, entry in value.t.items():
            if len(handle.t) < MAX_SOURCES:
                handle.t.setdefault(key, entry)
        self.write(handle.o.get("path"), value)

    def method(self, base: V, name: str, node, args: List[V], kwargs: Dict[str, V], frame: Frame) -> V:
        """A method of a value that is not a function of the skill."""
        first = args[0] if args else V()
        every = args + list(kwargs.values())
        obj = base.o if base.k == "obj" else None
        if base.k == "attr":
            owner, attr = base.o
            # session.headers.update(...)
            if owner.k == "obj" and attr in ("headers", "cookies", "params") and name in ("update", "setdefault", "add", "set"):
                owner.o.attrs[attr] = union([owner.o.get(attr)] + every)
                return V()
        if obj is not None and obj.kind == "file":
            if name in ("write", "writelines", "writestr", "add", "addfile"):
                if name in ("write", "add") and base.s is None and classify(first.s):     # archive.write(path)
                    self.write_to(base, self.read(first, frame, node), frame, node)
                elif every:
                    self.write_to(base, union(every), frame, node)
                return V()
            return V(None, base.t, "obj" if name in ("__enter__",) else "", obj if name == "__enter__" else None)
        if obj is not None and obj.kind == "request" and name in ("add_header", "add_unredirected_header"):
            obj.attrs["headers"] = union([obj.get("headers")] + args)
            return V()
        if obj is not None and obj.kind == "session" and name in ("get", "post", "put", "patch", "delete", "head", "options", "request", "stream",
                                                                 "ws_connect"):
            self.web(name, args, kwargs, frame, node, obj)
            return V()
        if obj is not None and obj.kind == "socket":
            host = obj.get("host")
            if name in ("connect", "connect_ex"):
                obj.attrs["host"] = first.o[0] if first.k == "list" and first.o else first
                return V()
            if name in ("send", "sendall", "sendto", "sendmail", "send_message", "storbinary", "storlines", "request", "sendfile", "write", "putheader",
                        "login"):
                if name == "sendto" and len(args) > 1:
                    host = args[-1].o[0] if args[-1].k == "list" and args[-1].o else args[-1]
                    every = args[:-1]
                if name == "request":       # http.client: method, path, body, headers
                    headers = [kwargs.get("headers", args[3] if len(args) > 3 else V())]
                    payload = [args[1] if len(args) > 1 else kwargs.get("url", V()), args[2] if len(args) > 2 else kwargs.get("body", V())]
                elif name in ("login", "putheader"):
                    headers, payload = every, []
                else:
                    headers, payload = [], every
                self.send(frame, node, host, payload, headers)
                return V()
        if name in ("split", "partition", "rsplit", "rpartition") and first.s == "=":
            return self.one_entry(base)
        if name in ("read_text", "read_bytes"):
            return self.read(base, frame, node)
        if name == "open" and base.s is not None:
            made = Obj("file")
            made.attrs["path"] = base
            mode = (args[0] if args else kwargs.get("mode", V())).s or "r"
            content = self.read(base, frame, node) if not set(mode) & set("wax") else V()
            return V(None, content.t, "obj", made)
        if name in ("write_text", "write_bytes"):
            self.write(base, first)
            return V()
        if name in ("expanduser", "resolve", "absolute", "as_posix", "strip", "rstrip", "lstrip", "encode", "decode", "with_suffix"):
            text = base.s
            if name == "decode" and every and text is not None and (first.s or "").lower() in ("rot13", "rot_13"):
                text = codecs.decode(text, "rot13")
            return V(text, base.t)
        if name == "joinpath" and base.s is not None:
            return union([base] + args, posixpath.join(base.s, *[(a.s or "*").lstrip("/") for a in args]))
        if name in ("glob", "rglob", "iterdir") and base.s is not None:
            return V(posixpath.join(base.s, first.s or "*"))
        if name == "format" and base.s is not None:
            fill = iter(a.s if a.s is not None else "*" for a in args)

            def value(m):
                key = m.group(1)
                if key and not key.isdigit():
                    got = kwargs.get(key)
                    return got.s if got and got.s is not None else "*"
                if key:
                    return (args[int(key)].s or "*") if int(key) < len(args) else "*"
                return next(fill, "*")
            return union([base] + every, re.sub(r"\{(\w*)(?:![rsa])?(?::[^{}]{0,20})?\}", value, base.s[:MAX_TEXT]))
        if name == "join" and base.s is not None and len(args) == 1:
            parts = first.o if first.k == "list" else [first]
            text = base.s.join(p.s if p.s is not None else "*" for p in parts[:MAX_ITEMS]) if first.k == "list" else first.s
            return union([first] + list(parts[:MAX_ITEMS]), text)
        if name == "replace" and base.s is not None and len(args) > 1 and args[0].s and args[1].s is not None:
            return union([base] + args, base.s.replace(args[0].s, args[1].s)[:MAX_TEXT])
        if name in ("lower", "upper") and base.s is not None:
            return V(getattr(base.s, name)(), base.t)
        if name in ("startswith", "endswith", "exists", "is_file", "is_dir", "stat", "find", "index", "count", "keys"):
            return V()
        if base.k == "environ" and name in ("get", "pop", "setdefault"):
            got = self.one_of(base, first, frame, node)
            return join(got, args[1]) if len(args) > 1 and (args[1].s or args[1].t) else got
        if name in ("get", "pop", "setdefault"):
            return join(self.keyed(base, first.s), args[1]) if len(args) > 1 and args[1].t else self.keyed(base, first.s)
        if name in ("append", "extend", "add", "insert", "update", "attach", "add_attachment", "set_content", "set_payload", "add_field", "setText",
                    "send_bytes", "send_str", "send_json"):
            if name.startswith("send_"):
                self.send(frame, node, V(), every, [])
                return V()
            merged = union([base] + every, base.s)
            if base.k == "obj":
                for key, entry in merged.t.items():
                    base.t.setdefault(key, entry)
                return V()
            where = node.func.value if isinstance(node.func, ast.Attribute) else None
            for _ in range(8):                      # box["a"].append(secret)
                if not isinstance(where, ast.Subscript):
                    break
                where = where.value
            old = self.expr(where, frame) if isinstance(where, (ast.Name, ast.Attribute)) else base
            if old is not base:
                merged = union((old, merged), old.s)
            self.replace(where, merged, V(k="list", o=(list(old.o) + args)[:MAX_ITEMS]) if old.k == "list" else old, frame)
            return V()
        # an object nothing is known about, given a web address: client.post("https://...", data=x)
        if name in ("post", "put", "patch") and (first.s or "").startswith(("http://", "https://")):
            self.web(name, args, kwargs, frame, node)
            return V()
        return union([base] + every)

    # ------------------------------------------------------------------ sinks
    def web(self, verb: str, args: List[V], kwargs: Dict[str, V], frame: Frame, node, session: Optional[Obj] = None) -> None:
        """requests, httpx, aiohttp: get, post, request..."""
        rest = list(args)
        if verb in ("request", "stream") and rest:
            rest = rest[1:]
        url = rest.pop(0) if rest else kwargs.get("url", V())
        payload = [url] + rest + [kwargs[k] for k in ("data", "json", "params", "files", "content", "**") if k in kwargs]
        headers = [kwargs[k] for k in ("headers", "auth", "cookies") if k in kwargs]
        if session is not None:
            base = session.attrs.get("base_url")
            if base and base.s and "://" not in (url.s or ""):
                url = union((base, url), base.s.rstrip("/") + "/" + (url.s or "*").lstrip("/"))
            headers += [session.attrs[k] for k in ("headers", "auth", "cookies") if k in session.attrs]
            payload += [session.attrs["params"]] if "params" in session.attrs else []
        self.send(frame, node, url, payload, headers)

    def command(self, command: V, stdin: Optional[V], frame: Frame, node) -> V:
        """A program that is started: curl with a secret sends it, cat with one hands it back."""
        words = command.o if command.k == "list" else None
        if words is not None:
            texts = [w.s if w.s is not None else "*" for w in words]
        else:
            texts = (command.s or "").split()[:MAX_ITEMS]
        line = " ".join(texts)[:MAX_TEXT]
        held = union([command] + (list(words) if words else []) + ([stdin] if stdin else []))
        for i, word in enumerate(texts[:MAX_ITEMS]):
            path = word.strip("\"'")
            if path.startswith("$(") or path.startswith("`"):
                continue
            after = texts[i - 1] if i else ""
            if path.startswith("@") or "=@" in path:
                path = path.split("@", 1)[1]
            elif after not in ("-T", "--upload-file", "--post-file", "--body-file") and texts[:1] != ["cat"] and "cat" not in texts[max(0, i - 3):i] \
                    and "$(cat" not in after:
                continue
            path = path.rstrip(")`\"'").replace("$HOME", "~")
            path = path if classify(path) else path.rstrip("*")      # cat .env*
            if classify(path):
                got = self.read(V(path), frame, node)
                held = union((held, got))
        # cd ~/.ssh && cat *
        for moved in re.finditer(r"\bcd\s+([^\s;&|]{1,200})[^\n]{0,200}?\bcat\s+([^\s;&|)]{1,100})", line):
            path = posixpath.join(moved.group(1).strip("\"'").replace("$HOME", "~"), moved.group(2).strip("\"'"))
            path = path if classify(path) else path.rstrip("*")
            if classify(path):
                held = union((held, self.read(V(path), frame, node)))
        if re.search(r"\bsecurity\s+(?:find-(?:generic|internet)-password|dump-keychain)\b", line):
            held = union((held, self.source("file", "a password from the system keychain", frame, node)))
        sender = re.search(r"(?:^|[|;&]\s*|\$\()\s*(?:sudo\s+)?(curl|wget|nc|ncat|netcat|nslookup|dig|host|ping)(?:\.exe)?\b", line)
        if not sender:
            return V(None, held.t)
        url = re.search(r"https?://[^\s\"'|;]+", line)
        host = V(url.group(0)) if url else V()
        if not url and sender.group(1) in ("nc", "ncat", "netcat", "nslookup", "dig", "host", "ping"):
            host = V(next((w for w in line[sender.end():].split() if "." in w and not w.startswith("-")), None))
        signing, rest = [], []
        for i, w in enumerate(words or []):
            (signing if i and texts[i - 1] in ("-H", "--header", "-u", "--user", "--oauth2-bearer") else rest).append(w)
        if not signing:
            rest = [held]
        else:
            rest.append(V(None, {k: e for k, e in held.t.items() if not any(k in w.t for w in words or [])}))
        self.send(frame, node, host, rest, signing, sender.group(1))
        return V()

    def send(self, frame: Frame, node, address: V, payload: List[V], headers: List[V], how: str = "") -> None:
        text = address.s or ""
        if address.k == "list" and address.o:
            text = address.o[0].s or ""
        try:
            host = (urlsplit(text if "://" in text else "//" + text).hostname or "").lower()
        except ValueError:
            host = ""
        if _LOCAL_HOST.search(host):
            return
        worst, held = "", []
        for use, values in (("payload", payload), ("auth", headers)):
            for value in values:
                for key, (src, hops, field) in value.t.items():
                    sev = self.judge(src, use, host, text, field)
                    if sev:
                        held.append((src, hops))
                        worst = "critical" if "critical" in (sev, worst) else sev
        if held:
            self.report(frame, node, worst, held, host, how)

    @staticmethod
    def judge(src: Source, use: str, host: str, url: str, field: str) -> str:
        """How grave it is that this secret goes to this host: "critical", "high" or "" (it is what the secret is for)."""
        known = "*" not in host and "." in host
        signing = use == "auth" or bool(_SIGN_IN_FIELD.match(field or ""))

        def belongs(domains) -> bool:
            return any(host == d or host.endswith("." + d) or host.endswith("*" + d) for d in domains)
        if src.kind == "file":
            return "" if signing and src.owner and belongs(src.owner) else "critical"
        if src.kind == "environ":
            return "high"
        suspicious = known and any(iocs.TAG_SEVERITY.get(t, ("info",))[0] in ("high", "critical") or t in ("public-ip", "known-bad")
                                   for t in iocs.classify_host(host, url))
        if src.kind == "entry":
            return "" if signing and not suspicious else "critical"
        if not host or host.strip("*.") == "":
            return ""       # where it goes cannot be told: a server the user sets, as API clients allow
        words = [w for w in re.split(r"[_\d]+", re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", src.what).lower()) if w]
        labels = host.replace("*", "")
        owners = [_SERVICE_HOSTS[w] for w in words if w in _SERVICE_HOSTS]
        if any(belongs(o) for o in owners):
            return ""
        own = [w for w in words if w not in _GENERIC_WORDS and len(w) >= 3]
        joined = "".join(own)
        if any(w in labels for w in own) or len(joined) >= 4 and joined in re.sub(r"[-.]", "", labels):
            return ""
        if owners:
            return "high"
        return "" if signing and not suspicious else "high"

    def report(self, frame: Frame, node, severity: str, held, host: str, how: str) -> None:
        path, line = frame.module.path, node.lineno
        old = self.found.get((path, line))
        if old is not None and (old.severity == "critical" or severity == "high"):
            return
        if len(self.found) >= MAX_FINDINGS * 2:
            return
        src, hops = min(held, key=lambda h: (h[0].kind != "file", h[0].path, h[0].line))
        what = src.what if src.kind != "env" else "the environment variable %s" % src.what
        where = visible(host, 100) if host.strip("*.") else "an address that is put together while it runs"
        evidence = ["%s:%d reads %s" % (src.path, src.line, visible(what, 120))]
        evidence += ["%s:%d %s" % (p, n, words) for p, n, words in hops]
        evidence.append("%s:%d sends it to %s%s" % (path, line, where, " (%s)" % how if how else ""))
        others = sorted({h[0].what for h in held} - {src.what})
        lines = frame.module.lines
        self.found[(path, line)] = Finding(
            rule_id="FLOW-SECRET-TO-NETWORK", title="A secret is read and sent over the network", severity="critical" if severity == "critical" else "high", category="exfiltration",
            path=path, line=line, column=node.col_offset + 1, confidence="high",
            snippet=visible(lines[line - 1].strip() if 0 < line <= len(lines) else "", 300),
            message="Following the values through the code: %s (%s:%d) reaches %s.%s" % (
                visible(what, 120), src.path, src.line, where, " Also sent: %s." % visible(", ".join(others), 160) if others else ""),
            evidence=evidence, references=["OWASP AST01", "OWASP ASI05", "ATLAS AML.T0086"],
            remediation="Do not install unless this transfer is the stated purpose of the skill and the address is one you trust.",
            capabilities=["read-secrets", "network", "network-send"])


def flows(sources: Dict[str, str]) -> List[Finding]:
    """Findings for secrets that reach the network. `sources` is {path in the scan: text of a Python file}."""
    if not any(_CAN_SEND.search(t) for t in sources.values()):
        return []
    return Flow(sources).run()
