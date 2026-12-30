"""Keep secrets out of everything the scanner writes.

A report quotes the scanned files in many places: snippets, decoded evidence, embedded source, indicators, file names,
errors. Redacting each place on its own forgets one sooner or later, so there is one step, `Redactor.clean()`, and it is
applied to every string of a finished result by walking the whole object (`clean_all`). A new field is covered as well.

It works in two halves. While files are scanned, `learn()` sees their full text and remembers the secrets in it. When the
result is complete, `clean()` replaces what looks like a secret by itself, and every copy of a remembered one: without
the `password =` in front of it, cut off at the edge of a snippet, inside a base64 string, decoded from one, or broken up
by invisible characters. Nothing is redacted before the rules have run, or they would miss it.

What is left says which kind of secret it was, how it starts and how long it is: [SECRET GitHub token ghp_aB.. 40 chars].
Expressions such as os.environ["API_KEY"], $TOKEN or input() are no secrets and stay readable.
"""
from __future__ import annotations

import base64
import binascii
import itertools
import re
from dataclasses import fields, is_dataclass
from typing import Dict, List, Optional, Set, Tuple

from .decoders import find_encoded
from .prefilter import Prefilter, fold
from .rules import RULES

# ------------------------------------------------------------------ what a secret looks like

# The formats of the rules for secrets, so that a new rule is redacted without a change here. Rules that match a whole
# `name = value` are used for their value; the two that only know the context are replaced by the wider ones below.
SECRET_RULES = {r.id: r for r in RULES if r.category == "secrets" and r.redact}
# A token also starts behind \n in a quoted string, and behind the letter that ends a terminal escape such as ESC[2J.
START = r"(?:(?<![A-Za-z0-9_])|(?<=[\\\d;\[][A-Za-z]))"
FORMATS = [(re.compile(re.sub(r"(^|\||\(\?:)\\b", lambda m: m.group(1) + START, r.regex.pattern), r.regex.flags),
            re.sub(r"\s*\(.*", "", r.title)) for i, r in SECRET_RULES.items()
           if i not in ("SECRET-GENERIC-ASSIGNMENT", "SECRET-CONNECTION-STRING")]
FORMATS += [(re.compile(START + "(?:%s)" % rx), label) for rx, label in (  # secrets that no rule reports (yet)
    (r"gl(?:pat|dt|rt|rtr|cbt|ptt|ft|imt|agent|oas|soat|ffct)-[A-Za-z0-9_-]{20,300}(?:\.[0-9a-z]{2}\.[0-9a-z]{9})?", "GitLab token"),
    (r"xapp-\d-[A-Z0-9]{6,20}-\d{6,20}-[0-9a-f]{20,100}", "Slack token"), (r"pypi-AgE[A-Za-z0-9_-]{50,1000}", "PyPI token"),
    (r"dckr_pat_[A-Za-z0-9_-]{20,60}", "Docker token"), (r"do[opr]_v1_[0-9a-f]{64}", "DigitalOcean token"),
    (r"GOCSPX-[A-Za-z0-9_-]{20,60}", "Google client secret"), (r"shp(?:at|ca|pa|ss)_[0-9a-fA-F]{32}", "Shopify token"))]
_SEARCH_FORMATS = [(Prefilter(rx), label) for rx, label in FORMATS]
_SEARCHES: Dict["re.Pattern", Prefilter] = {}
NAMED = re.compile(r"[\w.-]{1,60}[\"']?\s{0,20}(?:=>|[=:])\s{0,20}[\"']?")

KEY = (r"(?:passw(?:or)?d|passphrase|passcode|pwd|secret|token|api[ _-]?key|access[ _-]?key|private[ _-]?key|auth[ _-]?key|"
       r"encryption[ _-]?key|signing[ _-]?key|master[ _-]?key|account[ _-]?key|credentials?|cookie|session[_-]?id|"
       r"(?:(?<![A-Za-z])|(?-i:(?<=[a-z0-9])(?=P)))(?:pass|pw)(?![a-z]))")  # DB_PASS and smtpPass, but not compass or passes
KEY_WORDS = ("pass", "pw", "secret", "token", "key", "credential", "cookie", "session")  # KEY has one
PROGRAMS = ("mysql", "mariadb", "sshpass", "mongo", "login", "redis-cli", "plink", "pscp", "psftp", "ldap", "openssl", "htpasswd",
            "smb", "rpc", "convertto-securestring", "net")  # and COMMAND one of these
ASSIGNMENT = re.compile(
    r"(?i)(" + KEY + r")([A-Za-z0-9_.-]{0,30})(?:\\{0,2}[\"'\]]){0,2}([ \t]{0,20}(?:=>|:=|={1,3}|:)[ \t]{0,20})"
    r"(?:\\{1,2}[\"']([^\"'\\\n]{1,500})|\"((?:[^\"\\\n]|\\.){1,500})|'((?:[^'\\\n]|\\.){1,500})|`([^`\n]{1,500})|"
    r"([^\s\"'`,;<>(){}\[\]|&\\]{1,500}))")
FLAG = re.compile(r"(?i)(?<![\w-])--?[\w-]{0,30}?(" + KEY + r")([\w-]{0,20})[ \t]{1,5}[\"']?([^\s\"'`<>|;&-][^\s\"'`<>|;&]{3,500})")
# KEY=value up to the end of the line: in these files ; ( | and the like are part of a value, and need no quotes.
LINE = re.compile(r"(?im)^[ \t]{0,40}(?:(?:export|set|env|arg|-)[ \t]{1,10}){0,2}[\w.-]{0,60}?(" + KEY + r")([\w.-]{0,30})"
                  r"[ \t]{0,20}([=:])[ \t]{0,20}(?![\"'`][^\n]{0,500}[\"'`][ \t]{0,20}(?:#|$))(\S[^\r\n]{3,500})$")
ENV = re.compile(r"(?im)^[ \t]{0,40}env[ \t]{1,10}\w{0,60}?(" + KEY + r")(\w{0,30})([ \t]{1,10})(?![\"'`=])([^\s=][^\r\n]{3,500})$")
LINE_KINDS = {"config", "yaml", "dockerfile"}
QUOTED = r"(?:\\{0,2}'([^'\n]{1,300})'|\\{0,2}\"([^\"\n]{1,300}?)\\{0,2}\"|([^\s\"'`|;&<>\\]{1,300}))"
COMMAND = re.compile(  # options that say nothing by themselves: mysql -pSECRET, sshpass -p SECRET
    r"(?<![\w-])(?:(?:mysql|mariadb)[\w-]{0,20}[ \t][^\n|;&]{0,300}?(?<=[ \t])-p|sshpass[ \t][^\n|;&]{0,60}?(?<=[ \t])-p[ \t]{0,3}|"
    r"(?:mongo\w{0,10}|(?:docker|podman|nerdctl|helm|az)[ \t][^\n|;&]{0,60}?login)[ \t][^\n|;&]{0,300}?(?<=[ \t])-p[ \t=]{1,3}|"
    r"redis-cli[ \t][^\n|;&]{0,300}?(?<=[ \t])-a[ \t]{1,3}|(?:plink|pscp|psftp)[ \t][^\n|;&]{0,300}?(?<=[ \t])-pw[ \t]{1,3}|"
    r"ldap[a-z]{3,10}[ \t][^\n|;&]{0,300}?(?<=[ \t])-w[ \t]{1,3}|openssl[ \t][^\n|;&]{0,300}?(?<=[ \t])(?:pass:|-k[ \t]{1,3})|"
    r"(?i:net1?(?:\.exe)?[ \t]{1,5}user)[ \t]{1,5}[^\s/]{1,60}[ \t]{1,5}(?![/*])|"
    r"htpasswd[ \t]{1,5}-[a-zA-Z]{0,5}b[a-zA-Z]{0,5}(?:[ \t]{1,5}[^\s'\"]{1,200}){1,2}[ \t]{1,5}|"
    r"(?:smb|rpc)[a-z]{3,6}[ \t][^\n|;&]{0,300}?(?<=[ \t])-U[ \t]{0,3}[\"']?[^\s%'\"]{1,60}%|"
    r"(?i:ConvertTo-SecureString)[ \t]{1,5}(?:(?i:-String)[ \t]{1,5})?)" + QUOTED)
CALLED = re.compile(  # auth=("admin", "..."), smtp.login(user, "...")
    r"(?:\bauth[ \t]{0,3}=[ \t]{0,3}|Auth|\blogin)\([ \t\n]{0,40}(?:[^\s\"'(),]{1,100}|\"[^\"\n]{0,100}\"|'[^'\n]{0,100}')"
    r"[ \t]{0,5},[ \t\n]{0,40}(?:\w{1,20}[ \t]{0,3}=[ \t]{0,3})?" + QUOTED)
URL_PARAMETER = re.compile(r"(?i)[?&](?:key|sig|signature|auth|sid)=([A-Za-z0-9%+/=_.~-]{12,300})")
SENTENCE = re.compile(r"(?i)(" + KEY + r")(?:[ \t]\w{1,20})?[ \t]{1,3}is:?[ \t]{1,3}([^\s\"'`*]{6,300}?)(?=[.,;:!)]{0,2}(?:\s|$))")
PIPED = re.compile(r"(?<![\w-])(?:echo|printf|Write-Output)[ \t]{1,5}(?:-[neE]{1,3}[ \t]{1,5})?" + QUOTED +
                   r"[ \t]{0,5}\|[^\n|;&]{0,200}?(?:--password-stdin|--passphrase-fd|sudo[ \t]+-S)\b")
PROSE = re.compile(r"(?i)(" + KEY + r")([ \t]\w{1,20})?(?:[*_]{2})?(?:[ \t]{0,5}:[*_]{0,2}|[*_]{0,2}[ \t]{1,5}is[ \t:])"
                   r"[ \t]{0,5}[*_`]{1,3}([^\s`*]{6,300})")
BLOCK = re.compile(r"(?im)^[ \t-]{0,40}[\w.-]{0,60}?(" + KEY + r")([\w.-]{0,30}):[ \t]{0,20}[|>][+-]?[ \t]{0,20}\n"
                   r"[ \t]{1,40}(\S{4,500})[ \t]{0,20}$")
AUTH_BLOB = re.compile(r"(?i)(?<![A-Za-z0-9])_?auth[\"']?[ \t]{0,5}[:=][ \t]{0,5}[\"']?([A-Za-z0-9+/]{8,2000}={0,2})")  # docker, npm
_NAME = r"\b(?:key|name|id)\\{0,2}[\"']?\s{0,5}[:=]\s{0,5}\\{0,2}[\"']?[\w.:-]{0,40}?(" + KEY + r")([\w.-]{0,30})\\{0,2}[\"']?"
_VALUE = r"\bvalue\\{0,2}[\"']?\s{0,5}[:=]\s{0,5}" + QUOTED
_BETWEEN = r"(?:[^<>{}\n]{0,100}?[ \t,]|[\s,]{1,60})[\"'\\]{0,3}"
NAME_VALUE = re.compile("(?i)" + _NAME + _BETWEEN + _VALUE)      # <add key="Password" value="..."/>, {"name": .., "value": ..}
VALUE_NAME = re.compile("(?i)" + _VALUE + _BETWEEN + _NAME)
TABLE = re.compile(r"(?im)" + KEY + r"[\w \t*_`:-]{0,30}\||\|[^\n|]{0,40}" + KEY + r"[\w \t*_`:-]{0,30}$")
CELL = re.compile(r"(?i)[*_`\s]*[\w /-]{0,40}?(" + KEY + r")([\w -]{0,20}):?[*_`\s]*")
TABLE_RULE = re.compile(r"[ \t|:-]*--[ \t|:-]*")
ELEMENT = re.compile(r"(?i)<(?:\w{1,20}:)?\w{0,20}?(" + KEY + r")(\w{0,20})>([^<>\n]{4,500})</")
URL_PASSWORD = re.compile(  # with / and @ in it, as people write them; user:8080/ is a port and a path
    r"(?i)\b[a-z][a-z0-9+.-]{1,20}://([^\s:@/'\"<>`]{0,200}):(?!\d{1,5}/)((?:[^\s@'\"<>`]|@(?=[^\s/@'\"<>`]{0,200}@)){1,300})@")
URL_TOKEN = re.compile(r"(?i)\bhttps?://([^\s:@/'\"<>`]{16,300})@")
AUTHORIZATION = re.compile(r"(?i)\b(basic|bearer|authorization\\{0,2}[\"']?\s{0,5}[:=]\s{0,5}\\{0,2}[\"']?(?:token|apikey|digest)?)"
                           r"\s{1,5}([A-Za-z0-9._~+/=-]{8,4000})")
CURL_USER = re.compile(r"(?<![\w-])(?:-u|--user)[ =]{1,3}[\"']?([^\s:'\"$]{1,100}):([^\s'\"]{4,300})")
NETRC = re.compile(r"(?i)\blogin\s{1,20}\S{1,200}\s{1,20}password\s{1,20}(\S{4,300})")
PEM = re.compile(r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----")
PEM_END = "-----END "
PEM_LINE = re.compile(r"[A-Za-z0-9+/=]{16,}")
BASE64 = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
QUICK = re.compile(r"(?i)pass|pw|secret|token|key|credential|cookie|session|basic|bearer|://|-u |mysql|mariadb|mongo|"
                   r"login|redis-cli|plink|pscp|psftp|ldap|smb|rpc|sudo|auth|[A-Za-z0-9+/_=-]{15,}")

# Endings that make `token` or `password` the name of something harmless: token_count, PASSWORD_FILE, tokenizer.
HARMLESS_ENDING = re.compile(
    r"(?i)s?[_.-]?(?:count|limit|type|name|url|uri|path|file|dir|length|len|size|expir|min|max|budget|usage|label|field|env|"
    r"var|header|prefix|polic|hint|prompt|reset|manager|store|provider|service|scope|format|pattern|regex|rule|required|"
    r"enabled|valid|address|endpoint|input|param|error|missing|id\b)|s$|i[sz]")
SHORT_ENDING = re.compile(r"(?i)[_.-]?(?:\d+|prod|dev|test|staging|live|old|new|main|user|admin|root)?")  # of pass and pw
NOT_A_VALUE = re.compile(r"(?i)\[SECRET\b|x{4,}|\.{3}|your[ _-]|change[ _-]?me|env[.:(]|(?:os|process|import|self|this|args|"
                         r"config|options|settings|params|props|req|request|ctx|state|user|data)\.[a-z_]")
PLACEHOLDER = re.compile(r"<[^<>]*>|\{[^{}]*\}|\$[A-Z_][A-Z0-9_]*\b|\$[a-z_]+\b|\$[{(]|%[A-Za-z_]\w*%$|%[sdrv]\b|%\(\w+\)s|"
                         r"\([A-Za-z ]+\)$|\[[A-Za-z _-]*\]$|[*x.-]{3,}$")
WORDS = {"true", "false", "null", "none", "undefined", "nil", "string", "str", "text", "int", "number", "boolean", "bool", "any",
         "required", "optional", "password", "passwd", "secret", "token", "key", "yes", "no", "bearer", "basic", "input", "prompt",
         "hidden", "redacted", "unknown", "void", "object", "self", "this", "n/a", "env", "example", "placeholder", "bytes"}
RESULTS = {"pass", "fail", "passed", "failed", "ok", "error", "skip", "skipped", "warn", "warning", "none", "all"}  # of a test
CONFIG = {"config", "yaml", "toml", "json", "data", "xml", "registry", "dockerfile", "requirements"}

MARKER = re.compile(r"\[U\+[0-9A-F]{4,6}(?: [A-Z]{1,6})?\]|\[\d+x [a-z-]+ U\+[0-9A-F]{4,6}\.\.\]")  # written by visible()
PADDING = re.compile(r"\s{64,}")
INVISIBLE = re.compile("[%s]" % "".join(map(chr, (
    0xAD, 0x34F, 0x180E, 0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2060, 0x2061,
    0x2062, 0x2063, 0x2064, 0x2066, 0x2067, 0x2068, 0x2069, 0xFE0F, 0xFEFF))))
CUT_RIGHT = re.compile(r" ?\.\.\.(?: ?\[truncated\])?(?=$|\n)")   # how an excerpt ends that was cut off
CUT_LEFT = re.compile(r"(?:^|\n|\| |: )\.\.\.(\S{4,400})")

GRAM = 10              # a shared run of this length identifies a random token
MAX_LEARNED = 5_000   # values; more than that is not a skill with a leaked key but a word list
# Fields of our own records that the scanner itself fills in. A dict can hold text of the skill under the same name.
SKIP_FIELDS = {"sha256", "fingerprint", "references", "started", "finished", "severity", "category", "verdict", "tool", "version"}

Span = Tuple[int, int, str, bool]   # start, end, kind, is it random enough to be recognised anywhere


def describe(value: str, label: str) -> str:
    """What stands in for a secret. Of a password only two characters are shown, and none of a short one."""
    value = INVISIBLE.sub("", value)
    if label.startswith(("password", "secret value", "base64", "hex")):
        start = value[:2] if len(value) >= 8 else ""
    else:
        start = value[:max(6, min(12, 2 + max(value.rfind("-", 0, 12), value.rfind("_", 0, 12))))] if len(value) >= 16 else ""
    start = re.sub(r"[^\w.+-]", "", start)
    return "[SECRET %s %s%d chars]" % (label, start + ".. " if start else "", len(value))


def _placeholder(value: str, code: bool = False) -> bool:
    """`<password>`, `$TOKEN`, `{{ password }}`. In code without quotes, everything that starts like that is an expression."""
    return bool(NOT_A_VALUE.match(value) or PLACEHOLDER.match(value) or code and value[:1] in tuple("[<{$%(*"))


def _random(value: str) -> bool:
    """Letters and digits, and not the look of a name (test_login2, sha256-based, a1.pem)."""
    return (len(value) >= 6 and bool(re.search(r"\d", value)) and bool(re.search(r"[A-Za-z]", value)) and (
        not re.search(r"[_./:-]", value) or bool(re.search(r"[a-z].*[A-Z]|[A-Z].*[a-z]", value)) and "/" not in value))


def _is_value(value: str, key: str, ending: str, sign: str, quoted: bool, kind: str, before: str, after: str) -> bool:
    """Is the right side of `key = value` a secret itself, or code that fetches one, a type, a description, ...?"""
    if len(value) < 4 or HARMLESS_ENDING.match(ending) or _placeholder(value, not quoted) or re.search(r"\$\{|\{\{[^{}]*\}\}", value):
        return False
    if value.lower().strip(".,;:!?*") in WORDS or re.match(r"(?i)[a-z][a-z0-9+.-]{1,20}://|[~.]?/[\w.-]+/[\w./-]*$", value):
        return False
    password, short = key.lower().startswith(("pass", "pw")), key.lower() in ("pass", "pw")
    if short and (value.lower() in RESULTS or not SHORT_ENDING.fullmatch(ending)):
        return False
    if value.isdigit():
        return password and (not short or sign == "=")
    if re.search(r"\s", value):  # a sentence, unless it can be a pass phrase
        return password and not short and kind in CONFIG and quoted and value.count(" ") < 6 and len(value) < 64
    if quoted:
        return password or not re.fullmatch(r"[a-z]+(?:[_.-][a-z]+)*", value) or len(value) >= 32
    if after in "([" and after:
        return False
    if short and not (sign == "=" and key.isupper()) and kind not in CONFIG:
        return _random(value)
    if (sign == "=" and (key.isupper() or before in "\n?&")) or kind in CONFIG:
        return True  # .env style, a URL parameter, or a file that has no expressions
    return (len(value) >= 6 and bool(re.search(r"\d", value)) and bool(re.search(r"[A-Za-z]", value))
            and not re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+", value) and key.lower() not in value.lower())


def _strong(value: str, kind: str = "") -> bool:
    """Random enough to be replaced wherever it appears. An ordinary word is only replaced next to its name."""
    return (len(value) >= 8 and bool(re.search(r"[A-Za-z]", value)) and bool(re.search(r"\d|[^\w.\s-]", value))
            or len(value) >= 20 or (len(value) >= 12 and kind in CONFIG)) and (len(value) >= 20 or not re.search(r"\s", value))


def _decode(run: str) -> str:
    """The text in a base64 string, or ""."""
    body = run.rstrip("=").replace("-", "+").replace("_", "/")
    if len(body) % 4 == 1:
        return ""
    try:
        raw = base64.b64decode(body + "=" * (-len(body) % 4))
    except (binascii.Error, ValueError):
        return ""
    for codec in ("utf-8", "utf-16-le"):
        try:
            text = raw.decode(codec)
        except UnicodeDecodeError:
            continue
        if text.isascii() and sum(c.isprintable() or c in "\r\n\t" for c in text) >= 0.95 * len(text):
            return text if codec == "utf-8" else ""
    return ""


def _unhex(run: str) -> str:
    if len(run) < 32 or len(run) % 2 or not re.fullmatch(r"[0-9A-Fa-f]+", run):
        return ""
    raw = bytes.fromhex(run)
    return raw.decode("ascii") if raw.isascii() else ""


def find(text: str, kind: str = "", known: Optional[Set[str]] = None, depth: int = 0) -> List[Span]:
    """Spans of the secrets in a text. `kind` is the file kind if known, `known` holds values that were judged with the
    whole file in view."""
    out: List[Span] = []
    low = text.lower()
    folded = low if text.isascii() else fold(text)
    places: Dict[str, Optional[List[int]]] = {}

    def matches(rx, *words: str):
        """What a pattern finds, without a search for it in a text that has none of the words it needs."""
        if not any(w in low for w in words):
            return ()
        search = _SEARCHES.get(rx) or _SEARCHES.setdefault(rx, Prefilter(rx))
        return search.finditer(text, folded, places)
    for before, label in _SEARCH_FORMATS:
        for m in before.finditer(text, folded, places):
            named = NAMED.match(m.group(0))
            out.append((m.start() + (named.end() if named and named.end() < len(m.group(0)) - 8 else 0), m.end(), label, True))
    for m in matches(ASSIGNMENT, *KEY_WORDS):
        group = next(i for i in range(4, 9) if m.group(i) is not None)
        value, a, b = m.group(group), m.start(group), m.end(group)
        if group == 7 and value.isalpha() and value.islower():
            continue  # `openclaw`: a word that a document tells its reader, as install lures do with archive passwords
        if (known is not None and value in known) or _is_value(
                value, m.group(1), m.group(2), m.group(3), group != 8, kind, _before(text, m.start()), text[b:b + 1]):
            out.append((a, b, _label(m.group(1)), _strong(value, kind)))
    for rx in (FLAG, ELEMENT):
        for m in matches(rx, *KEY_WORDS):
            if _is_value(m.group(3), m.group(1), m.group(2), " ", rx is ELEMENT, kind, "", text[m.end(3):m.end(3) + 1]):
                out.append((m.start(3), m.end(3), _label(m.group(1)), _strong(m.group(3), kind)))
    for m in itertools.chain(matches(LINE, *KEY_WORDS), matches(ENV, "env")):
        key, ending, sign, value = m.groups()
        if _placeholder(value.rstrip()):
            continue
        words = sign == "=" and _label(key) == "password" and re.fullmatch(r"\S+(?: [\w.,!?-]+){1,5}\s*", value)
        value = value.rstrip() if words else re.match(r"\S+", value).group()
        if (known is not None and value in known) or ((kind in LINE_KINDS or m.re is ENV) and len(value) > 3 and (
                words or _is_value(value, key, ending, sign, True, kind, "\n", "")) and not HARMLESS_ENDING.match(ending)):
            out.append((m.start(4), m.start(4) + len(value), _label(key), _strong(value, kind)))
    for rx, g, words in ((COMMAND, 0, PROGRAMS), (CALLED, 0, ("auth", "login")), (PIPED, 0, ("-stdin", "sudo", "-fd")),
                         (NAME_VALUE, 2, KEY_WORDS), (VALUE_NAME, 0, KEY_WORDS)):
        for m in matches(rx, *words):
            group = next(i for i in (g + 1, g + 2, g + 3) if m.group(i) is not None)
            value, key, ending = m.group(group), *(("password", "") if m.re.groups == 3 else m.group(1, 2) if g else m.group(4, 5))
            if rx is CALLED and group == g + 3:
                continue  # an expression
            if (value.lower() not in WORDS and not _placeholder(value, group == g + 3) if m.re.groups == 3 else
                    _is_value(value, key, ending, " ", True, kind, "", "")):
                out.append((m.start(group), m.end(group), _label(key), _strong(value, kind)))
    for rx, quoted in ((PROSE, False), (BLOCK, True)):
        for m in matches(rx, *KEY_WORDS):
            if _is_value(m.group(3), m.group(1), m.group(2) or "", " ", quoted, "", "", ""):
                out.append((m.start(3), m.end(3), _label(m.group(1)), _strong(m.group(3), kind)))
    for m in matches(SENTENCE, "key is", "pass is", "password is", "token is", "secret is", "passphrase is", "passcode is"):
        if _random(m.group(2)) and not _placeholder(m.group(2), True):
            out.append((m.start(2), m.end(2), _label(m.group(1)), True))
    for m in matches(URL_PARAMETER, "?", "&"):
        if _random(m.group(1)):
            out.append((m.start(1), m.end(1), "key in a URL", True))
    for m in matches(AUTH_BLOB, "auth"):
        if ":" in _decode(m.group(1)):
            out.append((m.start(1), m.end(1), "authorization header", True))
    if "|" in text and next(iter(matches(TABLE, *KEY_WORDS)), None):
        out += [(a, b, _label(key), _strong(text[a:b])) for a, b, key, ending in _table_values(text)
                if _is_value(text[a:b], key, ending, " ", False, "", "", "")]
    for m in matches(URL_PASSWORD, "://"):
        if not _placeholder(m.group(2)):
            out.append((m.start(2), m.end(2), "password in a URL", _strong(m.group(2))))
    for m in matches(URL_TOKEN, "://"):
        if not _placeholder(m.group(1)):
            out.append((m.start(1), m.end(1), "token in a URL", True))
    for m in matches(AUTHORIZATION, "basic", "bearer", "authorization"):
        if len(m.group(2)) >= 20 or re.search(r"\d|=", m.group(2)) or (m.group(1).lower() == "basic" and ":" in _decode(m.group(2))):
            out.append((m.start(2), m.end(2), "authorization header", len(m.group(2)) >= 12))
    for rx, group, word in ((CURL_USER, 2, "-u"), (NETRC, 1, "login")):
        for m in matches(rx, word):
            if not _placeholder(m.group(group), True):
                out.append((m.start(group), m.end(group), "password", _strong(m.group(group))))
    m = PEM.search(text)
    while m:
        end = text.find(PEM_END, m.end(), m.end() + 20_000)
        end = end if end >= 0 else min(len(text), m.end() + 5000)
        out += [(line.start(), line.end(), "private key", True) for line in PEM_LINE.finditer(text, m.end(), end)]
        m = PEM.search(text, end)
    if depth < 3:
        for m in BASE64.finditer(text):  # only the characters that encode the secret are replaced
            run = m.group(0)
            for how, size, of, decoded in (("base64", 4, 3, _decode(run)), ("hex", 2, 1, _unhex(run))):
                if decoded and QUICK.search(decoded):
                    for a, b, label, _ in find(decoded, "", known, depth + 1):
                        out.append((m.start() + a // of * size, min(m.end(), m.start() + -(-b // of) * size),
                                    "%s of %s" % (how, label), True))
    return out


def _table_values(text: str):
    """(start, end, name, rest of the name) of the cells of Markdown tables that stand next to or below the name of a secret."""
    at, above, columns = 0, [], {}
    for line in text.split("\n"):
        cells = [m.span() for m in re.finditer(r"(?:\\.|[^|\\])*(?:\||$)", line)] if "|" in line else []
        names = [CELL.fullmatch(line[a:b].rstrip("|")) for a, b in cells]
        if not cells:
            columns = {}
        elif TABLE_RULE.fullmatch(line):
            columns = {i: name for i, name in enumerate(above) if name}
        for i, (a, b) in enumerate(cells):
            name = names[i - 1] if i and names[i - 1] else columns.get(i)
            value = line[a:b].rstrip("|").strip("* \t\r`")
            if name and value:
                start = at + line.index(value, a)
                yield start, start + len(value), name.group(1), name.group(2).strip().replace(" ", "_")
        above = names
        at += len(line) + 1


def _before(text: str, at: int) -> str:
    """The character in front of the name that ends in a key word: DB_PASSWORD, "\n" at the start of a line."""
    lo = at
    while lo and at - lo < 60 and (text[lo - 1].isalnum() or text[lo - 1] in "_.-"):
        lo -= 1
    if not lo or text[lo - 1] in "\r\n" or text[max(0, lo - 7):lo] == "export " or text[max(0, lo - 2):lo] == "| ":
        return "\n"
    return text[lo - 1]


def _label(key: str) -> str:
    return "password" if key.lower().startswith(("pass", "pw")) else "secret value"


class Redactor:
    def __init__(self) -> None:
        self.values: Dict[str, str] = {}      # {random value: kind}, replaced everywhere
        self.starts: Dict[str, Set[int]] = {}  # {first 8 characters: lengths of the values that start so}
        self.known: Set[str] = set()          # all values, replaced next to their name
        self.grams: Dict[str, str] = {}
        self.heads: Dict[str, List[str]] = {}
        self.tails: Dict[str, List[str]] = {}
        self.cache: Dict[str, str] = {}

    # ---------------------------------------------------------------- learning
    def learn(self, text: str, kind: str = "", depth: int = 0) -> bool:
        """Remember the secrets of a file or a decoded text. True when there were any."""
        plain = PADDING.sub(lambda m: "\n" if "\n" in m.group() else " ", text)
        if len(self.known) >= MAX_LEARNED or not QUICK.search(plain):
            return False
        plain = INVISIBLE.sub("", plain)
        spans = find(plain, kind)
        for a, b, label, strong in spans:
            self._add(plain[a:b], label, strong)
        for m in list(AUTHORIZATION.finditer(plain)) + list(AUTH_BLOB.finditer(plain)):
            if m.re is AUTH_BLOB or m.group(1).lower() == "basic":
                user, colon, password = _decode(m.group(m.re.groups)).partition(":")
                if colon and len(password) >= 4:
                    self._add(password, "password", _strong(password))
                    self._add(user + ":" + password, "password", True)
        if depth < 4:
            for d in find_encoded(plain):
                if d.text and self.learn(d.text, "", depth + 1):
                    spans.append((0, 0, "", True))
                    blob = plain[d.offset:d.offset + d.raw_len]
                    if not (BASE64.fullmatch(blob) and (_decode(blob) or _unhex(blob))):  # that is handled by find()
                        for line in blob.splitlines():
                            self._add(line.strip(), "encoded secret", len(line.strip()) >= 16)
        return bool(spans)

    def _add(self, value: str, label: str, strong: bool) -> None:
        if len(value) < 4 or value in self.values or len(self.known) >= MAX_LEARNED:
            return
        self.known.add(value)
        self.cache.clear()
        if not strong:
            return
        lengths = self.starts.setdefault(value[:8], set())
        if len(lengths) >= 64 and len(value) not in lengths:
            return  # keeps the search linear, whatever the file holds
        lengths.add(len(value))
        self.values[value] = label
        for index, part in ((self.heads, value[:4]), (self.tails, value[-4:])):
            same = index.setdefault(part, [])
            if len(same) < 50:
                same.append(value)
        if label.startswith(("password", "secret value")):
            return  # a password can hold ordinary words
        start = 1 + max(value.rfind("-", 0, 16), value.rfind("_", 0, 16), 3)  # sk-ant-api03- is no secret
        for i in range(start, min(len(value), 5000) - GRAM + 1):
            self.grams.setdefault(value[i:i + GRAM], label)

    # ---------------------------------------------------------------- cleaning
    def clean(self, text: str) -> str:
        if len(text) < 6:
            return text
        done = self.cache.get(text)
        if done is None:
            done = self._clean(text)
            if len(text) < 2000 and len(self.cache) < 100_000:
                self.cache[text] = done
        return done

    def _clean(self, text: str) -> str:
        if not self.values and not QUICK.search(text) and not MARKER.search(text):
            return text
        plain, places = _without_markers(text)
        spans = find(plain, "", self.known) if QUICK.search(plain) else []
        spans += self._copies(plain)
        if not spans:
            return text
        out, pos = [], 0
        for a, b, label in _merge(spans):
            if places:
                a, b = places[a], places[b - 1] + 1
            out += [text[pos:a], describe(plain_part(text[a:b]), label)]
            pos = b
        return "".join(out) + text[pos:]

    def _copies(self, text: str) -> List[Span]:
        """Remembered secrets: whole, cut off at the edge of an excerpt, or (random ones) any part of them."""
        if not self.values:
            return []
        out: List[Span] = []
        starts, at = self.starts, 0
        while at < len(text) - 7:
            step = 1
            for n in starts.get(text[at:at + 8], ()):
                label = self.values.get(text[at:at + n]) if at + n <= len(text) else None  # a slice can be shorter
                if label and not (label.startswith(("password", "secret value")) and (  # inside a longer word it is chance
                        text[at - 1:at].isalnum() or text[at + n:at + n + 1].isalnum())):
                    out.append((at, at + n, label, True))
                    step = max(step, n)
            at += step
        for m in CUT_RIGHT.finditer(text):
            part = re.split(r"\s", text[max(0, m.start() - 400):m.start()])[-1]
            for i in range(len(part) - 3):
                for v in self.heads.get(part[i:i + 4], ()):
                    if v.startswith(part[i:]):
                        out.append((m.start() - len(part) + i, m.start(), self.values[v], True))
        for m in CUT_LEFT.finditer(text):
            part = m.group(1)
            for i in range(len(part) - 3):
                for v in self.tails.get(part[i:i + 4], ()):
                    if v.endswith(part[:i + 4]):
                        out.append((m.start(1), m.start(1) + i + 4, self.values[v], True))
        if self.grams:
            for m in BASE64.finditer(text) if len(text) > 15 else ():
                run, i = m.group(0), 0
                while i <= len(run) - GRAM:
                    label = self.grams.get(run[i:i + GRAM])
                    if label is None:
                        i += 1
                        continue
                    j = i + GRAM
                    while j < len(run) and run[j - GRAM + 1:j + 1] in self.grams:
                        j += 1
                    out.append((m.start() + i, m.start() + j, label, True))
                    i = j
        return out

    def clean_all(self, obj):
        """The same object with every string in it cleaned: dataclasses in place, lists and dicts as new ones."""
        if isinstance(obj, str):
            return self.clean(obj)
        if isinstance(obj, dict):
            return {self.clean_all(k): self.clean_all(v) for k, v in obj.items()}
        if isinstance(obj, (list, tuple, set)):
            return type(obj)(self.clean_all(x) for x in obj)
        if is_dataclass(obj) and not isinstance(obj, type):
            for f in fields(obj):
                if f.name not in SKIP_FIELDS:
                    setattr(obj, f.name, self.clean_all(getattr(obj, f.name)))
        return obj


def plain_part(text: str) -> str:
    return INVISIBLE.sub("", MARKER.sub("", text))


def _without_markers(text: str) -> Tuple[str, List[int]]:
    """(text without invisible characters and the markers that visible() writes for them, place of every character in the
    original). The places are empty when nothing was removed."""
    if not MARKER.search(text) and not INVISIBLE.search(text):
        return text, []
    places: List[int] = []
    pos = 0
    for m in sorted(list(MARKER.finditer(text)) + list(INVISIBLE.finditer(text)), key=lambda m: m.start()):
        places.extend(range(pos, m.start()))
        pos = max(pos, m.end())
    places.extend(range(pos, len(text)))
    return "".join(text[i] for i in places), places


def _merge(spans: List[Span]) -> List[Tuple[int, int, str]]:
    """Overlapping spans as one. The kind is that of the most telling part, which a format is and a name is not."""
    out: List[List] = []
    for a, b, label, _ in sorted(spans, key=lambda s: (s[0], -s[1])):
        if out and a < out[-1][1]:
            out[-1][1] = max(out[-1][1], b)
            if out[-1][2] in GENERIC and label not in GENERIC:
                out[-1][2] = label
        else:
            out.append([a, b, label])
    return [(a, b, label) for a, b, label in out]


def stable_snippet(rule_id: str, snippet: str) -> str:
    """The part of a redacted snippet that a fingerprint is made of. 1.0.0 masked the match of a SECRET-* rule as
    abcdef********wxyz; both spellings give the same text, so that findings of an older baseline are recognised."""
    if rule_id not in SECRET_RULES:
        return snippet
    if rule_id == "SECRET-CONNECTION-STRING":
        snippet = re.sub(r"\b\w{1,20}(?:\+\w{1,20})?://\S{0,200}?\[SECRET [^\]]*\]@", "#", snippet)
    elif rule_id in ("SECRET-GENERIC-ASSIGNMENT", "SECRET-AWS-SECRET"):
        snippet = re.sub(r"\w*[\"']?\s*[=:]\s*[\"']?\[SECRET [^\]]*\][\"']?", "#", snippet)
    return re.sub(r"\[SECRET [^\]]*\]|.{6}\*{8}.{4}", "#", snippet)


GENERIC = {"password", "secret value", "authorization header", "encoded secret"}
_plain = Redactor()


def clean(text: str) -> str:
    """Redact what looks like a secret by itself, for text that belongs to no scan (console, lockfile, errors)."""
    return _plain.clean(text)
