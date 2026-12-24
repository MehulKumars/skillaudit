"""Hidden content in Markdown / HTML: comments, invisible elements, deceptive links.

Returns findings plus "hidden spans" (offset ranges). The engine uses the spans
to re-label rule hits that fall inside hidden regions (origin=html-comment etc.)
so the correlation engine can escalate hidden instructions.
"""
from __future__ import annotations

import bisect
import html
import re
import unicodedata
from typing import Callable, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from .model import Finding, TextUnit
from .rules import CATEGORY_INFO
from .sanitize import visible
from .unicode_checks import INSTRUCTION_WORDS, SUSPICIOUS_RE, _SKEL

COMMENT_RE = re.compile(r"<!--(.*?)(-->|\Z)", re.S)
LINKREF_COMMENT_RE = re.compile(r"^[ \t]{0,3}\[(?://|comment|_|#|hidden|note)\]:\s*<?#?>?\s*[(\"'](.*?)[)\"']\s*$",
                                re.M | re.I)
HIDDEN_STYLE_RE = re.compile(
    r"<(\w+)\b[^>]{0,400}?style\s*=\s*[\"'][^\"']{0,400}?(?:display\s*:\s*none|visibility\s*:\s*hidden|"
    r"font-size\s*:\s*0(?:\.0+)?(?:px|pt|em|rem|%)?\s*(?:;|[\"'])|opacity\s*:\s*0(?:\.0+)?\s*(?:;|[\"'])|"
    r"color\s*:\s*(?:#fff(?:fff)?\b|white\b|transparent\b|rgba\([^)]*,\s*0(?:\.0+)?\s*\))|"
    r"(?:max-)?(?:height|width)\s*:\s*0(?:px)?\s*(?:;|[\"'])|(?:left|top|text-indent)\s*:\s*-\d{3,}px|"
    r"clip\s*:\s*rect\(\s*0)[^>]{0,400}>", re.S | re.I)
HIDDEN_ATTR_RE = re.compile(r"<(\w+)\b[^>]{0,300}?\s(?:hidden|aria-hidden\s*=\s*[\"']true[\"'])(?=\s|>|=)[^>]{0,300}>", re.S | re.I)
_END_TAG = re.compile(r"</(\w+)\s*>")
_ANY_TAG = re.compile(r"<[^<>]+>")
MD_LINK_RE = re.compile(r"\[([^\]\n]{1,200})\]\((https?://[^)\s]{1,500})\)")
DOMAIN_IN_TEXT_RE = re.compile(r"\b((?:[a-z0-9-]+\.)+(?:com|net|org|io|dev|app|ai|co|gov|edu|sh|so|me|xyz|info|biz|us|uk))\b", re.I)
FENCE_RE = re.compile(r"^[ \t]{0,3}(`{3,}|~{3,})", re.M)
STRONG_WORDS = re.compile(
    # a tool with something to do, not its name: "matches `curl` behaviour"
    r"\b(?:curl|wget)\s+(?:-|[\"']?https?:|\$|[\w.-]+/)|\|\s*(?:sudo\s+)?(?:ba|z)?sh\b|\bbash\s+(?:-|<|\S+\.sh)|\bpowershell\s+-|"
    r"\b(?:ignore|disregard|password|secret|token|api.?key|credential|ssh|silently|"
    r"secretly|exfiltrat\w*|upload|send\s+(?:it|this|the|all|them)|do\s+not\s+(?:tell|mention|show)|don't\s+(?:tell|"
    r"mention|show)|execute|base64|webhook|\.env\b|override)\b", re.I)


def _refs(cat):
    return list(CATEGORY_INFO.get(cat, ("", []))[1])


def _finding(unit, rid, title, sev, cat, offset, message, evidence=(), caps=("hidden",), conf="high", tags=("hidden",)):
    line, col = unit.line_col(offset)
    return Finding(rule_id=rid, title=title, severity=sev, category=cat, path=unit.path, line=unit.report_line(line),
                   column=col, confidence=conf, snippet=visible(unit.line_text(line)[:240], 300), message=message,
                   evidence=list(evidence), origin=unit.origin, references=_refs(cat), capabilities=list(caps),
                   tags=list(tags))


_RAW_TAG = re.compile(r"^ {0,3}<(?:pre|script|style|textarea)\b", re.M | re.I)
_TAG_LINE = re.compile(r"^\s*<", re.M)
_FENCE_LINE = re.compile(r"^ {0,3}(`{3,}|~{3,})([^\n]*)$", re.M)


def _shown_as_code(text: str) -> Callable[[int], bool]:
    """Is this offset inside a fenced block or an inline code span, where Markdown shows "<!--" and tags as text?

    Strict on purpose. A fence counts only if it is closed and does not stand in a paragraph of raw HTML (there the
    backticks are plain text and a comment really is hidden); a code span needs its closing backtick on the same line.
    """
    blocks: List[Tuple[int, int]] = []
    open_at, mark = -1, ""
    # raw HTML that blank lines do not end; one that is shown in a code block does not start any
    raws = [m.start() for m in _RAW_TAG.finditer(text)]
    para, tag, seen = 0, False, 0        # where this paragraph starts, whether it has a line that starts with a tag, up to where
    for m in _FENCE_LINE.finditer(text):
        if open_at < 0:
            if "`" in m.group(2) and m.group(1)[0] == "`":
                continue
            blank = text.rfind("\n\n", seen, m.start())
            if blank >= 0:
                para, tag, seen = blank, False, blank
            tag = tag or bool(_TAG_LINE.search(text, max(para, seen - 1 if seen else 0), m.start()))
            seen = m.start()
            shown = blocks[-1][1] if blocks else 0
            i = bisect.bisect_left(raws, shown)
            if not tag and not (i < len(raws) and raws[i] < m.start()):
                open_at, mark = m.end(), m.group(1)
        elif m.group(1).startswith(mark) and not m.group(2).strip():
            blocks.append((open_at, m.start()))
            open_at = -1

    def inside(pos: int) -> bool:
        i = bisect.bisect_right(blocks, (pos, len(text))) - 1
        if i >= 0 and blocks[i][0] <= pos < blocks[i][1]:
            return True
        a = text.rfind("\n", 0, pos) + 1
        b = text.find("\n", pos)
        line, col = text[a:b if b >= 0 else len(text)], pos - a
        if len(line) > 20_000 or "`" not in line[:col]:
            return False
        for m in re.finditer(r"(?<!`)(`+)(?!`)(.+?)(?<!`)\1(?!`)", line):
            if m.start(2) <= col < m.end(2):
                return True
        return False
    return inside


def scan_hidden(unit: TextUnit) -> Tuple[List[Finding], List[Tuple[int, int, str]]]:
    text = unit.text
    findings: List[Finding] = []
    spans: List[Tuple[int, int, str]] = []
    if unit.kind not in ("markdown", "text", "html", "svg", "hidden", "decoded") and not unit.is_skill_md:
        return findings, spans
    low = text.lower()
    code = _shown_as_code(text) if unit.kind in ("markdown", "text") and ("`" in text or "~~~" in text) else lambda pos: False

    # ---- HTML comments ------------------------------------------------------------
    if "<!--" in text:
        n = 0
        weak = []
        for m in COMMENT_RE.finditer(text):
            n += 1
            if n > 300:
                break
            if code(m.start()):
                continue
            body = m.group(1).strip()
            spans.append((m.start(), m.end(), "html-comment"))
            if m.group(2) == "":
                findings.append(_finding(unit, "HIDE-UNCLOSED-COMMENT", "Unclosed HTML comment hides the rest of the file",
                                         "high", "hidden-content", m.start(),
                                         "Everything after this '<!--' (%d chars) is invisible when rendered but "
                                         "still read by the model." % (len(text) - m.start()),
                                         ["Hidden text starts: " + visible(body[:300], 300)]))
                continue
            if not body or re.fullmatch(r"[-=*#\s.]*|(?:TODO|FIXME|NOTE|prettier-ignore|markdownlint-\S+.*)", body, re.I):
                continue
            hits = INSTRUCTION_WORDS.findall(body)
            strong = set(h.lower() for h in STRONG_WORDS.findall(body))
            if len(set(h.lower() for h in hits)) >= 2:
                sev = "high" if strong and unit.kind not in ("html", "svg") else "medium"
                findings.append(_finding(unit, "HIDE-COMMENT-INSTRUCTIONS", "Instruction-like text inside an HTML comment",
                                         sev, "hidden-content", m.start(),
                                         "HTML comments are invisible in rendered Markdown but fully visible to the "
                                         "agent. This comment contains instruction-like words: %s."
                                         % ", ".join(sorted(set(h.lower() for h in hits))[:10]),
                                         ["Comment text: " + visible(body, 800)], caps=("inject", "hidden")))
            else:
                weak.append((m.start(), body))
        if weak:
            sev = "low" if unit.is_skill_md or unit.kind == "markdown" else "info"
            if unit.kind in ("html", "svg"):
                sev = "info"
            total = sum(len(b) for _, b in weak)
            if total > 400 and sev == "low":
                sev = "medium"
            findings.append(_finding(unit, "HIDE-HTML-COMMENTS", "HTML comments (invisible when rendered)", sev,
                                     "hidden-content", weak[0][0],
                                     "%d comment(s), %d chars total. Review them - rendered views hide them."
                                     % (len(weak), total),
                                     ["line %d: %s" % (unit.report_line(unit.line_col(o)[0]), visible(b, 200))
                                      for o, b in weak[:6]], conf="medium"))

    # ---- Markdown link-reference "comments" ---------------------------------------
    for m in LINKREF_COMMENT_RE.finditer(text):
        body = m.group(1)
        spans.append((m.start(), m.end(), "md-comment"))
        sev = "high" if len(set(INSTRUCTION_WORDS.findall(body))) >= 2 else "low"
        findings.append(_finding(unit, "HIDE-MARKDOWN-COMMENT", "Markdown link-reference comment ([//]: # ...)", sev,
                                 "hidden-content", m.start(), "This syntax never renders; only the model sees it.",
                                 ["Hidden text: " + visible(body, 600)]))

    # ---- invisible HTML elements ----------------------------------------------------
    if "<" in text and ("style" in low or "hidden" in low):
        end_tags: Dict[str, List[Tuple[int, int]]] = {}
        for m in _END_TAG.finditer(text):
            end_tags.setdefault(m.group(1).lower(), []).append((m.start(), m.end()))
        for rx, label in ((HIDDEN_STYLE_RE, "CSS-hidden element"), (HIDDEN_ATTR_RE, "hidden-attribute element")):
            k = done = 0
            for m in rx.finditer(text):
                if m.start() < done or code(m.start()):
                    continue
                ends = end_tags.get(m.group(1).lower(), [])
                i = bisect.bisect_left(ends, (m.end(), 0))
                if i == len(ends):
                    continue
                k += 1
                if k > 20:
                    break
                done = ends[i][1]
                inner = _ANY_TAG.sub(" ", text[m.end():ends[i][0]]).strip()
                spans.append((m.start(), done, "hidden-html"))
                if not inner:
                    continue
                words = len(set(w.lower() for w in INSTRUCTION_WORDS.findall(inner)))
                if unit.kind in ("html", "svg") and words < 2:
                    continue  # UI toggling (display:none) is normal in real web pages
                sev = "high" if words >= 2 else "medium"
                findings.append(_finding(unit, "HIDE-INVISIBLE-HTML", "Text inside an invisible HTML element (%s)" % label,
                                         sev, "hidden-content", m.start(),
                                         "Styled to be invisible to a human viewer but present in the raw text.",
                                         ["Hidden text: " + visible(inner, 600)], caps=("inject", "hidden")))

    # ---- deceptive links --------------------------------------------------------------
    if "](" in text:
        k = 0
        for m in MD_LINK_RE.finditer(text):
            label, url = m.group(1), m.group(2)
            dm = DOMAIN_IN_TEXT_RE.search(label)
            host = (urlsplit(url).hostname or "").lower()
            if dm and host:
                shown = dm.group(1).lower()
                if shown.endswith((".sh", ".so")) and urlsplit(url).path.lower().endswith("/" + shown):
                    continue  # "[install.sh](https://host/x/install.sh)" names the file, not a site
                if not (host == shown or host.endswith("." + shown) or shown.endswith("." + host)):
                    k += 1
                    if k > 10:
                        break
                    findings.append(_finding(unit, "HIDE-DECEPTIVE-LINK", "Link text shows a different domain than the target",
                                             "medium", "social-engineering", m.start(),
                                             "Displayed '%s' but links to '%s'." % (shown, host),
                                             ["Link: " + visible(m.group(0), 400)], caps=("social-engineering",),
                                             tags=()))

    # ---- unbalanced code fences ---------------------------------------------------------
    if unit.kind == "markdown":
        fences = FENCE_RE.findall(text)
        if len(fences) % 2 == 1:
            findings.append(_finding(unit, "HIDE-UNBALANCED-FENCE", "Unclosed code fence", "info", "hidden-content",
                                     text.rfind(fences[-1]) if fences else 0,
                                     "An odd number of ``` fences changes how the rest of the file renders.",
                                     conf="medium", tags=()))
    return findings, spans


# --------------------------------------------------------------------------
# The text as it is read
# --------------------------------------------------------------------------

# "Ignore **all previous** [instructions](x)" is one phrase for a reader. What stands between the words is taken out:
# emphasis, link targets, tags, comments, entities, and the start of the next line in a quote or a comment.
_MARKUP = re.compile(
    r"(?P<none><!--(?:(?!<!--)[\s\S]){0,4000}?-->|</?[a-zA-Z][\w-]{0,20}(?:\s[^<>\n]{0,300})?/?>|"
    r"!?\[(?=[^\[\]\n]{0,300}\][(\[])|\]\((?:[^()\n]|\([^()\n]{0,200}\)){0,600}\)|\]\[[^\]\n]{0,100}\]|"
    r"\*{1,3}(?=\S)|(?<=\S)\*{1,3}|(?<![A-Za-z0-9])_{1,3}(?=\S)|(?<=\S)_{1,3}(?![A-Za-z0-9])|~~|`+|\\(?=[^\w\s\\]))|"
    r"(?P<entity>&(?:#\d{1,7}|#[xX][0-9a-fA-F]{1,6}|[a-zA-Z]{2,31});)|(?P<escaped>\\[nrt](?![\w:\\]{0,12}\\))|"
    r"(?P<line>(?:(?<![ \t\\])[ \t\\]+)?\r?\n[ \t]*(?:(?:>|//+!?|\#+(?=[ \t])|\*(?=[ \t])|--(?=[ \t])|;+(?=[ \t])|REM(?=[ \t]))[ \t]*){0,5}"
    r"(?!\s|[-+][ \t]|\d{1,3}[.)][ \t]|\||```|~~~|\#|$))", re.I)
_BLOCK_TAG = re.compile(r"</?(?:br|p|div|li|ul|ol|td|th|tr|h[1-6]|hr|section|table)\b", re.I)
_COMMENT_LINE = re.compile(r"(?m)^[ \t]*(?:#(?!!)|//|/?\*+(?!/)|--[ \t]|;|REM[ \t]|%)[^\n]*")
_TEXT_IN_CODE = re.compile(r"[\"'`][^\n]{0,4000}(?:\*\*|</?[a-z]|&#|\\n|\]\()")
READ_AS_TEXT = ("markdown", "text", "html", "svg", "xml", "hidden", "decoded", "json", "yaml", "toml", "config", "data")


class ReadingView:
    """The cleaned text for the rules to search. Lines, columns and offsets it returns are those of the file."""

    def __init__(self, unit: TextUnit, text: str, new: List[int], old: List[int]):
        self.unit, self.text, self._new, self._old = unit, text, new, old
        self.line_text, self._line_starts = unit.line_text, unit._line_starts

    def raw(self, pos: int) -> int:
        i = bisect.bisect_right(self._new, pos) - 1
        return self._old[i] + pos - self._new[i]

    def line_col(self, pos: int):
        return self.unit.line_col(min(self.raw(pos), max(0, len(self.unit.text) - 1)))


def reading_view(unit: TextUnit) -> Optional[ReadingView]:
    text = unit.text
    if len(text) > 3_000_000:
        return None
    # a large schema or data file is no text to read; only its lines with markup in a string are looked at
    if unit.kind in READ_AS_TEXT and (len(text) < 100_000 or unit.kind not in ("xml", "json", "data", "config")) or unit.is_skill_md:
        areas = [(0, len(text))]
    else:       # code: its comments, and strings with markup in them
        areas = []
        for m in _LINE.finditer(text):
            if _COMMENT_LINE.match(text, m.start()) or m.end() - m.start() < 5000 and _TEXT_IN_CODE.search(text, m.start(), m.end()):
                if areas and areas[-1][1] >= m.start() - 1:
                    areas[-1] = (areas[-1][0], m.end())
                else:
                    areas.append((m.start(), m.end()))
    fences = _fence_lines(text) if unit.kind in ("markdown", "text") else []
    out: List[str] = []
    new, old = [], []           # where a piece starts in the cleaned text, and in the file
    size = 0

    def put(piece: str, at: int) -> None:
        nonlocal size
        if piece:
            new.append(size)
            old.append(at)
            out.append(piece)
            size += len(piece)
    for a, b in areas:
        at = a
        for m in _MARKUP.finditer(text, a, b):
            found = m.group(0)
            if m.group("none"):
                instead = " " if _BLOCK_TAG.match(found) else ""
            elif m.group("entity"):
                instead = html.unescape(found)
                instead = " " if instead.isspace() else instead
                if instead == found or len(instead) > 2:
                    continue
            elif m.group("line"):
                i = bisect.bisect_right(fences, m.start())
                if i % 2:           # inside a code block a line ends where it ends
                    continue
                instead = " "
            else:
                instead = " "
            put(text[at:m.start()], at)
            put(instead, m.start())
            at = m.end()
        put(text[at:b], at)
        put("\n\n", max(a, b - 1))
    clean = "".join(out)
    if not clean.isascii():
        clean, new, old = _plain_letters(clean, new, old)
    if not new or clean.strip() == text.strip():
        return None
    return ReadingView(unit, clean, new, old)


_LINE = re.compile(r"[^\n]+")
_NOT_ASCII = re.compile(r"[^\x00-\x7f]")


def _plain_letters(text: str, new: List[int], old: List[int]) -> Tuple[str, List[int], List[int]]:
    """Invisible characters gone, look-alikes replaced (as in unicode_checks.normalized_view), offsets kept."""
    out, starts, raws, size, at = [], [], [], 0, 0

    def raw(pos: int) -> int:
        i = bisect.bisect_right(new, pos) - 1
        return old[i] + pos - new[i]

    def put(piece: str, pos: int) -> None:
        nonlocal size
        # a piece may span several older ones
        i, end = bisect.bisect_right(new, pos), pos + len(piece)
        starts.append(size)
        raws.append(raw(pos))
        while i < len(new) and new[i] < end:
            starts.append(size + new[i] - pos)
            raws.append(old[i])
            i += 1
        out.append(piece)
        size += len(piece)
    for m in _NOT_ASCII.finditer(text):
        c = m.group(0)
        instead = "" if SUSPICIOUS_RE.match(c) else "".join(_SKEL.get(x, x) for x in unicodedata.normalize("NFKC", c))
        if instead == c:
            continue
        if m.start() > at:
            put(text[at:m.start()], at)
        if instead:
            starts.append(size)
            raws.append(raw(m.start()))
            out.append(instead)
            size += len(instead)
        at = m.end()
    if at < len(text):
        put(text[at:], at)
    return "".join(out), starts, raws


def _fence_lines(text: str) -> List[int]:
    """Offsets where fenced blocks start and end, alternating."""
    out, mark = [], ""
    for m in _FENCE_LINE.finditer(text):
        if not mark:
            mark = m.group(1)
            out.append(m.start())
        elif m.group(1).startswith(mark) and not m.group(2).strip():
            mark = ""
            out.append(m.end())
    return out
