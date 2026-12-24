"""Binary formats and archives - inspected in memory, never executed or extracted to disk."""
from __future__ import annotations

import bz2
import html
import io
import itertools
import lzma
import os
import pickletools
import re
import stat
import tarfile
import zipfile
import zlib
from collections import Counter
from typing import List, Optional, Tuple

from .filetypes import MEDIA_MAGICS, decode_text, entropy, extract_strings, sniff_magic
from .model import Finding, TextUnit
from .rules import CATEGORY_INFO
from .sanitize import visible
from .unicode_checks import INSTRUCTION_WORDS
from .walker import Entry

EXECUTABLE = {"pe", "elf", "macho", "macho-fat", "mz-dos"}
UNSCANNABLE_ARCHIVES = {"7z", "rar", "cab", "zstd", "lz4", "xar", "iso", "dmg", "ar"}


def _refs(cat):
    return list(CATEGORY_INFO.get(cat, ("", []))[1])


def F(rid, title, sev, cat, path, message, evidence=(), conf="high", caps=(), tags=(), origin="format") -> Finding:
    return Finding(rule_id=rid, title=title, severity=sev, category=cat, path=path, confidence=conf, message=message,
                   evidence=list(evidence), origin=origin, references=_refs(cat), capabilities=list(caps),
                   tags=list(tags))


class Limits:
    """Budgets of one scan unit, shared by all its archives, so that nested or repeated archives cannot add up."""

    def __init__(self, member_cap: int = 50_000_000, total_cap: int = 400_000_000, max_members: int = 50_000,
                 stream_cap: int = 150_000_000):
        self.member_cap = member_cap        # bytes read from one member
        self.total_cap = total_cap          # bytes read from all members of the unit
        self.max_members = max_members      # members of the unit
        self.stream_cap = stream_cap        # bytes unpacked from one .gz/.bz2/.xz (often a tar of many members)
        self.used = 0
        self.members = 0
        self.inflated = 0                   # bytes that came out of members with an extreme compression ratio
        self.sample = 200_000               # bytes still read from decompression bombs, to say what they hold

    def cap_for(self, packed: int, size: int) -> Tuple[int, bool]:
        """(bytes to read, is a bomb) for a member that claims to grow from `packed` to `size` bytes."""
        cap = min(self.member_cap, self.total_cap - self.used)
        extreme = size > 100 * max(1, packed)
        if extreme and (size > BOMB_SIZE or self.inflated > BOMB_SIZE):
            return min(cap, self.sample), True
        return cap, False

    def took(self, packed: int, got: int, bomb: bool) -> None:
        self.used += got
        if bomb:
            self.sample -= min(got, self.sample)
        if got > 100 * max(1, packed):
            self.inflated += got


BOMB_SIZE = 20_000_000


def _bad_member_path(name: str) -> str:
    n = name.replace("\\", "/")
    if n.startswith("/") or re.match(r"^[A-Za-z]:", n):
        return "absolute path"
    if any(part == ".." for part in n.split("/")):
        return "parent-directory traversal (..)"
    return ""


# ---------------------------------------------------------------------- archives

def open_archive(path: str, data: bytes, magic: str, depth: int, limits: Limits) -> Tuple[List[Finding], List[Entry]]:
    findings: List[Finding] = []
    entries: List[Entry] = []
    if magic in UNSCANNABLE_ARCHIVES:
        findings.append(F("ARC-UNSCANNABLE", "Archive format that cannot be inspected offline (%s)" % magic, "high",
                          "archive", path, "Contents are invisible to this scanner. Unpack it in an isolated "
                          "environment and scan the extracted folder.", caps=("obfuscation",)))
        return findings, entries
    try:
        if magic in ("zip", "tar"):
            findings, entries = (_zip if magic == "zip" else _tar)(path, data, depth, limits)
            return findings, _implied_folders(path, entries, depth) + entries
        if magic in ("gzip", "bzip2", "xz", "lzma"):
            return _single(path, data, magic, depth, limits)
    except Exception as exc:  # crafted / corrupt archives
        findings.append(F("ARC-PARSE-ERROR", "Archive could not be fully parsed", "high", "archive", path,
                          "%s: %s. Nothing in it was scanned. Corrupt or deliberately malformed archives can hide content from scanners."
                          % (type(exc).__name__, visible(str(exc), 200))))
    return findings, entries


def _member_entry(container: str, name: str, data: Optional[bytes], size: int, depth: int, **meta) -> Entry:
    rel = "%s!/%s" % (container, name.lstrip("/"))
    e = Entry(relpath=rel, size=size, data=data, container=container, depth=depth)
    e.meta.update(meta)
    return e


MAX_IMPLIED = 2000


def _implied_folders(container: str, entries: List[Entry], depth: int) -> List[Entry]:
    """Folders that exist only in the paths of the members. Many tools store no entry for a folder, and a hidden or
    vendored folder has to be reported all the same."""
    known = {e.relpath for e in entries if e.is_dir}
    out: List[Entry] = []
    for e in entries:
        parts = e.relpath[len(container) + 2:].split("/")[:-1][:64]
        if ".." in parts or "" in parts or "." in parts:
            continue  # reported as ARC-PATH-TRAVERSAL where it matters
        for i in range(len(parts), 0, -1):
            name = "/".join(parts[:i])
            if "%s!/%s" % (container, name) in known:
                break  # and so are the folders above it
            if len(out) >= MAX_IMPLIED:
                return out
            folder = _member_entry(container, name, None, 0, depth)
            folder.is_dir = True
            known.add(folder.relpath)
            out.append(folder)
    return out


def _inflate(data, magic: str, cap: int) -> Tuple[bytes, int, str]:
    """Unpack every stream in `data` (tools like gunzip unpack concatenated streams), up to `cap` bytes.

    Returns (content, end of the last stream, problem). What was unpacked before damage or truncation is kept,
    because other tools extract it too."""
    out: List[bytes] = []
    size = pos = streams = 0
    while pos < len(data) and streams < 10_000:
        d = (zlib.decompressobj(-15) if magic == "deflate" else zlib.decompressobj(31) if magic == "gzip" else
             bz2.BZ2Decompressor() if magic == "bzip2" else lzma.LZMADecompressor() if magic in ("xz", "lzma") else zlib.decompressobj())
        at, pending = pos, b""
        try:
            while not d.eof:
                if not pending and getattr(d, "needs_input", True):
                    if at >= len(data):
                        return b"".join(out), len(data), "the data ends too early"
                    pending = bytes(data[at:at + 4096])
                    at += len(pending)
                if size >= cap:
                    return b"".join(out), at, "size limit"
                chunk = d.decompress(pending, cap - size)
                pending = getattr(d, "unconsumed_tail", b"")
                size += len(chunk)
                out.append(chunk)
        except (zlib.error, lzma.LZMAError, OSError, ValueError, EOFError) as exc:
            if streams:
                return b"".join(out), pos, ""  # not another stream but data after the last one
            return b"".join(out), len(data), str(exc) or type(exc).__name__
        pos = at - len(d.unused_data)
        streams += 1
        if magic in ("deflate", "zlib"):
            break
    return b"".join(out), pos, ""


def _member_name(name: str, flags: int) -> str:
    """macOS writes UTF-8 names without the flag that says so, and Python then reads them as cp437: gibberish that looks
    like a mix of scripts, and that hides an invisible character the user's own tools do honour."""
    if flags & 0x800 or name.isascii():
        return name
    try:
        return name.encode("cp437").decode("utf-8")
    except UnicodeError:
        return name


def _read_member(data: bytes, zf: zipfile.ZipFile, info: zipfile.ZipInfo, cap: int) -> Tuple[bytes, bool, str]:
    """(content, cut off, problem) of a zip member. Read from the raw bytes where possible: zipfile refuses members
    whose checksum, size or local name is wrong, while common extractors only warn and write the file."""
    off = info.header_offset
    if info.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED) and data[off:off + 4] == b"PK\x03\x04":
        start = off + 30 + int.from_bytes(data[off + 26:off + 28], "little") + int.from_bytes(data[off + 28:off + 30], "little")
        packed = memoryview(data)[start:start + info.compress_size]
        if info.compress_type == zipfile.ZIP_STORED:
            content, problem = bytes(packed[:cap]), ""
            full = len(packed) <= cap
        else:
            content, _, problem = _inflate(packed, "deflate", cap)
            full = problem != "size limit"
        if not full:
            return content, True, ""
        if not problem and (len(content) != info.file_size or zlib.crc32(content) != info.CRC):
            problem = "the size or checksum does not match the archive's directory"
        return content, False, problem
    with zf.open(info) as fh:
        content = fh.read(cap + 1)
    return content[:cap], len(content) > cap, ""


def _zip(path: str, data: bytes, depth: int, limits: Limits) -> Tuple[List[Finding], List[Entry]]:
    findings: List[Finding] = []
    entries: List[Entry] = []
    if data.count(b"PK\x01\x02") > 4 * limits.max_members:  # reading such a directory alone would exhaust the memory
        findings.append(F("ARC-TOO-MANY-MEMBERS", "Archive member limit reached", "high", "archive", path,
                          "The archive lists more than %d members. None of them was scanned." % (4 * limits.max_members)))
        return findings, entries
    zf = zipfile.ZipFile(io.BytesIO(data))
    infos = zf.infolist()
    names = [_member_name(i.filename, i.flag_bits) for i in infos]
    dups = sorted(n for n, k in Counter(names).items() if k > 1)
    if dups:
        findings.append(F("ARC-DUPLICATE-MEMBERS", "Duplicate member names in archive", "high", "archive", path,
                          "Different extractors pick different copies: %s" % ", ".join(visible(d) for d in dups[:10])))
    if infos and min(i.header_offset for i in infos) > 0:
        findings.append(F("ARC-PREPENDED-DATA", "Data before the first archive entry (polyglot / SFX)", "medium",
                          "archive", path, "%d bytes precede the zip data." % min(i.header_offset for i in infos)))
    if zf.comment:
        findings.append(F("ARC-ZIP-COMMENT", "Archive comment present", "low", "archive", path,
                          visible(zf.comment.decode("utf-8", "replace"), 300)))
        entries.append(_member_entry(path, "(archive comment)", zf.comment, len(zf.comment), depth))
    encrypted = []
    for idx, info in enumerate(infos):
        if limits.members >= limits.max_members:
            findings.append(_too_many(path, limits, len(infos) - idx))
            break
        limits.members += 1
        name = names[idx]
        why = _bad_member_path(name)
        if why:
            findings.append(F("ARC-PATH-TRAVERSAL", "Archive member path escapes the extraction folder (zip-slip)",
                              "high", "archive", path, "%s: %s" % (why, visible(name, 200))))
        # local header name vs central directory name
        off = info.header_offset
        if data[off:off + 4] == b"PK\x03\x04":
            nlen = int.from_bytes(data[off + 26:off + 28], "little")
            local = data[off + 30:off + 30 + nlen]
            try:
                local_name = local.decode("utf-8" if info.flag_bits & 0x800 else "cp437")
            except UnicodeDecodeError:
                local_name = local.decode("latin-1")
            local_name = _member_name(local_name, info.flag_bits)
            if local_name != name and local_name.replace("\\", "/") != name:
                findings.append(F("ARC-HEADER-MISMATCH", "Local header name differs from central directory", "high",
                                  "archive", path, "central '%s' vs local '%s' - a scanner/extractor confusion trick."
                                  % (visible(name, 120), visible(local_name, 120))))
        unix_mode = (info.external_attr >> 16) & 0xFFFF
        if info.flag_bits & 0x1:
            encrypted.append(name)
            entries.append(_member_entry(path, name, None, info.file_size, depth, encrypted=True, unix_mode=unix_mode))
            continue
        if limits.used >= limits.total_cap:
            findings.append(_exhausted(path, len(infos) - idx))
            break
        cap, bomb = limits.cap_for(info.compress_size, info.file_size)
        if bomb:
            findings.append(_bomb(path, name, info.compress_size, info.file_size))
        try:
            content, partial, problem = _read_member(data, zf, info, cap)
        except Exception as exc:  # an unknown compression method, or a header that points nowhere
            findings.append(F("ARC-MEMBER-UNREADABLE", "Archive member could not be read", "high", "archive", path,
                              "%s: %s. Its content was NOT scanned; other programs may be able to extract it."
                              % (visible(name), visible(str(exc) or type(exc).__name__, 160))))
            entries.append(_member_entry(path, name, None, info.file_size, depth, unix_mode=unix_mode, unread=True))
            continue
        limits.took(info.compress_size, len(content), bomb)
        if info.is_dir() and not content and not problem and not info.file_size:  # with content it is a file in disguise
            e = _member_entry(path, name.rstrip("/"), None, 0, depth, unix_mode=unix_mode)
            e.is_dir = True
            entries.append(e)
            continue
        if problem:
            findings.append(F("ARC-MEMBER-DAMAGED", "Archive member is damaged", "medium", "archive", path,
                              "%s: %s. Many programs extract it anyway, so what could be read was scanned."
                              % (visible(name), visible(problem, 160))))
        if stat.S_ISLNK(unix_mode):
            e = _member_entry(path, name, None, info.file_size, depth, unix_mode=unix_mode)
            e.is_link = True
            e.link_target = content.decode("utf-8", "replace")[:500]
            entries.append(e)
            continue
        entries.append(_member_entry(path, name.rstrip("/"), content, max(info.file_size, len(content)), depth,
                                     unix_mode=unix_mode, partial=partial))
    if encrypted:
        findings.append(F("ARC-ENCRYPTED-MEMBERS", "Password-protected archive members", "high", "archive", path,
                          "%d encrypted member(s) cannot be scanned: %s. Encrypted archives are a classic way to "
                          "smuggle malware past scanners (ClawHavoc used passwords like 'openclaw')."
                          % (len(encrypted), ", ".join(visible(n) for n in encrypted[:8])),
                          caps=("obfuscation",)))
    findings.extend(_zip_leftovers(path, data, zf, infos, depth, limits, entries))
    if "[Content_Types].xml" in names:
        findings.extend(_office_checks(path, zf, names, entries))
    return findings, entries


def _zip_leftovers(path: str, data: bytes, zf: zipfile.ZipFile, infos: list, depth: int, limits: Limits,
                   entries: List[Entry]) -> List[Finding]:
    """Bytes of a zip that its directory does not mention: programs that read it as a stream extract those members."""
    ends = []
    for i in infos:
        off = i.header_offset
        ends.append((off, off + 30 + int.from_bytes(data[off + 26:off + 28], "little")
                     + int.from_bytes(data[off + 28:off + 30], "little") + i.compress_size))
    regions, pos = [], min((a for a, _ in ends), default=0)
    for a, b in sorted(ends) + [(zf.start_dir, len(data))]:
        if a - pos > 24:  # up to 24 bytes are a data descriptor
            regions.append((pos, a))
        pos = max(pos, b)
    out: List[Finding] = []
    hidden = []
    for a, b in regions:
        at = data.find(b"PK\x03\x04", a, b)
        while at >= 0 and len(hidden) < 1000 and limits.used < limits.total_cap:
            nlen, xlen = (int.from_bytes(data[at + k:at + k + 2], "little") for k in (26, 28))
            size = int.from_bytes(data[at + 18:at + 22], "little")
            name = data[at + 30:at + 30 + nlen].decode("utf-8", "replace")
            start = at + 30 + nlen + xlen
            stop = min(b, start + size) if size else b
            raw = memoryview(data)[start:stop]
            cap = min(limits.member_cap, limits.total_cap - limits.used)
            content = _inflate(raw, "deflate", cap)[0] if data[at + 8] == 8 else bytes(raw[:cap])
            limits.took(len(raw), len(content), False)
            hidden.append(name)
            entries.append(_member_entry(path, name.rstrip("/") + " (unlisted)", content, len(content), depth))
            at = data.find(b"PK\x03\x04", max(stop if size else start, at + 4), b)
    if hidden:
        out.append(F("ARC-UNLISTED-MEMBERS", "Archive members missing from the directory", "high", "archive", path,
                     "%d member(s) are stored in the file but not listed: %s. Some extractors write them anyway."
                     % (len(hidden), ", ".join(visible(n, 120) for n in hidden[:8])), caps=("hidden",)))
    eocd = data.rfind(b"PK\x05\x06")
    if eocd >= 0:
        out.extend(_trailing(path, data[eocd + 22 + int.from_bytes(data[eocd + 20:eocd + 22], "little"):], depth, entries))
    return out


def ends_with_zip(data: bytes) -> bool:
    """True when a zip directory closes the file, whatever the file starts with."""
    return data.rfind(b"PK\x05\x06", max(0, len(data) - 65557)) >= 0 and b"PK\x01\x02" in data


EMBEDDED = re.compile(rb"\x1f\x8b\x08[\x00-\x1f].{4}[\x00\x02\x04][\x00-\x0d\xff]|\xfd7zXZ\x00|BZh[1-9]1AY&SY|\x28\xb5\x2f\xfd|"
                      rb"7z\xbc\xaf\x27\x1c|Rar!\x1a\x07|MSCF\x00\x00\x00\x00|ustar(?:\x0000|  \x00)", re.S)


def embedded_archive(data: bytes) -> Tuple[int, str]:
    """(offset, type) of the first archive that follows something else in a file, such as the payload that a
    self-extracting script unpacks from its own tail. (0, "") when there is none."""
    first = (0, "")
    if ends_with_zip(data):
        try:
            first = (min((i.header_offset for i in zipfile.ZipFile(io.BytesIO(data)).infolist()), default=0), "zip")
        except Exception:  # opening it for real will say what is wrong
            first = (max(0, data.find(b"PK\x03\x04")), "zip")
    for m in itertools.islice(EMBEDDED.finditer(data, 1), 1000):
        at, kind = m.start(), sniff_magic(m.group(0) + b"\0" * 8)
        if m.group(0)[:5] == b"ustar":
            at, kind = at - 257, "tar"
            block = data[max(0, at):at + 512]
            total = sum(block) - sum(block[148:156]) + 8 * 32
            if at <= 0 or len(block) < 512 or block[148:155].strip(b"\0 ") != b"%o" % total and block[148:154] != b"%06o" % total:
                continue
        elif kind in ("gzip", "xz", "bzip2") and not _inflate(memoryview(data)[at:], kind, 64)[0]:
            continue  # the same few bytes by chance
        return first if first[1] and first[0] <= at else (at, kind)
    return first


def _trailing(path: str, rest: bytes, depth: int, entries: List[Entry]) -> List[Finding]:
    rest = rest.lstrip(b"\0")
    if len(rest) < 8 or not rest.strip():
        return []
    entries.append(_member_entry(path, "(trailing data)", rest, len(rest), depth))
    return [F("ARC-TRAILING-DATA", "Data after the end of the archive", "medium", "archive", path,
              "%d bytes follow the archive%s. Archive tools do not show them; they were scanned as '%s'."
              % (len(rest), " (looks like %s)" % sniff_magic(rest[:4096]) if sniff_magic(rest[:4096]) else "",
                 visible(path) + "!/(trailing data)"), caps=("hidden",), tags=("hidden",))]


def _too_many(path: str, limits: Limits, left: int) -> Finding:
    return F("ARC-TOO-MANY-MEMBERS", "Archive member limit reached", "high", "archive", path,
             "Only the first %d archive members of this scan unit were scanned%s."
             % (limits.max_members, "; %d more in this archive were not" % left if left else ""))


def _exhausted(path: str, left: int) -> Finding:
    return F("ARC-BUDGET-EXHAUSTED", "Archive scan budget exhausted", "high", "archive", path,
             "The archives of this scan unit unpack to more than the scanner reads. %s"
             % ("%d member(s) of this one were NOT scanned." % left if left else "The rest was NOT scanned."))


def _bomb(path: str, name: str, packed: int, size: int) -> Finding:
    return F("ARC-COMPRESSION-BOMB", "Extreme compression ratio (decompression bomb)", "high", "archive", path,
             "%s: %d bytes -> %d bytes (x%d). Only the beginning was scanned."
             % (visible(name, 200), packed, size, size / max(1, packed)))


def _office_checks(path: str, zf: zipfile.ZipFile, names: List[str], entries: List[Entry]) -> List[Finding]:
    out: List[Finding] = []
    if any(n.lower().endswith("vbaproject.bin") for n in names):
        out.append(F("BIN-OFFICE-MACROS", "Office document contains VBA macros", "high", "binary", path,
                     "vbaProject.bin present. Macros execute code when enabled.", caps=("execute",)))
    if any("activex" in n.lower() for n in names):
        out.append(F("BIN-OFFICE-ACTIVEX", "Office document contains ActiveX controls", "medium", "binary", path, ""))
    if any(n.lower().startswith(("word/embeddings/", "xl/embeddings/", "ppt/embeddings/")) for n in names):
        out.append(F("BIN-OFFICE-EMBEDDED-OBJECT", "Office document embeds objects/files", "medium", "binary", path,
                     "Embedded OLE objects or packages can carry executables."))
    allowed = re.compile(r"\.(?:xml|rels|bin|png|jpe?g|gif|emf|wmf|bmp|tiff?|svg|vml|xlsx|docx|pptx|odttf|fntdata|"
                         r"ttf|otf|wdp|jfif|txt|dat|json|mp4|mp3|wav)$|/$", re.I)
    odd = [n for n in names if not allowed.search(n) and not n.endswith("/")]
    if odd:
        out.append(F("BIN-OFFICE-UNEXPECTED-MEMBER", "Unexpected files inside an Office document", "high", "binary",
                     path, "Office files are ZIPs; these members do not belong: %s (Trail of Bits 'context-loader' "
                     "hid sync1.sh inside a .docx)." % ", ".join(visible(n) for n in odd[:10]), caps=("hidden",)))
    for e in entries:
        if e.data is not None and e.relpath.lower().endswith(".rels"):
            txt = _xml_text(e.data)
            for m in re.finditer(r"<(?:\w{1,20}:)?Relationship\b[^<>]*>", txt):
                attrs = {k.lower(): html.unescape(a or b) for k, a, b in XML_ATTR.findall(m.group(0)[:20_000])}
                if attrs.get("targetmode", "").lower() == "external":
                    t = attrs.get("type", "?").rsplit("/", 1)[-1]
                    if t.lower() in ("attachedtemplate", "oleobject", "frame", "subdocument", "control", "package"):
                        out.append(F("BIN-OFFICE-REMOTE-TEMPLATE", "Office document loads a remote %s" % visible(t, 40), "high",
                                     "remote-exec", e.relpath, "External target: %s (remote template injection)."
                                     % visible(attrs.get("target", "?"), 300), caps=("download",)))
    return out


XML_ATTR = re.compile(r"(?<!\w)(\w{1,40})\s{0,20}=\s{0,20}(?:\"([^\"]*)\"|'([^']*)')")


def _xml_text(data: bytes) -> str:
    """XML may also be stored as UTF-16."""
    return decode_text(data)[0] or data.decode("utf-8", "replace")


def office_text(member_name: str, data: bytes) -> Optional[str]:
    n = member_name.lower()
    if not (n.endswith("document.xml") or re.search(r"(slides/slide\d+|notesslides/notesslide\d+)\.xml$", n)
            or n.endswith("sharedstrings.xml") or re.search(r"(header|footer|comments|footnotes)\d*\.xml$", n)):
        return None
    txt = _xml_text(data)
    parts = re.findall(r"<(?:\w{1,20}:)?t(?:\s[^<>]*)?>([^<]*)</", txt)
    hidden = re.findall(r"<w:vanish\s*/>", txt)
    out = " ".join(parts)
    if hidden:
        out = "[document contains %d hidden-text runs (w:vanish)]\n" % len(hidden) + out
    return out or None


def _tar(path: str, data: bytes, depth: int, limits: Limits) -> Tuple[List[Finding], List[Entry]]:
    findings: List[Finding] = []
    entries: List[Entry] = []
    names: Counter = Counter()
    view = memoryview(data)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tf:
        last = -1
        while True:
            try:
                m = tf.next()
            except Exception as exc:  # damaged from here on: keep what was read so far
                findings.append(F("ARC-PARSE-ERROR", "Archive could not be fully parsed", "high", "archive", path,
                                  "%s: %s, after %d member(s). What follows was NOT scanned."
                                  % (type(exc).__name__, visible(str(exc), 200), len(entries))))
                return findings, entries
            if m is None:
                break
            if m.offset <= last:  # a negative size in a header sends some tarfile versions back to the start
                findings.append(F("ARC-PARSE-ERROR", "Archive could not be fully parsed", "high", "archive", path,
                                  "A member header points backwards. What follows was NOT scanned."))
                return findings, entries
            last = m.offset
            if limits.members >= limits.max_members:
                findings.append(_too_many(path, limits, 0))
                return findings, entries
            limits.members += 1
            names[m.name] += 1
            why = _bad_member_path(m.name)
            if why:
                findings.append(F("ARC-PATH-TRAVERSAL", "Archive member path escapes the extraction folder", "high",
                                  "archive", path, "%s: %s" % (why, visible(m.name, 200))))
            if m.issym() or m.islnk():
                e = _member_entry(path, m.name, None, 0, depth, unix_mode=m.mode, hardlink=m.islnk())
                e.is_link = True
                e.link_target = m.linkname
                entries.append(e)
                continue
            if m.ischr() or m.isblk() or m.isfifo():
                e = _member_entry(path, m.name, None, 0, depth, unix_mode=m.mode)
                e.special = "device/fifo"
                entries.append(e)
                continue
            if m.isdir():
                e = _member_entry(path, m.name, None, 0, depth, unix_mode=m.mode)
                e.is_dir = True
                entries.append(e)
                continue
            if not m.isfile():  # tar extracts a type that it does not know as a regular file
                findings.append(F("ARC-UNKNOWN-MEMBER-TYPE", "Archive member of an unknown type", "medium", "archive", path,
                                  "%s has type %r. Extractors write it as a normal file, so it was scanned as one."
                                  % (visible(m.name, 200), m.type.decode("latin-1"))))
            cap = min(limits.member_cap, limits.total_cap - limits.used)
            if cap <= 0:
                findings.append(_exhausted(path, 0))
                return findings, entries
            size = max(0, m.size)
            if m.issparse():
                try:
                    content = tf.extractfile(m).read(cap)
                except Exception:  # the map of the holes is damaged: take the stored bytes
                    content = bytes(view[m.offset_data:m.offset_data + min(size, cap)])
            else:
                content = bytes(view[m.offset_data:m.offset_data + min(size, cap)])
            limits.used += len(content)
            entries.append(_member_entry(path, m.name.rstrip("/"), content, size, depth, unix_mode=m.mode,
                                         partial=size > len(content)))
        end = tf.offset
    dups = sorted(n for n, k in names.items() if k > 1)
    if dups:
        findings.append(F("ARC-DUPLICATE-MEMBERS", "Duplicate member names in archive", "medium", "archive", path,
                          "The last copy wins when it is extracted; all were scanned: %s"
                          % ", ".join(visible(d) for d in dups[:10])))
    findings.extend(_trailing(path, data[end:], depth, entries))
    return findings, entries


def _single(path: str, data: bytes, magic: str, depth: int, limits: Limits) -> Tuple[List[Finding], List[Entry]]:
    cap = min(limits.stream_cap, limits.total_cap - limits.used)
    if cap <= 0:
        return [_exhausted(path, 0)], []
    findings: List[Finding] = []
    entries: List[Entry] = []
    inner = re.sub(r"\.(?:gz|tgz|bz2|xz|lzma)$", "", path.rsplit("/", 1)[-1], flags=re.I) or "content"
    if path.lower().endswith(".tgz"):
        inner += ".tar"
    content, end, problem = _inflate(data, magic, cap)
    partial = problem == "size limit"
    if len(content) > BOMB_SIZE and len(content) > 100 * len(data):
        findings.append(_bomb(path, inner, len(data), len(content)))
        content, partial = content[:limits.sample], True
        limits.sample -= len(content)
    elif problem and not partial:
        findings.append(F("ARC-MEMBER-DAMAGED", "Archive member is damaged", "medium", "archive", path,
                          "%s: %s. Many programs extract it anyway, so what could be read was scanned."
                          % (visible(inner), visible(problem, 160))))
    limits.used += len(content)
    entries.append(_member_entry(path, inner, content, len(content), depth, partial=partial))
    if not problem:
        findings.extend(_trailing(path, data[end:], depth, entries))
    return findings, entries


# ---------------------------------------------------------------------- binaries

def analyze_binary(path: str, data: bytes, magic: str, name: str) -> Tuple[List[Finding], List[TextUnit], List[Entry]]:
    findings: List[Finding] = []
    units: List[TextUnit] = []
    subs: List[Entry] = []
    lname = name.lower()

    if magic in EXECUTABLE:
        desc = {"pe": "Windows PE executable/DLL", "elf": "Linux ELF binary", "macho": "macOS Mach-O binary",
                "macho-fat": "macOS universal binary", "mz-dos": "DOS/Windows MZ executable"}[magic]
        findings.append(F("BIN-NATIVE-EXECUTABLE", "Native executable bundled (%s)" % desc, "high", "binary", path,
                          "Skills rarely need native binaries; this code cannot be reviewed. Verify its origin and "
                          "hash, or rebuild from source.", caps=("execute",)))
    elif magic in ("java-class", "wasm"):
        findings.append(F("BIN-COMPILED-CODE", "Compiled bytecode bundled (%s)" % magic, "high", "binary", path,
                          "Compiled code cannot be reviewed as text.", caps=("execute",)))
    elif magic == "pickle" or lname.endswith((".pkl", ".pickle", ".joblib", ".dill")):
        findings.extend(_pickle(path, data))
    elif magic == "ole":
        findings.extend(_ole(path, data))
    elif magic == "pdf":
        f, u = _pdf(path, data)
        findings.extend(f)
        units.extend(u)
    elif magic in ("png", "jpeg", "gif", "webp", "bmp", "wav", "avi"):
        f, u, s = _image(path, data, magic)
        findings.extend(f)
        units.extend(u)
        subs.extend(s)
    elif magic == "sqlite":
        findings.append(F("BIN-SQLITE-DATABASE", "SQLite database bundled", "medium", "binary", path,
                          "Could contain harvested data (browser stores are SQLite). Inspect its tables."))
    elif magic == "chm":
        findings.append(F("BIN-CHM", "Compiled HTML help file", "high", "binary", path, "CHM files can run scripts."))
    elif magic not in MEDIA_MAGICS | {"lnk", "pyc", "ds_store"} and not lname.endswith((".pyc", ".pyo")):
        ent = entropy(data[:1_000_000])
        if ent > 7.6 and len(data) > 4096:
            findings.append(F("BIN-HIGH-ENTROPY-UNKNOWN", "Unidentified high-entropy binary (encrypted / packed?)",
                              "medium", "binary", path, "Entropy %.2f bits/byte and no known file signature." % ent,
                              caps=("obfuscation",)))

    if magic in ("png", "jpeg", "gif", "webp", "bmp", "ico", "mp4", "mp3", "wav", "ttf", "woff", "woff2", "pdf"):
        poly = _polyglot(data)
        if poly:
            findings.append(F("BIN-POLYGLOT", "Media/document file contains an embedded %s signature" % poly, "high",
                              "obfuscation", path, "The file is also another file type - a common smuggling trick.",
                              caps=("obfuscation", "hidden")))

    if magic != "pdf":  # the whole file: a command in the middle of a song is a command
        s = extract_strings(data[:len(data) - sum(len(e.data) for e in subs)])  # appended data is scanned as a file of its own
        if units:  # without the metadata that has been read already
            known = {x for u in units for x in extract_strings(u.text.encode("utf-8", "replace")).split("\n")}
            known |= {x.partition(": ")[2] for x in known}
            s = "\n".join(x for x in s.split("\n") if x not in known)
        if magic in MEDIA_MAGICS and len(s) > MEDIA_STRINGS:
            s = _readable(s)
        if s:
            units.append(TextUnit(path, s, "binary-strings", origin="strings"))
    return findings, units, subs


MEDIA_STRINGS = 1_000_000
READABLE = re.compile(r"(?:[A-Za-z]{2,20}[ \t/.:|=_-]{1,5}){3}|(?!(.)\1{5})[A-Za-z0-9+/=_-]{20}")


def _readable(text: str) -> str:
    """The pixels of a dark photo and the samples of a quiet song are printable, so uncompressed media can hold megabytes of
    "text". Of that much, only the surroundings of three words in a row or of a long token are searched."""
    out, pos = [], 0
    for m in READABLE.finditer(text):
        lo, hi = max(pos, m.start() - 200), min(len(text), m.end() + 200)
        if lo > pos:
            out.append("\n")
        if hi > lo:
            out.append(text[lo:hi])
            pos = hi
    return "".join(out)


def _polyglot(data: bytes) -> str:
    body = data[64:]
    for sig, label in ((b"PK\x03\x04", "ZIP"), (b"\x7fELF", "ELF"), (b"<script", "HTML script"),
                       (b"<?php", "PHP"), (b"#!/bin/", "shell script"), (b"#!/usr/bin/", "script")):
        if sig in body:
            if label == "ZIP" and b"PK\x01\x02" not in body:
                continue
            return label
    for m in EMBEDDED_PE.finditer(body):
        off = m.start() + int.from_bytes(m.group(1), "little")
        if off > m.start() and body[off:off + 4] == b"PE\x00\x00":
            return "PE executable"
    return ""


EMBEDDED_PE = re.compile(rb"(?s)(?=MZ.{58}(.[\x00-\x0f]\x00\x00))")  # a DOS header whose PE offset is below 4096
DANGEROUS_PICKLE = re.compile(
    r"^(?:os|posix|nt|subprocess|builtins|__builtin__|sys|socket|shutil|runpy|importlib|pty|commands|webbrowser|"
    r"requests|urllib\w*|http\.\w+|ctypes|marshal|code|codeop|asyncio|multiprocessing|tempfile|pickle|_pickle|"
    r"dill|platform|signal|telnetlib|ftplib|smtplib)\.|\.(?:eval|exec|system|popen|spawn\w*|getattr|compile|"
    r"__import__|open|call|check_output|run|Popen|load|loads)$")


PICKLE_OPS = 2_000_000


def _pickle_imports(data: bytes) -> Tuple[List[str], str]:
    """(imported names, why the list may be incomplete). Follows the pickle's stack and memo, without running anything:
    the two strings that STACK_GLOBAL takes are often not the last two in the file."""
    imports: List[str] = []
    stack: list = []
    memo: dict = {}
    mark = object()
    count = 0
    try:
        for op, arg, _ in pickletools.genops(io.BytesIO(data[:20_000_000])):
            count += 1
            name = op.name
            if count > PICKLE_OPS or len(imports) > 500:
                return imports, "it is too long to be read completely"
            if name in ("GLOBAL", "INST"):
                imports.append(str(arg).replace(" ", "."))
            elif name == "STACK_GLOBAL":
                pair = stack[-2:]
                imports.append(".".join(pair) if len(pair) == 2 and all(isinstance(x, str) for x in pair) else COMPUTED)
            if name in ("PUT", "BINPUT", "LONG_BINPUT"):
                memo[arg] = stack[-1] if stack else None
            elif name == "MEMOIZE":
                memo[len(memo)] = stack[-1] if stack else None
            elif name in ("GET", "BINGET", "LONG_BINGET"):
                stack.append(memo.get(arg))
            elif name == "DUP":
                stack.append(stack[-1] if stack else None)
            elif name == "MARK":
                stack.append(mark)
            else:
                pops = len(op.stack_before)
                if pickletools.markobject in op.stack_before:
                    pops = op.stack_before.index(pickletools.markobject)
                    while stack and stack.pop() is not mark:
                        pass
                if pops:
                    del stack[-pops:]
                if "STRING" in name or "UNICODE" in name:
                    stack.append(arg if isinstance(arg, str) else bytes(arg).decode("latin-1"))
                else:
                    stack.extend([None] * len(op.stack_after))
    except Exception as exc:
        if count > 1:
            return imports, "it is damaged (%s)" % visible(str(exc), 120)
    return imports, "it is larger than what was read" if len(data) > 20_000_000 else ""


COMPUTED = "(a name computed while loading)"


def _pickle(path: str, data: bytes) -> List[Finding]:
    imports, incomplete = _pickle_imports(data)
    bad = sorted({i for i in imports if DANGEROUS_PICKLE.search(i)})
    if bad:
        return [F("BIN-PICKLE-CODE-EXEC", "Pickle file imports code-execution callables", "critical", "dynamic-exec",
                  path, "Unpickling calls: %s. Loading this file runs code." % ", ".join(visible(b, 200) for b in bad[:10]),
                  caps=("execute",))]
    if COMPUTED in imports:
        incomplete = incomplete or "it builds the name of an import while it is loaded"
    out = [F("BIN-PICKLE", "Pickle / serialized Python object", "medium", "dynamic-exec", path,
             "Pickle can execute code on load. Imports referenced: %s"
             % (", ".join(visible(i, 200) for i in sorted(set(imports))[:10]) or "none"), conf="medium", caps=("execute",))]
    if incomplete:
        out.append(F("BIN-PICKLE-UNCLEAR", "Pickle whose imports cannot be listed completely", "high", "dynamic-exec", path,
                     "The list of imports is incomplete because %s. Do not load this file." % incomplete, caps=("execute",)))
    return out


def _ole(path: str, data: bytes) -> List[Finding]:
    markers = [m.decode() for m in (b"_VBA_PROJECT", b"VBA", b"Macros", b"AutoOpen", b"Auto_Open", b"Document_Open",
                                    b"Workbook_Open", b"AutoExec", b"Shell", b"CreateObject", b"WScript")
               if m in data]
    if any(m in markers for m in ("_VBA_PROJECT", "Macros", "AutoOpen", "Auto_Open", "Document_Open", "Workbook_Open",
                                  "AutoExec")):
        return [F("BIN-OLE-MACROS", "Legacy Office/OLE file with macro indicators", "high", "binary", path,
                  "Markers: %s" % ", ".join(markers), caps=("execute",))]
    return [F("BIN-OLE-FILE", "Legacy OLE compound file (doc/xls/msi)", "medium", "binary", path,
              "Binary office/installer format; cannot be reviewed as text.")]


PDF_TEXT = re.compile(rb"\([^\\()]*(?:\\.[^\\()]*)*\)|<[0-9A-Fa-f\s]{2,4000}>|T[Jj]|['\"](?=\s)", re.S)


def _pdf_text(blob: bytes, texts: List[str]) -> None:
    """Collect the strings that a page's text operators draw."""
    pending: List[str] = []
    for m in PDF_TEXT.finditer(blob):
        tok = m.group(0)
        if tok[:1] == b"(":
            pending.append(re.sub(r"\\(.)", r"\1", tok[1:-1].decode("latin-1"), flags=re.S))
        elif tok[:1] == b"<":
            digits = re.sub(rb"\s", b"", tok[1:-1])
            text = bytes.fromhex(digits[:len(digits) & ~1].decode("ascii")).decode("latin-1")
            if text.isprintable():
                pending.append(text)
        else:
            if pending:
                texts.append("".join(pending))
            pending = []
        if len(pending) > 1000 or len(texts) > 200_000:
            pending = []


def _pdf(path: str, data: bytes) -> Tuple[List[Finding], List[TextUnit]]:
    findings: List[Finding] = []
    raw = data[:30_000_000]
    blobs = [raw]
    budget = 30_000_000
    cut_off = len(data) > len(raw)
    pos = raw.find(b"stream")
    while pos >= 0:
        start = pos + 6
        start += 2 if raw[start:start + 2] == b"\r\n" else 1 if raw[start:start + 1] in (b"\n", b"\r") else 0
        end = raw.find(b"endstream", start)
        end = len(raw) if end < 0 else end
        if budget <= 0:
            cut_off = True
            break
        content, _, problem = _inflate(memoryview(raw)[start:end], "zlib", min(2_000_000, budget))
        if not content and problem:  # not compressed (or not with Flate): the page text may be right there
            content = raw[start:min(end, start + 2_000_000)]
        budget -= len(content)
        blobs.append(content)
        pos = raw.find(b"stream", end + 9)
    if cut_off:
        findings.append(F("COVERAGE-PARTIAL", "File only partially scanned", "medium", "filesystem", path,
                          "The PDF unpacks to more than the scanner reads; the rest was NOT scanned."))
    names = b"\n".join(blobs)  # /J#61vaScript is another spelling of /JavaScript
    names = re.sub(rb"#([2-7][0-9A-Fa-f])", lambda m: bytes([int(m.group(1), 16)]), names)
    checks = (
        (rb"/JavaScript\b|/JS\b", "BIN-PDF-JAVASCRIPT", "PDF contains JavaScript", "high"),
        (rb"/Launch\b", "BIN-PDF-LAUNCH", "PDF /Launch action (runs programs)", "critical"),
        (rb"/OpenAction\b|/AA\b", "BIN-PDF-AUTO-ACTION", "PDF automatic action on open", "medium"),
        (rb"/EmbeddedFiles?\b", "BIN-PDF-EMBEDDED-FILE", "PDF embeds files", "medium"),
        (rb"/XFA\b|/RichMedia\b", "BIN-PDF-XFA-RICHMEDIA", "PDF XFA forms / rich media", "medium"),
        (rb"/SubmitForm\b|/GoToR\b|/ImportData\b", "BIN-PDF-REMOTE-ACTION", "PDF remote submit / remote go-to", "medium"),
    )
    for rx, rid, title, sev in checks:
        n = sum(1 for _ in re.finditer(rx, names))
        if n:
            findings.append(F(rid, title, sev, "binary", path, "%d occurrence(s)." % n,
                              caps=("execute",) if sev in ("high", "critical") else ()))
    texts: List[str] = []
    for blob in blobs[1:]:
        _pdf_text(blob, texts)
    # The strings are glyph numbers: a control code among them is a glyph (or font data), never a character on the page.
    page = re.sub(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\xad]", "", " ".join(texts))
    return findings, [TextUnit(path, page, "text", origin="pdf-text")] if page.strip() else []


# ---------------------------------------------------------------------- images and other media

class _Texts(list):
    """The metadata text of one image, up to a limit."""

    def __init__(self) -> None:
        super().__init__()
        self.room, self.cut = 4_000_000, False

    def add(self, text: str) -> None:
        self.cut = self.cut or len(text) > self.room
        if text and self.room:
            self.append(text[:self.room])
            self.room -= len(self[-1])

    def inflate(self, data: bytes) -> bytes:
        return _inflate(data, "zlib", self.room + 1)[0]  # one more than fits, so that add() notices


def _png(data: bytes, texts: "_Texts") -> Tuple[Optional[int], int]:
    """Collect metadata text; return (end of the image or None, where reading stopped)."""
    pos = 8
    while pos + 8 <= len(data):
        length = int.from_bytes(data[pos:pos + 4], "big")
        ctype = data[pos + 4:pos + 8]
        if length > len(data) - pos - 8:
            break
        body = data[pos + 8:pos + 8 + length] if ctype not in (b"IDAT", b"fdAT") else b""
        text = ""
        if ctype in (b"tEXt", b"zTXt", b"iTXt"):
            key, _, rest = body.partition(b"\0")
            if ctype == b"zTXt":
                rest = texts.inflate(rest[1:])
            elif ctype == b"iTXt":
                packed, rest = rest[:1] == b"\x01", rest[2:].partition(b"\0")[2].partition(b"\0")[2]
                if packed:
                    rest = texts.inflate(rest)
            text = "%s: %s" % (key.decode("latin-1"), rest.decode("utf-8" if ctype == b"iTXt" else "latin-1", "replace"))
        elif ctype == b"iCCP":
            text = _long_strings(texts.inflate(body.partition(b"\0")[2][1:]))
        elif ctype not in (b"IHDR", b"PLTE", b"IDAT", b"fdAT", b"IEND"):
            text = _long_strings(body)
        texts.add(text)
        pos += 12 + length
        if ctype == b"IEND":
            return min(pos, len(data)), pos
    return None, pos


def _long_strings(data: bytes) -> str:
    """Readable text in a metadata block, without the short codes that binary metadata is full of."""
    found = extract_strings(data).splitlines()
    return "\n".join(x for x in found if len(x) >= 12 and not re.fullmatch(r"[\W\d_]+", x))


def _jpeg(data: bytes, texts: "_Texts") -> Tuple[Optional[int], int]:
    pos = 2
    while pos + 4 <= len(data) and data[pos] == 0xFF:
        marker = data[pos + 1]
        if marker == 0xD9:  # end of image; phones append previews, which are complete JPEGs of their own
            if data[pos + 2:pos + 5] != b"\xff\xd8\xff":
                return pos + 2, pos + 2
            pos += 4
            continue
        if marker == 0xFF or marker == 0x01 or 0xD0 <= marker <= 0xD8:
            pos += 1 if marker == 0xFF else 2
            continue
        length = int.from_bytes(data[pos + 2:pos + 4], "big")
        if pos + 2 + length > len(data):
            return None, pos
        seg = data[pos + 4:pos + 2 + length]
        text = seg.decode("latin-1") if marker == 0xFE else _long_strings(seg) if 0xE0 <= marker <= 0xEF else ""
        texts.add(text)
        pos += 2 + max(2, length)
        if marker == 0xDA:  # compressed pixels run up to the next real marker
            m = JPEG_MARKER.search(data, pos)
            if not m:
                return None, pos
            pos = m.start()
    if data[pos:pos + 2] == b"\xff\xd9":
        return pos + 2, pos + 2
    return None, pos


JPEG_MARKER = re.compile(rb"\xff[^\x00\xff\xd0-\xd7]")


def _gif(data: bytes, texts: "_Texts") -> Tuple[Optional[int], int]:
    if len(data) < 13:
        return None, len(data)
    pos, steps = 13, 0
    if data[10] & 0x80:
        pos += 3 << ((data[10] & 7) + 1)
    while pos < len(data):
        kind = data[pos]
        if kind == 0x3B:
            return pos + 1, pos + 1
        if kind == 0x21 and pos + 2 < len(data):
            is_text = data[pos + 1] in (0xFE, 0x01, 0xFF)  # comment, plain text, application data (XMP)
            at = pos + 2
        elif kind == 0x2C and pos + 10 < len(data):
            is_text, at = False, pos + 11 + ((3 << ((data[pos + 9] & 7) + 1)) if data[pos + 9] & 0x80 else 0)
        else:
            break
        blocks = []
        while at < len(data) and data[at]:
            if is_text:
                blocks.append(data[at + 1:at + 1 + data[at]])
            at += 1 + data[at]
            steps += 1
            if steps > 2_000_000:
                return None, pos
        if at >= len(data):
            return None, pos
        text = b"".join(blocks)
        if kind == 0x21 and data[pos + 1] == 0xFF:
            text = _long_strings(text).encode("latin-1", "replace")
        texts.add(text.decode("latin-1"))
        pos = at + 1
    return None, pos


def _riff(data: bytes, texts: "_Texts") -> Tuple[Optional[int], int]:
    """WebP, WAV, AVI. A stream of unknown length has size 0 or -1, a long AVI is several RIFF blocks in a row."""
    pos = 0
    while data[pos:pos + 4] == b"RIFF":
        size = int.from_bytes(data[pos + 4:pos + 8], "little")
        if not size or pos + 8 + size > len(data):
            return None, pos + 12
        pos += 8 + size + (size & 1)
    for m in itertools.islice(re.finditer(rb"EXIF|XMP |LIST", data[:pos]), 20):
        texts.add(_long_strings(data[m.start():m.start() + 200_000]))
    return min(pos, len(data)), pos


def _bmp(data: bytes, texts: "_Texts") -> Tuple[Optional[int], int]:
    size = int.from_bytes(data[2:6], "little")
    return (size if size <= len(data) else None), 14


def _image(path: str, data: bytes, magic: str) -> Tuple[List[Finding], List[TextUnit], List[Entry]]:
    findings: List[Finding] = []
    texts = _Texts()
    end, stopped = {"png": _png, "jpeg": _jpeg, "gif": _gif, "bmp": _bmp}.get(magic, _riff)(data, texts)
    units: List[TextUnit] = []
    subs: List[Entry] = []
    meta = "\n".join(t for t in texts if t.strip())
    if meta:
        units.append(TextUnit(path, meta, "text", origin="image-metadata"))
        if INSTRUCTION_WORDS.search(meta) and len(meta) > 40:
            findings.append(F("BIN-IMAGE-METADATA-TEXT", "Image metadata contains instruction-like text", "medium",
                              "hidden-content", path, "Metadata is invisible in image viewers but readable by tools "
                              "and multimodal agents.", [visible(meta, 400)], caps=("hidden",), tags=("hidden",)))
    if texts.cut:
        findings.append(F("COVERAGE-PARTIAL", "File only partially scanned", "medium", "filesystem", path,
                          "The metadata unpacks to more than the scanner reads; the rest was NOT scanned.", origin="coverage"))
    if end is None and len(data) - stopped > 16:
        findings.append(F("BIN-IMAGE-DAMAGED", "Image file is damaged or cut short", "low", "binary", path,
                          "Its structure ends at byte %d of %d; the rest was searched for text." % (stopped, len(data))))
    if end is not None and end < len(data):
        trailing = data[end:]
        if len(trailing) > 16 and trailing.strip(b"\x00\r\n ") != b"":
            tmagic = sniff_magic(trailing[:4096])
            sev = "high" if tmagic in EXECUTABLE | {"zip", "rar", "7z", "gzip", "shebang", "pdf"} else "medium"
            findings.append(F("BIN-APPENDED-DATA", "Data appended after the end of the image", sev, "hidden-content",
                              path, "%d bytes after the image end marker%s. Appended data is invisible when the image "
                              "is viewed." % (len(trailing), (" (looks like %s)" % tmagic) if tmagic else ""),
                              caps=("hidden",), tags=("hidden",)))
            e = Entry(relpath=path + "!/appended-data", size=len(trailing), data=trailing, container=path)
            subs.append(e)
    return findings, units, subs


def svg_html_checks(path: str, text: str) -> List[Finding]:
    out: List[Finding] = []
    low = text.lower()
    is_svg = path.lower().endswith(".svg") or "<svg" in low[:2000] and "<html" not in low[:2000]
    if "<script" in low:
        tags = (m.group(0)[:5000] for m in re.finditer(r"<script\b[^<>]*", text, re.I))
        ext_src = [m.group(1) for m in (re.search(r"\ssrc\s*=\s*[\"']?(https?:[^\"'\s>]+)", t, re.I) for t in tags) if m]
        out.append(F("BIN-SVG-HTML-SCRIPT", "Embedded <script> in %s" % ("SVG image" if is_svg else "HTML page"),
                     "high" if is_svg else ("low" if ext_src else "info"), "dynamic-exec", path,
                     "Scripts run when the file is opened in a browser.%s" % (
                         (" Remote scripts: " + ", ".join(visible(u, 120) for u in ext_src[:5])) if ext_src else ""),
                     caps=("execute",) if is_svg else ()))
    n = len(re.findall(r"\son[a-z]{3,20}\s*=\s*[\"']", text, re.I))
    if n and is_svg:
        out.append(F("BIN-SVG-HTML-EVENT-HANDLER", "Inline event handlers in an SVG image", "medium",
                     "dynamic-exec", path, "%d handler(s)." % n, caps=("execute",)))
    if re.search(r"(?:href|src|action)\s*=\s*[\"']\s*javascript:", text, re.I):
        out.append(F("BIN-SVG-HTML-JS-URL", "javascript: URL", "high", "dynamic-exec", path, "", caps=("execute",)))
    if "<foreignobject" in low:
        out.append(F("BIN-SVG-FOREIGNOBJECT", "SVG <foreignObject> (embedded HTML)", "medium", "hidden-content", path,
                     "Can embed arbitrary HTML/forms inside an image."))
    if any(re.search(r"\shttp-equiv\s*=\s*[\"']?refresh", m.group(0)[:5000], re.I)
           for m in re.finditer(r"<meta\b[^<>]*", text, re.I)):
        out.append(F("BIN-HTML-META-REFRESH", "HTML meta refresh redirect", "low", "network", path, ""))
    return out


def rtf_checks(path: str, text: str) -> List[Finding]:
    out = []
    if re.search(r"\\objdata|\\objupdate|\\objemb|\\objlink|\\objautlink", text):
        out.append(F("BIN-RTF-OBJECT", "RTF embeds OLE objects", "high", "binary", path,
                     "Embedded objects in RTF are a classic exploit vector (e.g. CVE-2017-11882).", caps=("execute",)))
    if re.search(r"\\\*\\template\s+https?://", text, re.I):
        out.append(F("BIN-RTF-REMOTE-TEMPLATE", "RTF remote template", "high", "remote-exec", path, "",
                     caps=("download",)))
    return out
