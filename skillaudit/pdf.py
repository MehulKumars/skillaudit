"""The text of a PDF, read with the standard library: what an agent gets when it converts the file to text.

A string is a row of numbers that mean something in one font only. So it is read with the character map of its font
(/ToUnicode, /Differences), as plain Latin or UTF-16 text, and, where the font cannot be found, with every map of the file.
Wrong readings are gibberish that no rule matches. Fonts without a map and text drawn as pictures or curves stay unread.
"""
from __future__ import annotations

import base64
import binascii
import re
import zlib
from typing import Dict, Iterator, List, Optional, Tuple

from .filetypes import extract_strings, readable, word_share

DECODED_CAP = 30_000_000   # bytes unpacked from the streams of one file
CODES_CAP = 6_000_000      # characters looked up in character maps
MAX_MAPS = 250              # tried on a string whose font is not certain
MAX_ENTRIES = 300_000

_FLAT = rb"[^\\()]*(?:\\.[^\\()]*)*"
_DEEP = rb"\(" + _FLAT + rb"\)"
for _ in range(2):  # brackets may be nested without a backslash
    _DEEP = rb"\(" + _FLAT + rb"(?:" + _DEEP + _FLAT + rb")*\)"
_DEEP = rb"(?<!\\)" + _DEEP + rb"|(?<=\\)\((?:[^\\()]|\\.){0,300}\)"  # a stray \( must not cost a search to the end of the file
STRING = re.compile(rb"(" + _DEEP + rb")|<([0-9A-Fa-f\s]{2,8000})>", re.S)
SHOWN = re.compile(STRING.pattern + rb"|(?<=[\s)>])(-\d{3,5})(?:\.\d+)?(?=\s*[(<])|(T[Jj]|['\"](?=\s|$))|"
                   rb"/([^\s/<>\[\]()]{1,60})\s{1,5}-?[\d.]{1,12}\s{1,5}Tf", re.S)
OBJECT = re.compile(rb"(?<!\d)(\d{1,8})\s{1,5}\d{1,5}\s{1,5}obj\b")
REFERENCE = rb"\s*(\d{1,8})\s{1,5}\d{1,5}\s{1,5}R\b"
Map = Tuple[int, Dict[int, str]]  # how many bytes a character has, {code: text}
ESCAPE = re.compile(rb"\\(?:([0-7]{1,3})|(\r\n|.))|\r\n?", re.S)
CONTROL = {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b"\b", b"f": b"\f", b"\n": b"", b"\r": b"", b"\r\n": b""}
FILTER = re.compile(rb"/(?:Filter|F)\s*(\[[^\]]{0,300}\]|/\w{1,30})")
PAGE = re.compile(rb"\d\s+Tf\b|\bBT\s[\t-~]{12}")
CODES = re.compile(r"[\x00-\x08\x0e-\x1f\x7f-\x9f\xad]")
TEX = {0x0b: "ff", 0x0c: "fi", 0x0d: "fl", 0x0e: "ffi", 0x0f: "ffl"}  # one character each in the fonts of LaTeX
GLYPHS = {"space": " ", "exclam": "!", "quotedbl": '"', "numbersign": "#", "dollar": "$", "percent": "%", "ampersand": "&",
          "quotesingle": "'", "quoteright": "'", "quoteleft": "`", "grave": "`", "parenleft": "(", "parenright": ")", "asterisk": "*",
          "plus": "+", "comma": ",", "hyphen": "-", "minus": "-", "period": ".", "slash": "/", "zero": "0", "one": "1", "two": "2",
          "three": "3", "four": "4", "five": "5", "six": "6", "seven": "7", "eight": "8", "nine": "9", "colon": ":",
          "semicolon": ";", "less": "<", "equal": "=", "greater": ">", "question": "?", "at": "@", "bracketleft": "[",
          "backslash": "\\", "bracketright": "]", "asciicircum": "^", "underscore": "_", "braceleft": "{", "bar": "|",
          "braceright": "}", "asciitilde": "~", "ff": "ff", "fi": "fi", "fl": "fl", "ffi": "ffi", "ffl": "ffl"}


class Pdf:
    def __init__(self, data: bytes) -> None:
        self.complete = True
        self.texts: List[str] = []      # one per way of reading the pages
        self.streams: List[bytes] = []  # unpacked
        self.left = DECODED_CAP
        self.codes = CODES_CAP
        self.bodies: Dict[int, List[bytes]] = {}   # {number: what the object of that number says, without a stream}
        self.maps: List[Map] = []
        self.map_of: Dict[int, Map] = {}           # {number of a /ToUnicode stream: map}
        room = MAX_ENTRIES
        pages, objects, skipped = [], [], []
        for number, header, body in self._split(data, objects):
            content = self._unpack(header, body)
            if content is None:
                skipped.append(body)
                continue
            self.streams.append(content)
            if b"beginbf" in content:
                table: Dict[int, str] = {}
                self.map_of[number] = self._map(_character_map(content, table, room), table)
                room -= len(table)
            if b"/ObjStm" in header:
                self._unpacked_objects(header, content)
                objects.append(content)
            else:
                pages.append(content)
        text = b"\0".join(objects)
        found = list(OBJECT.finditer(text))
        for m, following in zip(found, found[1:] + [None]):
            self._add(int(m.group(1)), text[m.end():following.start() if following else len(text)])
        self.objects = names(b"\n".join(objects))
        self.encrypted = bool(re.search(rb"/Encrypt\s*(?:\d+\s+\d+\s+R|<<)", self.objects))
        self._read(pages)
        outside = [_plain(_bytes(m)) for part in objects for m in STRING.finditer(part)]  # titles, notes, links, scripts
        self.texts.append("\n".join(CODES.sub(" ", s) for s in outside if len(s) >= 4))
        self.texts.append("\n".join(s for s in extract_strings(b"\0".join(skipped)).split("\n") if len(s) >= 20))
        self.texts = [t for t in dict.fromkeys(map(_sense, self.texts)) if t.strip()]

    def _split(self, data: bytes, objects: List[bytes]) -> Iterator[Tuple[int, bytes, bytes]]:
        """(object number, dictionary, content) of every stream. What is not in a stream goes to `objects`."""
        done, pos = 0, data.find(b"stream")
        while pos >= 0:
            start = pos + 6
            start += 2 if data[start:start + 2] == b"\r\n" else 1 if data[start:start + 1] in (b"\n", b"\r") else 0
            end = data.find(b"endstream", start)
            end = len(data) if end < 0 else end
            objects.append(data[done:pos])
            header = data[max(done, pos - 4000):pos]
            numbers = OBJECT.findall(header)
            yield int(numbers[-1]) if numbers else -1, names(header.rpartition(b"obj")[2]), data[start:end]
            done, pos = end, data.find(b"stream", end + 9)
        objects.append(data[done:])

    def _unpack(self, header: bytes, body: bytes) -> Optional[bytes]:
        """The content of a stream, or None for a picture."""
        chain = FILTER.search(header)
        filters = re.findall(rb"/(\w+)", chain.group(1)) if chain else []
        if any(f not in FILTERS for f in filters):  # JPEG and the like
            return None
        if b"/Image" in header and not PAGE.search(_apply(filters, body, 1_000_000)[0]):  # the dictionary may lie
            return None
        if self.left <= 0:
            self.complete = False
            return b""
        content, cut = _apply(filters, body, self.left) if filters else (b"", False)
        if not content:  # the dictionary says nothing, or not the truth
            tries = [_apply(f, body, self.left) for f in ([b"Fl"], [b"A85", b"Fl"], [b"AHx", b"Fl"])]
            content, cut = max(tries, key=lambda t: len(t[0]))
        if not content:
            content, cut = body[:self.left], len(body) > self.left
        self.left -= len(content)
        self.complete = self.complete and not cut
        return content

    # ------------------------------------------------------------------ fonts
    def _add(self, number: int, body: bytes) -> None:
        self.bodies.setdefault(number, []).append(names(body))

    def _unpacked_objects(self, header: bytes, content: bytes) -> None:
        first = re.search(rb"/First\s*(\d{1,8})", header)
        numbers = re.findall(rb"\d+", content[:int(first.group(1))]) if first else []
        places = sorted((int(first.group(1)) + int(at[:9]), int(n[:9])) for n, at in zip(numbers[::2], numbers[1::2]))
        for (at, number), following in zip(places, places[1:] + [(len(content), 0)]):
            self._add(number, content[at:following[0]])

    def _map(self, width: int, table: Dict[int, str]) -> Optional[Map]:
        if not table:
            return None
        if len(self.maps) <= MAX_MAPS and (width, table) not in self.maps:
            self.maps.append((width, table))
        return width, table

    def _fonts(self) -> Dict[bytes, List[Map]]:
        """{name of a font in the pages: its maps}. Every page can use the name for another font."""
        encodings: Dict[int, Optional[Map]] = {}
        for number, bodies in self.bodies.items():
            for body in bodies:
                m = re.search(rb"/Differences\s*\[([^\]]{1,20000})\]", body)
                if m:
                    encodings[number] = self._map(1, _glyph_map(m.group(1)))
        fonts: Dict[int, Optional[Map]] = {}
        for number, bodies in self.bodies.items():
            for body in bodies:
                to, encoding = (re.search(key + REFERENCE, body) for key in (rb"/ToUnicode", rb"/Encoding"))
                found = (self.map_of.get(int(to.group(1))) if to else None) or encodings.get(
                    int(encoding.group(1)) if encoding else number)
                if found:
                    fonts[number] = found if len(bodies) == 1 else None
        out: Dict[bytes, List[Map]] = {}
        for name, number in re.findall(rb"/([^\s/<>\[\]()]{1,60})" + REFERENCE, self.objects):
            if int(number) in fonts:
                known, font = out.setdefault(name, []), fonts[int(number)]
                if len(known) <= MAX_MAPS:
                    known += self.maps if not font else [font] if font not in known else []
        return out

    # ------------------------------------------------------------------ text
    def _read(self, pages: List[bytes]) -> None:
        fonts = self._fonts()
        right: List[str] = []   # with the map of the font
        plain: List[str] = []
        others: Dict[int, List[str]] = {}
        for page in pages:
            for font, shown in _shown(page):
                text = "".join(" " if s is None else _plain(s) for s in shown)
                odd = CODES.search(text) or "\x0b" in text or "\x0c" in text or "\r" in text
                plain.append(re.sub(r"[\r\x0b\x0c]", " ", CODES.sub(" ", text)))
                if odd and len(CODES.findall(text)) < len(text) / 3:  # `con\x0crm`, or words cut up by codes that draw nothing
                    plain.append(CODES.sub("", re.sub("[\x0b-\x0f]", lambda m: TEX[ord(m.group())], text)))
                maps = fonts.get(font, self.maps)
                self.complete = self.complete and len(maps) <= MAX_MAPS
                readings = [self._translate(shown, *m) for m in maps[:MAX_MAPS]]
                right.append(next(filter(None, readings), plain[-1]))
                for i, reading in enumerate(readings if len(maps) > 1 else ()):
                    if reading:
                        others.setdefault(i, []).append(reading)
            for out in [right, plain, *others.values()]:
                out.append("\n")
        self.texts += [_join(out) for out in [right, plain, *others.values()]]

    def _translate(self, shown: List[Optional[bytes]], width: int, table: Dict[int, str]) -> str:
        """The string in the characters of one map, or "" if that map does not know them all."""
        if self.codes <= 0:
            self.complete = False
            return ""
        out = []
        for s in shown:
            if s is None:
                out.append(" ")
                continue
            codes = s if width == 1 else [s[i] << 8 | s[i + 1] for i in range(0, len(s) - 1, 2)]
            self.codes -= 1
            for code in codes:
                self.codes -= 1
                char = table.get(code)
                if char is None:
                    return ""
                out.append(char)
        return "".join(out)


def _join(strings: List[str]) -> str:
    """Some programs draw every letter on its own; those are put together again."""
    out, alone = [], True
    for s in strings:
        if not (alone and len(s) == 1):
            out.append(" ")
        out.append(s)
        alone = len(s) == 1
    return "".join(out)


def _sense(text: str) -> str:
    """Without layout, icons and soft breaks, which mean nothing in a PDF. Of a wrong reading, only what looks like words."""
    text = re.sub("[\xad\u200b-\u200d\u2060\ufeff\ue000-\uf8ff]", "", CODES.sub(" ", re.sub("[\r\x0b\x0c]", "\n", text)))
    text = re.sub(r"[ \t]+", " ", re.sub(r"\s*\n\s*", "\n", text))
    return text if word_share(text) > 0.6 else readable(text)


def names(data: bytes) -> bytes:
    """/J#61vaScript is another spelling of /JavaScript."""
    return re.sub(rb"#([2-7][0-9A-Fa-f])", lambda m: bytes([int(m.group(1), 16)]), data)


def _glyph_map(differences: bytes) -> Dict[int, str]:
    """An /Encoding that names characters: [11 /ff /fi 65 /A]. The others are those of ASCII."""
    table, code = {i: chr(i) for i in range(32, 127)}, 0
    for number, name in re.findall(rb"(\d{1,3})(?!\S)|/([\w.]{1,40})", differences):
        if number:
            code = int(number)
            continue
        glyph = name.decode("ascii", "replace")
        table[code] = "".join(GLYPHS.get(g) or (g if len(g) == 1 else _uni(g)) for g in glyph.partition(".")[0].split("_"))
        code += 1
    return table


def _uni(glyph: str) -> str:
    m = re.fullmatch(r"(?:uni|u)([0-9A-F]{4})", glyph)
    return chr(int(m.group(1), 16)) if m else "?"


def _character_map(stream: bytes, table: Dict[int, str], room: int) -> int:
    """Fill `table` from a /ToUnicode stream, and return how many bytes a character has in it."""
    width, pos = 1, 0
    while True:
        m = re.compile(rb"beginbf(char|range)").search(stream, pos)
        end = stream.find(b"endbf", m.end()) if m else -1
        if not m or end < 0:
            return width
        part, pos = stream[m.end():end], end + 5
        if m.group(1) == b"char":
            for a, to in re.findall(rb"<([0-9A-Fa-f\s]{1,8})>\s*<([0-9A-Fa-f\s]{1,80})>", part):
                if len(table) < room:
                    table[int(a.replace(b" ", b""), 16)] = _utf16(to)
                    width = max(width, (len(a) + 1) // 2)
        else:
            for a, b, to, each in re.findall(rb"<([0-9A-Fa-f]{1,4})>\s*<([0-9A-Fa-f]{1,4})>\s*(?:<([0-9A-Fa-f\s]{1,80})>|"
                                             rb"\[([0-9A-Fa-f\s<>]{0,40000})\])", part):
                width = max(width, (len(a) + 1) // 2)
                several = [_utf16(x) for x in re.findall(rb"<([0-9A-Fa-f\s]{1,80})>", each)]
                first = _utf16(to)
                for i in range(min(int(b, 16) - int(a, 16) + 1, room - len(table), 65536)):
                    if several:
                        if i >= len(several):
                            break
                        table[int(a, 16) + i] = several[i]
                    elif first:
                        table[int(a, 16) + i] = first[:-1] + chr(min(0x10FFFF, ord(first[-1]) + i))


def _utf16(digits: bytes) -> str:
    digits = re.sub(rb"\s", b"", digits)
    return bytes.fromhex(digits.decode("ascii").rjust(4, "0")[:len(digits) // 4 * 4 or 4]).decode("utf-16-be", "replace")


def _shown(page: bytes) -> Iterator[Tuple[bytes, List[Optional[bytes]]]]:
    """(font, strings) of each text operator of a page. None is a gap as wide as a space."""
    font = b""
    pending: List[Optional[bytes]] = []
    for m in SHOWN.finditer(page):
        if m.group(5):
            font = names(m.group(5))
        elif m.group(4):
            if pending:
                yield font, pending
            pending = []
        elif m.group(3):
            if int(m.group(3)) <= -170:
                pending.append(None)
        else:
            pending.append(_bytes(m))
            if len(pending) > 5000:  # no operator for so long: font or picture data
                yield font, pending
                pending = []


def _bytes(m) -> bytes:
    """What a (literal) or <hexadecimal> string stands for."""
    if m.group(1) is None:
        digits = re.sub(rb"\s", b"", m.group(2)).decode("ascii")
        return bytes.fromhex(digits + "0" * (len(digits) % 2))

    def escape(e) -> bytes:
        if e.group(1):
            return bytes([int(e.group(1), 8) & 255])
        return CONTROL.get(e.group(2), e.group(2)) if e.group(2) else b"\n"
    return ESCAPE.sub(escape, m.group(1)[1:-1])


def _plain(s: bytes) -> str:
    if s[:2] in (b"\xfe\xff", b"\xff\xfe"):
        return s[2:].decode("utf-16-be" if s[0] == 0xFE else "utf-16-le", "replace")
    if s[:3] == b"\xef\xbb\xbf":
        return s[3:].decode("utf-8", "replace")
    if len(s) > 3 and not len(s) % 2 and not any(s[::2]):
        return s[1::2].decode("latin-1")
    return s.decode("latin-1")


# ---------------------------------------------------------------------- filters

def _apply(filters: List[bytes], data: bytes, cap: int) -> Tuple[bytes, bool]:
    """(unpacked content, is it cut off)"""
    cut = False
    for i, name in enumerate(filters):
        data, cut = FILTERS[name](data, cap if i == len(filters) - 1 else 4 * cap)
    return data[:cap], cut or len(data) > cap


def _flate(data: bytes, cap: int) -> Tuple[bytes, bool]:
    for wbits in (15, -15):
        d, out, size = zlib.decompressobj(wbits), [], 0
        try:
            for at in range(0, len(data), 4096):  # in pieces, to keep what comes before an error
                out.append(d.decompress(data[at:at + 4096], cap - size + 1))
                size += len(out[-1])
                if size > cap or d.eof:
                    break
        except zlib.error:
            pass
        if size and (wbits > 0 or d.eof):  # without a header, almost anything "unpacks" to something
            return b"".join(out)[:cap], size > cap
    return b"", False


def _ascii85(data: bytes, cap: int) -> Tuple[bytes, bool]:
    text = re.sub(rb"[^!-uz]", b"", data[:cap * 2].partition(b"~>")[0].replace(b"<~", b""))
    try:
        return base64.a85decode(text), len(data) > cap * 2
    except ValueError:
        return b"", False


def _hex(data: bytes, cap: int) -> Tuple[bytes, bool]:
    digits = re.sub(rb"[^0-9A-Fa-f]", b"", data[:cap * 2].partition(b">")[0])
    try:
        return binascii.unhexlify(digits + b"0" * (len(digits) % 2)), len(data) > cap * 2
    except ValueError:
        return b"", False


def _lzw(data: bytes, cap: int) -> Tuple[bytes, bool]:
    fresh = [bytes([i]) for i in range(256)] + [b"", b""]
    table, width, held, bits, size = list(fresh), 9, 0, 0, 0
    out: List[bytes] = []
    last = b""
    for byte in data:
        held, bits = held << 8 | byte, bits + 8
        if bits < width:
            continue
        bits -= width
        code, held = held >> bits, held & ((1 << bits) - 1)
        if code == 256:
            table, width, last = list(fresh), 9, b""
            continue
        if code == 257 or code > len(table) or (code == len(table) and not last):
            break
        entry = table[code] if code < len(table) else last + last[:1]
        if last and len(table) < 4096:
            table.append(last + entry[:1])
        out.append(entry)
        size += len(entry)
        if size > cap:
            return b"".join(out)[:cap], True
        last = entry
        width = 12 if len(table) >= 2047 else 11 if len(table) >= 1023 else 10 if len(table) >= 511 else 9
    return b"".join(out), False


def _runs(data: bytes, cap: int) -> Tuple[bytes, bool]:
    out, at, size = [], 0, 0
    while at < len(data) and data[at] != 128 and size <= cap:
        n = data[at]
        out.append(data[at + 1:at + 2 + n] if n < 128 else data[at + 1:at + 2] * (257 - n))
        size += len(out[-1])
        at += 2 + n if n < 128 else 2
    return b"".join(out)[:cap], size > cap


FILTERS = {b"FlateDecode": _flate, b"Fl": _flate, b"ASCII85Decode": _ascii85, b"A85": _ascii85, b"ASCIIHexDecode": _hex,
           b"AHx": _hex, b"LZWDecode": _lzw, b"LZW": _lzw, b"RunLengthDecode": _runs, b"RL": _runs}
