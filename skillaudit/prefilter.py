"""Looks at a rule's pattern before running it, so a long text is not tried position by position for nothing.

Most patterns can only match where certain words stand. Two facts are read from the pattern itself:
  * needed: every match contains one of these strings, so a text without any of them is not searched;
  * starts: every match begins with one of these strings, so the pattern is only tried where one of them stands.
Both only rule places out. The matches are the ones `regex.finditer` gives, in the same order (tests/test_prefilter.py).
Whatever is not plainly understood gives no fact, and the pattern then runs over the whole text as before.
"""
from __future__ import annotations

import re
from itertools import accumulate
from typing import Dict, FrozenSet, Iterator, List, Optional, Set, Tuple

# The parser of the re module, which only reads a pattern: re._parser from Python 3.11, re.sre_parse before.
sre_parse = getattr(re, "_parser", None) or getattr(re, "sre_parse", None)

MAX_SET = 320        # strings kept for the beginnings of a match
MAX_NEEDED = 600     # strings kept of which a match needs one; looking for one is cheap
MAX_LENGTH = 6       # characters kept of each string: enough to be rare
SHORT = 200          # characters: a text shorter than this is searched sooner than it is looked over
DENSE = 12           # one place to try per this many characters: beyond that, finditer is as fast

# Letters that count as the same when case is ignored, though lower() keeps them apart (the dotless i, the long s, the
# second shapes of some Greek and old Cyrillic letters). Each is written as one of its set.
_SAME = {0x130: "i", 0x131: "i", 0x17F: "s", 0x212A: "k", 0xB5: "\u03bc", 0x345: "\u03b9", 0x1FBE: "\u03b9", 0x3D0: "\u03b2",
         0x3F5: "\u03b5", 0x3D1: "\u03b8", 0x3F0: "\u03ba", 0x3D6: "\u03c0", 0x3F1: "\u03c1", 0x3C2: "\u03c3", 0x3D5: "\u03c6",
         0x1FD3: "\u0390", 0x1FE3: "\u03b0", 0x1C80: "\u0432", 0x1C81: "\u0434", 0x1C82: "\u043e", 0x1C83: "\u0441", 0x1C84: "\u0442",
         0x1C85: "\u0442", 0x1C86: "\u044a", 0x1C87: "\u0463", 0x1C88: "\ua64b", 0x1E9B: "\u1e61", 0xFB06: "\ufb05"}
_DOTTED_I = {0x130: "i"}       # the one letter that lower() would turn into two
_ODD = re.compile("[%s]" % "".join(map(chr, _SAME)))


def fold(text: str) -> str:
    """The text in lower case, character for character, so an offset means the same place in both."""
    if text.isascii():
        return text.lower()
    if "\u0130" in text:
        text = text.translate(_DOTTED_I)
    text = text.lower()
    return text.translate(_SAME) if _ODD.search(text) else text


def vocabulary(text: str) -> str:
    """Every run of the text between spaces and line breaks, once. Whatever has no space in it stands in the text exactly
    if it stands in this, which is many times shorter than a long text and so quicker to look through."""
    return " ".join(set(text.split())) if len(text) > 4000 else text


def stands(word: str, text: str, short: str) -> bool:
    """word in text, where `short` is vocabulary(text)."""
    return word in (short if word.split() == [word] else text)


def _letter(code: int) -> Optional[str]:
    """The character as it stands in a folded text."""
    c = fold(chr(code))
    return c if len(c) == 1 else None


def _class(items) -> Optional[Set[str]]:
    """The letters of a small class such as [ae], or None if it is anything else."""
    out: Set[str] = set()
    for op, arg in items:
        if op is sre_parse.LITERAL:
            c = _letter(arg)
        else:
            return None
        if c is None:
            return None
        out.add(c)
    return out if 0 < len(out) <= 4 else None


def _starts(seq) -> Tuple[Set[str], Set[str]]:
    """Reads the beginnings of the matches of a sequence: (strings that were cut off, strings that are a whole match of
    the sequence). Every match begins with one of the two. "" among them means a match can begin with anything."""
    cut: Set[str] = set()       # nothing more is added to these
    whole: Set[str] = {""}      # everything the sequence has matched so far, on the ways through it that are understood
    for op, arg in seq:
        if not whole:
            break
        if op in (sre_parse.AT, sre_parse.ASSERT, sre_parse.ASSERT_NOT):
            continue            # takes no characters; ignoring it only allows more places
        partly: Set[str] = {""}     # how this item can begin when it is not followed to its end
        full: Set[str] = set()      # what it can match as a whole
        if op is sre_parse.LITERAL:
            c = _letter(arg)
            if c is not None:
                partly, full = set(), {c}
        elif op is sre_parse.IN:
            letters = _class(arg)
            if letters is not None:
                partly, full = set(), letters
        elif op is sre_parse.SUBPATTERN:
            partly, full = _starts(arg[-1])
        elif op is sre_parse.BRANCH:
            partly = set()
            for alternative in arg[1]:
                some, every = _starts(alternative)
                partly |= some
                full |= every
                if len(partly) + len(full) > MAX_SET:
                    break
            if len(partly) + len(full) > MAX_SET:
                partly, full = _shorter(arg[1]), set()
        elif op in (sre_parse.MAX_REPEAT, sre_parse.MIN_REPEAT):
            low, high, item = arg
            some, every = _starts(item)
            if high == 1:
                partly, full = some, every | ({""} if low == 0 else set())
            elif low == 0:
                partly, full = some | every, {""}
            else:
                partly, full = some | every, set()
        longer = {a + b for a in whole for b in full}
        longer_cut = {(a + b)[:MAX_LENGTH] for a in whole for b in partly}
        longer_cut |= {w[:MAX_LENGTH] for w in longer if len(w) >= MAX_LENGTH}
        longer = {w for w in longer if len(w) < MAX_LENGTH}
        if len(cut | longer_cut | longer) > MAX_SET:
            return cut | whole, set()       # what follows is not read, so none of these is a whole match
        cut |= longer_cut
        whole = longer
    return cut, whole


def _shorter(alternatives) -> Set[str]:
    """The beginnings of many alternatives, cut so short that they are few enough to look for; "" if they are not."""
    words: Set[str] = set()
    for alternative in alternatives:
        words |= _beginnings(alternative)
    for length in (4, 3, 2):
        few = {w[:length] for w in words}
        if len(few) <= MAX_SET:
            return few
    return {""}


def _beginnings(seq) -> Set[str]:
    cut, whole = _starts(seq)
    return cut | whole


def _better(a: Optional[Set[str]], b: Optional[Set[str]]) -> Optional[Set[str]]:
    """The fact that is more likely to rule a text out: longer strings, then fewer of them."""
    if not b or "" in b:
        return a
    if not a:
        return b
    return b if (min(map(len, b)), -len(b)) > (min(map(len, a)), -len(a)) else a


def _needed(seq) -> Optional[Set[str]]:
    """Strings one of which stands somewhere in every match of this sequence, or None."""
    best: Optional[Set[str]] = None
    run = ""
    for op, arg in seq:
        if op in (sre_parse.AT, sre_parse.ASSERT, sre_parse.ASSERT_NOT):
            continue
        if op is sre_parse.LITERAL:
            c = _letter(arg)
            if c is not None:
                run += c
                continue
        best, run = _better(best, {run} if run else None), ""
        if op is sre_parse.SUBPATTERN:
            best = _better(best, _needed(arg[-1]))
            best = _better(best, _beginnings(arg[-1]))
        elif op is sre_parse.BRANCH:
            union: Set[str] = set()
            for alternative in arg[1]:
                found = _better(_needed(alternative), _beginnings(alternative))
                if not found:
                    union = set()
                    break
                union |= found
            best = _better(best, union if len(union) <= MAX_NEEDED else None)
        elif op in (sre_parse.MAX_REPEAT, sre_parse.MIN_REPEAT) and arg[0] >= 1:
            best = _better(best, _needed(arg[2]))
    return _better(best, {run} if run else None)


def _shortest(words: Set[str]) -> FrozenSet[str]:
    """Without the strings that another of them already covers: "curl " says nothing more than "curl"."""
    return frozenset(w for w in words if not any(w != other and other in w for other in words))


def _first(words: Set[str]) -> FrozenSet[str]:
    return frozenset(w for w in words if not any(w != other and w.startswith(other) for other in words))


class Prefilter:
    __slots__ = ("regex", "needed", "starts", "is_read")

    def __init__(self, regex: "re.Pattern"):
        self.regex = regex
        self.needed: Optional[FrozenSet[str]] = None
        self.starts: Optional[FrozenSet[str]] = None
        self.is_read = False        # reading all patterns takes as long as compiling them: only when one is needed

    def _read(self) -> None:
        self.is_read = True
        regex = self.regex
        try:
            tree = sre_parse.parse(regex.pattern, regex.flags)
            needed, starts = _needed(tree), _beginnings(tree)
        except Exception:       # a pattern this cannot read is simply searched everywhere
            return
        if needed and "" not in needed:
            self.needed = _shortest(needed)
        if starts and "" not in starts:
            self.starts = _first(starts)

    def finditer(self, text: str, folded: str, places_of: Dict[str, Optional[List[int]]]) -> "Iterator[re.Match]":
        """The matches of `regex.finditer(text)`. `folded` is fold(text), and `places_of` is a dictionary of its own for
        this text, in which the patterns share where each string stands."""
        if len(text) < SHORT:
            return self.regex.finditer(text)
        if not self.is_read:
            self._read()
        short = places_of.get("")
        if short is None:
            short = places_of[""] = vocabulary(folded)
        if self.needed is not None:
            for word in self.needed:
                there = places_of.get(word, 0)          # 0: not looked for yet; [] stands for "nowhere"
                if there == 0 and not stands(word, folded, short):
                    there = places_of[word] = []
                if there != []:
                    break
            else:
                return iter(())
        if self.starts is None:
            return self.regex.finditer(text)
        places: Set[int] = set()
        room = len(text) // DENSE + 16
        for word in self.starts:
            if word in places_of:
                found = places_of[word]
            else:
                found = places_of[word] = _find(folded, word, len(text) // DENSE + 16) if stands(word, folded, short) else []
            if found is None or len(found) > room:
                return self.regex.finditer(text)
            room -= len(found)
            places.update(found)
        return self._at(text, sorted(places))

    def _at(self, text: str, places: List[int]) -> "Iterator[re.Match]":
        end = 0
        for at in places:
            if at >= end:
                m = self.regex.match(text, at)
                if m:
                    end = m.end()
                    yield m


def _find(folded: str, word: str, most: int) -> Optional[List[int]]:
    """Every place where the word stands, or None if there are more than `most`."""
    at = folded.find(word)
    if at < 0:
        return []
    count = folded.count(word, at)
    if count > most:
        return None
    if count > 8 and not any(word.startswith(word[i:]) for i in range(1, len(word))):
        # it cannot overlap itself, so the pieces between it give every place, without a search for each
        size = len(word)
        return list(accumulate(map(size.__add__, map(len, folded.split(word)[1:-1])), initial=at))
    out: List[int] = []
    while at >= 0:
        if len(out) >= most:
            return None
        out.append(at)
        at = folded.find(word, at + 1)
    return out
