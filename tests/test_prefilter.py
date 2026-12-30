"""The prefilter only saves time: a pattern finds exactly what `finditer` alone would have found."""
import random
import re
import sys
import unittest

from rule_examples import EXAMPLES
from skillaudit import prefilter
from skillaudit.prefilter import Prefilter, fold
from skillaudit.redaction import FORMATS
from skillaudit.rules import all_rules


def spans(found):
    return [(m.start(), m.end(), m.groups()) for m in found]


def strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from strings(v)
    elif isinstance(value, (list, tuple, set)):
        for v in value:
            yield from strings(v)


class PrefilterTest(unittest.TestCase):
    def same(self, regex, texts):
        search = Prefilter(regex)
        for text in texts:
            if len(text) < prefilter.SHORT:
                text += "\n" + " " * prefilter.SHORT      # a short text goes to finditer alone
            found = spans(search.finditer(text, fold(text), {}))
            self.assertEqual(found, spans(regex.finditer(text)), "%r in %r" % (regex.pattern[:200], text[:300]))

    def test_every_rule_on_every_example(self):
        rules = all_rules([])
        examples = list(strings(EXAMPLES))
        self.assertGreater(len(examples), 500)
        # together, and in other spellings, so that matches meet each other and stand at odd places
        joined = "\n".join(examples)
        rng = random.Random(7)
        texts = examples + [joined[i:i + 20000] for i in range(0, len(joined), 17000)]
        texts += [t.upper() for t in texts[-40:]] + [t.swapcase() for t in texts[-40:]]
        texts += ["".join(rng.sample(examples, 30)).replace("i", "\u0131").replace("s", "\u017f").replace("k", "\u212a") for _ in range(10)]
        for rule in rules:
            own = list(strings(EXAMPLES.get(rule.id, [])))
            self.same(rule.regex, own + [t.upper() for t in own] + texts[len(examples):])
        everything = texts[len(examples):]
        for regex, _ in FORMATS:
            self.same(regex, everything)

    def test_letters_that_ignore_case(self):
        """Whatever the re module takes for the same letter is the same letter after fold()."""
        cased = [c for c in map(chr, range(sys.maxunicode + 1)) if c.lower() != c or c.upper() != c]
        for c in cased:
            for other in {c.lower(), c.upper(), c.swapcase(), c.casefold()}:
                if len(other) == 1 and re.fullmatch(re.escape(c), other, re.I):
                    self.assertEqual(fold(c), fold(other), "U+%04X U+%04X" % (ord(c), ord(other)))
        for one in "isk\u03bc\u03b2\u03c3\u0432":
            for c in re.findall(one, "".join(cased), re.I):
                self.assertEqual(fold(c), fold(one), "U+%04X" % ord(c))

    def test_keeps_the_length(self):
        text = "".join(map(chr, range(0x3000))) + "\u212a\u0130\ufb06 \u039f\u03a3"
        self.assertEqual(len(fold(text)), len(text))

    def test_words_of_a_long_text(self):
        rng = random.Random(5)
        text = "".join(rng.choice("abc de\n\t\u00a0") for _ in range(9000))
        short = prefilter.vocabulary(text)
        for _ in range(3000):
            word = "".join(rng.choice("abc de\n") for _ in range(rng.randint(1, 6)))
            self.assertEqual(word in text, prefilter.stands(word, text, short), repr(word))

    def test_more_beginnings_than_are_kept(self):
        """Reading stops in the middle of a group. What was read by then is not all that the group matches."""
        words = [a + b for a in "abcdefghijklmnop" for b in "qrstuvwxyz"]
        one, two = "|".join(words[:120]), "|".join(words[20:140])
        for pattern in ("((%s)(%s))Z!", "((%s)(%s))?Z!", "(?:((%s)(%s))|xx)Z!", "((%s)(%s)){1,3}Z!"):
            regex = re.compile(pattern % (one, two), re.I)
            self.assertTrue(regex.search(words[3] + words[30] + "Z!"))
            self.same(regex, [". " * 4000 + words[3] + words[30] + "Z! ", words[119] + words[139] + "z!" + ", " * 300])

    def test_patterns_of_many_shapes(self):
        rng = random.Random(3)
        atoms = ["ab", "c", "[de]", "f?", "(?:gh|i)", "(?:jk){0,2}", "l+", r"\s*", r"\b", "(?=m)", "(?<!n)", "(?:o|)", "^", "p{2}", "."]
        for _ in range(3000):
            pattern = "".join(rng.choice(atoms) for _ in range(rng.randint(1, 6)))
            if rng.random() < 0.3:
                pattern += "|" + "".join(rng.choice(atoms) for _ in range(rng.randint(1, 4)))
            regex = re.compile(pattern, rng.choice([0, re.I, re.M]))
            text = "".join(rng.choice(rng.choice(["abcdefghijklmnopABD \n", "abjk\n "])) for _ in range(rng.choice([220, 600])))
            found = [s for s in spans(regex.finditer(text)) if s[0] != s[1]]
            got = [s for s in spans(Prefilter(regex).finditer(text, fold(text), {})) if s[0] != s[1]]
            self.assertEqual(got, found, "%r in %r" % (pattern, text))


if __name__ == "__main__":
    unittest.main()
