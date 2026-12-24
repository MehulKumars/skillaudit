"""ReDoS / performance probe: does any rule or analyzer take more than linear time?

Usage: python tests/perf_redos.py [size_kb]      (default 20)

Every text is tried at two sizes, `size_kb` and four times that. Linear work takes four times as long for the larger one,
quadratic work sixteen times, so what grows by more than GROWTH is reported, and so is anything that is slow in itself.
One size is not enough: at 20 KB a quadratic pattern can still look fast. The texts are general ones (spaces, brackets,
"curl curl curl"), and for every rule repetitions of its own hints and of pieces of its own examples, because the text
that makes a pattern slow is usually the one that starts it again and again. CPU time is measured, not the clock.

Prints SLOW for each problem; the script exits 1 if there are any.
"""
import os
import re
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "tests")]

from rule_examples import EXAMPLES  # noqa: E402
from skillaudit import iocs  # noqa: E402
from skillaudit.decoders import find_encoded  # noqa: E402
from skillaudit.engine import ContentEngine  # noqa: E402
from skillaudit.hidden import reading_view, scan_hidden  # noqa: E402
from skillaudit.model import TextUnit  # noqa: E402
from skillaudit.rules import all_rules  # noqa: E402
from skillaudit.shellflow import follow  # noqa: E402
from skillaudit.unicode_checks import normalized_view, scan_unicode  # noqa: E402

GROWTH = 9.0            # more than this for four times the text is not linear
SMALL = 0.004           # shorter times are noise
SLOW_RULE, SLOW_ENGINE = 0.25, 2.0      # seconds of CPU time for the smaller text

GENERAL = {
    "spaces": " ", "newlines": "\n", "aaaa": "a", "b64": "QUFB", "curl": "curl ", "pipe": "| ", "exec": "exec(", "slash": "/",
    "tokens": "ignore the previous user silently send http://a.b/c ", "brackets": "[", "pct": "%41", "ticks": "`", "quotes": "'",
    "dquotes": '"', "dots": "a.", "digits": "1,", "ip": "1.1.1.1 ", "at": "a@", "colon": "a:", "dollar": "$(", "lt": "<a ",
    "bang": "![a](", "hash": "#", "hex0x": "0x41,", "dash": "-", "tab": "\t", "bslash": "\\", "xesc": "\\x41", "chr": "chr(65)+",
    "ps": "[char]65+", "words": "do not tell the user ", "fence": "```\n", "hidden": "<p hidden>", "download": "curl u > a; bash a\n",
    "folder": "curl u | tar x -C a; a/b c d\n", "powershell": "$a = irm u\n", "loop": "for i in a b c; do echo $i; done\n",
}
HEADS = {
    "request": ("import requests\nrequests.post('https://api.example.com/x', data=1)\n", "Q"),
    "sign-in": ("cfg = dotenv_values('.env')\nrequests.post(U, headers={'A': cfg['T']}, json={'a': 1})\nsubprocess.run(x)\n", "Q "),
    "dropper": ("import requests, subprocess\nx = requests.get(u)\n", "x = f(x)\n"), "calls": ("import requests, subprocess\n", "f(g("),"comment": ("<!--", "x"), "url": ("http://", "a"), "pw": ('password = "', "a"), "key": ("sk-", "a")}


def cpu(fn):
    start = time.process_time()
    fn()
    return time.process_time() - start


def search(rule, text):
    for k, _ in enumerate(rule.regex.finditer(text)):
        if k > 20000:
            break


def seeds(rule):
    """Short texts that a pattern may start on again and again."""
    out = {h + end for h in rule.hints for end in ("", " ", "\n")}
    texts = [t.text.strip() for t in EXAMPLES[rule.id].hits[:3]] if rule.id in EXAMPLES else []
    for t in texts:
        out |= {t[:k] for k in (6, 15, 40) if t[:k].strip()} | {t + "\n"} | set(re.findall(r"\S+\s*", t)[:4])
    return sorted(out)


def main():
    small = int(float(sys.argv[1]) * 1000) if len(sys.argv) > 1 else 20000
    slow = []

    def check(what, name, make, run, limit, small=small):
        a = cpu(lambda text=make(small): run(text))
        b = cpu(lambda text=make(4 * small): run(text)) if a <= limit else 0
        if b > GROWTH * max(a, SMALL):      # once more, to be sure that it was not the machine
            a, b = (min(x, cpu(lambda text=make(n): run(text))) for x, n in ((a, small), (b, 4 * small)))
        if a > limit or b > GROWTH * max(a, SMALL):
            slow.append(what)
            print("SLOW %-28s %-32r %6.2f s, four times the text %6.2f s" % (what, name, a, b), flush=True)

    def repeat(piece):
        return lambda n: (piece * (n // len(piece) + 1))[:n]

    texts = {name: repeat(piece) for name, piece in GENERAL.items()}
    texts.update({name: (lambda n, h=head, p=piece: h + p * n) for name, (head, piece) in HEADS.items()})
    rules = all_rules()
    engine = ContentEngine(rules)
    analyzers = {
        "decoders": lambda t: list(find_encoded(t)), "unicode": lambda t: scan_unicode(TextUnit("p.md", t, "markdown")),
        "hidden": lambda t: scan_hidden(TextUnit("p.md", t, "markdown")), "reading": lambda t: reading_view(TextUnit("p.md", t, "markdown")),
        "iocs": iocs.extract, "normalize": normalized_view, "shell": lambda t: follow(t, "shell"), "powershell": lambda t: follow(t, "powershell"),
        "python": lambda t: follow(t, "python"), "javascript": lambda t: follow(t, "javascript"),
    }
    for name, make in texts.items():
        for r in rules:
            check(r.id, name, make, lambda t, r=r: search(r, t), SLOW_RULE)
        for label, fn in analyzers.items():
            check(label, name, make, fn, SLOW_ENGINE)
        for kind in ("markdown", "python"):
            check("engine-" + kind, name, make, lambda t, k=kind: engine.scan(TextUnit("p", t, k)), SLOW_ENGINE)
        print("ok  %-10s" % name, flush=True)
    for r in rules:
        for piece in seeds(r):
            check(r.id, piece, repeat(piece), lambda t, r=r: search(r, t), SLOW_RULE, small // 2)
    print("ok  %d rules with their own hints and examples" % len(rules))
    print("\n%d problem(s)." % len(slow))
    return 1 if slow else 0


if __name__ == "__main__":
    sys.exit(main())
