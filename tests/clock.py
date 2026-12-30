"""Time limits that mean the same on every machine. An old Mac at GitHub needs three times as long for everything, and
a fixed limit then fails without anything being wrong."""
import re
import time

_TEXT = "word = value(other, 12) # note\n" * 4000


def _work():
    """The kind of thing the scanner does: patterns and plain loops. 0.06 s on the machine the limits were set on."""
    start, n = time.process_time(), 0
    for m in re.finditer(r"(?i)\b(\w{1,20})\s*=\s*(\w+)\(", _TEXT):
        n += len(m.group(1))
    for i in range(300_000):
        n = (n * 31 + i) % 1000003
    return time.process_time() - start


SLOWNESS = min(6.0, max(1.0, min(_work() for _ in range(3)) / 0.06))


def allow(seconds):
    """Twice as long as it should take. What these limits are there to catch takes many times longer, and with less room
    a machine that was busy for a moment failed them: 20.4 s against 18.9."""
    return 2 * seconds * SLOWNESS
