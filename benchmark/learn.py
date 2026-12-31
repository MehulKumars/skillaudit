#!/usr/bin/env python3
"""Learn what each clue is worth: writes skillaudit/weights.json. Needs numpy and scipy; the scanner does not.

    python benchmark/learn.py scan  samples.json findings.jsonl    # scan every sample once
    python benchmark/learn.py try   findings.jsonl                 # how well do the weights do on sources they never saw?
    python benchmark/learn.py write findings.jsonl                 # learn from all of them, write the file

samples.json is a list of [folder, source, 1 for malicious or 0 for ordinary]. The samples are read, never run.

First, which clues are worth learning about? One that no ordinary skill shows needs no weight: its severity stands. The rest, the
noisy ones, are weighed. The model is a logistic regression over the clues of skillaudit/learned.py, with weights that may not be negative. Sources count
by the square root of their size, so that a large one does not drown the small ones. `try` holds whole sources back: each third
of the malicious sources is judged by weights learned from the other two, together with a third of the ordinary collections.
"""
import collections
import datetime
import hashlib
import json
import os
import pathlib
import sys
from multiprocessing import Pool

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from skillaudit import __version__  # noqa: E402
from skillaudit.model import SEVERITIES  # noqa: E402

RARE = 5            # a clue seen in fewer skills is left to its category
STRENGTH = 4.0      # how strongly weights are held near zero
# Verdicts are set by false alarms: the share of the ordinary skills that may reach a level.
FALSE_ALARMS = {"CRITICAL": 0.01, "HIGH": 0.04, "MEDIUM": 0.10}


def severity(f):
    """How far a finding goes by itself, as in correlate.py: 2 for MEDIUM, 3 for HIGH, 4 for CRITICAL."""
    rank = SEVERITIES.index(f.severity)
    return rank - (rank >= 3 and f.confidence == "low")


def _scan(sample):
    from skillaudit.learned import clue, clues
    from skillaudit.scanner import Scanner
    folder, source, label = sample
    result = Scanner().scan_unit(os.path.basename(folder), folder)
    return {"path": folder, "source": source, "label": label, "clues": sorted(clues(result.findings)),
            "alone": sorted({(clue(f), severity(f)) for f in result.findings if severity(f) >= 2}), "error": result.error or ""}


def scan(samples, out):
    with Pool() as pool, open(out, "w", encoding="utf-8") as f:
        for row in pool.imap_unordered(_scan, json.loads(pathlib.Path(samples).read_text(encoding="utf-8")), chunksize=4):
            f.write(json.dumps(row) + "\n")


class Data:
    def __init__(self, path):
        import numpy as np
        import scipy.sparse as sparse
        rows = [row for row in map(json.loads, open(path, encoding="utf-8")) if not row["error"]]
        seen = collections.Counter(clue for row in rows for clue in row["clues"])
        self.names = sorted(clue for clue, n in seen.items() if n >= RARE)
        index = {name: i for i, name in enumerate(self.names)}
        cells = [(r, index[clue]) for r, row in enumerate(rows) for clue in row["clues"] if clue in index]
        self.x = sparse.csr_matrix((np.ones(len(cells)), ([r for r, _ in cells], [c for _, c in cells])),
                                   shape=(len(rows), len(self.names)))
        self.y = np.array([row["label"] for row in rows])
        self.source = np.array([row["source"] for row in rows])
        self.alone = [row["alone"] for row in rows]
        self.serious = np.array([any("|critical|" in name or "|high|" in name and not name.endswith("|doc")
                                     for name in row["clues"]) for row in rows])


def learn(data, use):
    import numpy as np
    from scipy.optimize import minimize
    x, y, source = data.x[use], data.y[use], data.source[use]
    sizes = collections.Counter(zip(source, y))
    w = np.array([sizes[key] ** -0.5 for key in zip(source, y)])
    for label in (0, 1):
        w[y == label] *= len(y) / 2 / w[y == label].sum()
    turned = x.T.tocsr()

    def loss(t):
        z = x @ t[:-1] + t[-1]
        error = w * (1 / (1 + np.exp(-z)) - y)
        return (w @ (np.logaddexp(0, z) - y * z) + STRENGTH / 2 * t[:-1] @ t[:-1],
                np.append(turned @ error + STRENGTH * t[:-1], error.sum()))
    n = x.shape[1]
    best = minimize(loss, np.zeros(n + 1), jac=True, method="L-BFGS-B", bounds=[(0, None)] * n + [(None, None)],
                    options={"maxiter": 2000})
    return best.x[:-1], float(best.x[-1])


def noisy(data, use):
    """The clues that ordinary skills show as well, unless malicious ones do so ten times as often. For what is critical outside
    documentation, such as a download piped into a shell, four times is enough. Two ordinary skills with it are chance, except in documentation. A clue that is only good for
    MEDIUM may be seen in two ordinary skills of a thousand."""
    seen = [collections.Counter(), collections.Counter()]
    total = collections.Counter(int(data.y[i]) for i in use)
    for i in use:
        seen[int(data.y[i])].update({(name, rank > 2) for name, rank in data.alone[i]})
    out = set()
    for (name, serious), n in seen[0].items():
        ordinary, malicious = n / total[0], seen[1][name, serious] / total[1]
        document = name.endswith("|doc")
        times = 4 if "|critical|" in name and not document else 10
        if ordinary > ((0 if document else 0.0005) if serious else 0.002) and malicious <= times * ordinary:
            out.add(name)
    return out


def held_back(data):
    """For every sample the sum that weights give it that never saw its source, and what its other findings say."""
    import numpy as np
    malicious = [s for s, _ in collections.Counter(data.source[data.y == 1]).most_common()]
    fold = {s: min(i, 2) for i, s in enumerate(malicious)}
    ordinary = {s: int(hashlib.md5(s.encode()).hexdigest(), 16) % 3 for s in set(data.source[data.y == 0])}
    part = np.array([fold[s] if label else ordinary[s] for s, label in zip(data.source, data.y)])
    total, alone = np.zeros(len(data.y)), np.zeros(len(data.y))
    for k in range(3):
        weights, bias = learn(data, np.where(part != k)[0])
        total[part == k] = data.x[part == k] @ weights + bias
        loud = noisy(data, np.where(part != k)[0])
        for i in np.where(part == k)[0]:
            alone[i] = max((rank for name, rank in data.alone[i] if name not in loud), default=0)
    return total, alone


def levels(data, total):
    import numpy as np
    return {name: float(np.quantile(total[data.y == 0], 1 - share)) for name, share in FALSE_ALARMS.items()}


def table(data, total, alone, limit):
    high = (total >= limit["HIGH"]) | (alone >= 3)
    medium = (total >= limit["MEDIUM"]) | data.serious | (alone >= 2)
    print("%-46s %6s %7s %7s" % ("source", "skills", "HIGH+", "MEDIUM+"))
    for label, title in ((1, "malicious"), (0, "ordinary")):
        mine = data.y == label
        for name, use in [(title, mine)] + [("  " + s, mine & (data.source == s)) for s, n in
                                            collections.Counter(data.source[mine]).most_common() if n >= 20]:
            print("%-46s %6d %6.1f%% %6.1f%%" % (name[:46], use.sum(), 100 * high[use].mean(), 100 * medium[use].mean()))


def main(argv):
    if len(argv) == 3 and argv[0] == "scan":
        return scan(argv[1], argv[2])
    if len(argv) != 2 or argv[0] not in ("try", "write"):
        sys.exit(__doc__)
    data = Data(argv[1])
    total, alone = held_back(data)
    limit = levels(data, total)
    table(data, total, alone, limit)
    if argv[0] == "write":
        import numpy as np
        weights, bias = learn(data, np.arange(len(data.y)))
        # The limits come from skills that were held back. On skills the weights have seen, everything looks better than it is.
        out = {"noisy": sorted(noisy(data, range(len(data.y)))),
               "about": "Learned by benchmark/learn.py. Read by skillaudit/learned.py.",
               "learned": datetime.date.today().isoformat(), "scanner": __version__,
               "skills": {"malicious": int((data.y == 1).sum()), "ordinary": int((data.y == 0).sum())},
               "bias": round(bias, 4), "levels": {k: round(v, 4) for k, v in limit.items()},
               "weights": {name: round(float(w), 3) for name, w in zip(data.names, weights) if w >= 0.0005}}
        target = ROOT / "skillaudit" / "weights.json"
        target.write_text(json.dumps(out, indent=0, sort_keys=True) + "\n", encoding="utf-8")
        print("%d clues -> %s" % (len(out["weights"]), target))


if __name__ == "__main__":
    main(sys.argv[1:])
