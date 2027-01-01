# Benchmark

Five tools. Three are there so that rule changes can be judged by before-and-after numbers instead of by impression:

| Tool | Samples | Question |
|---|---|---|
| `evidence.py` | Public ordinary skills and public malicious ones | How telling is a verdict or a finding? |
| `public.py` | Public skills, npm and Python packages | How often is a verdict a false alarm? |
| `run.py` | What is installed on one machine, and the demo attacks | Which rules are behind the false alarms there? |
| `scoreboard.py` | Public ordinary and malicious skills, several scanners | How do other open scanners do on the same samples? |
| `learn.py` | Thousands of public skills, malicious and ordinary | What is each kind of finding worth? It writes the scanner's weights |

The latest numbers are in [results/public-1.3.0.md](results/public-1.3.0.md) and, beside other scanners, in
[results/scoreboard-2027-01.md](results/scoreboard-2027-01.md). `evidence.py`, `public.py` and `scoreboard.py` explain
themselves at the top of the file. After the scoreboard, the rest of this page is about `run.py`.

## The weights

[How a verdict uses them](../docs/ARCHITECTURE.md#from-findings-to-a-verdict). `learn.py` makes them:

1. **Samples.** 4,865 malicious skills from eight sources of MaliciousSkillBench (at commit `893afd6`), at most three of one family for each source, and
   4,011 ordinary ones from 55 public collections. Every skill of the test sets was left out, and so was everything of the same
   family or with nearly the same text.
2. **Noise.** A rule is noisy when more than one ordinary skill shows it as a high or critical finding. Where malicious skills
   show it more than six times as often (mostly in code and in SKILL.md, hardly ever in documentation) it counts in full all the
   same. Medium findings are noisy when two ordinary skills of a thousand show them, unless malicious ones do so five times as
   often. Known malware, content that could not be read, and commands that wipe a disk are never noise.
3. **Weights.** A logistic regression on all clues, with weights that may not be negative. Each source counts by the square root
   of its size, so that a large one does not drown the small ones.
4. **Limits.** The sums that make MEDIUM, HIGH and CRITICAL are set so that the weights alone would raise 10%, 5% and 1% of the
   ordinary skills to them. These sums come from skills whose source the weights had not seen.

`python benchmark/learn.py try` holds whole sources back in turn and prints what the scanner does with them:

| | Skills | HIGH or CRITICAL | MEDIUM or worse |
|---|---|---|---|
| Malicious, all sources | 4,865 | 64.9% | 81.2% |
| The largest source (SRC001) | 2,711 | 52.6% | 74.5% |
| The second (SRC010) | 1,685 | 92.9% | 97.5% |
| SkillHarm (SRC009), when nothing of it is learned from | 197 | 21.8% | 64.5% |
| Ordinary, 55 collections | 4,011 | 7.8% | 22.1% |
| The same without weights: the most severe finding decides, as in 1.2.0 | 4,011 | 11.7% | 29.6% |

What weakens this: nobody checked the ordinary skills one by one, and the benchmark calls some skills malicious in which a reader finds
nothing harmful. Security courses show the attacks they teach, so they are still flagged most.

## The scoreboard

It runs skillaudit (this copy of the project), [Cisco's skill-scanner](https://github.com/cisco-ai-defense/skill-scanner),
[NVIDIA's SkillSpector](https://github.com/NVIDIA/skillspector) and [SkillFortify](https://github.com/qualixar/skillfortify)
on the same folders, each without a network and without an AI model. It needs Linux (`unshare`), and Python 3.12 or 3.13
for the other scanners.

1. Get the samples. Malicious: [MaliciousSkillBench](https://github.com/protectskills/MaliciousSkillBench) at commit
   `893afd6`. Ordinary: the eleven collections that [results/public-1.1.0.md](results/public-1.1.0.md) names. Which of
   their skills are used is in [results/public-1.1.0.json](results/public-1.1.0.json). Treat the malicious ones as
   malware: unpack them on a machine that you can throw away, and run nothing in them.
2. Write two lists, `malicious.txt` and `ordinary.txt`, with one sample folder per line.
3. Run one command. The first time it installs the other scanners from PyPI, at the versions named in the script.

```bash
python3 -I benchmark/scoreboard.py --install --malicious malicious.txt --ordinary ordinary.txt \
    --first 125 --notes benchmark/scoreboard-notes.md --out benchmark/results/scoreboard-2027-01
```

`--first 125` takes 125 of each list, shuffled with a fixed seed; leave it out to scan everything, which takes hours. A
stopped run carries on when you start it again. One line per scan, with the sample's path, goes to `benchmark/local/`,
which is not committed. The tables hold totals only. The order of the lines in your lists decides which samples `--first`
takes, so your selection can differ from ours unless the lists are in the same order.

> **Limit.** The malicious samples and the rules were written by the same author, so these numbers show that known
> techniques are covered. They are not a real-world detection rate. The legitimate samples are what was installed on
> one developer machine, so they over-represent browser automation, design skills and front-end packages.

## What it scans

| Side | Samples | Where they come from |
|---|---|---|
| Legitimate, named | Public packages and skills, reported by name | Folders listed in `samples.local.json` |
| Legitimate, local | Everything else on the machine (installed skills, node packages, ...) | Same file; reported only as group totals |
| Needs a human | Samples whose status is undecided | Same file; never counted as legitimate or malicious |
| Malicious | The demo skills from `tests/fixtures.py` | Built in a temporary folder and deleted afterwards |
| Size check | One legitimate package copied 1, 4 and 16 times; one demo with 0, 3 and 15 copies added | Built in a temporary folder |

Nothing scanned is ever executed. Every demo script starts with a stop line, and payload addresses are reserved
(`.invalid`, 203.0.113.0/24). Samples that are not on disk (for example a demo file that Windows Security deletes on
sight) are listed in every report, never silently skipped.

Local samples are split by a hash of their id into a tuning half and a held-back half. Held-back samples appear only as
totals and are not labelled, so they can show at the end whether changes generalise.

## Running it

```bash
cp benchmark/samples.example.json benchmark/samples.local.json   # then point it at folders on your machine
python benchmark/run.py --tag baseline-1.0.0                     # scan (parallel, cached by content)
python benchmark/run.py --tag baseline-1.0.0 --report            # rebuild reports after editing labels
python benchmark/run.py --spotcheck 20                           # draw labelled findings for a human check
```

Outputs:

- `results/<tag>.md`, `results/<tag>.json`, `results/<tag>-rules.md`: committed. Named samples in detail, local
  samples as totals, per-rule numbers from tuning samples only.
- `local/` (git-ignored): full detail including local sample names, the labelling worksheet, the spot-check list and
  the scan cache.

## Labels

CRITICAL and HIGH findings on legitimate tuning samples are labelled in `labels.json` (named samples) and
`local/labels.local.json` (local samples):

- **wrong match**: the matched text is not what the rule describes.
- **real but normal here**: true, and expected for this kind of tool.
- **needs a human**: could not be decided without more review.

A CRITICAL verdict on a legitimate sample always counts as a false alarm, whatever its labels. A rule that no malicious
sample triggers is reported as **unknown**: the benchmark cannot show whether changing it stops real detections.
Rules covered only by the pattern tests in `tests/test_rule_patterns.py` are reported as **pattern-tested**.
