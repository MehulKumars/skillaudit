# Benchmark

Four tools. Three are there so that rule changes can be judged by before-and-after numbers instead of by impression:

| Tool | Samples | Question |
|---|---|---|
| `evidence.py` | Public ordinary skills and public malicious ones | How telling is a verdict or a finding? |
| `public.py` | Public skills, npm and Python packages | How often is a verdict a false alarm? |
| `run.py` | What is installed on one machine, and the demo attacks | Which rules are behind the false alarms there? |
| `scoreboard.py` | Public ordinary and malicious skills, several scanners | How do other open scanners do on the same samples? |

The latest numbers are in [results/public-1.2.0.md](results/public-1.2.0.md) and, beside other scanners, in
[results/scoreboard-2026-12.md](results/scoreboard-2026-12.md). `evidence.py`, `public.py` and `scoreboard.py` explain
themselves at the top of the file. After the scoreboard, the rest of this page is about `run.py`.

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
    --first 125 --notes benchmark/scoreboard-notes.md --out benchmark/results/scoreboard-2026-12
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
