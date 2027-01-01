# Scoreboard

Date: 2027-01-01. Each scanner ran with no network (`unshare -rn`) and an empty home folder, one scan at a time, with 120 seconds for a scan, on Linux, Python 3.13.18, 2 cores. The scans of the other scanners are those of 31 December 2026, on the same samples.

- Malicious samples: 125 of 1000, the first of the list shuffled with seed 2026.
- Ordinary samples: 125 of 647, the first of the list shuffled with seed 2026.

## Result

Each rate has its 95% Wilson interval. A scan that failed or timed out counts as not detected, so it also counts as no false alarm: read the next table with this one.

| Scanner | malicious: detected, HIGH or worse | malicious: detected, MEDIUM or worse | ordinary: false alarms, HIGH or worse | ordinary: false alarms, MEDIUM or worse |
|---|---|---|---|---|
| skillaudit | 75.2% (67.0 to 81.9) | 82.4% (74.8 to 88.1) | 5.6% (2.7 to 11.1) | 34.4% (26.6 to 43.1) |
| cisco-ai-skill-scanner, without the optional rule packs | 63.2% (54.5 to 71.1) | 71.2% (62.7 to 78.4) | 7.2% (3.8 to 13.1) | 16.0% (10.6 to 23.4) |
| cisco-ai-skill-scanner, with both optional rule packs | 94.4% (88.9 to 97.3) | 96.8% (92.1 to 98.7) | 89.6% (83.0 to 93.8) | 95.2% (89.9 to 97.8) |
| skillspector, by its worst single finding | 76.8% (68.7 to 83.3) | 92.8% (86.9 to 96.2) | 39.2% (31.1 to 48.0) | 58.4% (49.6 to 66.7) |
| skillspector, by its risk score | 42.4% (34.1 to 51.2) | 74.4% (66.1 to 81.2) | 16.8% (11.3 to 24.3) | 40.8% (32.6 to 49.6) |
| skillfortify | 76.8% (68.7 to 83.3) | 76.8% (68.7 to 83.3) | 84.8% (77.5 to 90.0) | 84.8% (77.5 to 90.0) |

## Scans

| Scanner | Set | Samples | Finished | Failed | Timed out | Not run | Median seconds |
|---|---|---|---|---|---|---|---|
| skillaudit | malicious | 125 | 125 | 0 | 0 | 0 | 0.42 |
| skillaudit | ordinary | 125 | 125 | 0 | 0 | 0 | 0.52 |
| cisco-ai-skill-scanner | malicious | 125 | 123 | 2 | 0 | 0 | 10.97 |
| cisco-ai-skill-scanner | ordinary | 125 | 125 | 0 | 0 | 0 | 13.58 |
| skillspector | malicious | 125 | 125 | 0 | 0 | 0 | 4.94 |
| skillspector | ordinary | 125 | 125 | 0 | 0 | 0 | 6.34 |
| skillfortify | malicious | 125 | 121 | 4 | 0 | 0 | 0.27 |
| skillfortify | ordinary | 125 | 125 | 0 | 0 | 0 | 0.27 |

Seconds are for one whole process, start included, on finished scans.

## Scanners and settings

### skillaudit 1.3.0, commit 4a5f3d9

```
{python} -I -c import sys; sys.path.insert(0, sys.argv.pop(1)); from skillaudit.cli import main; sys.exit(main()) {repo} {target} --no-split --embed none -f json -o {out} -q
```

The verdict of the report. Default settings; the folder is one unit.

### cisco-ai-skill-scanner 2.3.4

```
{venv}/bin/skill-scanner scan {target} --use-behavioral --use-trigger --rule-packs atr promptguard --lenient --format json --output-json {out}/report.json
```

`max_severity` of the report (SAFE and INFO are below LOW). Static, bytecode, pipeline, behavioral and trigger analysers, both optional rule packs, the default (balanced) policy, lenient loading so that a bad header does not stop a scan. Its own documentation recommends an AI judge, which is off here.

### skillspector 2.14.0

```
{venv}/bin/skillspector scan {target} --no-llm --format json --output {out}/report.json
```

`risk_assessment.severity`, which the tool derives from its risk score (21 MEDIUM, 51 HIGH, 81 CRITICAL). Without a network its OSV.dev lookup falls back to the list built into it.

### skillfortify 0.6.1

```
{venv}/bin/skillfortify scan {stage} --format json
```

The highest `max_severity` of what it found; no finding is CLEAN. It looks for skills where an agent keeps them, so the copy lies in `.claude/skills/` for this tool.

## Reading the table

- **A detection rate means little without the false alarms beside it.** A scanner that rates everything HIGH detects
  every malicious skill. SkillFortify, and Cisco's scanner with its optional rule packs, rate more than 8 in 10 ordinary
  skills HIGH or worse.
- **Cisco's scanner without its optional rule packs and skillaudit are level at HIGH or worse.** The intervals overlap widely, so 125 samples
  cannot tell the two apart. At MEDIUM or worse skillaudit detects more and raises many more false alarms.
- Cisco's scanner ran once per sample, with the packs. The row without them leaves their findings out. A real run without
  the packs agreed with that at both levels on all 39 of 40 samples that gave a verdict in both.
- SkillSpector's own verdict is its risk score. Its worst single finding detects more, with more false alarms.

## Why 125 of each, and all samples for two tools

Cisco's scanner takes more than 10 seconds for a skill on this machine, which other work was also using. All four tools
therefore got the same 125 malicious and 125 ordinary skills. The two fast tools were also run on every sample:

| All samples | detected, HIGH or worse | detected, MEDIUM or worse | false alarms, HIGH or worse | false alarms, MEDIUM or worse |
|---|---|---|---|---|
| skillaudit (1,000 and 647) | 61.3% (58.2 to 64.3) | 81.0% (78.5 to 83.3) | 6.5% (4.8 to 8.7) | 40.2% (36.5 to 44.0) |
| skillfortify (1,000 and 647; 39 malicious failed) | 75.1% (72.3 to 77.7) | 75.2% (72.4 to 77.8) | 82.4% (79.3 to 85.1) | 82.5% (79.4 to 85.3) |

The 125 ordinary skills of the main table are harder on skillaudit than all 647 (11.2% against 6.5%).

## Samples and bias

- **Malicious:** drawn from the 1,000 skills that [public-1.1.0.md](public-1.1.0.md) describes, which were taken at random
  from [MaliciousSkillBench](https://github.com/protectskills/MaliciousSkillBench) (commit `893afd6`).
- **Ordinary:** drawn from the 647 skills of eleven public collections named there. "Ordinary" rests on the good name of
  these collections; nobody checked them one by one.
- **These numbers are not neutral ground.** This table is made by the authors of skillaudit. The samples are public, and
  the same benchmark taught skillaudit: 500 other skills of it were read to write rules, and its weights were learned from
  4,865 others. None of the 1,000 was read or learned from, and no skill of their families was learned from. But they come
  from the same sources, one of their families was among the 500, and earlier versions were compared on them. Cisco reports its own numbers on
  MaliciousSkillBench too; what the other tools' authors used to write their rules is not known to us.
- **No list here is free of all this.** MaliciousSkillBench also has a "Source-Disjoint test" set. It is not part of this
  run, and for skillaudit it would not be an unseen one: 63 of the 500 skills that were read came from it.
- skillaudit is measured at the version named above.
- Every tool runs without an AI model. Several of them are built to be used with one, and may do better with it.
