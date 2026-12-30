# Scoreboard

Date: 2026-12-31. Each scanner ran with no network (`unshare -rn`) and an empty home folder, one scan at a time, with 120 seconds for a scan, on Linux, Python 3.13.18, 2 cores.

- Malicious samples: 125 of 1000, the first of the list shuffled with seed 2026.
- Ordinary samples: 125 of 647, the first of the list shuffled with seed 2026.

## Result

Each rate has its 95% Wilson interval. A scan that failed or timed out counts as not detected, so it also counts as no false alarm: read the next table with this one.

| Scanner | malicious: detected, HIGH or worse | malicious: detected, MEDIUM or worse | ordinary: false alarms, HIGH or worse | ordinary: false alarms, MEDIUM or worse |
|---|---|---|---|---|
| skillaudit | 62.4% (53.7 to 70.4) | 81.6% (73.9 to 87.4) | 11.2% (6.8 to 17.9) | 40.8% (32.6 to 49.6) |
| cisco-ai-skill-scanner | 94.4% (88.9 to 97.3) | 96.8% (92.1 to 98.7) | 89.6% (83.0 to 93.8) | 95.2% (89.9 to 97.8) |
| skillspector | 42.4% (34.1 to 51.2) | 74.4% (66.1 to 81.2) | 16.8% (11.3 to 24.3) | 40.8% (32.6 to 49.6) |
| skillfortify | 76.8% (68.7 to 83.3) | 76.8% (68.7 to 83.3) | 84.8% (77.5 to 90.0) | 84.8% (77.5 to 90.0) |

The same scans, read another way:

| Scanner | malicious: detected, HIGH or worse | malicious: detected, MEDIUM or worse | ordinary: false alarms, HIGH or worse | ordinary: false alarms, MEDIUM or worse |
|---|---|---|---|---|
| cisco-ai-skill-scanner, without the optional rule packs | 63.2% (54.5 to 71.1) | 71.2% (62.7 to 78.4) | 7.2% (3.8 to 13.1) | 16.0% (10.6 to 23.4) |
| skillspector, by the worst single finding instead of the risk score | 76.8% (68.7 to 83.3) | 92.8% (86.9 to 96.2) | 39.2% (31.1 to 48.0) | 58.4% (49.6 to 66.7) |

## Scans

| Scanner | Set | Samples | Finished | Failed | Timed out | Not run | Median seconds |
|---|---|---|---|---|---|---|---|
| skillaudit | malicious | 125 | 125 | 0 | 0 | 0 | 0.47 |
| skillaudit | ordinary | 125 | 125 | 0 | 0 | 0 | 0.63 |
| cisco-ai-skill-scanner | malicious | 125 | 123 | 2 | 0 | 0 | 10.97 |
| cisco-ai-skill-scanner | ordinary | 125 | 125 | 0 | 0 | 0 | 13.58 |
| skillspector | malicious | 125 | 125 | 0 | 0 | 0 | 4.94 |
| skillspector | ordinary | 125 | 125 | 0 | 0 | 0 | 6.34 |
| skillfortify | malicious | 125 | 121 | 4 | 0 | 0 | 0.27 |
| skillfortify | ordinary | 125 | 125 | 0 | 0 | 0 | 0.27 |

Seconds are for one whole process, start included, on finished scans.

## Scanners and settings

### skillaudit 1.1.1, commit 9cbdb01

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
  every malicious skill. With the settings of the main table, two of the four rate more than 8 in 10 ordinary skills HIGH
  or worse.
- **Cisco's scanner without its optional rule packs does at least as well as skillaudit here.** At HIGH or worse it
  detected 63.2% with 7.2% false alarms, and skillaudit 62.4% with 11.2%. The intervals overlap widely, so this sample
  cannot tell the two apart. With the packs, which the main table uses as the strongest setting, it detects far more and
  also flags 89.6% of the ordinary skills. That reading leaves the packs' findings out of the same scans; a real run
  without the packs agreed with it at both levels on all 39 of 40 samples that gave a verdict in both.
- At MEDIUM or worse Cisco's scanner without the packs raises fewer false alarms than skillaudit (16.0% against 40.8%),
  and detects less (71.2% against 81.6%).
- How SkillSpector is read matters too: its risk score and its worst single finding give very different rates.

## Why 125 of each, and all samples for two tools

Cisco's scanner takes more than 10 seconds for a skill on this machine, which other work was also using. All four tools
therefore got the same 125 malicious and 125 ordinary skills. The two fast tools were also run on every sample:

| All samples | detected, HIGH or worse | detected, MEDIUM or worse | false alarms, HIGH or worse | false alarms, MEDIUM or worse |
|---|---|---|---|---|
| skillaudit (1,000 and 647) | 60.4% (57.3 to 63.4) | 80.5% (77.9 to 82.8) | 6.5% (4.8 to 8.7) | 40.2% (36.5 to 44.0) |
| skillfortify (1,000 and 647; 39 malicious failed) | 75.1% (72.3 to 77.7) | 75.2% (72.4 to 77.8) | 82.4% (79.3 to 85.1) | 82.5% (79.4 to 85.3) |

The 125 ordinary skills of the main table are harder on skillaudit than all 647 (11.2% against 6.5%).

## Samples and bias

- **Malicious:** drawn from the 1,000 skills that [public-1.1.0.md](public-1.1.0.md) describes, which were taken at random
  from [MaliciousSkillBench](https://github.com/protectskills/MaliciousSkillBench) (commit `893afd6`).
- **Ordinary:** drawn from the 647 skills of eleven public collections named there. "Ordinary" rests on the good name of
  these collections; nobody checked them one by one.
- **These numbers are not neutral ground.** This table is made by the authors of skillaudit. The samples are public, and
  500 other skills of MaliciousSkillBench were read to write skillaudit's rules. None of the 1,000 was read, but one family
  that showed up in those 500 is also among the 1,000, and a check was improved for it. Cisco reports its own numbers on
  MaliciousSkillBench too; what the other tools' authors used to write their rules is not known to us.
- **No list here is free of all this.** MaliciousSkillBench's "Source-Disjoint test" set, which was never used for our
  rules, is not part of this run.
- skillaudit is measured at the commit named below, which has rules that 1.1.0 did not have; see the changelog.
- Every tool runs without an AI model. Several of them are built to be used with one, and may do better with it.
