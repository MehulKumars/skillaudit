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
