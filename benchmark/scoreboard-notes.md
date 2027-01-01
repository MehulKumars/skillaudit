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
