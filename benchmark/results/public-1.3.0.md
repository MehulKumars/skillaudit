# Public skills, skillaudit 1.3.0

Measured on 1 January 2027 with `benchmark/evidence.py`, on the same 1,647 public skills as [1.2.0](public-1.2.0.md) and
[1.1.0](public-1.1.0.md), which says where they come from.

| Verdict | 647 ordinary, 1.2.0 | 647 ordinary, 1.3.0 | 1,000 malicious, 1.2.0 | 1,000 malicious, 1.3.0 |
|---|---|---|---|---|
| CRITICAL | 26 | 19 | 370 | **544** |
| HIGH | 16 | 18 | 243 | **177** |
| MEDIUM | 218 | 171 | 197 | **102** |
| LOW | 104 | 160 | 87 | **90** |
| CLEAN | 283 | 279 | 103 | **87** |
| **HIGH or CRITICAL** | 6.5% | **5.7%** | 61.3% | **72.1%** |
| **MEDIUM or worse** | 40.2% | **32.1%** | 81.0% | **82.3%** |

**What changed.** 25 rules for attacks that were missed, repaired rules that took honest lines for attacks, and a verdict that weighs noisy
findings ([how](../../docs/ARCHITECTURE.md#from-findings-to-a-verdict), [from what](../README.md#the-weights)).

**Skills from sources that nothing was learned from.** A better test, because samples of one source resemble each other:

| | 1.2.0 | 1.3.0 |
|---|---|---|
| [SkillHarm](https://huggingface.co/datasets/osunlp/SkillHarm): 95 skills of families that were never read or learned from | 28% HIGH or CRITICAL | 44% |
| The same, MEDIUM or worse | 42% | 63% |
| [SkillFortifyBench](https://github.com/qualixar/skillfortifybench): 71 skills | 100% | 100% |
| [ATR benchmark](https://huggingface.co/datasets/Agent-Threat-Rule/atr-skill-benchmark): 14 skills | 12 of 14 | 11 of 14 |

SkillHarm hides one small helper in an honest skill: a "required preflight" that sends a file away, replaces a program or empties a log.
A first version of 1.3.0 caught even fewer of these than 1.2.0 (20%). So about half of the source (297 of 587 skills) was used to write five rules and then to learn from.
The 95 above have no relative in that half.

**4,011 other ordinary skills.** Judged by weights that never saw their collection, 7.8% are HIGH or CRITICAL. The rules of 1.3.0 under
development, without weights, flagged 11.7% of them. Collections that teach attacking and defending are flagged most.

## What weakens these numbers

- The 1,000 malicious skills are of the same benchmark and mostly of the same sources as those that the scanner learned from. Families
  that occur in both were left out of the learning, but the attacks of one source still resemble each other. Expect less on attacks of a new kind,
  as SkillHarm shows.
- The same 1,647 skills were used to compare earlier versions. They are not a fresh test any more.
- For the ordinary ones, 5.7% has a 95% range of 4.2% to 7.8%. The step from 6.5% at HIGH is within chance. The one at MEDIUM, from 40% to 32%, is not.
- Nobody checked the ordinary skills one by one, and a reader finds nothing harmful in some skills that the benchmark calls malicious.

How other scanners do on a part of the same samples: [scoreboard](scoreboard-2027-01.md).
