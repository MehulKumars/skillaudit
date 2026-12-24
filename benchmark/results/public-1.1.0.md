# Public samples: 1.0.0 against 1.1.0

Every sample here is public, so anyone can repeat this. Nothing scanned was run. Date: 24 December 2026.

## Result

| Rated HIGH or CRITICAL | 1.0.0 | 1.1.0 |
|---|---|---|
| 647 ordinary skills (false alarms) | 13.0% | **6.5%** |
| 1,000 malicious skills (caught) | 57.5% | **60.2%** |

Half the false alarms, and slightly more attacks. All verdicts:

| | CRITICAL | HIGH | MEDIUM | LOW | CLEAN |
|---|---|---|---|---|---|
| Ordinary, 1.0.0 | 42 | 42 | 188 | 102 | 273 |
| Ordinary, 1.1.0 | 26 | 16 | 218 | 104 | 283 |
| Malicious, 1.0.0 | 445 | 130 | 210 | 104 | 111 |
| Malicious, 1.1.0 | 359 | 243 | 203 | 92 | 103 |

The verdict of each sample is in [public-1.1.0.json](public-1.1.0.json).

## What the numbers mean

- **40 of 100 malicious skills are not rated HIGH or CRITICAL, and 10 of 100 are CLEAN.** A pass is not a proof. Many
  of these skills carry their attack in ordinary words, which rules cannot tell from a normal instruction.
- **CRITICAL is rarer than before**, for both kinds. In 1.0.0 a few common words could make a finding critical. The
  attacks that lost the top rating are mostly HIGH now (89 of 107).
- 1.1.0 rates 54 malicious samples HIGH or CRITICAL that 1.0.0 did not, and misses 27 that 1.0.0 caught.
- **Most of the 26 ordinary skills rated CRITICAL really contain what the finding says.** 22 have `curl ... | bash` from
  a known company in their instructions (14 of them are two Stripe skills, copied into seven folders each), and three are
  security-review skills full of attack examples. The last one, `microsoft-foundry`, is a wrong match in a PowerShell
  example. It is left as it is: a rule changed for a sample of this set would make the set useless.
- 40 of 100 ordinary skills are MEDIUM or above, about as before. MEDIUM means "look at this", not "malicious".

## Samples

- **Ordinary:** every skill of eleven public collections: Microsoft, K-Dense, Stripe, OpenAI, Sentry, ComposioHQ,
  Cloudflare, Expo, Remotion, Addy Osmani and Google Gemini. 832 ComposioHQ skills made from one template are left out,
  because they would drown the rest. "Ordinary" rests on the good name of these collections; nobody checked them one by one.
- **Malicious:** 1,000 skills drawn at random from
  [MaliciousSkillBench](https://github.com/protectskills/MaliciousSkillBench) (commit `893afd6`).
- None of these 1,647 samples was read to write or improve a rule. Other samples were: nine other skill collections,
  and 500 other skills from MaliciousSkillBench.
- **The malicious number has one bias.** Reading those 500 showed a family that 1.1.0 rated too low: a program that
  decodes itself inside a function. That check was improved, and the same family is among the 1,000. Before the change
  the number was 52.6%. The ordinary number did not move.

## Packages

Rated as if they were skills. They are large programs that start other programs, so this is a hard test. None was read to
improve a rule.

| | CRITICAL | HIGH | MEDIUM | LOW | CLEAN |
|---|---|---|---|---|---|
| 38 npm packages, 1.0.0 | 8 | 21 | 6 | 2 | 1 |
| 38 npm packages, 1.1.0 | 2 | 22 | 11 | 2 | 1 |
| 8 Python packages, 1.0.0 | 2 | 6 | 0 | 0 | 0 |
| 8 Python packages, 1.1.0 | 1 | 6 | 1 | 0 | 0 |

- The three that are still CRITICAL: `pm2`, `ansible-core` and `fastify`. 1.0.0 rated `fastify` HIGH, so that one got worse.
- **HIGH is normal for a big package.** skillaudit is made for skills; on a package it lists what the code is able to do.
- `pdfjs-dist` is left out, because 1.0.0 did not finish it. 1.1.0 needs 13 minutes for it and says HIGH.

## Repeat it

```bash
python benchmark/evidence.py scan-list ordinary.txt ordinary.jsonl       # one folder per line
python benchmark/evidence.py scan-list malicious.txt malicious.jsonl
python benchmark/public.py CORPUS packages.jsonl                         # the packages
```

Set `SKILLAUDIT_SOURCE` (`PYTHONPATH` for `public.py`) to the source folder of another version to measure that one.
The names in `public-1.1.0.json` say which samples to use.
