# 0005. Which drawings a report has, and how it speaks about false alarms

Status: **in use** since 24 December 2026, still open to change.

## Context

The page needed drawings of the attacks that a scan finds: useful, pleasing to the eye, in the page's own
style, and honest about which findings can be false alarms.

A list of findings answers "what?". It does not answer "how do these belong together?", "where do I look
first?" and "how much should I believe this?". Each drawing answers one of those questions, and a drawing
that answers none was left out.

## Decision

| Drawing | Question | Made from |
|---|---|---|
| Attack path: a line per file, a column per stage, a stroke through the squares of one chain | How would it play out? | category, file and line of each finding, and the parts that skillaudit lists for a chain |
| Marked pages: each file as a small page | Where do I look first? | the length of each line, and the lines with findings |
| How sure is this: a hundred squares, and two marks per rule | Can this be a false alarm? | measurements, see below |
| Stages in the table of several skills | Which of these do what? | the worst finding per stage |
| One file, two readings, on the first page | Why check at all? | an invented example |

The six stages (lure, hide, run, reach, send, stay) are ours. They follow the order of MITRE ATT&CK's
tactics, in plain words and fewer of them. A finding whose category has no stage is not drawn, and is
still in the list below.

**False alarms are shown as measured odds, not as an opinion.** skillaudit gives each finding a
confidence, but that is the author's judgement. Next to it the page now shows in how many ordinary and in
how many malicious skills the same rule fired. A rule that ordinary skills trigger nearly as often is
called weak, even when its severity is critical. Each rule is counted apart for each severity, because the
scanner is milder where it knows more: an official installer is not the same finding as an unknown address.

- Ordinary skills: 647 from eleven public collections, kept apart from the start and never used to tune a
  rule. 832 copies of one template are left out, because they would drown the rest.
- Malicious skills: a random sample from [MaliciousSkillBench](https://github.com/protectskills/MaliciousSkillBench)
  (Apache-2.0 code, CC BY 4.0 metadata). These 1,000 were never read to improve a rule. One check was improved after
  reading 500 others from the same collection, and the same families turn up in both. So the odds for
  "Decode-then-execute" flatter that check. The collection names its folders by number and
  leaves some files out, so each sample is scanned under its own name, and the three rules that would only judge the
  packaging have no odds.
- Made by `benchmark/evidence.py` in the skillaudit repository. The numbers belong to one version of the
  scanner, so they are made again with every new one.

## Options that were not taken

- **A chart library.** It would add more code than the whole page has, with a look of its own. The drawings
  are plain SVG and CSS, about 25 kB of source.
- **A network graph or a radar chart.** They look busy, and say less than a line from left to right.
- **A single "probability that this is malicious".** It depends on how many skills in the world are
  malicious, which nobody knows.

## What it costs

- The measured odds describe the skills that were tried. "Ordinary" was taken from the collections' good
  name, not checked by hand one by one, and malicious samples from a benchmark are not the attacks of
  tomorrow. The page says "odds, not proof".
- The scanner keeps the first 800 lines of a file, so the rest of a longer page is hatched. Marks are shown
  wherever they are.
