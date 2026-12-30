# Roadmap

Ten milestones, in the order in which they help most. Written on 31 December 2026, from measurements of this version and from
what was published about attacks and other scanners. What each release brought is in the [changelog](../CHANGELOG.md).

Release 1.2.0 completes milestones 1, 3, 4 and 5, and most of 7 and 9. **Current milestone: 6,** fewer false alarms.

## Where the project stands

| Question | Answer, 31 December 2026 |
|---|---|
| How much does it catch? | 61% of 1,000 malicious skills are rated HIGH or CRITICAL, with 6.5% false alarms on 647 ordinary ones. That is [level with Cisco's scanner](../benchmark/results/scoreboard-2026-12.md) and ahead of two others. On the hardest public test, the [Source-Disjoint set](https://github.com/protectskills/MaliciousSkillBench) of 839 malicious skills, it was **30%** before 1.2.0. The published results of three other scanners there are 25%, 2.5% and 0% |
| What gets past it? | Attacks written as ordinary words (20% caught in SkillHarm, the largest part of that set), data that passes through several files, text inside pictures, and most sentences that are not English |
| How do people reach it? | A download, a GitHub Action and a website. Since 1.2.0 also one command, a pasted link, and a Claude Code plugin |
| What is the website like? | It works and nothing leaves the page. It fits a phone, but a first scan takes 17 to 26 seconds on a simulated mid-range phone |
| Who else does this? | About ten GitHub projects have the same or nearly the same name. Large vendors (Cisco, Snyk, NVIDIA) have scanners too. [All eight open scanners in one test](https://adversa.ai/blog/agent-skill-scanners-bypass-eight-tested/) could be bypassed |

What is rare: it works offline without an AI model, it runs in a browser without an upload, and it publishes its own misses.

## The milestones

### 1. Catch what attackers do today

Rules and known indicators for the campaigns of late 2026, tests that rebuild those campaigns, and the two usual injection
phrases in the most common languages.
**Done when** every rebuilt campaign is rated HIGH or CRITICAL, false alarms on the 647 ordinary skills have not risen, and
1.2.0 is released and used by the website.

### 2. A website that works on every screen

**Decided:** the design stays. Repaired: nothing is wider than a phone's screen any more, controls are large enough for a finger,
and the page grows on very large screens.
**Still open:** a first scan on a simulated mid-range phone takes 17 to 26 seconds, depending on what else the test machine does.
Most of it is Python starting, not the download, so faster loading alone does not solve it.
**Done when** a first scan there takes less than 10 seconds.

### 3. Check a skill by its link

Most people have a link, not a folder. Paste a GitHub or skills.sh link on the site.
**Decided:** a sealed frame fetches the files from GitHub on request and is gone before the scan starts, so the page itself still
reaches no other server ([record](../web/docs/decisions/0006-fetching-a-skill-by-its-address.md)). GitHub sees which skill was asked
for. The command stays without any network code: `git clone` first, then scan.
**Done when** a public skill can be checked from its address in one step, and a failed download never looks like a clean result.

### 4. One command to install

`pipx install` and `uvx` instead of a download. That works now, straight from this repository. On PyPI the address would be a
name instead of a link. The name `skillaudit` was free there on 31 December and is taken on npm. The release workflow can publish
the package; the step is switched off.
**Decision:** keep the name, which many similar projects share, or take one of its own before anyone depends on it.
**Done when** one command runs it on Windows, macOS and Linux, and the package is published by GitHub with proof of its origin.

### 5. A guard before the skill runs

A Claude Code plugin with a hook that checks a skill before it is used and stops HIGH and CRITICAL ones, and a command that
checks every skill already on the computer.
**Done when** a harmful demo skill is stopped in a real session, an ordinary one is not delayed noticeably, and a broken
scanner never passes silently.

### 6. A public scoreboard, and fewer false alarms

[Four open scanners on the same samples](../benchmark/results/scoreboard-2026-12.md), and one command to repeat it. It shows what
comes next: at MEDIUM or worse skillaudit flags 4 of 10 ordinary skills, Cisco's scanner fewer than 2 of 10. Several rules fire on
good and bad skills alike and should count only together with something else. The 712 open rules that Cisco offers as an option
catch more but flag 9 of 10 ordinary skills, so each of their patterns is being tested alone.
**Done when** fewer than 2 of 10 ordinary skills get MEDIUM or worse without a loss at HIGH, and a change that catches less or raises
more false alarms is reported automatically.

### 7. Follow the data

A secret that is read in one Python file and sent from another is now followed and reported. On 1,000 malicious skills that adds
9 to the 604 that were rated HIGH or CRITICAL, with no new false alarm on 647 ordinary ones, and scans take less than half the time.
**Still open:** JavaScript, and the slowest skill (3.5 MB), which takes 9 to 13 seconds.
**Done when** the split examples in the tests are caught in JavaScript too, and no ordinary skill in the benchmark takes more than
10 seconds.

### 8. A second opinion on meaning

Rules cannot understand language, and that is the largest group of misses. An optional step hands the text to an AI model of the
user's choice, on their own computer or with their own key. It may add a warning. It can never lower a rating, because the
skill it reads can try to talk it round. The normal scan stays offline and without a model.
**Decision:** which models to support first.
**Done when** it finds clearly more of the misses in the benchmark, with the cost and the new false alarms published.

### 9. Trust that lasts

A skill can be clean today and harmful after an update. Compare installed skills with their last checked state on a schedule
([how](USAGE.md#check-again-on-a-schedule)), and keep the list of known indicators in a file that can be newer than the scanner
(done). Still open: text in pictures. Reading it needs a recognition library, and the scanner has no dependencies.
**Done when** a harmful update of a demo skill is noticed without anyone asking.

### 10. Bring it to people

Listing on the GitHub Marketplace and in plugin directories, forms for false alarms and missed attacks, an article about the
measurements, and a new film.
**Done when** ten people outside the project have used it and their problems are fixed or listed.

## Rules for every milestone

1. A number is measured, never estimated, and the samples of the public test are not read to write rules.
2. It ends with a release, tests, and documents that describe what exists.
3. The core stays free of dependencies, never runs what it scans, and never uses the network during a scan.

## Later, perhaps

- A separate tool that runs a skill in a sealed container and watches what it does.
- The rules as YARA rules, for teams that already use YARA.
