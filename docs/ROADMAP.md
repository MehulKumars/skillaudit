# Roadmap

Ten milestones. Written on 31 December 2026, from measurements of this version and from what was published about attacks and
other scanners, and put into a new order the same day after a review: people first, then more features. What each release brought is in the [changelog](../CHANGELOG.md).

| | Milestone | Where it is |
|---|---|---|
| 1 | Catch what attackers do today | Done |
| 3 | Check a skill by its link | Done |
| 5 | A guard before the skill runs | Done |
| 6 | A public scoreboard, and fewer false alarms | Mostly done with 1.3.0: false alarms are fewer at every level. At MEDIUM there are still too many |
| 10 | Bring it to people | **Current** |
| 4 | One command to install | Works from this repository. The Python Package Index waits for a decision on the name |
| 7 | Follow the data | Python is done, JavaScript is not |
| 2 | A website that works on every screen | The layout is done, the first scan on a phone is too slow |
| 9 | Trust that lasts | Checking again on a schedule works. Nobody is told yet without setting that up |
| 8 | A second opinion on meaning | Not started. Last, because it is the largest, and users can say whether they want it |

## Where the project stands

| Question | Answer, 1 January 2027 |
|---|---|
| How much does it catch? | 72% of 1,000 malicious skills are rated HIGH or CRITICAL, with 5.7% false alarms on 647 ordinary ones. In [a test beside three others](../benchmark/results/scoreboard-2027-01.md) it has the best balance at HIGH. At MEDIUM or worse Cisco's has fewer false alarms: 16% against 34%. Of 95 skills with a hidden harmful helper, an attack of a new kind, it stops 44% |
| What gets past it? | Attacks written as ordinary words, data that passes through several files, text inside pictures, and most sentences that are not English |
| How do people reach it? | A download, a GitHub Action and a website. Since 1.2.0 also one command, a pasted link, and a Claude Code plugin |
| What is the website like? | It works and nothing leaves the page. It fits a phone, but a first scan takes 17 to 26 seconds on a simulated mid-range phone |
| Who else does this? | About ten GitHub projects have the same or nearly the same name. Large vendors (Cisco, Snyk, NVIDIA) have scanners too. [SkillTotal](https://www.skilltotal.ai/agent-skill-security) has a website, a guard and a GitHub Action as well, and takes the files on its server. [All eight open scanners in one test](https://adversa.ai/blog/agent-skill-scanners-bypass-eight-tested/) could be bypassed |

What is rare: it works offline without an AI model, it runs in a browser without an upload, and it publishes its own misses.

**Is that enough security?** Not alone. It stops about 7 of 10 malicious skills of known kinds, fewer of a new kind, and it cannot see what a skill does when it
runs. It is one layer, beside installing from people you know, reading what you install, and leaving the agent's permission
questions switched on.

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
**Tried on 31 December 2026** in Claude Code 2.1.358 on Linux: the harmful demo skill was blocked, and the agent said so. The clean one
loaded without a message, after a check of less than a tenth of a second.

### 6. A public scoreboard, and fewer false alarms

[Four open scanners on the same samples](../benchmark/results/scoreboard-2027-01.md), and one command to repeat it.

Since 1.3.0 a finding that honest skills show too no longer counts in full. It is weighed by what it meant in 8,876 public skills
([method](../benchmark/README.md#the-weights)). At HIGH that took a third of the false alarms away on skills from collections it had not seen.
**Still open:** at MEDIUM or worse 32% of ordinary skills are flagged, and security courses are flagged far more often than others.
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
(done).
**Done when** a harmful update of a demo skill is noticed without anyone asking.

### 10. Bring it to people

A scanner that nobody knows protects nobody. Before anybody is asked to try it:

- [x] It can be tried in one click, without an account: the website.
- [x] It is useful to people who have no suspicious skill at hand: the page for writing one, the course, the attack map.
- [x] False alarms and missed attacks can be reported with a form, and security problems in private.
- [x] The known ways round scanners are a test. One repair from it reaches users with 1.3.0, not before.
- [ ] Release 1.3.0, with fewer false alarms. The first people to come will scan their own skills.
- [ ] The name is decided, and the package is on the Python Package Index.
- [ ] The guard is in a folder of its own, with an icon and a README. The Claude plugin directory
  [reads the whole plugin folder](https://claude.com/docs/plugins/pre-submission-checklist), and today that is this repository with its
  imitations of malware.
- [ ] Listed on the GitHub Marketplace and in the Claude plugin directory.
- [ ] An article with the measurements: what 1,647 skills taught about scanners, with our own misses.

**Done when** ten people outside the project have used it and their problems are fixed or listed.

## Rules for every milestone

1. A number is measured, never estimated, and the samples of the public test are not read to write rules.
2. It ends with a release, tests, and documents that describe what exists.
3. The core stays free of dependencies, never runs what it scans, and never uses the network during a scan.

## Later, perhaps

- Text in pictures. Reading it needs a recognition library, and the scanner has no dependencies.
- A separate tool that runs a skill in a sealed container and watches what it does.
- The rules as YARA rules, for teams that already use YARA.
