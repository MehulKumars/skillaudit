<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/logo-dark.svg">
  <img src="docs/images/logo-light.svg" width="88" alt="">
</picture>

# skillaudit

**Check an AI-agent skill for malware and hidden instructions before you install it.**

[![Tests](https://github.com/MehulKumars/skillaudit/actions/workflows/tests.yml/badge.svg)](https://github.com/MehulKumars/skillaudit/actions/workflows/tests.yml)
[![Release](https://img.shields.io/github/v/release/MehulKumars/skillaudit?color=1f2328)](https://github.com/MehulKumars/skillaudit/releases/latest)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-1f2328)
[![License: MIT](https://img.shields.io/badge/license-MIT-1f2328)](LICENSE)

**[Try it in your browser](https://mehulkumars.github.io/skillaudit/)**

[Quick start](#quick-start) · [Architecture](#architecture) · [Security](#security) · [How good is it?](#how-good-is-it) · [Documentation](docs/README.md)

<img src="https://raw.githubusercontent.com/MehulKumars/skillaudit/media/preview.gif" width="880" alt="The film: the browser version's front page; a skill that says it reviews code; one command; the report's verdict, Do not install; the four lines that make the attack; the report's drawing of it; and how often the scanner is right.">

[The film with sound](https://github.com/MehulKumars/skillaudit/raw/media/skillaudit-demo.mp4) (download, 34 seconds). It opens on the [browser version](https://mehulkumars.github.io/skillaudit/).

</div>

## Why

A skill is a folder with a `SKILL.md` that tells an AI agent how to do a job. The agent follows it with **your** rights: your
files, your terminal, your keys. Attackers know that. One campaign, ClawHavoc, put more than 1,100 malicious skills on a
public marketplace. Another study found critical problems in 13.4% of 3,984 skills ([sources](docs/THREAT-CATALOG.md)).

You cannot check a skill by looking at it, because the agent reads things you do not see: comments, invisible characters,
encoded commands, scripts three folders down. skillaudit reads all of it and tells you what it found, in which line, and why
it matters.

- **On your computer,** also in the browser. No upload, no account, and no AI model that a skill could talk into a good verdict.
- **Without running anything.** The skill is only read.
- **In one file.** Python 3.9 or newer is all it needs.

## Quick start

**In your browser.** Open [the site](https://mehulkumars.github.io/skillaudit/) and drop a skill on it. You can also paste
its GitHub address. Nothing to install, and your files never leave the page. [How that is enforced](web/README.md#nothing-leaves-the-page-and-how-that-is-enforced).

**Writing a skill yourself?** The [editor](https://mehulkumars.github.io/skillaudit/write.html) shows what an agent sees of it, and what
would get it flagged.

**On your computer.** It checks more, such as links and file permissions, and has no limit of 10 MB. One command installs it,
on Windows, macOS and Linux, with [pipx](https://pipx.pypa.io) or [uv](https://docs.astral.sh/uv/):

```bash
pipx install https://github.com/MehulKumars/skillaudit/archive/refs/tags/v1.zip        # or: uv tool install
skillaudit path/to/skill               # one skill: a folder, a SKILL.md, a .zip or a .skill
skillaudit --discover                  # every skill installed on this computer
```

Without pipx or uv, download `skillaudit.pyz` from the [latest release](https://github.com/MehulKumars/skillaudit/releases/latest)
and write `python skillaudit.pyz` instead of `skillaudit`.

**In Claude Code.** The [guard](docs/GUARD.md) checks a skill at the moment Claude is about to use it, and stops the dangerous ones:
`/plugin marketplace add MehulKumars/skillaudit`, then `/plugin install skillaudit-guard@skillaudit`.

It works with skills for Claude Code, Codex, Cursor, Gemini, OpenClaw and others. All options are in [Usage](docs/USAGE.md).

> [!IMPORTANT]
> **Still on 1.0.0? Please update.** It can rate a dangerous skill CLEAN, and it copies secrets into its reports.
> [What changed](CHANGELOG.md)

## What you get

A verdict, the attack in plain words, and every finding with its file, line and evidence.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/report-dark.png">
  <img alt="The HTML report on a malicious demo skill: the verdict Do not install, risk 99 of 100, and the attack drawn as a line from the SKILL.md to the script that sends the keys away" src="docs/images/report-light.png">
</picture>

| Report | For | What is special about it |
|---|---|---|
| `report.html` | People | The verdict first, then the attack step by step. One page that loads nothing from the internet |
| `report.md` | People and LLMs | Quotes the skill so that its text cannot give orders to the model that reads it |
| `report.json` | Scripts | Everything, as structured data |
| `report.sarif` | Code scanning | Findings appear on the lines they are about, on GitHub or in an editor |

**On every push.** The [GitHub Action](docs/GITHUB-ACTION.md) scans the skills in a repository and fails on HIGH and CRITICAL:

```yaml
- uses: MehulKumars/skillaudit@v1
```

**After you approved a skill.** A [lockfile](docs/USAGE.md#pin-what-you-reviewed) records what you reviewed and shows when a
file changes later.

## Architecture

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/architecture-dark.svg">
  <img alt="A skill goes through seven steps: list, identify, analyse, manifest, correlate, judge and clean. Archive members and decoded text go round again. Reports come out as Markdown, HTML, JSON and SARIF, with an exit code" src="docs/images/architecture-light.svg">
</picture>

Two ideas do most of the work.

**It follows the data, not the spelling.** A download that is run can be written in endless ways. skillaudit reads the
commands and keeps track of which files and variables hold downloaded data, until something runs it or nothing does.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/dataflow-dark.svg">
  <img alt="curl writes /tmp/s, mv moves the mark to /tmp/t, and running /tmp/t is a finding. A downloaded JSON file that is only read by jq is not" src="docs/images/dataflow-light.svg">
</picture>

**It looks for attacks, not for keywords.** Many good programs read a key, and many send data. One short script that does both,
in a skill that only claims to check code style, is another matter.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/chain-dark.svg">
  <img alt="Reading an SSH key and sending data out in the same script become one critical attack chain" src="docs/images/chain-light.svg">
</picture>

More in [Architecture](docs/ARCHITECTURE.md): each step, each module, the score, and how a release is built.

## Security

### Seven layers of detection

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/layers-dark.svg">
  <img alt="Seven layers: files, hidden text, decoding, patterns, data flow, manifest and correlation. All lead to one verdict" src="docs/images/layers-light.svg">
</picture>

What each layer looks for, with real attacks as examples: [Detection](docs/DETECTION.md).

### The scanner protects itself, and you

Its input is written by an attacker, so the scanner is a target too.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/boundaries-dark.svg">
  <img alt="The skill is not trusted. The scanner reads it in memory, analyses it as text and cleans all output. Settings come only from the user. There is no connection to the internet and nothing is started" src="docs/images/boundaries-light.svg">
</picture>

| | Boundary | The rule |
|---|---|---|
| **1** | What comes in | Read in memory, within limits. Never run, never unpacked to disk, no link followed |
| **2** | What goes out | Secrets masked, invisible characters written out, quoted text unable to give orders |
| **3** | What changes the result | Only your own settings. A skill cannot switch off a check |
| **4** | What never happens | No connection, no program started. [A test](tests/test_promises.py) checks this for every module |

Attackers, promises and known gaps: [Security model](docs/SECURITY-MODEL.md). Found a hole? Please report it
[privately](SECURITY.md).

## How good is it?

Measured on 1,647 public skills. None of them was read to write a rule or learned from. But they come from the same collections as
those that were, and earlier versions were compared on them, so they are not a fresh test any more.

| Rated HIGH or CRITICAL | 1.0.0 | 1.1.0 | 1.2.0 | 1.3.0 |
|---|---|---|---|---|
| 1,000 malicious skills (caught) | 57.5% | 60.2% | 61.3% | **72.1%** |
| 647 ordinary skills (false alarms) | 13.0% | 6.5% | 6.5% | **5.7%** |

**Beside others,** on 125 malicious and 125 ordinary skills of these, all offline and without an AI model:

| Rated HIGH or worse | Caught | False alarms |
|---|---|---|
| **skillaudit 1.3.0** | 75% | 6% |
| Cisco skill-scanner, without its optional rule packs | 63% | 7% |
| Cisco skill-scanner, with both of them | 94% | 90% |
| NVIDIA SkillSpector, its risk score | 42% | 17% |
| SkillFortify | 77% | 85% |

With so few samples each number can be off by about 8 points. At MEDIUM or worse, Cisco's scanner without the packs raises fewer false alarms: 16%
against our 34%.
[All settings, and how to repeat it](benchmark/results/scoreboard-2027-01.md).

**New kinds of attack are harder.** Of 95 skills that hide one harmful helper in honest work ([SkillHarm](https://huggingface.co/datasets/osunlp/SkillHarm)),
from families the scanner had never seen, it rates 44% HIGH or worse, and 63% at least MEDIUM.

**So a pass is not a proof.** About 3 of 10 malicious skills get no HIGH, and 1 of 11 is rated CLEAN. Many of those attack in
ordinary sentences, which no rule can tell from a normal instruction. Read what a skill tells your agent to do, and give the
agent no more access than the job needs.

[How far to trust a verdict](docs/ASSURANCE.md) explains what each verdict means, what the scanner cannot see, and what to do
on top of it. The full record has every number ([1.3.0](benchmark/results/public-1.3.0.md)) and what weakens it
([1.1.0](benchmark/results/public-1.1.0.md)).

## Documentation

| Use it | Judge it | Understand it |
|---|---|---|
| [Usage](docs/USAGE.md) | [How far to trust a verdict](docs/ASSURANCE.md) | [Architecture](docs/ARCHITECTURE.md) |
| [Browser version](web/README.md) | [Security model](docs/SECURITY-MODEL.md) | [Detection](docs/DETECTION.md) |
| [GitHub Action](docs/GITHUB-ACTION.md) | [Benchmark](benchmark/results/public-1.3.0.md) | [Rule catalog](docs/RULES.md) |
| [Changelog](CHANGELOG.md) | [Security policy](SECURITY.md) | [Threat catalog](docs/THREAT-CATALOG.md) |
| [Contributing](CONTRIBUTING.md) | [Roadmap](docs/ROADMAP.md) | [Course: how it all works](docs/COURSE.md) |
| [Guard for Claude Code](docs/GUARD.md) | [Scoreboard](benchmark/results/scoreboard-2027-01.md) | [Writing a skill](docs/WRITING-SKILLS.md) |

## Credits

**Research.** The rules rest on published work by 1Password, Check Point, Cisco, CrowdStrike, Embrace The Red, HiddenLayer,
Invariant Labs, Koi Security, NVIDIA, Palo Alto Unit 42, Pillar Security, Snyk, Trail of Bits, Trend Micro and VirusTotal,
on academic papers, and on the catalogs of OWASP and MITRE. The [threat catalog](docs/THREAT-CATALOG.md#10-sources-selection)
links to the sources.

**Samples.** The malicious skills of the benchmark come from
[MaliciousSkillBench](https://github.com/protectskills/MaliciousSkillBench).

**Music in the film.** [Its credits](https://github.com/MehulKumars/skillaudit/tree/media#sound) are kept with the film.

## License

[MIT](LICENSE) © 2026 Mehul Kumar
