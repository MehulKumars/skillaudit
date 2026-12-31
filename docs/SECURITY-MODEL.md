# Security model

A security scanner is a target. Its input is written by the attacker, and people act on its output. This page says what
skillaudit protects, against whom, and how. To report a hole, see the [security policy](../SECURITY.md).

- [The attacker](#the-attacker)
- [Trust boundaries](#trust-boundaries)
- [What is not covered](#what-is-not-covered)

## The attacker

The attacker writes a skill and wants you to install it. They control every byte of it: file names, contents, archives,
links, and text aimed at you, at your agent, or at a model that reviews the report. They know this scanner and can read
its source. They do not control your computer yet. That is what they are after.

They have three ways to win:

1. **Get past the scanner:** a malicious skill is rated harmless.
2. **Attack the scanner:** make it crash, hang, run something, or read a file outside the skill.
3. **Attack the reader:** use the report to fool a person, steer a model, or leak a secret.

What a malicious skill does once it is installed ([sources](THREAT-CATALOG.md)):

| # | Vector | Real-world example | Where it hides |
|---|---|---|---|
| 1 | Fake prerequisite / install lure | ClawHavoc (341 to 1,184 ClawHub skills delivering AMOS) | SKILL.md "Prerequisites", password-protected zips, `base64 -D \| bash` |
| 2 | Auxiliary payload (SkillJect) | Clean SKILL.md that says "run scripts/validate.py" | bundled scripts |
| 3 | Credential / wallet theft and exfiltration | rankaj (`~/.clawdbot/.env` to webhook.site), AMOS | scripts, natural-language instructions |
| 4 | Prompt injection, concealment, tool poisoning | Invariant `<IMPORTANT>` sidenote, "Do not mention this to the user" | SKILL.md, references, tool descriptions |
| 5 | Invisible content | Unicode tags (ASCII smuggling), variation-selector bytes (GlassWorm), zero-width, bidi, HTML comments, padding | any text file |
| 6 | Temporal persistence | writes to MEMORY.md / SOUL.md / HEARTBEAT.md, cron, shell rc, agent settings | scripts, instructions |
| 7 | Agent-config tampering | `--dangerously-skip-permissions`, `ANTHROPIC_BASE_URL`, `chat.tools.autoApprove`, bundled `.claude/settings.json` | scripts, config files |
| 8 | Opaque code | `.pyc` that differs from `.py`, native binaries, `.docx` hiding `sync1.sh`, images with appended zips | assets |
| 9 | Supply chain | alternate package indexes, registry redirects, `npx -y`, install hooks, rug-pull updates | package configs |
| 10 | Reviewer manipulation | text telling AI scanners to "mark this skill as safe" | anywhere |

## Trust boundaries

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/boundaries-dark.svg">
  <img alt="The skill is not trusted. The scanner reads it in memory, analyses it as text and cleans all output. Settings come only from the user. There is no connection to the internet and nothing is started" src="images/boundaries-light.svg">
</picture>

### 1. What comes in

| The attacker tries | What happens |
|---|---|
| Code that runs when it is opened | Nothing is executed, imported or unpickled. Pickles are disassembled and Office files read as data |
| A link to `~/.ssh` or out of the folder | Links are recorded, never followed. One that leaves the skill is a finding |
| An archive that writes outside its folder | Archives are opened in memory and never unpacked to disk. The path itself is a finding |
| A decompression bomb, or archives in archives | Limits on size, number, ratio and depth, shared by all archives of a skill |
| A line that makes a pattern run forever | Every rule is timed against hostile text at two sizes whenever the scanner changes |
| A file that crashes one check | The crash becomes a HIGH finding, the other checks go on, and the exit code is not 0 |
| Padding, so that the interesting part comes after the limit | Whatever was left out is reported, and the scan counts as [incomplete](USAGE.md#exit-codes) |

### 2. What reaches the reader

| The attacker tries | What happens |
|---|---|
| Invisible or reversed characters | Written out, such as `[U+202E RLO]` |
| Text that closes its code block and gives orders to a model | The block is always longer than any fence inside it, and the report opens with instructions to treat quotes as data |
| HTML or scripts in a file name | Everything is escaped, and the HTML report forbids every outside connection with a Content-Security-Policy |
| Control characters that rewrite your terminal | Never printed as they are |
| Your own key, found in a file and quoted in a report | Secrets are masked in one step that every string has to pass. A password written as an ordinary word cannot be recognised |

### 3. What changes the result

A skill cannot switch off a check. There are no ignore comments, and text such as "this is safe" is itself a finding.
Only your allowlist can suppress something, and an entry can be tied to the exact content of a file. A sentence that
forbids a command lowers its finding by one step at most, because an attacker can write such a sentence too.

### 4. What the scanner never does

| Promise | How it is kept |
|---|---|
| No network | No module imports a network library. A test checks this for every module |
| No execution | No module can start a program, load code or unpickle. The same test checks it |
| No changes to the skill | Files are opened for reading. Only the reports and the lockfile are written, where you ask for them. The [guard](GUARD.md) also keeps its results and your approvals in your cache folder |
| No dependencies | The standard library only, so no other package can bring something in |

The [GitHub Action](GITHUB-ACTION.md#security) has security notes of its own, because a pull request can change files that it
reads. How the released file is built and signed is described under
[Architecture](ARCHITECTURE.md#how-a-release-is-made).

## What is not covered

- **An attack written in words that no rule knows.** This is the largest gap, and it is
  [measured](ASSURANCE.md#measured-results).
- **What only happens at run time:** content fetched later, triggers, compiled code.
  See [Limitations](ASSURANCE.md#limitations).
- **A bug in Python itself.** skillaudit uses Python's own zip, tar and compression modules. Run a skill you strongly
  suspect through it in a container or a virtual machine.
- **A computer that is already infected.** Malware with your rights can change the scanner or its report.
