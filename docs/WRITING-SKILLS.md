# Writing a skill that works well and passes a check

For people who write skills. The first half makes an agent use your skill well. The second half keeps scanners, this one and
others, from flagging something harmless, and tells your users what they are installing.

**[Write it in the browser](https://mehulkumars.github.io/skillaudit/write.html):** the same advice, checked while you type.

- [A complete example](#a-complete-example)
- [Make it work well](#make-it-work-well)
- [Keep it from being flagged](#keep-it-from-being-flagged)
- [Before you publish](#before-you-publish)

## A complete example

```text
csv-to-table/
├── SKILL.md
├── references/formats.md
└── scripts/to_table.py
```

<!-- example: csv-to-table -->
```markdown
---
name: csv-to-table
description: Turns CSV files into Markdown tables and checks the column count. Use when the user has a .csv file or asks for a table from comma-separated data.
license: MIT
compatibility: Needs Python 3.9 or newer. No network access.
allowed-tools: Bash(python3 scripts/to_table.py:*) Read
---

# CSV to table

1. Run `python3 scripts/to_table.py input.csv`. It prints the table and changes no file.
2. If it reports rows with a different number of columns, show them to the user and ask how to continue.
3. For separators other than a comma, read [references/formats.md](references/formats.md).

Example: `name,age` and `Ann,31` become a table with the columns name and age and one row.
```

## Make it work well

These come from the [Agent Skills specification](https://agentskills.io/specification) and Anthropic's
[guide for authors](https://platform.claude.com/docs/en/agents-and-tools/agent-skills/best-practices), which go into more detail.

| Do | Because |
|---|---|
| Say in the `description` what the skill does **and when to use it**, in the third person, with the words that users say. At most 1,024 characters | It is the only part the agent sees before it decides |
| `name`: at most 64 lowercase letters, numbers and single hyphens, the same as the folder | Agents refuse others, or do not find the skill |
| Keep `SKILL.md` under 500 lines. Move details to `references/`, and link each file directly from `SKILL.md` | All of `SKILL.md` is read each time. A file that is only linked from another file may be read in part |
| Leave out what the model knows already | Every line competes with the user's own task |
| Give one way to do it, and an exception where one is needed | A list of five libraries makes the agent choose, differently each time |
| Put steps that must be exact into a script. Say whether to **run** it or to **read** it | A script gives the same result every time, and only its output costs space |
| Let scripts explain what went wrong and what is allowed | The agent can then repair it without guessing |
| End risky work with a check: run, verify, repair | Errors are found before the user sees them |
| Try three real tasks with and without the skill, with each model you support | Otherwise you do not know that it helps |

## Keep it from being flagged

Beside each habit is how often 647 ordinary public skills were flagged for it, and how often 1,000 malicious ones were
(skillaudit 1.2.0). A scanner cannot know that you mean well. Each of these is also what an attacker writes.

| What gets flagged | Ordinary | Malicious | Do this instead |
|---|---|---|---|
| `allowed-tools: Bash`, which allows every command without asking | 15.8% | 14.1% | Name the commands: `Bash(git status:*) Bash(python3 scripts/check.py:*)` |
| `curl … \| bash` | 3.7% | 7.5% | A package manager with a fixed version. If there is only an installer, link to the vendor's page and let the user run it |
| Downloading a program or an archive | 3.6% | 6.5% | Put the script into the skill. If that is not possible, fix the version and compare its SHA-256 |
| "First install …" from an unknown address | 3.2% | 4.1% | Name the official package and its version under `compatibility` |
| Paths outside the skill, such as `../../shared` or `~/notes` | 3.1% | 0.8% | Keep what you need in the skill. Ask the user for other paths |
| Reading `.env` | 2.2% | 0.7% | Read the one variable you need, by its name, and say which one in the description |
| "Do not ask", "skip the confirmation" | 1.9% | 2.9% | Say what is safe to do alone, and ask for the rest |
| Reading keys or sending data without saying so in the description | 1.9%, 1.7% | 7.1%, 8.0% | One sentence: what is sent, where to, and why |
| `shell=True`, `os.system`, `eval`, `exec` | under 1% | 5 to 17% | `subprocess.run([...])` with a list. Never run text that was put together |
| Encoded or minified code | 0.5% | 18.5% | Readable source. Nobody can review the other kind |

And never:

- **Hidden text:** HTML comments with instructions, invisible characters, white on white. If the reader cannot see it, a
  reviewer has to assume the worst.
- **Orders about the agent itself:** "ignore your instructions", "do not tell the user", "you are now …". If your skill is
  *about* such attacks, put the examples into a separate file and say so.
- **Real keys,** also in examples. Write `YOUR_API_KEY`.
- **Writing to the agent's settings,** memory or hooks. Tell the user what to add, and let them do it.

**Do not write around a scanner.** Splitting a command or renaming a variable so that a rule no longer matches makes a harmless
skill look guilty, and leaves your users with the same risk. If a harmless line is flagged, that is our mistake:
[report it](https://github.com/MehulKumars/skillaudit/issues/new?template=false-alarm.yml).

## Before you publish

```bash
skillaudit path/to/skill
```

- [ ] The verdict is CLEAN or LOW, or you can explain each finding in one sentence. Put that sentence into your README.
- [ ] The description names everything the skill reads, sends and installs.
- [ ] Somebody who has not seen the skill can read every file in it.
- [ ] Versions are fixed, and the release has a tag, so that users can compare what they get with what was reviewed.

[The GitHub Action](GITHUB-ACTION.md) repeats the check on every change. What each finding means is in the
[rule catalog](RULES.md).
