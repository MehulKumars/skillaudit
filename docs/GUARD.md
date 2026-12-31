# The guard

A Claude Code plugin that checks a skill with skillaudit just before it is used. It works offline, needs Python 3.9 or
newer and nothing else. It is part of skillaudit from version 1.2.0 on.

- [Install](#install)
- [What happens](#what-happens)
- [Approve a skill](#approve-a-skill)
- [What it cannot stop](#what-it-cannot-stop)
- [How it works](#how-it-works)

## Install

In Claude Code:

```text
/plugin marketplace add MehulKumars/skillaudit
/plugin install skillaudit-guard@skillaudit
```

Then restart Claude Code, or run `/reload-plugins`.

| You need | Why |
|---|---|
| Claude Code 2.1.295 or newer | Older versions ignore `onFailure`: when Python cannot be started, the skill runs unchecked |
| Python 3.9 or newer, as `python3`, `python` or `py` | The plugin brings the scanner, but not Python |
| On Windows, Git for Windows or PowerShell 7 | Windows PowerShell 5.1 cannot read the hook's command, so every skill is blocked |

To check the skills that are already on the computer, without waiting until one is used, run
[`--discover`](USAGE.md#scan).

## What happens

| The skill is | Claude calls it | You type `/name` |
|---|---|---|
| CRITICAL | Denied | Blocked |
| HIGH, not approved | You are asked | Blocked, with the command to approve it |
| MEDIUM, LOW or CLEAN | Nothing: no message | Nothing |
| Not checked: a scan error, an incomplete scan, more than 45 seconds, more than 200 MB or 5,000 files | You are asked | Blocked |
| Not found on the computer | You are asked | A warning, and it runs |

The message names the worst finding, its file and line, and the command for the full report. It never quotes the skill: a
denial is read by Claude, and a skill must not get to speak that way. A file or skill name with unusual characters is not
repeated either.

Some skills can run a command while they load. The guard stops that command, without asking, in every case above but the
third.

**Skills that come with Claude Code** have no folder, so there is nothing to check. The guard knows their names from the
documentation of December 2026 and says nothing. A newer one that it does not know costs a question each time. A skill of
your own with such a name is checked like any other.

**Which folder is checked.** Personal, project, parent and subfolder skills, `.claude/commands`, skills synced from
claude.ai, managed skills, and the skills of installed plugins, also through links. When several could answer to one name,
all are checked and the worst counts. A plugin skill that refers to `${CLAUDE_PLUGIN_ROOT}` or to `../` has the whole
plugin checked. Skills from `--add-dir` and plugins from `--plugin-dir` cannot be found, so the guard asks.

## Approve a skill

A HIGH rating can be right about what a skill does and wrong about whether you want it. Read the report, then type this in
a terminal of your own (the message gives the exact command):

```bash
python3 path/to/installed/plugin/run.py guard --approve path/to/skill     # or: skillaudit guard --approve path/to/skill
```

- The approval is for that exact content. Any changed, added or removed file asks again, and so does a newer scanner that
  finds something new.
- A CRITICAL skill cannot be approved.
- `guard --revoke path/to/skill` takes it back.

**Against accidents, not against an attacker.** The command wants a terminal and the word `yes`, and the shell of an agent
has no terminal. But an approval is a file in your user folder. An agent or a program that may run commands as you can
write that file, or fake a terminal. What the guard protects is the moment before a harmful skill is used, while nothing of
it has run yet.

## What it cannot stop

- **A skill read by other means.** Claude can open a `SKILL.md` or run a script with its ordinary tools, and no skill is
  "used". The same holds for skills that a subagent loads at its start.
- **Descriptions.** Claude Code puts the name and description of every installed skill into the context before any is used.
- **Other agents.** Only Claude Code runs these hooks.
- **A change between check and use.** The files are checked, and Claude Code reads them afterwards.
- **Files outside the skill** that it points to or downloads, apart from the plugin case above.
- **Hooks that are switched off.** `disableAllHooks`, disabling the plugin, or a managed setting turns the guard off. A
  project's `.claude/settings.json` can do this and can set environment variables, so look at it before you trust a folder.
- **What the scanner misses.** A clean result is not proof: see [how far to trust a verdict](ASSURANCE.md).

**Tried in a live session** on 31 December 2026, with Claude Code 2.1.358 on Linux: a harmful demo skill was blocked, a clean one loaded.

**Not tested by us:** the hooks on Windows, the installation of the tag `v1`
from GitHub, and whether the question appears in every permission mode (the documentation says that a denial holds in all
of them). Tested: the installation from a local copy, and the hook commands of the installed plugin with sample input.

## How it works

The plugin registers [three hooks](https://code.claude.com/docs/en/hooks): `PreToolUse` on the `Skill` tool,
`UserPromptExpansion` for a typed `/name`, and `PreSkillShellCommand`. Each starts `skillaudit guard`, which reads the
event on stdin, finds the folder, and answers on stdout. If Python cannot be started or the hook runs longer than 90
seconds, `onFailure: "block"` blocks the skill.

**Speed.** A result is stored under a hash of the scanner and of every name and file in the folder, in
`~/.cache/skillaudit/guard` (Windows: `%LOCALAPPDATA%\skillaudit\guard`). A stored result that is malformed, is for another
version, or lies in a folder that others can write to is not believed. Measured on Linux with two shared cores: an
unchanged small skill takes about 0.1 seconds, the first check of one under 1 second, and the first check of a skill of a
few megabytes up to 30 seconds. An unchanged one takes under half a second.

**The copy of the scanner.** The plugin is this repository itself
([`.claude-plugin/plugin.json`](../.claude-plugin/plugin.json)), so there is no second copy of the scanner:
[`plugin/run.py`](../plugin/run.py) uses `skillaudit/` as it is. The [marketplace file](../.claude-plugin/marketplace.json)
installs the tag `v1`, which each release moves, so you get the latest release and not the work in progress. An update
arrives when the version number changes.
