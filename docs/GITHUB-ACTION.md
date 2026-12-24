# GitHub Action

Scans the agent skills in a repository and fails the job when it finds something at or above a severity you choose.

> **Not available yet.** The action is part of version 1.1.0. Until `v1.1.0` is tagged, `@v1` does not exist and these
> examples fail.

```yaml
name: skills
on: [push, pull_request]
permissions:
  contents: read
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
        with:
          persist-credentials: false
      - uses: MehulKumars/skillaudit@v1
```

This scans `.claude/skills` and fails on HIGH and CRITICAL findings. The job summary shows the verdict of every skill
and the findings that failed the job.

## Inputs

All inputs are optional. Paths are relative to the workspace.

| Input | Default | What it does |
|---|---|---|
| `path` | `.claude/skills`, or the whole repository when its root has a `SKILL.md` | Skill folder, `SKILL.md`, archive or folder of skills to scan. One path; repeat the step for more. |
| `fail-on` | `high` | Fail on a finding or a verdict at or above `critical`, `high`, `medium`, `low` or `info`. With `none`, findings never fail the step. |
| `formats` | `md,json,html,sarif` | Report formats |
| `output` | a temporary folder | Where to put the reports. Must be new or empty. |
| `allowlist` | | [Allowlist](../examples/allowlist.example.json) of reviewed findings |
| `baseline` | | An earlier `report.json` to compare with |
| `lock` | | Lock file to check the skills against (made with `--write-lock`) |
| `python-version` | the Python on the runner | Run the scanner with this version. Installed by `actions/setup-python`; the Python of your job does not change. |
| `args` | | More [options](../README.md#usage-reference), quoted as in a shell: `--embed none --max-file-size 16` |

If there is nothing to scan (no such path, an empty folder, or no skills in the default places), the step fails with
exit code 2. When only `.claude/skills` was scanned and the repository has skills elsewhere, the summary lists them.

## Outputs

| Output | Value |
|---|---|
| `exit-code` | `0` scanned completely and nothing at or above `fail-on`, `1` a finding or a verdict at or above it, `2` the scan failed or is [incomplete](../README.md#usage-reference): a limit or a missing permission kept the scanner from some content. When findings reach `fail-on` in an incomplete scan it is `1`. 7z files, encrypted archives and compiled code are findings, not an incomplete scan. |
| `verdict` | The worst verdict of all skills: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` or `CLEAN`. `ERROR` with exit code 2. |
| `report-dir` | Absolute path of the reports: one folder per skill, or the reports themselves for a single skill |
| `sarif-file` | Absolute path of one SARIF file for all skills. Empty after an error, or without the `sarif` format. |

The outputs are also set when the step fails. Use `if: always()` on the steps that read them.

## Code scanning and saved reports

Findings appear as code scanning alerts on the lines they are about. Code scanning is free for public repositories.

```yaml
permissions:
  contents: read
  security-events: write   # upload-sarif
  actions: read            # upload-sarif, in private repositories only
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
        with:
          persist-credentials: false
      - uses: MehulKumars/skillaudit@v1
        id: skillaudit
      - uses: github/codeql-action/upload-sarif@v4
        if: always() && steps.skillaudit.outputs.sarif-file != ''
        with:
          sarif_file: ${{ steps.skillaudit.outputs.sarif-file }}
          category: skillaudit
      - uses: actions/upload-artifact@v7
        if: always() && steps.skillaudit.outputs.report-dir != ''
        with:
          name: skillaudit-reports
          path: ${{ steps.skillaudit.outputs.report-dir }}
```

Upload `sarif-file` and not a folder of SARIF files from the command line: code scanning rejects several results of one
tool in one category. It shows up to 5,000 findings, so `sarif-file` holds the 5,000 most severe.

## Security

**What the action does for you**

- The scanned files are never run. Python starts in isolated mode, so a `json.py` or `sitecustomize.py` in the
  repository is not imported.
- The scanner runs from the action's own checkout and uses no network. Only `python-version` can cause a download, by
  `actions/setup-python`.
- File and skill names are escaped in the log, the summary and the outputs.
- A link inside the repository that leads out of it is an error, not a scan of something else.
- The `.git` folder of the workspace is not scanned, and the summary says so. `actions/checkout` up to v5 stores the
  job's token there, and a report would quote it. A token in the `.git` folder of a second checkout stops the scan.

**What is up to you**

- **A pull request can change your allowlist, baseline and lock file.** The summary counts allowlisted findings. Require
  a review for these files with `CODEOWNERS`, or read them from the base branch:

  ```yaml
  - uses: actions/checkout@v5
    with:
      ref: ${{ github.base_ref }}
      path: base
      persist-credentials: false
  - uses: MehulKumars/skillaudit@v1
    with:
      allowlist: base/skillaudit-allow.json
  ```

- Use `pull_request`, not `pull_request_target`. The action needs no secrets and no write permission.
- `@v1` follows new 1.x releases. Pin a full commit SHA if you want to review every update.
- Do not write an output directly into a `run:` script. Pass it through `env:`.
- A pass means that no known malicious pattern was found, not that a skill is safe. See
  [How safe is a skill that passes?](../README.md#how-safe-is-a-skill-that-passes)

## Requirements

GitHub-hosted Ubuntu and Windows runners work as they are; every push tests both. macOS runners should too, because
the scanner itself is tested there, but the action has not been tried on one yet. A self-hosted runner needs `bash` and Python 3.9 or
newer (or the `python-version` input).
