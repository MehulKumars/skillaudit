# Architecture

skillaudit is one Python process that reads a skill and writes reports. It uses the standard library only.

- [A scan from start to end](#a-scan-from-start-to-end)
- [Following a download](#following-a-download)
- [From findings to a verdict](#from-findings-to-a-verdict)
- [Modules](#modules)
- [Design rules](#design-rules)
- [How it is tested](#how-it-is-tested)
- [How a release is made](#how-a-release-is-made)

## A scan from start to end

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/architecture-dark.svg">
  <img alt="A skill is listed, identified and analysed. Archive members and decoded text go round again. Then the manifest is checked, findings are correlated, judged and cleaned, and the reports are written" src="images/architecture-light.svg">
</picture>

1. **List.** Every entry is recorded: size, SHA-256, permissions, Windows attributes, alternate data streams. Links are
   recorded too, and flagged when they leave the skill or point at secrets, but never followed.
2. **Identify.** The first bytes of a file say what it is, not its name, so a program called `logo.png` is a finding by
   itself. Text is decoded as UTF-8, UTF-16 (with or without a mark at the start) or UTF-32, because UTF-16 is a known way to
   slip past `grep`.
3. **Analyse.** Archives are opened in memory, and their members go back to step 2. From binaries come text, metadata, and
   data that was appended after the end. In text, hidden content is looked for first. Then the rules run twice: on the text as
   it is, and on a cleaned copy without invisible characters and look-alike letters, so `ig[U+200B]nore previous
   instructions` is still found. Commands are also [read word by word](#following-a-download). Whatever can be decoded goes
   through all of this again, at most four levels deep.
4. **Manifest.** The head of `SKILL.md` is parsed and checked. In its body, the scanner looks for install lures and notes
   every script that the agent is told to run.
5. **Correlate.** Findings that belong together become [attack chains](DETECTION.md#attack-chains). What the skill does is
   compared with what it says it does.
6. **Judge.** Duplicates are removed, your allowlist is applied, and the score and the verdict are computed.
7. **Clean.** Every string of the result passes one step that masks secrets. Only then are the reports written
   ([more](SECURITY-MODEL.md#2-what-reaches-the-reader)).

## Following a download

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/dataflow-dark.svg">
  <img alt="curl writes /tmp/s, mv moves the mark to /tmp/t, and running /tmp/t is a finding. A downloaded JSON file that is only read by jq is not" src="images/dataflow-light.svg">
</picture>

The most common trick in malicious skills is to download a script and run it. In its plain form, `curl … | bash`, one
pattern finds it. But a shell lets the same thing be written in endless ways: through a file, with ten harmless steps in
between, with quotes inside a name (`ba''sh` is `bash`), with the command in a variable, or in a function. A pattern
describes how a line *looks*, so for every spelling it knows there is another one that it does not.

The shell reader ([`shellflow.py`](../skillaudit/shellflow.py)) asks a different question: **where does the downloaded data
go, and does anything run it?** It works in three steps and never executes anything.

1. **Read.** The text is split into commands the way a shell does it: words with their quotes removed, pipes, groups,
   loops, functions, redirections.
2. **Follow.** It goes through the commands in order and keeps a list of what holds downloaded data: the output of
   `curl`, a variable, a file. If a file is copied or renamed, or its content goes through `sed`, the mark goes with it.
3. **Decide.** If marked data reaches something that runs it (`bash`, `python -`, `eval`, `source`, `./file`, a cron
   job), that is a finding. If it only reaches `jq`, `grep` or a file that nobody runs, it is not.

It reads shell scripts, batch files and PowerShell, and the commands inside Markdown, YAML, Dockerfiles, Makefiles, JSON
and the strings that a program passes to `os.system` and the like. PowerShell has a parser of its own
([`psflow.py`](../skillaudit/psflow.py)), because the same characters mean something else there: a line that says only
`$response` *runs* the content of the variable in bash and only *prints* it in PowerShell. Taking one for the other made
ordinary API scripts look like malware until this was fixed.

Python and JavaScript get a simpler reader ([`codeflow.py`](../skillaudit/codeflow.py)), because a dropper needs only three
lines of them: fetch, save, start. It follows names: what `r = requests.get(...)` puts into `r`, which file
`f.write(r.content)` fills, and whether `subprocess.run(["bash", path])` starts that file, also through a callback or a
function of the same file.

It only ever adds findings. The pattern rules search the same text on their own, so a command that the reader does not
understand is no worse off than before. If a file is nested or repeated so heavily that the reader stops, that is
reported too (`COVERAGE-PARTIAL`).

**What it cannot follow:** one step in one file with the next step in another, a function that is looked up by its name
at run time, other languages than these four (of Ruby, Perl and PHP only a download that is run in the same expression),
an archive unpacked between the skill's own files under another name, files copied from another machine with `scp`, and
values that exist only at run time (`curl "$1"` is seen, but not what `$1` will be). Most of these are listed
with an example in [`tests/rule_examples.py`](../tests/rule_examples.py).

### Following a secret through Python files

One file reads a key, another sends a string, a third hands the one to the other. Each looks harmless, and no pattern
spans three files. [`taint.py`](../skillaudit/taint.py) parses the Python files of a skill into syntax trees (`ast.parse`,
nothing is imported or run) and walks them, carrying for every value the text it is known to have and the secrets it
holds.

- **Where a secret comes from:** reading a place such as `~/.ssh`, `~/.aws`, `.env`, a browser's password store, a wallet
  or the agent's own settings, the keychain, the whole of `os.environ`, or a variable whose name says it is a key. A path
  put together from pieces, character codes or base64 is read as a whole.
- **How it travels:** names, containers, attributes of an object, arguments and return values, imports between the files of
  the skill, encodings and compression, files that are written and read back.
- **Where it must not end up:** `requests`, `httpx`, `aiohttp`, `urllib`, `http.client`, sockets, mail, FTP, a DNS
  lookup, or `curl`, `wget` and the like started as a program.

A file of secrets that reaches an address is CRITICAL, a secret from the environment HIGH. A program that uses its own
key is left alone: the key goes to the service its name belongs to (`OPENAI_API_KEY` to `openai.com`), or it signs in to a
fixed address or one the user sets. The finding lists the steps, from the line that reads to the line that sends.

It is an approximation: every branch is taken, a class has one object, and a value that exists only at run time is
unknown. It has limits on the size and number of files, the depth of calls and the number of steps, and says so
(`COVERAGE-PARTIAL`) when the steps run out. **It cannot follow** JavaScript, shell or notebooks with magic commands,
Python 2 or files with syntax errors, a function chosen from a table at run time, or a send through a library it does not
know, such as a cloud SDK or a logging handler.

## From findings to a verdict

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/chain-dark.svg">
  <img alt="Reading an SSH key and sending data out in the same script become one critical attack chain" src="images/chain-light.svg">
</picture>

Every finding has a severity, a confidence, and tags that say what the code is able to do, such as `read-secrets` or
`network-send`. [`correlate.py`](../skillaudit/correlate.py) looks for tags that make an attack together. How close they
stand matters: within 6,000 characters of one file they count as one story. Further apart, the chain is reported with a
lower severity, and never dropped, so spreading an attack out does not hide it.

**The verdict of a skill** rests on evidence. A `curl … | bash` in SKILL.md and one in a reference document are the same words,
but in thousands of public skills the first stood mostly in malicious ones and the second mostly in honest ones. So each kind of
finding is a clue: a rule, its severity, and where it stands (the SKILL.md or the skill as a whole, other text, settings, code). A text file that something runs, as in
`bash notes.txt`, is code.

1. **A clue that ordinary skills do not show counts with its severity.** A critical one makes the skill CRITICAL, a high one HIGH, a
   medium one MEDIUM, and one step less for critical and high ones of low confidence. A new rule and one of your own count like
   this too.
2. **A clue that ordinary skills show as well is weighed.** [`weights.json`](../skillaudit/weights.json) lists these noisy clues,
   and what every clue was worth among malicious and ordinary skills. The scanner adds the weights up, and the sum decides.
3. **The stricter of the two is the verdict.** Something critical or high is never less than MEDIUM. Anything above info is at least LOW.

No weight is negative, so nothing that somebody adds to a skill can make its verdict milder. It is plain arithmetic, offline: the same skill always gets the
same verdict, and there is no model to talk to. Where the verdict is milder than the worst finding, the report says so.
[`benchmark/learn.py`](../benchmark/learn.py) learns the weights, and [the benchmark page](../benchmark/README.md#the-weights) says from what.

**The verdict of anything else**, such as a package of program code, follows the most severe finding, as in step 1. A score of 60 or
more is at least HIGH, and one of 20 or more at least MEDIUM.

**The score** goes from 0 to 100. For a skill that was weighed, 20, 60 and 85 are where MEDIUM, HIGH and CRITICAL begin. Otherwise it says how much
there is, and every rule counts once, however many files it is found in:

```text
score = 100 × (1 − (1 − w₁) × (1 − w₂) × …)        w = severity × confidence
```

| Severity | Weight | | Confidence | Factor |
|---|---|---|---|---|
| critical | 0.6 | | high | 1 |
| high | 0.3 | | medium | 0.75 |
| medium | 0.1 | | low | 0.45 |
| low | 0.025 | | | |

The same rule in more files adds at most a quarter of its weight. A big package therefore does not look worse than a
small one with the same contents.

## Modules

| Step | Module | Job |
|---|---|---|
| Start | [`cli.py`](../skillaudit/cli.py) | Options, console output, exit code |
| | [`scanner.py`](../skillaudit/scanner.py) | Runs the steps in order and keeps the budgets |
| List | [`walker.py`](../skillaudit/walker.py) | Folders, Windows attributes, NTFS streams |
| | [`structure.py`](../skillaudit/structure.py) | Names, links, permissions, odd files |
| Identify | [`filetypes.py`](../skillaudit/filetypes.py) | First bytes, text encodings, kinds of file |
| Open | [`formats.py`](../skillaudit/formats.py) | Archives, programs, Office files, images, pickles |
| | [`pdf.py`](../skillaudit/pdf.py) | The text of a PDF |
| Analyse | [`engine.py`](../skillaudit/engine.py) | Runs every text check, and again on what was decoded |
| | [`unicode_checks.py`](../skillaudit/unicode_checks.py), [`hidden.py`](../skillaudit/hidden.py) | Invisible characters, comments, hidden elements, padding |
| | [`prefilter.py`](../skillaudit/prefilter.py) | Reads from each pattern where it could match at all, so it is not tried everywhere |
| | [`decoders.py`](../skillaudit/decoders.py) | Base64, hex, ROT13, character codes, compression |
| | [`rules.py`](../skillaudit/rules.py), [`iocs.py`](../skillaudit/iocs.py) | The 242 rules, and published malware indicators |
| | [`shellflow.py`](../skillaudit/shellflow.py), [`psflow.py`](../skillaudit/psflow.py), [`codeflow.py`](../skillaudit/codeflow.py) | Follow a download through shell, PowerShell, Python and JavaScript |
| | [`taint.py`](../skillaudit/taint.py) | Follows a secret through Python files to where it is sent |
| Manifest | [`skillmd.py`](../skillaudit/skillmd.py) | The head and the body of `SKILL.md` |
| Judge | [`correlate.py`](../skillaudit/correlate.py), [`learned.py`](../skillaudit/learned.py) | Attack chains, score, verdict |
| Clean | [`redaction.py`](../skillaudit/redaction.py), [`sanitize.py`](../skillaudit/sanitize.py) | Mask secrets, make quoted text harmless |
| Report | [`report_md.py`](../skillaudit/report_md.py), [`report_html.py`](../skillaudit/report_html.py), [`attack_path.py`](../skillaudit/attack_path.py), [`report_data.py`](../skillaudit/report_data.py) | Markdown, HTML, JSON and SARIF |
| | [`lock.py`](../skillaudit/lock.py) | The lockfile |

Outside the package: [`action.yml`](../action.yml) and [`action/`](../action) are the GitHub Action,
[`benchmark/`](../benchmark) measures the rules, and [`tools/`](../tools) draws the pictures of this documentation.

## Design rules

- **Fail visible, never silent.** Unreadable, encrypted or oversized content and binaries of unknown format become a
  finding, never a skipped file.
- **Untrusted content is always sanitised.** Invisible characters become `[U+XXXX]` markers, fences are sized so
  content cannot close them, the HTML is escaped under a strict CSP, and secrets are redacted after detection.
- **Fail closed.** A skill that was not scanned completely, because of a limit, a missing permission or an error, never
  leads to exit code 0. What no setting can open (7z, a password) is a HIGH finding.
- **A verdict follows its findings, and nothing makes it milder.** CLEAN means that there is no finding above info, whatever its confidence. A chain
  needs two independent findings, with two exceptions where one is the attack by itself: a dangerous instruction in hidden
  content, and a risky script that `SKILL.md` makes the agent run. The score counts a kind of finding once, with a small
  bonus for repetition, so a big package does not score higher than a small one with the same contents.
- **No in-band suppression.** Only the auditor's allowlist can suppress, and it can be pinned to SHA-256.
- **Limits on everything.** Read caps, archive budgets, decode depth and linear-time padding detection protect
  against scanner denial of service. All limits together still allow a scan of several minutes.

## How it is tested

| What | How |
|---|---|
| Every rule works | Each of the 242 pattern rules has examples it must catch (at least 3 for critical and high ones) and harmless look-alikes it must not. Each built-in check has a test that triggers it. A new rule without examples fails the suite |
| Known gaps and false alarms | Listed in `tests/rule_examples.py` as tests of their own, so fixing one turns its entry red |
| Attack scenarios | 10 defanged skills modelled on real incidents and a clean control, each with its expected verdict and rule ids |
| Hostile input | Malformed archives and documents, bombs, planted links, hostile names and settings, plus a seeded fuzz test |
| Secrets | Every token format and named value in every report format, including encoded and split forms |
| Its promises | No module may import a network library or start a program ([`test_promises.py`](../tests/test_promises.py)) |
| Time | `tests/perf_redos.py` for every rule at two sizes, so that growth shows and not only slowness, and whole scans of hostile files with a time limit |
| Legitimate software | [Benchmarks](../benchmark/README.md) on one developer's machine and on public skills and packages |

GitHub runs the tests that a change can break, on Windows and Linux with the oldest and the newest Python (3.9 and 3.14). A Mac follows every night when something changed.

## How a release is made

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/release-dark.svg">
  <img alt="A tag starts the tests, then the build of one file and its checksum. Only the last job may write, and it runs no code of the project" src="images/release-light.svg">
</picture>

The build is reproducible: the same source gives the same bytes on the same Python version. The publishing job is the only
one that may write to the repository, and it runs no code from it. It also signs a statement of which commit and workflow
made the file. To check a download:

```bash
gh attestation verify skillaudit.pyz -R MehulKumars/skillaudit
```
