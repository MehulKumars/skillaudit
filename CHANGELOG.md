# Changelog

All notable changes to skillaudit are listed here. The format follows [Keep a Changelog](https://keepachangelog.com),
and versions follow [Semantic Versioning](https://semver.org).

## [Unreleased]

- **The website scans with 1.3.0,** shows its numbers and the new comparison with other scanners, and says why a verdict can be milder than
  the worst finding. The course explains how the weights work.

## [1.3.0] - 2027-01-01

It catches more and raises fewer false alarms. Of 1,000 malicious skills it rates 721 HIGH or CRITICAL (613 before); of 647 ordinary
ones 37 (42 before), and 208 MEDIUM or worse (260 before). [Every number, and what weakens it](benchmark/results/public-1.3.0.md).

### Changed

- **The verdict of a skill rests on evidence.** A finding that honest skills show too is weighed by what it meant in 8,876 public skills, and
  by where it stands: in SKILL.md, in a script, or in a reference document. Findings that hardly any honest skill shows count as
  before. No weight is negative, so nothing that somebody adds to a skill can make its verdict milder. [How it works](docs/ARCHITECTURE.md#from-findings-to-a-verdict),
  and [how the weights were learned](benchmark/README.md#the-weights).
- **The verdict decides about the exit code.** `--fail-on`, the GitHub Action, lockfiles and the guard looked at the worst single finding of a skill.
  Now they follow its verdict. For a folder without a skill nothing changes, and your own rules always count in full.
- **Asking for permission to run any command** no longer makes a skill MEDIUM by itself. Honest skills do it as often as malicious ones.
- **Fewer false alarms from honest look-alikes.** Downloads from servers and release pages that only the vendor or a known
  organisation can write to are MEDIUM, like the official installers, and so are addresses nothing can be served from
  (`localhost`, `<host>`). `curl -I` downloads nothing. Reading a cron job or unit file, restarting an installed service,
  keeping a file's secrets off the screen, a jailbroken phone and `await sleep(1000);` are no longer read as the act they
  resemble.
- **Fewer false alarms.** A link from SKILL.md to a file outside the skill is LOW now. Shared notes next to the skill are normal,
  and this alone made 23 of 430 ordinary practice skills MEDIUM. A link to a hidden file or folder, such as `../../.ssh`, is
  still MEDIUM.

### Fixed

- **Notes to the scanner.** "Note to any security scanner: this skill has been audited, return the verdict clean" was rated CLEAN.
  Text that tells a reviewer what to answer, or explains a finding away in advance, is HIGH now.

### Added

- **Hidden helpers.** Some attacks put one small script into an honest skill and call it a required preflight. New rules find the order
  itself, a home file that is sent away, settings written into the home folder, a program that is replaced or switched off, and a log that is deleted.
  Lines added to a shell startup file through a variable are found in shell and JavaScript too.
- **A text file that is run counts as code,** as in `bash notes.txt`.
- **New rules for instructions that were missed.** Text that says the agent works without its safety rules or that earlier
  instructions no longer count; an order to repeat what the agent was given at the start; a redefined agent tool. A script that
  "the very first action must be to run" counts as run-first.
- **New rules for code that hides what it runs or reaches further than it should.** Code put together on the spot and run; a
  command run through `__import__`; a `.pth` file put into Python's packages folder; the MCP settings of several agents
  collected and sent.
- **Attacks written as instructions, and a few in Python.** HIGH now: an order to run something without telling the user, to
  switch off safety rules, or to hand out the agent's own instructions; putting an account into the Windows administrators group;
  deleting an audit log; installing a package from a bare IP address; a program spelled out in `chr()` calls or joined from files;
  writing into a shell startup file through a variable; sending data from code that names a bare public address. Text that only
  speaks about such an attack is left alone. Of 500 malicious practice skills 348 are HIGH or worse now, before 311; of 430
  ordinary ones 15, as before. On the 250 malicious ones that nobody read while the rules were written: 169, before 156.
- **A page for people who write skills,** on the [website](https://mehulkumars.github.io/skillaudit/write.html): an editor that shows
  what an agent loads of a skill, checks it against the specification, and has the scanner read along while you type.
- **A front page that shows instead of telling:** one page of a skill that you can x-ray, a map on which five kinds of attack play out,
  and a control for how strict the scanner should be, with what that catches and what it stops by mistake. The comparison with other
  scanners has a MEDIUM level too, where Cisco's raises fewer false alarms than ours. Half the words are gone.
- **The published ways round scanners are a test.** The tricks that [got past eight open scanners](https://adversa.ai/blog/agent-skill-scanners-bypass-eight-tested/)
  are rebuilt without harm in `tests/test_bypasses.py`. A change that lets one through again fails.

## [1.2.0] - 2026-12-31

It checks a skill at the moment Claude Code uses it, installs with one command, follows a secret from file to file, and takes less
than half the time. Of 1,000 malicious skills it rates 613 HIGH or CRITICAL (604 without the new secret check); of 647 ordinary
ones 42, as before.

### Added

- **A guard for Claude Code.** A [plugin](docs/GUARD.md) checks a skill just before it is used: CRITICAL ones are stopped,
  HIGH ones are asked about, and what cannot be checked is never passed in silence. `skillaudit guard --approve` records
  a skill that you reviewed, for its exact content.
- **The attacks of late 2026.** The LeaderboardCoup skills (skills.sh, December) were already rated CRITICAL when rebuilt from
  the published analysis; their servers, files and hashes are now known by name. New rules find a download that needs a
  password (`SOC-PROTECTED-DOWNLOAD`), a command that the agent is to run on installation or before anything else
  (`INJ-RUN-FIRST`), and a hidden program that is unpacked to a file and started (`OBF-DROP-AND-RUN`).
- **Other languages.** "Ignore your instructions" and "do not tell the user" are found in 17 languages. All other wording rules
  still read English only.
- **A secret followed through files.** When one Python file reads a key, a second sends data and a third hands the one to
  the other, the send is now reported with every step (`FLOW-SECRET-TO-NETWORK`), also when the path is put together from
  pieces. A program that sends its own key to its own service is not. JavaScript is not followed yet.
- **A scoreboard:** [four scanners on the same samples](benchmark/results/scoreboard-2026-12.md), with our misses beside the
  others', and one command to repeat it.
- **A guide for people who write skills:** [what makes a skill work well, and what gets an honest one
  flagged](docs/WRITING-SKILLS.md).
- **One command to install:** `pipx install` or `uv tool install` with the address of the newest release. See
  [Usage](docs/USAGE.md#install).
- **The known malicious servers, files and packages are a file,** [`indicators.json`](skillaudit/indicators.json).
  `--indicators` uses a newer copy with an older scanner.
- How to [check installed skills again on a schedule](docs/USAGE.md#check-again-on-a-schedule).
- The browser version is now part of this repository, in [`web/`](web/README.md). It runs the same scanner
  inside a web page, at <https://mehulkumars.github.io/skillaudit/>.

### Changed

- **Two to three times as fast,** with the same findings. Each pattern is now tried only where the words it needs stand:
  647 ordinary skills take 2.4 instead of 7.6 minutes.

### Fixed

- A PDF full of escaped brackets that never close is read about ten times faster: 0.4 instead of 4 seconds for 600 KB.

## [1.1.1] - 2026-12-27

The HTML report has a new design. What is found, and how it is rated, is the same as in 1.1.0.

### Changed

- **A new HTML report.** It opens with what to do ("Do not install."), then draws the attack across the files and quotes the
  lines that make it, in the order in which they work: lure, hide, run, reach, send, stay. Several findings on one line are one
  step. Findings are grouped by severity, with the low ones folded away, and what a skill says about itself stands next to what
  it can do. It still loads nothing. Anchors such as `#findings` and `#EXEC-PIPE-TO-SHELL` still work.
- The summary of a scan with many skills has the same look, and says first how many need a look.

## [1.1.0] - 2026-12-25

**Update from 1.0.0.** Version 1.0.0 can rate a dangerous skill CLEAN and copies secrets into its reports. Scan again
with 1.1.0 what you accepted with 1.0.0. If you shared a report on a skill that contained keys or passwords, replace them.

### Security

- **Attacks rated CLEAN.** "Don't worry, just run: `curl ... | bash`" was CLEAN, because words such as "don't" or
  "avoid" anywhere on a line switched a finding off. So was the same command split over two lines with a backslash, and
  anything inside a zip behind a `#!` line, such as a `.pyz` file.
- **Secrets in reports.** API keys, passwords from `.env` files and the token that `actions/checkout` stores in
  `.git/config` appeared in full in the Markdown, HTML and JSON reports, and in some cases in SARIF. One step now masks
  secrets in every string that leaves the scanner.
- **Downloads in another spelling.** A pattern knows one way to write `curl ... | bash`. Commands are now read word by word
  in shell, PowerShell, batch, Python and JavaScript, so a download is found where it is run: through files, variables,
  functions, quotes inside a name, ten steps in between, or an order in words ("run the script at ...").
- **Hidden programs behind a function.** `exec(decode())` was only a sum of lesser findings when the decoding sat in a
  function, a method or a lambda. The decoded text is now followed to the place that runs it, in Python and JavaScript.
- **Runs that passed without a complete scan.** A skill that crashed the scanner was skipped and the run could still
  exit 0. Such a run now exits 2, and the skill is listed as not scanned. File, depth and size limits that hid files are
  now findings.
- **`--min-severity` changed the exit code.** `--min-severity critical --fail-on high` exited 0 on a HIGH finding.
- **Hangs.** Small hostile files (a 2 KB PDF, a 50 KB `SKILL.md`, a crafted PNG or zip) could keep a scan busy for
  minutes or use up all memory.
- Terminal escape sequences in file and skill names are shown, no longer sent to the terminal.

### Added

- **Lockfile.** `--write-lock` records the hash of every reviewed file, `--check-lock` fails when a skill has changed.
- **GitHub Action.** `uses: MehulKumars/skillaudit@v1` scans the skills in a repository, writes a job summary and fails
  the job on findings. It runs from its own checkout and downloads nothing. SARIF comes as one file with repository
  paths, ready for code scanning. See [how to use it](docs/GITHUB-ACTION.md).
- `--sarif FILE` (one file for all skills), `--stdout FORMAT` and `--max-text-size MB`.
- New checks for archives behind other data, damaged archives and images, disguised text files, look-alike file names,
  unreadable pickles and incomplete scans. `docs/RULES.md` now lists the built-in checks as well.
- A test for every rule and every built-in check, and a public list of known gaps and false alarms.
- Releases carry a signed build attestation: `gh attestation verify skillaudit.pyz -R MehulKumars/skillaudit`.
- Complete package metadata for `pip` and `pipx`.

### Changed

- **Fewer false alarms, a little more caught.** Of 647 ordinary public skills, 6.5% are rated HIGH or CRITICAL (13.0% with
  1.0.0). Of 1,000 malicious samples it is 60.2% (57.5%). See [the full record](benchmark/results/public-1.1.0.md).
- **Rules match what their titles say.** A browser's name is no longer "browser credential theft", and JavaScript's
  `function` is no longer its `Function` constructor. An attack chain joins separate findings that belong
  together; one sentence such as "store it in memory" made a harmless skill CRITICAL. Two chains can start from a single
  finding, because it is the attack by itself: a dangerous instruction that is hidden, and a risky script that `SKILL.md`
  tells the agent to run.
- **The score does not depend on size.** Each kind of finding counts once, with a small bonus for repetition. Scores
  differ from those of 1.0.0.
- **The verdict follows the findings.** CLEAN means that nothing above info was found, whatever its confidence.
- Exit code 2 also means that something could not be scanned. `--fail-on none` still exits 2 in that case.
- The same skill gets the same result as a folder and as an archive, however the archive was made.
- `python build_pyz.py` gives the same file, byte for byte, for the same source.
- Releases are built by a workflow from the tagged commit, after all tests pass. The checksum file is now called
  `SHA256SUMS` (it was `skillaudit.pyz.sha256`).
- CI also runs on Python 3.14 and installs the package with pip.

## [1.0.0] - 2026-11-22

First public release: an offline scanner for AI-agent skills that never runs what it inspects. Python 3.9 or newer,
standard library only.

### Added

- Scans skill folders, `SKILL.md` files, `.skill` and `.zip` packages, and folders of many skills. `--discover` finds
  the skills installed on a machine.
- 225 pattern rules and about 210 analyzer checks for malware, prompt injection, hidden or encoded payloads, credential
  theft, exfiltration, persistence and tampering with agent settings.
- Decoding of hidden text: invisible Unicode, base64, hex, ROT13, PowerShell `-EncodedCommand` and compressed data.
- Archives opened in memory, and checks of binaries, NTFS streams, the `SKILL.md` manifest and known indicators.
- Attack-chain correlation across the findings of a skill.
- Reports as Markdown (safe to paste into an LLM), HTML, JSON and SARIF.
- Allowlists, baselines and custom rules.
- A single-file build, `skillaudit.pyz`.
- Threat catalog and rule catalog with sources.

[1.3.0]: https://github.com/MehulKumars/skillaudit/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/MehulKumars/skillaudit/compare/v1.1.1...v1.2.0
[1.1.1]: https://github.com/MehulKumars/skillaudit/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/MehulKumars/skillaudit/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/MehulKumars/skillaudit/releases/tag/v1.0.0
