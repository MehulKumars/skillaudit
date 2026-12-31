# skillaudit in the browser

Check an AI-agent skill for malware, prompt injection and hidden instructions in your browser, before you install it. The files you check never leave your machine.

**[Open the site](https://mehulkumars.github.io/skillaudit/)**

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/page-dark.png">
  <img alt="The first screen: a headline, a large area to drop a folder or an archive on, buttons to choose files, a field for the address of a skill, a box to paste a SKILL.md into, and four examples to try" src="docs/images/page-light.png">
</picture>

[The film with sound](https://github.com/MehulKumars/skillaudit/raw/media/skillaudit-demo.mp4) (34 seconds, download) opens on this page. [How it is made](tools/demo/README.md).

## What it does

Drop a skill folder or a `.zip`, `.skill` or `.tar.gz` on the page, give the address of a skill on GitHub or skills.sh, or paste a `SKILL.md`. The page runs [skillaudit](../README.md), a Python command-line scanner, inside the browser tab and shows its report:

- **The verdict in plain words,** and what to do about it. "Clean" is explained as "no known malicious pattern was found", not as "safe".
- **What was not checked,** directly under the verdict. A clean result next to an unread file is never shown as clean.
- **The attack as a map:** a line per file, a column per stage from lure to theft, and a stroke through the findings that belong together.
- **Marked pages:** every file drawn small, with a bar on each line that has a finding, so a command hidden 1,200 lines down is seen at once.
- **How sure is this?** How often the same verdict, and each rule behind it, turned up in ordinary public skills and in known malicious ones. Measured, not guessed ([decision 0005](docs/decisions/0005-drawings-and-measured-odds.md)).
- **Attack chains,** then every finding with its file, line, evidence and explanation. Filter by severity, file or text.
- **Every file with its SHA-256,** and what the skill says it does next to what the scan found.
- **Downloads:** Markdown (the skill's own text fenced and marked as untrusted), HTML, JSON and SARIF, made by skillaudit itself.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/report-dark.png">
  <img alt="A report on a malicious demo skill: the verdict 'Do not install', a risk bar at 99 of 100, a table of contents, and the attack drawn as a line from the SKILL.md to the script that sends keys away" src="docs/images/report-light.png">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/sure-dark.png">
  <img alt="Two grids of a hundred squares: 4 of 100 ordinary skills and 37 of 100 malicious ones got this verdict. Below, for each finding, how often ordinary and malicious skills have it" src="docs/images/sure-light.png">
</picture>

## The page for writing a skill

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/write-dark.png">
  <img alt="The editor: a SKILL.md on the left, and on the right the list an agent chooses from, how much it loads, and what can be better" src="docs/images/write-light.png">
</picture>

"Write" at the top opens an editor for a `SKILL.md`. Beside the text it shows, while you type:

- **What an agent sees:** the one line it chooses by, and how much it loads once it has chosen.
- **Will it work well?** The limits of the [Agent Skills specification](https://agentskills.io/specification), and advice such as saying when to use the skill.
- **Will it be flagged?** The real scanner reads the page again after each change. It loads only when you start it. Files the page names are not there, so check the whole folder before you publish.

Below it is how often each risky habit got ordinary and malicious skills flagged, and what to write instead. The code is in [src/write](src/write). The text stays in the browser, also after a reload.

## The course

"Learn" at the top of the page opens a course of 24 short chapters: how a malicious skill attacks, how the scanner finds it, how Python runs in a browser, and how all of it was tested and measured. Most chapters have a live part to try, such as a small copy of the scanner with 10 rules, which gives the same results as the real one for its examples (a test compares them). It is a page of its own in [src/course](src/course), so the scanner page does not get heavier. The same texts are also [one document](../docs/COURSE.md), written by `node tools/course-markdown.ts`.

## Architecture

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/architecture-dark.svg">
  <img alt="The page hands files to a worker that runs Python and skillaudit, and gets a report back. The worker gives up its network functions first, and the browser's policy blocks every connection to another server" src="docs/images/architecture-light.svg">
</picture>

1. The page reads what you hand over and checks the limits before it reads a byte. Archives go to skillaudit unopened, so that its checks for hostile archives still run.
2. A Web Worker loads [Pyodide](https://pyodide.org), which is Python compiled to WebAssembly, and the single-file build of skillaudit. The page stays usable meanwhile.
3. The worker locks itself down, puts the files into Python's in-memory file system and runs the scan. Each scan gets a fresh file system.
4. The page checks every file off against the report. One that the scanner did not account for is shown as not checked. A folder is scanned one skill at a time, so a hostile file that crashes the whole worker costs only its own skill: the page starts a fresh worker, scans the rest, and shows the crashed skill as not checked.
5. React renders the report. Text from a skill is always shown as text: never as HTML, never as a link, and with invisible characters written out.

| Path | What is there |
|---|---|
| [src/engine/](src/engine/) | The worker, loading, the lockdown, and the Python that calls skillaudit |
| [src/input/](src/input/) | Folders, archives, pasted text, limits, examples |
| [src/github/](src/github/) | Fetching a skill by its address, in a sealed frame |
| [src/ui/](src/ui/) | The page |
| [src/write/](src/write/) | The editor for skill authors |
| [tests/](tests/) | Unit tests, the comparison with the command line, browser tests |
| [tools/](tools/) | Build steps: engine files, the policy, headers for the host, reference reports |
| [vendor/skillaudit/](vendor/skillaudit/) | The pinned skillaudit file and its checksum |
| [docs/decisions/](docs/decisions/) | One record per real choice: the options, what each cost, and why one won |

Built with TypeScript, React and Vite; tested with Vitest and Playwright.

## Nothing leaves the page, and how that is enforced

Three layers, each tested on its own by counting what arrives at a second server that plays the attacker:

1. **No request is needed.** Python, the scanner and the page come from the site itself. Once they are loaded, a scan works with the network cut.
2. **The browser forbids it.** The page's Content-Security-Policy allows requests to the site itself only, and the browser enforces it. It does not cover everything a page could do, such as opening another address, so the scan does not run in the page. The scan runs in a Web Worker started in a way that inherits this policy. A worker started from its own address would escape a policy that stands in the page. This layer carries the promise, because the browser, not our code, keeps it.
3. **The worker gives up its network and lasting-storage functions** after loading and before it gets a single file of yours. This closes what the policy leaves open: requests back to the site itself, and storage that outlives the tab. It cannot be proven complete in JavaScript, so it is a second layer, not the promise; the test tries every known way out in the real worker, with the policy and without it.

**A skill given by its address** has to be fetched from GitHub first. The page itself still cannot do that. A second, tiny page in a sealed frame does it, may reach GitHub and nothing else, is told the address and nothing else, and is removed before the scan starts. So GitHub learns which public skill you asked for, and nobody learns anything about your own files. A file that is missing, cut off or different from GitHub's list stops the scan, so a failed download never looks like a clean result ([decision 0006](docs/decisions/0006-fetching-a-skill-by-its-address.md)).

There are no analytics, no cookies and no uploads. A scanned file is never run: skillaudit only reads.

## Does it find the same as the command line?

An automated test compares every report with `python -m skillaudit` on the same files, field for field, apart from the few that change from run to run (when and where it ran, and how long it took): ten demo skills, nine modelled on real attacks and one clean, plus one packaged skill. A folder and a zip of it give the same result for the same skill; for a skill that is a single `SKILL.md`, pasted text gives it too.

A browser cannot see everything a disk holds, so a folder handed over this way is checked less fully than the same folder on the command line:

- **Symbolic links** are left out of a folder by the browser, without a word. A link can point at a private file, such as an SSH key. A `.tar.gz` keeps links as links and skillaudit reports them; an ordinary `.zip` does not, because `zip` packs the file that the link points at.
- **File permissions** of a dropped folder. Those recorded in an archive are checked.
- **Windows-only hiding places:** the hidden attribute and NTFS alternate data streams.
- **Files with a name that is not valid UTF-8, and subfolders the browser may not open:** when the folder is dropped, the scan is refused with a message. With "Choose a folder", Chrome leaves them out without a word.

The page tells every visitor the first four. The differences a skill author could lean on (an archive is one report where a folder is one per skill; paths inside an archive read `skill.zip!/skill/SKILL.md`) are skillaudit's own, so the command line has them too.

## Limits

10 MB and 5,000 files at once. By address: public repositories only, and GitHub answers 60 lookups an hour for one connection; most skills take one, a branch with a slash in its name takes more. Python in a browser needs its time: a typical skill with 100 KB of text takes about 2 s once Python is loaded, 10 MB of source code three minutes (Chrome, one Linux machine). The first scan downloads about 14 MB of files, roughly 6 MB over a connection that compresses them; they are then kept, so later scans add nothing. Larger skills are a job for the command line.

Tested in Chrome, Firefox and WebKit, Safari's engine, on every change to the website.

## Run it

You need Node.js 22.13 or newer.

```bash
npm ci
npm run dev        # with live reload
npm run build      # the finished site, a folder of static files in dist/
npm run preview    # serves dist/
```

```bash
npm test           # types, unit tests, and the comparison with the command line on real Pyodide in Node
npm run test:e2e   # the built site in Chrome
```

`node tools/measure.mjs`, after `npm run build`, times a first scan with nothing cached, on a laptop and on a slowed-down stand-in for a phone.

The site runs a released skillaudit. [How to give it a new version](vendor/skillaudit/README.md).

## Documentation

| Page | What it answers |
|---|---|
| [Decisions](docs/decisions/) | What was chosen, what else was possible, and what it costs |
| [The film](tools/demo/README.md) | How it is made, and the credits for its sound |
| [skillaudit](../docs/README.md) | The scanner itself: architecture, security model, detection, measured results |

## Licence

[MIT](../LICENSE). The site also hands out Python, Pyodide and React. Their licences are in `licences.txt` beside the page, which the
build writes.
