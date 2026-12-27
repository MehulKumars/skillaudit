# 0003. What a visitor can hand over, and archives passed on unopened

Status: **in use** since 24 December 2026, still open to change

## Context

Milestone 2 lets a visitor drop a folder, pick an archive, or paste a `SKILL.md`. That raises two
questions. How much may they hand over? And who opens an archive: the page, or skillaudit?

One rule comes before both: a clean result must never hide a file that was not checked.

## Options for archives

1. **Hand the archive to skillaudit unopened**, as the command line does.
2. **Unpack it on the page** and scan the files as if they had been dropped as a folder.
3. **Unpack it on the page, and pass on the permissions** the archive carries.

## Decision

Option 1. skillaudit reads the archive in memory and never extracts it to disk.

skillaudit has checks for the archive itself: paths that would escape the folder when unpacked,
password-protected members, two members with one name, extreme compression, links, and names that
differ between the two places a zip records them. Options 2 and 3 would unpack first and lose all of
these. An archive's own permissions (setuid) are also checked this way, which answers the question
milestone 2 left open in decision 0002.

The archive route also recovers something the browser hides. When a visitor drops or picks a folder,
the browser silently leaves out its symbolic links; the page never sees them, so it cannot even say
which ones are missing, only that this happens (it does, in "What was not checked"). A link can point
at a private file such as an SSH key, so this is a real blind spot. A `.tar.gz` keeps links as links,
and skillaudit reports them, so that is what the page recommends when links matter. It does not
recommend a `.zip` for this: `zip -r` follows a link and packs the file behind it, so the link is gone
and the private file is in the archive.

**Limits**, all checked before a single byte is read:

| What | Limit | Why |
|---|---|---|
| All files together, or the archive as it is | 10 MB | the time a scan takes, see below |
| Number of files | 5,000 | a skill has dozens; this many usually means the wrong folder was chosen |
| Pasted text | 1,000,000 characters | far more than any real `SKILL.md` |

**Why 10 MB, which may still change.** Size is a poor measure of work: skillaudit tries
every rule on every line of text, while images and other binaries cost almost nothing. Measured in
Chrome with skillaudit 1.1.0 on 24 December 2026, on a two-core server:

| Handed over | Scan, once Python is loaded |
|---|---|
| 100 KB of text, a typical skill | 2.0 s |
| 10 MB of text (1,115 Python, TypeScript and Markdown files), as much as a folder can hold | 180 s |

At that rate the 50 MB first proposed would run for a quarter of an hour, and several times longer
on a phone, with only "skill 1 of 1" to look at. 10 MB still fits skills that bring fonts or images.
The page stays usable during a long scan, and the scan can be cancelled. The alternatives are to go
back to 50 MB and accept the wait, or to do that and show progress per file.

An archive's unpacked size is not limited by the page, so a small archive full of text can take longer
than any folder. skillaudit limits it, and reports what it left out: 50 MB per member, 400 MB in all
archives of a skill together, and 50 million characters of text.

**Cases that needed a rule:**

- **RAR and 7z** are refused with the advice to unpack them first. skillaudit cannot open them. It
  would answer HIGH, which reads as a judgement on the skill when nobody has looked inside. When they
  sit among other files they are passed on, and that HIGH finding is then right.
- **Several archives, or an archive among files,** are scanned together as one folder. skillaudit
  opens the archives it finds.
- **A lone `SKILL.md`, or pasted text,** has no folder, and skillaudit compares the folder's name
  with the name in the file. The page uses the name the file declares.
- **Hidden files are kept,** `.DS_Store` included. Hiding is what this scanner looks for.
- **One unreadable file refuses the whole input,** as do two files with one path, and paths with
  `..` in them.
- **After each scan** the page checks off every file it wrote against skillaudit's report, and an
  archive that gave no content counts as not checked. Both are shown as failures. skillaudit 1.1.0
  reports most of this itself (`COVERAGE-TREE-INCOMPLETE`, `ARC-MEMBER-DAMAGED`); the page's check is
  kept as a second, independent one. It also covers an empty archive, which has no findings and would
  read as CLEAN, and it gives the full name of a file whose name is longer than 255 bytes.

## What it costs

A folder and a zip of it (with or without the folder at the top) give the same verdict, score and
findings for all ten demo skills. For a skill that is a single `SKILL.md`, pasted text gives it too;
a skill with scripts cannot be pasted, so there the parity is folder against zip only. Hidden and
vendored folders are found in a zip or tar however the tool that made it writes folders.
`tests/parity.test.ts` checks all of this. These differences remain. The first two are skillaudit's
own, so its command line has them too:

- **Paths are longer:** `my-skill.zip!/my-skill/SKILL.md` instead of `SKILL.md`.
- **Many skills in one archive are one report.** The same skills in a folder get one report each.
- **An empty folder is not seen** when a folder is dropped, because only files are handed over.
