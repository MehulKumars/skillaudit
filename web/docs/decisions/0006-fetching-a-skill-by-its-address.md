# 0006. Fetching a skill by its address

Status: **decided** on 31 December 2026.

## Context

Most people who want to check a skill have a link, not a folder. The page's policy allows connections to the site itself only,
and that policy is what makes "nothing leaves the page" more than a claim. GitHub lets a page on another site read public
files, so no server of ours is needed. The question is who gets the permission to talk to GitHub.

## Options

1. **Allow GitHub in the page's policy.** The least code. But the page holds the visitor's own files, and GitHub accepts more than
   requests for files. The strongest of the three layers would have a hole for every visitor, also for those who never use a link.
2. **A server of ours that fetches for the page.** It would learn every address, would have to be run and paid for, and a static
   site would stop being one.
3. **A second page in a sealed frame.** Its own policy allows two GitHub addresses and nothing else. The page tells it the address,
   gets the files back, and removes it before the scan. More code, and one more file to keep honest.

## Decision

Option 3. The frame has `sandbox="allow-scripts"` without `allow-same-origin`, so the browser treats it as a stranger: it can read
neither the page nor its storage. The page's own policy did not get wider by any server, only by `frame-src 'self'`.

Nothing is scanned unless all of it arrived. The frame compares every file with the checksum in Git's own list. It refuses a list
that GitHub cut off, a symbolic link, a submodule and a Git LFS note, because each of them stands for something it did not see.

The command-line tool gets no such option. It contains no network code at all, a test enforces that, and `git clone` does the job.

## What it costs

- **GitHub learns** which public skill was asked for, and from which connection. The page says so beside the field.
- **60 lookups an hour** for one connection without an account. One skill usually takes one. The page explains it when they run out.
- **Public skills on GitHub only.** skills.sh is a catalogue of GitHub repositories, so its addresses work too.
- **What is scanned is what GitHub shows at that moment.** The author can change it before the install.
