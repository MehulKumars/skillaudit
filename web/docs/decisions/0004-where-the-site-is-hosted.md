# 0004. Where the site is hosted, and what must pass before a change goes live

Status: **decided** on 27 December 2026, together with the move of the site into the scanner's repository.

## Context

The site is a folder of static files, about 14 MB, almost all of it Python. Its promise is that
nothing a visitor hands over leaves the page. A Content-Security-Policy enforces that in the browser.
The build writes the policy into the page as a `<meta>` tag, so it holds on any host. A host that can
also send it as a header adds two things a `<meta>` tag cannot: it covers every file, and it stops
other sites from showing the page in a frame.

## Options

1. **Cloudflare Pages.** Free, also for a private repository. Reads a `_headers` file. One file may be 25 MiB;
   our largest is just under 10 MB. Compresses files.
2. **GitHub Pages.** Nothing new to sign up for. On the free plan it only publishes public repositories, and
   it cannot send our headers.
3. **Together with the portfolio,** wherever that is hosted. One place for everything, but a mistake in
   the portfolio's settings could then weaken this page's policy.

## Decision

Option 2. The scanner and the site are one product, so they are now one public repository, with one address to share. That
removes the only obstacle to GitHub Pages, and no further account is needed.

Before a change goes live, the checks in `.github/workflows/web.yml` must pass: the types, the unit tests, every field of
every demo report against the command line, and the built site in Chrome, Firefox and WebKit (Safari's engine).

## What it costs

- **No headers.** The `<meta>` tag carries the policy, and the tests try every known way out with that tag alone. But another
  site can show the page in a frame. The page has no accounts and no settings, so there is little to gain by that.
- **A shared origin.** All Pages sites of one account have the same origin. So other sites of this account could read what this
  one stores in the browser. It stores no scanned files.
- **Short caching.** GitHub decides how long files are kept, not our `_headers`. After that time a browser asks again whether a
  file has changed, and downloads it only if it has.
