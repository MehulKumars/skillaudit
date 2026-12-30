# Working on skillaudit

How the code is laid out and how to add a rule is in [CONTRIBUTING.md](CONTRIBUTING.md).

## Before every push

1. Once per copy of the project: `git config core.hooksPath .githooks`. It switches on the push guard.
2. Run `bash scripts/check.sh`. It tests what your change can break, with the
   command that GitHub runs. If it fails here, it fails there. While you work, `python scripts/test.py cli` runs one file.
3. Push a branch and open a pull request. `main` is locked and takes nothing else.

Never use `git push --no-verify`.

## When GitHub fails

- Reproduce it here first, then push the fix. Do not push to find out whether something works.
- After two failed rounds on the same pull request, stop and tell Mehul what fails and why.

## Tests

- No test may depend on a live website, or fail because a machine is slow. Leave a wide margin on any time limit.
- Do not raise a limit, skip a test or add a retry to get a pass, unless you say so in the pull request.

The Mac test runs on GitHub every night when something changed. Start it yourself when a change concerns paths, links
or file permissions: `gh workflow run nightly.yml --ref <branch>`.
