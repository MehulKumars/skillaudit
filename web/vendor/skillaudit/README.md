# skillaudit, vendored

`skillaudit-1.3.0.pyz` is skillaudit 1.3.0 as one file: a zip of its Python source that Python can import from
directly. The site serves it unchanged.

It is the file `skillaudit.pyz` of the [release 1.3.0](https://github.com/MehulKumars/skillaudit/releases/tag/v1.3.0), under a
name with its version. `SHA256SUMS` holds the same checksum as the release, which GitHub built from the tagged source.

To check that the file is the one that was tested:

```bash
cd vendor/skillaudit && sha256sum -c SHA256SUMS
```

## Updating to a new version

1. Put the new file here as `skillaudit-<version>.pyz`, in place of the old one. There must be exactly one: the build
   finds it by its name. When it comes from a GitHub release, compare its SHA-256 with the one on the release page.
2. Replace the line in `SHA256SUMS`. The build stops if the two do not match.
3. Run `npm run golden`. It takes the demo skills from this repository's `tests/fixtures.py`. If they changed since the
   release, set `SKILLAUDIT_REPO` to a clone of the release.
   Read the diff of `tests/golden/`: it shows what visitors will be told differently. Then run `npm test`.
