# Changelog

All notable changes to skillaudit are listed here. The format follows [Keep a Changelog](https://keepachangelog.com),
and versions follow [Semantic Versioning](https://semver.org).

## [1.1.0] - unreleased

### Added

- **GitHub Action.** `uses: MehulKumars/skillaudit@v1` scans the skills in a repository, writes a job summary and fails
  the job on findings. It runs from its own checkout and downloads nothing. SARIF comes as one file with repository
  paths, ready for code scanning. See [docs/GITHUB-ACTION.md](docs/GITHUB-ACTION.md).
- Releases carry a signed build attestation: `gh attestation verify skillaudit.pyz -R MehulKumars/skillaudit`.
- Complete package metadata for `pip` and `pipx`.

### Changed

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

[1.1.0]: https://github.com/MehulKumars/skillaudit/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/MehulKumars/skillaudit/releases/tag/v1.0.0
