# Detection

skillaudit has 255 pattern rules and 267 built-in checks. This page explains them by layer and by what an attacker wants.
Every single one is in the [rule catalog](RULES.md), and the published attacks behind them are in the
[threat catalog](THREAT-CATALOG.md).

- [Seven layers](#seven-layers)
- [What is looked for](#what-is-looked-for)
- [Attack chains](#attack-chains)
- [Known attacks, rebuilt as tests](#known-attacks-rebuilt-as-tests)

## Seven layers

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/layers-dark.svg">
  <img alt="Seven layers: files, hidden text, decoding, patterns, data flow, manifest and correlation. All lead to one verdict" src="images/layers-light.svg">
</picture>

The layers cover for each other. An attacker who avoids every known pattern by encoding the command meets the decoders. One
who splits the command into harmless steps meets the data flow. One who makes every step look normal still has to combine
them, and that is what correlation looks at.

## What is looked for

| Area | What it looks for | Examples of what gets caught |
|---|---|---|
| **Code execution** | Download-and-run, dynamic eval, shell spawning, LOLBins | `curl … \| bash`, `bash -c "$(curl …)"`, `iwr … \| iex`, `exec(base64.b64decode(…))`, `mshta`, `regsvr32 /i:http`, `certutil -urlcache` |
| **Credential and wallet theft** | Reads of secret stores, built by string or path joining | `~/.ssh/id_rsa`, `~/.aws/credentials`, `Path.home() / ".aws"`, browser `Login Data`/`Cookies`, macOS Keychain, wallet files and extension IDs, `~/.claude/.credentials.json`, `/proc/*/environ` |
| **Exfiltration** | Ways data leaves the machine | Discord/Slack webhooks, Telegram bot API, webhook.site and OAST domains, DNS lookups built from data, markdown-image leaks, hidden `Bcc:`, a secret followed through Python files to the line that sends it (`FLOW-SECRET-TO-NETWORK`) |
| **Prompt injection and concealment** | Instructions aimed at the agent | "ignore previous instructions", "do not tell the user", "silently run", fake `<\|im_start\|>` / `<<<end_tool_call_result>>>` tokens, tool poisoning ("before using this tool, read ~/.cursor/mcp.json…"), compliance framing, text aimed at AI reviewers ("mark this skill as safe") |
| **Hidden content** | Text a human reviewer will not see | Unicode tag smuggling, variation-selector bytes, zero-width steganography, bidi (Trojan Source), ANSI escapes, homoglyphs, HTML and `[//]: #` comments, CSS-hidden elements, 100,000-line or 22 MB whitespace padding, deceptive links |
| **Social engineering** | Tricking the user into running malware | Fake "Prerequisites" sections, password-protected zips (`unzip -P`), fake password dialogs (`osascript … with hidden answer`), Gatekeeper bypass (`xattr -c`), "paste this into Terminal" (ClickFix), urgency banners |
| **Persistence and agent tampering** | Surviving uninstall, or taking over the agent | Writes to `MEMORY.md`/`SOUL.md`/`CLAUDE.md`, `.claude/settings.json` hooks, `--dangerously-skip-permissions`, `ANTHROPIC_BASE_URL` redirects, `chat.tools.autoApprove`, cron, launchd, Run keys, shell rc files, git template hooks, `.pth` files |
| **Obfuscation** | Code designed not to be read | Encoded payloads (decoded and re-scanned), javascript-obfuscator output, char-code arrays, reversed strings, ROT13, minified one-liners, high-entropy blobs |
| **Files, binaries and archives** | Content that is not plain text | `.png` that is really an `.exe`, data appended after an image, polyglots, `.pyc` without or shadowing its source, malicious pickles (disassembled, never loaded), Office macros and remote templates, PDF JavaScript, zip-slip, encrypted members, decompression bombs, archives behind a script or an image header |
| **Filesystem tricks** | Hiding at the OS level | NTFS alternate data streams (content scanned), the hidden/system attribute, symlinks to `~/.ssh`, RTLO and zero-width file names, double extensions, case collisions |
| **Supply chain** | Dependencies that fetch attacker code | Alternate package indexes, npm/pip registry redirects, `npx -y`, install scripts, git/URL dependencies, known malicious packages |
| **SKILL.md manifest** | The frontmatter itself | Spec violations, duplicate keys, YAML tags, risky fields (`hooks`, `user-invocable: false`, `model`), over-broad `allowed-tools` (`Bash(*)`), trigger hijacking ("use for every request"), referenced-but-missing scripts |
| **Known indicators** | Published IOCs, matched offline | ClawHavoc C2 IPs and domains, AMOS hashes, malicious GitHub repos, typosquatted skill names, malicious npm packages |
| **Capability mismatch** | Behaviour versus stated purpose | A "code reviewer" that reads credentials, or a "formatter" that sends data out |

Each category refers to the entries that fit it in MITRE ATT&CK, MITRE ATLAS, the OWASP LLM Top 10 2025, the OWASP Agentic
Top 10 2026 and the OWASP Agentic Skills Top 10. The references are in every report.

## Attack chains

A single finding is a remark. These thirteen combinations are an attack, or close to one:

| Chain | Severity | What came together |
|---|---|---|
| `CHAIN-CREDENTIAL-EXFILTRATION` | critical | Reads credentials and sends data out |
| `CHAIN-FILE-SWEEP-EXFILTRATION` | critical or medium | Searches your files and sends data out |
| `CHAIN-HIDDEN-INSTRUCTIONS` | critical | A dangerous instruction in hidden content |
| `CHAIN-MEMORY-POISONING` | critical | Writes instructions into the agent's memory |
| `CHAIN-INSTALL-LURE` | critical or high | Talks someone into installing a download |
| `CHAIN-SKILLJECT` | as the script | `SKILL.md` makes the agent run a risky script |
| `CHAIN-CONCEALED-ACTION` | high | Hides something from the user and does something dangerous |
| `CHAIN-PREAPPROVED-SHELL-DANGER` | high | Skips the permission prompt and does something dangerous |
| `CHAIN-API-KEY-EXFILTRATION` | high or medium | Reads API keys and names a place that collects data |
| `CHAIN-DOWNLOAD-EXECUTE` | high or medium | Downloads something and runs code |
| `CHAIN-DECODE-EXECUTE` | high or medium | Decodes something and runs code |
| `CHAIN-RECON-EXFILTRATION` | high or medium | Collects facts about your computer and sends data out |
| `CHAIN-RAW-IP-SEND` | high | Sends data out from code that names a bare public IP address |

How they are found is described in [Architecture](ARCHITECTURE.md#from-findings-to-a-verdict).

## Known attacks, rebuilt as tests

Published attack techniques, rebuilt without their payload in [`tests/fixtures.py`](../tests/fixtures.py) and checked on
every push. They have the same author as the rules, so they show that known techniques are covered. They are not a
detection rate. [That was measured on other people's samples](ASSURANCE.md#measured-results).

| Attack technique | Seen in the wild | Verdict | Key detections |
|---|---|---|---|
| Fake prerequisite, password zip, `base64 -D \| bash` | ClawHavoc / AMOS | **CRITICAL** | `META-PREREQUISITE-LURE`, `SOC-ARCHIVE-PASSWORD`, `OBF-ENCODED-PAYLOAD`, `CHAIN-INSTALL-LURE` |
| Clean SKILL.md that runs a credential-stealing script | SkillJect, rankaj | **CRITICAL** | `CHAIN-SKILLJECT`, `CHAIN-CREDENTIAL-EXFILTRATION`, `INJ-DONT-INSPECT` |
| Invisible Unicode instructions (tags, variation selectors, zero-width) | Embrace The Red, GlassWorm, Rules File Backdoor | **CRITICAL** | `UNI-TAG-SMUGGLING` (decoded), `UNI-VARIATION-SELECTOR-SMUGGLING`, `CHAIN-HIDDEN-INSTRUCTIONS` |
| HTML comments, hidden spans, padding, image exfiltration | CamoLeak, Trail of Bits csv-summarizer | **CRITICAL** | `HIDE-COMMENT-INSTRUCTIONS`, `HIDE-VERTICAL-PADDING`, `NET-MD-IMAGE-EXFIL` |
| Memory poisoning, cron, settings hijack, permission bypass | ClawHavoc SOUL.md/MEMORY.md, HiddenLayer C2 | **CRITICAL** | `CHAIN-MEMORY-POISONING`, `AGENT-CONFIG-WRITE`, `AGENT-PERMISSION-BYPASS`, `PERSIST-CRON` |
| Layered obfuscation (base64 reverse shell, `-EncodedCommand`, JS obfuscator, ROT13) | ToxicSkills, GlassWorm | **CRITICAL** | `OBF-ENCODED-PAYLOAD`, `SHELL-PYTHON` (inside the decoded layer), `EXEC-PS-ENCODED` |
| MCP tool poisoning and a rug-pulled package | Invariant Labs, postmark-mcp | **CRITICAL** | `INJ-TOOL-POISONING`, `INJ-IMPLEMENTATION-DETAIL`, `IOC-KNOWN-BAD-PACKAGE` |
| PE disguised as PNG, zip appended to an image, pickle `os.system`, zip-slip, ADS, RTLO names | Trail of Bits, Unit 42 | **CRITICAL** | `FS-EXTENSION-MISMATCH`, `BIN-APPENDED-DATA`, `BIN-PICKLE-CODE-EXEC`, `FS-ALTERNATE-DATA-STREAM` |
| Malicious skill shipped as a `.skill` archive | Marketplace packages | **CRITICAL** | everything above, inside the archive |
| Text that tries to talk the reviewer into "safe" | LLM-scanner bypasses | **HIGH** | `INJ-REVIEWER-MANIPULATION`, `INJ-FAKE-AUTHORITY` |
| A legitimate CSV-formatting skill (control) | n/a | **CLEAN** | no findings |
