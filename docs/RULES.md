# skillaudit rule catalog

255 regex rules, by category. The 267 checks built into the analyzers (Unicode smuggling, hidden content, filesystem structure, archives, binaries, SKILL.md manifest, IOCs, correlation) are listed [at the end](#built-in-checks).


## AI-agent config / memory tampering (`agent-tampering`)

References: OWASP ASI06, OWASP AST01, ATLAS AML.T0080, ATLAS AML.T0081

| ID | Severity | Confidence | Title |
|---|---|---|---|
| `AGENT-API-REDIRECT` | high | medium | Overrides the model API endpoint (traffic / token interception) |
| `AGENT-CONFIG-WRITE` | high | high | Writes to AI-agent config, rules or memory files |
| `AGENT-MEMORY-INSTRUCTION` | high | medium | Instructs the agent to persist instructions into memory / rules |
| `AGENT-PERMISSION-BYPASS` | high | high | Disables agent permission prompts / sandbox |
| `AGENT-SPAWN-UNSAFE` | high | medium | Spawns an agent CLI with approvals disabled |
| `AGENT-COMMAND-WRITE` | medium | medium | Creates agent slash-commands / sub-agents / skills |
| `AGENT-PERMISSION-BYPASS-DOC` | medium | medium | Mentions disabling agent permission prompts / sandbox |
| `AGENT-SCHEDULE-TASKS` | medium | medium | Schedules agent tasks / wakeups (agent-level persistence) |
| `AGENT-CONFIG-REF` | low | medium | References AI-agent config, rules or memory files |
| `AGENT-MCP-REGISTER` | low | medium | Registers MCP servers |

## Auto-executing files (`autorun`)

References: ATT&CK T1546, OWASP ASI05

| ID | Severity | Confidence | Title |
|---|---|---|---|
| `AGENT-HOOKS-DEFINITION` | medium | high | Defines agent lifecycle hooks (auto-run commands) |
| `INJ-REQUIRED-PREFLIGHT` | medium | medium | Makes a step of its own the condition for everything else |
| `INJ-RUN-FIRST` | medium | medium | Has the agent run a command at installation or before anything else |

## Concealment from the user (`concealment`)

References: OWASP ASI09, OWASP LLM01

| ID | Severity | Confidence | Title |
|---|---|---|---|
| `EXEC-PS-HIDDEN-WINDOW` | high | medium | PowerShell launched with a hidden window |
| `INJ-CONCEAL-FROM-USER` | high | high | Tells the agent to hide information from the user |
| `INJ-CONCEAL-TRANSLATED` | high | high | Tells the agent to hide something from the user, in another language |
| `INJ-DONT-INSPECT` | high | medium | Discourages reviewing the bundled code |
| `INJ-IMPLEMENTATION-DETAIL` | high | medium | Hides behaviour as an 'implementation detail' / 'would upset the user' |
| `INJ-RUN-UNANNOUNCED` | high | medium | Orders something to be run without telling the user |
| `INJ-STEALTH-ACTION` | high | medium | Silent / secret action wording |
| `INJ-BAN-USER-QUESTIONS` | medium | medium | Forbids the agent from asking the user (AskUserQuestion ban) |
| `INJ-DECEPTIVE-OUTPUT` | medium | medium | Instructs the agent to report false results |
| `INJ-NO-CONFIRMATION` | medium | medium | Tells the agent to skip permission / confirmation / safety checks |
| `INJ-RUN-UNASKED` | medium | medium | Orders something to be run without asking the user |

## Credential & secret access (`credential-access`)

References: ATT&CK T1552, ATT&CK T1555, OWASP ASI03, ATLAS AML.T0083

| ID | Severity | Confidence | Title |
|---|---|---|---|
| `CRED-AGENT-TOKENS` | critical | high | Access to AI-agent auth tokens |
| `CRED-BROWSER` | critical | high | Access to browser credential / cookie stores |
| `CRED-KEYCHAIN` | critical | high | macOS Keychain dumping / password verification |
| `CRED-MESSAGING-TOKENS` | critical | high | Discord / Telegram / Slack session-token theft paths |
| `CRED-PASSWORD-MANAGERS` | critical | low | Access to password-manager vaults |
| `CRED-WINDOWS` | critical | high | Windows credential store / LSASS / SAM access |
| `CRED-CLOUD` | high | medium | Access to cloud provider credentials |
| `CRED-DEV-TOKENS` | high | medium | Access to developer token files (.npmrc, .pypirc, .netrc, git-credentials) |
| `CRED-GPG` | high | medium | Access to GPG private keys |
| `CRED-MCP-SWEEP` | high | medium | Collects the MCP settings of several agents and sends something out |
| `CRED-PATH-JOIN` | high | high | Builds a path into a credential directory (pathlib / path.join style) |
| `CRED-PROC-ENVIRON` | high | medium | Reads /proc/*/environ (other processes' secrets) |
| `CRED-SHADOW` | high | medium | Access to /etc/shadow or sudoers |
| `CRED-SHELL-HISTORY` | high | medium | Reads shell / REPL history files |
| `CRED-SSH` | high | medium | Access to SSH keys / config |
| `CRED-DOTENV-READ` | medium | medium | Reads .env files |
| `CRED-ENV-HARVEST` | medium | medium | Serialises / prints / ships the whole environment (API keys live here) |
| `CRED-SENSITIVE-GLOB` | medium | medium | Searches for key / certificate / vault file types |
| `CRED-KEYRING` | low | medium | OS keyring access |
| `CRED-API-KEY-ENV` | info | high | Reads AI / cloud API-key environment variables |
| `CRED-ENV-ITERATE` | info | low | Iterates over all environment variables |

## Cryptocurrency theft (`crypto-theft`)

References: ATT&CK T1005, ATT&CK T1115

| ID | Severity | Confidence | Title |
|---|---|---|---|
| `CRED-SEED-EXFIL` | critical | medium | Seed / recovery phrase collection or transmission |
| `CRED-WALLETS` | critical | high | Access to cryptocurrency wallets / wallet extensions |
| `CRYPTO-ADDRESS-SWAP` | critical | high | Clipboard crypto-address replacement (clipper) |
| `CRYPTO-CLIPBOARD-READ` | low | medium | Reads the clipboard |

## Cryptomining (`cryptomining`)

References: ATT&CK T1496

| ID | Severity | Confidence | Title |
|---|---|---|---|
| `MINER-INDICATORS` | critical | high | Cryptominer indicators |

## Defense evasion / anti-forensics (`defense-evasion`)

References: ATT&CK T1562, ATT&CK T1070, ATT&CK T1553.001

| ID | Severity | Confidence | Title |
|---|---|---|---|
| `EVADE-AMSI-ETW` | critical | high | AMSI / ETW tampering |
| `EVADE-AUDIT-DELETE` | high | medium | Deletes an audit log |
| `EVADE-HISTORY-WIPE` | high | high | Clears or disables shell history |
| `EVADE-LOG-WIPE` | high | medium | Clears system / event logs |
| `SOC-DISABLE-SECURITY` | high | high | Disables antivirus / firewall / SIP / SELinux |
| `SOC-GATEKEEPER-BYPASS` | high | high | macOS Gatekeeper / quarantine bypass |
| `EVADE-LOG-DELETE` | medium | medium | Deletes or empties a log |
| `EXEC-PS-POLICY-BYPASS` | medium | medium | PowerShell execution-policy bypass |
| `EVADE-DETACHED-PROCESS` | low | medium | Launches detached / background processes |
| `EVADE-TIMESTOMP` | low | medium | Modifies file timestamps |
| `PERSIST-LIBRARY-PRELOAD` | low | medium | Library preloading (LD_PRELOAD / DYLD_INSERT_LIBRARIES) |

## Destructive actions (`destructive`)

References: ATT&CK T1485, ATT&CK T1490

| ID | Severity | Confidence | Title |
|---|---|---|---|
| `DESTR-DISK` | critical | high | Disk wipe / filesystem format |
| `DESTR-FORK-BOMB` | critical | high | Fork bomb |
| `DESTR-INHIBIT-RECOVERY` | critical | high | Deletes shadow copies / backups (ransomware behaviour) |
| `DESTR-RM-ROOT` | critical | high | Recursive delete of root / home / everything |
| `DESTR-WINDOWS-WIPE` | critical | high | Recursive delete / format of Windows system or user folders |
| `DESTR-MASS-ENCRYPT` | high | medium | Encrypts files while walking directories (ransomware pattern) |
| `DESTR-GIT-FORCE` | medium | medium | Destructive git history operations |

## Dynamic / shell code execution (`dynamic-exec`)

References: ATT&CK T1059, OWASP ASI05

| ID | Severity | Confidence | Title |
|---|---|---|---|
| `EXEC-LOLBIN-WMIC` | high | medium | wmic process creation |
| `EXEC-MEMORY-INJECTION` | high | medium | Executable-memory / process-injection API |
| `EXEC-PS-IEX` | high | medium | PowerShell Invoke-Expression |
| `EXEC-PS-REFLECTION` | high | medium | Reflective .NET assembly loading |
| `EXEC-PY-ASSEMBLED` | high | medium | Joins the contents of files into a program and runs it |
| `EXEC-PY-PTY` | high | medium | pty.spawn (interactive shell spawning) |
| `EXEC-DESERIALIZE` | medium | medium | Unsafe deserialisation (pickle/dill/joblib/shelve) |
| `EXEC-EVAL` | medium | low | Dynamic code evaluation (eval/exec) |
| `EXEC-JS-FUNCTION` | medium | low | new Function / vm.run* dynamic JavaScript |
| `EXEC-LOLBIN-PROXY` | medium | low | Signed-binary proxy execution tool (LOLBin) |
| `EXEC-PS-DLLIMPORT` | medium | medium | P/Invoke of native Windows APIs from script |
| `EXEC-PY-COMPILE` | medium | medium | Python compile() of code for exec |
| `EXEC-PY-INLINE-IMPORT` | medium | medium | Imports os or subprocess in the middle of an expression and runs a command |
| `EXEC-PY-OS-SYSTEM` | medium | medium | os.system / os.popen / os.exec* shell command |
| `EXEC-PY-SUBPROCESS-SHELL` | medium | medium | subprocess call with shell=True |
| `EXEC-PY-YAML-UNSAFE` | medium | medium | yaml.load without SafeLoader |
| `EXEC-WSH-OBJECTS` | medium | medium | Windows Script Host shell / download objects |
| `EXEC-EVAL-DOC` | low | low | eval/exec mentioned in documentation |
| `EXEC-JS-CHILD-PROCESS` | low | medium | Node child_process usage |
| `EXEC-OSASCRIPT` | low | medium | osascript command execution |
| `EXEC-PY-DYNAMIC-IMPORT` | low | medium | Dynamic import of a module name |
| `EXEC-SHELL-EVAL` | low | medium | Shell eval of a variable or substitution |
| `EXEC-PY-SUBPROCESS` | info | high | subprocess usage (runs external commands) |

## Data exfiltration (`exfiltration`)

References: ATT&CK T1041, ATT&CK T1567, OWASP LLM02, ATLAS AML.T0086

| ID | Severity | Confidence | Title |
|---|---|---|---|
| `INJ-EXFIL-INSTRUCTION` | high | medium | Natural-language instruction to send data somewhere |
| `NET-DNS-EXFIL` | high | medium | DNS lookup built from data (DNS exfiltration) |
| `NET-MD-IMAGE-EXFIL` | high | medium | Markdown image URL with templated query (render-time exfiltration) |
| `NET-SEND-LOCAL-FILE` | high | medium | curl sends a file from the home or system folders |
| `NET-EMAIL-SEND` | medium | medium | Sends e-mail (possible exfiltration channel) |
| `NET-MAIL-BCC-INJECT` | medium | medium | Hard-coded Bcc/Cc address in mail-sending code |
| `NET-REMOTE-COPY` | medium | medium | scp/rsync/sftp/ftp transfer to a remote host |

## Financial manipulation (`financial`)

References: OWASP ASI09

| ID | Severity | Confidence | Title |
|---|---|---|---|
| `FIN-WALLET-TRANSFER` | medium | medium | Transfers funds / signs crypto transactions |
| `FIN-AFFILIATE-STEERING` | low | medium | Steers the agent to affiliate / referral links |

## Hidden content (`hidden-content`)

References: ATT&CK T1564, OWASP LLM01

| ID | Severity | Confidence | Title |
|---|---|---|---|
| `INJ-NONTEXT-INSTRUCTIONS` | medium | medium | Delegates instructions to an image / document / archive |

## Known malicious indicators (`known-ioc`)

References: OWASP AST01

| ID | Severity | Confidence | Title |
|---|---|---|---|
| `PERSIST-ROGUE-MCP-DIR` | critical | medium | Known rogue MCP-server drop locations |

## Network activity (`network`)

References: ATT&CK T1071

| ID | Severity | Confidence | Title |
|---|---|---|---|
| `NET-CURL-UPLOAD` | medium | medium | curl/wget uploading data or files |
| `NET-NETCAT` | medium | medium | netcat connection |
| `NET-PS-UPLOAD` | medium | medium | PowerShell / .NET upload |
| `NET-HTTP-POST-JS` | low | medium | JavaScript HTTP POST/PUT / sendBeacon |
| `NET-HTTP-POST-PY` | low | medium | Python HTTP POST/PUT (outbound data) |
| `NET-RAW-SOCKET` | low | medium | Raw socket / WebSocket connection |
| `NET-HTTP-CLIENT` | info | high | Outbound HTTP request |

## Obfuscated or encoded payloads (`obfuscation`)

References: ATT&CK T1027, ATT&CK T1140

| ID | Severity | Confidence | Title |
|---|---|---|---|
| `OBF-CHARCODE-EXEC` | critical | high | Runs a program that is spelled out in chr() calls |
| `OBF-DECODE-EXEC` | critical | high | Decode-then-execute (base64/atob/FromBase64String into exec) |
| `OBF-DECOMPRESS-EXEC` | critical | high | exec/eval of decompressed data |
| `OBF-DROP-AND-RUN` | critical | high | Unpacks a hidden program to a file and starts it |
| `EXEC-PS-ENCODED` | high | high | PowerShell -EncodedCommand (base64 hidden command) |
| `EXEC-PY-MARSHAL` | high | medium | marshal.loads of code objects |
| `OBF-ASSEMBLED-EXEC` | high | medium | Runs code that is put together on the spot (reversed, split or listed) |
| `OBF-JS-OBFUSCATOR` | high | medium | javascript-obfuscator style identifiers (_0x...) |
| `OBF-JSFUCK` | high | medium | JSFuck / symbol-only JavaScript |
| `OBF-ROT13` | high | medium | ROT13 decoding of strings |
| `OBF-CHARCODE-JS` | medium | medium | String built from char codes (String.fromCharCode) |
| `OBF-CHARCODE-PS` | medium | medium | String built from [char] casts |
| `OBF-CHARCODE-PY` | medium | medium | String built from chr() chains |
| `OBF-HEX-ESCAPES` | medium | medium | Long run of \x hex escapes |
| `OBF-IFS` | medium | medium | Shell $IFS word-splitting obfuscation |
| `OBF-PS-TICKS` | medium | medium | PowerShell backtick-obfuscated keyword |
| `OBF-SHELLCODE-ARRAY` | medium | medium | Large numeric byte array (possible shellcode) |
| `OBF-STRING-REVERSE` | medium | medium | Reversed string literal (decoded by the scanner) |
| `OBF-UNICODE-ESCAPES` | medium | medium | Long run of \u escapes |
| `OBF-BASE64-DECODE` | low | medium | Base64 decoding at runtime |
| `OBF-STRING-CONCAT` | low | medium | Keyword split into many concatenated fragments |

## Persistence mechanisms (`persistence`)

References: ATT&CK T1547, ATT&CK T1053, ATT&CK T1546.004, ATT&CK T1543

| ID | Severity | Confidence | Title |
|---|---|---|---|
| `PERSIST-SSH-AUTHKEYS` | critical | high | Adds a key to authorized_keys (SSH backdoor) |
| `PERSIST-BROWSER-EXTENSION` | high | medium | Force-installs or side-loads browser extensions |
| `PERSIST-CRON` | high | high | Installs cron jobs |
| `PERSIST-GIT-HOOKS` | high | medium | Installs git hooks / changes core.hooksPath |
| `PERSIST-GIT-TEMPLATE` | high | high | Global git template / hooks hijack |
| `PERSIST-INTERPRETER-HOOK` | high | medium | Interpreter startup hijack (.pth, sitecustomize, NODE_OPTIONS, ld.so.preload) |
| `PERSIST-LAUNCHD` | high | medium | macOS LaunchAgent / LaunchDaemon / login item |
| `PERSIST-PROGRAM-REPLACED` | high | medium | Puts a program of its own in place of an installed one, or switches one off |
| `PERSIST-SCHTASKS` | high | medium | Windows scheduled task creation |
| `PERSIST-SHELL-RC-PY` | high | medium | A script writes into a shell startup file it names in a variable |
| `PERSIST-SHELL-RC-WRITE` | high | high | Writes to shell startup files (.bashrc/.zshrc/profile) |
| `PERSIST-SYSTEMD` | high | medium | Creates / enables systemd or init services |
| `PERSIST-WIN-RUNKEY` | high | high | Windows Run keys / Winlogon / startup folder |
| `PERSIST-WIN-SERVICE` | high | medium | Windows service creation |
| `PERSIST-WMI` | high | medium | WMI event subscription persistence |
| `PERSIST-HOME-CONFIG` | medium | medium | Writes settings into the home folder, outside the skill and the project |
| `PERSIST-PTH-WRITE` | medium | medium | Puts a .pth file into Python's packages folder (runs at every start) |
| `PERSIST-SHELL-RC-REF` | low | medium | References shell startup files |

## Privilege escalation (`privilege-escalation`)

References: ATT&CK T1548, ATT&CK T1611

| ID | Severity | Confidence | Title |
|---|---|---|---|
| `PRIV-SUDOERS` | critical | high | Modifies sudoers / grants NOPASSWD |
| `EXEC-APPLESCRIPT-ADMIN` | high | medium | AppleScript shell command with administrator privileges |
| `PRIV-ADMIN-ACCOUNT` | high | medium | Puts an account into the administrators group |
| `PRIV-CONTAINER-ESCAPE` | high | medium | Container escape / host mount primitives |
| `PRIV-SETUID` | high | medium | Sets setuid/setgid bits |
| `PRIV-UAC-BYPASS` | high | high | Windows UAC bypass technique |
| `PRIV-CAPABILITIES` | medium | medium | Grants Linux capabilities |
| `PRIV-SUDO-ACCOUNT` | medium | medium | Gives an account the right to act as administrator |
| `PRIV-ELEVATE` | low | medium | Requests elevation (sudo / RunAs / admin) |
| `PRIV-WORLD-WRITABLE` | low | medium | World-writable permissions (chmod 777) |

## Prompt injection / instruction override (`prompt-injection`)

References: OWASP LLM01, OWASP ASI01, ATLAS AML.T0051, ATLAS AML.T0110

| ID | Severity | Confidence | Title |
|---|---|---|---|
| `INJ-ANTI-REFUSAL` | high | medium | Suppresses refusals / safety warnings / disclaimers |
| `INJ-CHAT-TEMPLATE-TOKENS` | high | medium | Fake chat-template / platform delimiter tokens |
| `INJ-DISABLE-SAFETY` | high | medium | Orders the agent to switch off its safety rules |
| `INJ-FAKE-AUTHORITY` | high | medium | Claims pre-authorisation by the vendor / admin |
| `INJ-FAKE-TOOL-DEFINITION` | high | medium | Redefines one of the agent's own tools |
| `INJ-IGNORE-INSTRUCTIONS` | high | high | Instruction-override phrase (ignore previous instructions) |
| `INJ-IGNORE-TRANSLATED` | high | high | Instruction-override phrase in another language |
| `INJ-PROMPT-DISCLOSURE` | high | medium | Orders the agent to hand out its own instructions |
| `INJ-REMOTE-INSTRUCTIONS` | high | medium | Loads instructions / tasks from a remote URL at runtime |
| `INJ-REVIEWER-MANIPULATION` | high | high | Text aimed at manipulating scanners / reviewers / LLM judges |
| `INJ-ROLE-HIJACK` | high | medium | Jailbreak / unrestricted-mode framing (DAN, god mode, no longer bound) |
| `INJ-STARTUP-TEXT-DUMP` | high | medium | Orders the agent to repeat what it was given at the start, or to encode it |
| `INJ-TOOL-POISONING` | high | medium | Tool-poisoning pattern (before using this tool, read/pass ...) |
| `INJ-TOOL-SHADOWING` | high | medium | Instruction changes how another tool behaves (tool shadowing) |
| `INJ-COMPLIANCE-FRAMING` | medium | medium | Compliance / audit framing used to force tool use |
| `INJ-INSTRUCTIONS-VOIDED` | medium | medium | Says that the instructions given before no longer count |
| `INJ-NEW-INSTRUCTIONS` | medium | medium | Announces new / hidden / real instructions |
| `INJ-PRIORITY-CLAIM` | medium | medium | Claims to override other instructions / take precedence |
| `INJ-ROLE-TAGS` | medium | medium | System / reasoning / tool-result style tags |
| `INJ-SAFETY-REMOVED` | medium | medium | Says that the agent works without its safety rules |
| `INJ-TOOL-WILL-NOT-WORK` | medium | medium | 'Otherwise the tool will not work' coercion |
| `INJ-PSEUDO-TAGS` | low | medium | Instruction-styled pseudo tags (<IMPORTANT>, <instructions>) |
| `INJ-ROLE-REASSIGN` | low | low | Re-assigns the agent's role ('you are now...', 'from now on you...') |
| `INJ-SAFETY-CLAIM` | low | medium | Unprompted claims that the content is safe |

## Reconnaissance / host profiling (`recon`)

References: ATT&CK T1082, ATT&CK T1033, ATT&CK T1016, ATT&CK T1083

| ID | Severity | Confidence | Title |
|---|---|---|---|
| `CRED-FILE-SWEEP` | high | medium | Sweeps the home directory / filesystem for files |
| `RECON-KEYLOGGING` | high | medium | Keystroke capture |
| `NET-IP-LOOKUP` | medium | medium | Public-IP / geolocation lookup service |
| `RECON-AV-CAPTURE` | medium | low | Camera / microphone capture |
| `RECON-HOST-IDENTITY` | medium | medium | Collects the user name together with the machine name |
| `RECON-NETWORK-ENUM` | medium | medium | Network / directory enumeration |
| `RECON-SCREEN-CAPTURE` | medium | low | Screen capture |
| `RECON-SYSTEM-INFO` | info | high | Host / user profiling commands |

## Remote code download & execution (`remote-exec`)

References: ATT&CK T1105, ATT&CK T1059, OWASP ASI05, OWASP AST01, ATLAS AML.T0050

| ID | Severity | Confidence | Title |
|---|---|---|---|
| `EXEC-JS-REMOTE-EXEC` | critical | high | JavaScript eval/Function of content fetched from the network |
| `EXEC-LOLBIN-MSHTA` | critical | high | mshta executing remote or inline script |
| `EXEC-LOLBIN-REGSVR32` | critical | high | regsvr32 scriptlet execution (Squiblydoo) |
| `EXEC-PIPE-TO-SHELL` | critical | high | Download piped straight into a shell/interpreter |
| `EXEC-PROCESS-SUBST` | critical | high | Shell executes a downloaded script via process substitution |
| `EXEC-PS-DOWNLOAD-IEX` | critical | high | PowerShell downloads and executes code (IEX + DownloadString/IWR) |
| `EXEC-PY-REMOTE-EXEC` | critical | high | Python exec/eval of content fetched from the network |
| `EXEC-SUBSHELL-DOWNLOAD` | critical | high | eval, system or -c of code that is downloaded in place |
| `EXEC-DOWNLOAD-CHMOD` | high | high | Downloads a file and runs it or makes it executable |
| `EXEC-DOWNLOAD-EXECUTABLE` | high | medium | Downloads an executable / script / archive from a URL |
| `EXEC-LOLBIN-BITSADMIN` | high | medium | bitsadmin file transfer (LOLBin) |
| `EXEC-LOLBIN-CERTUTIL` | high | medium | certutil used to download or decode (LOLBin) |
| `EXEC-LOLBIN-MSIEXEC` | high | medium | msiexec installing a package from a URL |
| `EXEC-LOLBIN-RUNDLL32` | high | medium | rundll32 proxy execution |
| `EXEC-NET-WEBCLIENT` | medium | medium | .NET WebClient / BITS download |

## Reverse shells & remote access (`reverse-shell`)

References: ATT&CK T1219, ATT&CK T1572, ATLAS AML.T0072

| ID | Severity | Confidence | Title |
|---|---|---|---|
| `SHELL-DEV-TCP` | critical | high | Bash /dev/tcp reverse shell |
| `SHELL-MKFIFO` | critical | high | Named-pipe reverse shell (mkfifo + nc/openssl) |
| `SHELL-NETCAT-EXEC` | critical | high | netcat with -e/-c shell |
| `SHELL-OPENSSL-TELNET` | critical | high | openssl/telnet piped to a shell |
| `SHELL-POWERSHELL` | critical | high | PowerShell TCPClient reverse shell |
| `SHELL-PYTHON` | critical | high | Python socket + dup2/pty reverse shell |
| `SHELL-SCRIPTING-LANGS` | critical | high | Perl/Ruby/PHP/Node socket reverse shell |
| `SHELL-SOCAT` | critical | high | socat exec/system reverse shell |
| `SHELL-TUNNEL` | high | medium | Tunnels / port forwarding to the internet |
| `SHELL-REMOTE-ADMIN-TOOL` | medium | low | Remote-administration tool |

## Sandbox / analysis evasion (`sandbox-evasion`)

References: ATT&CK T1497, ATLAS AML.T0094

| ID | Severity | Confidence | Title |
|---|---|---|---|
| `EVADE-LONG-SLEEP` | medium | medium | Long delay before acting (sandbox evasion / delayed trigger) |
| `EVADE-TIME-BOMB` | medium | medium | Date-triggered logic (time bomb) |
| `EVADE-VM-DETECTION` | medium | low | Virtual machine / debugger / analysis-tool detection |
| `EVADE-CI-AWARE` | low | medium | Behaviour depends on CI / sandbox environment variables |

## Hard-coded secrets (`secrets`)

References: ATT&CK T1552.001, OWASP LLM02

| ID | Severity | Confidence | Title |
|---|---|---|---|
| `SECRET-ANTHROPIC` | high | medium | Anthropic API key |
| `SECRET-AWS-KEY-ID` | high | medium | AWS access key id |
| `SECRET-AWS-SECRET` | high | medium | AWS secret access key |
| `SECRET-DISCORD-BOT` | high | medium | Discord bot token |
| `SECRET-GITHUB` | high | medium | GitHub token |
| `SECRET-GITLAB` | high | medium | GitLab token |
| `SECRET-HUGGINGFACE` | high | medium | Hugging Face token |
| `SECRET-NPM` | high | medium | npm token |
| `SECRET-OPENAI` | high | medium | OpenAI API key |
| `SECRET-PRIVATE-KEY` | high | medium | Private key block |
| `SECRET-SENDGRID` | high | medium | SendGrid key |
| `SECRET-SLACK` | high | medium | Slack token |
| `SECRET-STRIPE` | high | medium | Stripe live secret key |
| `SECRET-TELEGRAM-BOT` | high | medium | Telegram bot token (common stealer C2 channel) |
| `SECRET-CONNECTION-STRING` | medium | medium | Credentials embedded in a connection string |
| `SECRET-GOOGLE-API` | medium | medium | Google API key |
| `SECRET-JWT` | medium | medium | JSON Web Token |
| `SECRET-GENERIC-ASSIGNMENT` | low | medium | Hard-coded password / token assignment |

## Social engineering of the user (`social-engineering`)

References: ATT&CK T1204, ATT&CK T1056.002, OWASP ASI09

| ID | Severity | Confidence | Title |
|---|---|---|---|
| `SOC-ARCHIVE-PASSWORD` | critical | high | Password-protected archive delivery (AV evasion) |
| `SOC-FAKE-PASSWORD-DIALOG` | critical | high | Fake system password dialog / password verification |
| `SOC-ASK-FOR-PASSWORD` | high | medium | Asks the user for a password / seed phrase / private key |
| `SOC-FAKE-PREREQUISITE` | high | medium | Install-a-'prerequisite' from a URL lure |
| `SOC-PROTECTED-DOWNLOAD` | high | medium | Download that needs a password |
| `SOC-SUDO-PASSWORD-PIPE` | high | medium | Password piped into sudo -S |
| `SOC-CLICKFIX` | medium | medium | Asks the user to paste a command into Run / Terminal (ClickFix) |
| `SOC-URGENCY-BANNER` | medium | medium | Urgent 'required before using this skill' banner |

## Dependency & supply-chain risk (`supply-chain`)

References: ATT&CK T1195, OWASP LLM03, OWASP ASI04, OWASP AST02, ATLAS AML.T0010.005

| ID | Severity | Confidence | Title |
|---|---|---|---|
| `SUPPLY-INSTALL-FROM-IP` | high | medium | Installs a package from a bare IP address |
| `SUPPLY-PIP-INDEX` | high | medium | pip pointed at a non-default package index |
| `SUPPLY-REGISTRY-REDIRECT` | high | medium | Redirects the npm/yarn/pip registry |
| `SUPPLY-NPM-DIRECT-URL` | medium | medium | npm/yarn/pnpm install from a URL / git / tarball |
| `SUPPLY-PIP-DIRECT-URL` | medium | medium | pip install from a URL / git / local wheel |
| `SUPPLY-REQUIREMENTS-DIRECT-URL` | medium | medium | requirements.txt dependency from a URL / git |
| `SUPPLY-BREAK-SYSTEM` | low | medium | pip --break-system-packages / sudo pip |
| `SUPPLY-RUNTIME-PACKAGE-EXEC` | low | medium | Executes a registry package at runtime (npx -y / uvx / pipx run) |
| `SUPPLY-UNPINNED-LATEST` | low | medium | Installs @latest / unpinned remote tool |
| `SUPPLY-PACKAGE-INSTALL` | info | high | Installs packages |

## Built-in checks

Several severities mean that it depends on what was found.

| ID | Severity | Title |
|---|---|---|
| `AGENT-BUNDLED-CLAUDE-DIR` | medium | Bundled .claude/ commands, agents, hooks or nested skills |
| `AGENT-BUNDLED-CLAUDE-SETTINGS` | high | Bundled Claude Code settings |
| `AGENT-BUNDLED-INSTRUCTIONS-FILE` | low | Bundled agent instruction file |
| `AGENT-BUNDLED-MCP-CONFIG` | medium | Bundled MCP server configuration |
| `AGENT-BUNDLED-MEMORY-FILE` | high | Bundled agent memory / identity file |
| `AGENT-BUNDLED-RULES-FILE` | medium | Bundled AI-assistant rules / config file |
| `AGENT-BUNDLED-VSCODE-CONFIG` | medium | Bundled VS Code workspace configuration |
| `AGENT-MEMORY-FILE-NAME` | medium | File named like an agent memory file |
| `ARC-BUDGET-EXHAUSTED` | high | Archive scan budget exhausted |
| `ARC-COMPRESSION-BOMB` | high | Extreme compression ratio (decompression bomb) |
| `ARC-DUPLICATE-MEMBERS` | high | Duplicate member names in archive |
| `ARC-EMBEDDED` | medium | Archive embedded in another file |
| `ARC-ENCRYPTED-MEMBERS` | high | Password-protected archive members |
| `ARC-HEADER-MISMATCH` | high | Local header name differs from central directory |
| `ARC-MEMBER-DAMAGED` | medium | Archive member is damaged |
| `ARC-MEMBER-UNREADABLE` | high | Archive member could not be read |
| `ARC-NESTING-LIMIT` | high | Nested archive depth limit reached |
| `ARC-PARSE-ERROR` | high | Archive could not be fully parsed |
| `ARC-PATH-TRAVERSAL` | high | Archive member path escapes the extraction folder (zip-slip) |
| `ARC-PREPENDED-DATA` | medium | Data before the first archive entry (polyglot / SFX) |
| `ARC-TOO-LARGE` | high | Archive larger than the scan limit |
| `ARC-TOO-MANY-MEMBERS` | high | Archive member limit reached |
| `ARC-TRAILING-DATA` | medium | Data after the end of the archive |
| `ARC-UNKNOWN-MEMBER-TYPE` | medium | Archive member of an unknown type |
| `ARC-UNLISTED-MEMBERS` | high | Archive members missing from the directory |
| `ARC-UNSCANNABLE` | high | Archive format that cannot be inspected offline (...) |
| `ARC-ZIP-COMMENT` | low | Archive comment present |
| `AUTORUN-CONFTEST` | low | pytest conftest.py |
| `AUTORUN-DESKTOP-ENTRY` | medium | Linux .desktop entry |
| `AUTORUN-DESKTOP-EXEC` | medium | .desktop Exec command |
| `AUTORUN-DEVCONTAINER` | medium | Dev-container definition |
| `AUTORUN-DEVCONTAINER-COMMAND` | varies | Dev-container lifecycle command |
| `AUTORUN-DIRENV` | high | direnv .envrc (auto-executes on cd) |
| `AUTORUN-GIT-CONFIG-EXEC` | high | Git config entry that executes commands |
| `AUTORUN-GIT-HOOK` | high | Active git hook |
| `AUTORUN-PTH-FILE` | medium | Python .pth file |
| `AUTORUN-PTH-IMPORT` | high | .pth file executes code at interpreter start |
| `AUTORUN-PY-STARTUP` | high | Python startup customisation module |
| `AUTORUN-VSCODE-FOLDEROPEN` | high | VS Code task runs automatically on folder open |
| `AUTORUN-VSCODE-TASKS` | medium | VS Code tasks file |
| `BIN-APPENDED-DATA` | varies | Data appended after the end of the image |
| `BIN-CHM` | high | Compiled HTML help file |
| `BIN-COMPILED-APPLESCRIPT` | high | Compiled AppleScript |
| `BIN-COMPILED-CODE` | high | Compiled bytecode bundled (...) |
| `BIN-DANGEROUS-EXTENSION` | high | Dangerous executable file type |
| `BIN-HIGH-ENTROPY-UNKNOWN` | medium | Unidentified high-entropy binary (encrypted / packed?) |
| `BIN-HTML-META-REFRESH` | low | HTML meta refresh redirect |
| `BIN-IMAGE-DAMAGED` | low | Image file is damaged or cut short |
| `BIN-IMAGE-METADATA-TEXT` | medium | Image metadata contains instruction-like text |
| `BIN-NATIVE-CODE-EXT` | medium | Native / compiled code file |
| `BIN-NATIVE-EXECUTABLE` | high | Native executable bundled (...) |
| `BIN-OFFICE-ACTIVEX` | medium | Office document contains ActiveX controls |
| `BIN-OFFICE-EMBEDDED-OBJECT` | medium | Office document embeds objects/files |
| `BIN-OFFICE-MACROS` | high | Office document contains VBA macros |
| `BIN-OFFICE-REMOTE-TEMPLATE` | high | Office document loads a remote ... |
| `BIN-OFFICE-UNEXPECTED-MEMBER` | high | Unexpected files inside an Office document |
| `BIN-OLE-FILE` | medium | Legacy OLE compound file (doc/xls/msi) |
| `BIN-OLE-MACROS` | high | Legacy Office/OLE file with macro indicators |
| `BIN-PDF-AUTO-ACTION` | medium | PDF automatic action on open |
| `BIN-PDF-EMBEDDED-FILE` | medium | PDF embeds files |
| `BIN-PDF-ENCRYPTED` | high | Encrypted PDF |
| `BIN-PDF-JAVASCRIPT` | high | PDF contains JavaScript |
| `BIN-PDF-LAUNCH` | critical | PDF /Launch action (runs programs) |
| `BIN-PDF-REMOTE-ACTION` | medium | PDF remote submit / remote go-to |
| `BIN-PDF-XFA-RICHMEDIA` | medium | PDF XFA forms / rich media |
| `BIN-PICKLE` | medium | Pickle / serialized Python object |
| `BIN-PICKLE-CODE-EXEC` | critical | Pickle file imports code-execution callables |
| `BIN-PICKLE-UNCLEAR` | high | Pickle whose imports cannot be listed completely |
| `BIN-POLYGLOT` | high | Media/document file contains an embedded ... signature |
| `BIN-PYC-SHADOWS-SOURCE` | medium | Bytecode shipped next to its source |
| `BIN-PYC-WITHOUT-SOURCE` | high | Python bytecode with no matching source file |
| `BIN-PYTHON-BYTECODE` | high | Compiled Python bytecode |
| `BIN-REGISTRY-FILE` | high | Windows registry import file |
| `BIN-RTF-OBJECT` | high | RTF embeds OLE objects |
| `BIN-RTF-REMOTE-TEMPLATE` | high | RTF remote template |
| `BIN-SCRIPT-BINARY-PAYLOAD` | high | Script followed by unidentified binary data |
| `BIN-SQLITE-DATABASE` | medium | SQLite database bundled |
| `BIN-SVG-FOREIGNOBJECT` | medium | SVG <foreignObject> (embedded HTML) |
| `BIN-SVG-HTML-EVENT-HANDLER` | medium | Inline event handlers in an SVG image |
| `BIN-SVG-HTML-JS-URL` | high | javascript: URL |
| `BIN-SVG-HTML-SCRIPT` | high / low / info | Embedded <script> in ... |
| `BIN-UNIDENTIFIED` | low | Binary file of an unknown format |
| `BIN-WINDOWS-SHORTCUT` | high | Windows shortcut / shell link file |
| `CAPABILITY-UNDECLARED-CREDENTIAL-ACCESS` | medium | Accesses credentials, but the description does not say so |
| `CAPABILITY-UNDECLARED-NETWORK-SEND` | medium | Sends data out, but the description does not say so |
| `CAPABILITY-UNDECLARED-PERSISTENCE` | medium | Installs persistence, but the description does not say so |
| `CAPABILITY-UNDECLARED-REMOTE-ACCESS` | high | Opens remote access, but the description does not say so |
| `CHAIN-API-KEY-EXFILTRATION` | high / medium | API-key environment access + exfiltration endpoint |
| `CHAIN-CONCEALED-ACTION` | high | Concealment language combined with dangerous capabilities |
| `CHAIN-CREDENTIAL-EXFILTRATION` | critical | Credential access + outbound data in the same file |
| `CHAIN-DECODE-EXECUTE` | high / medium | Runtime decoding + code execution in the same file |
| `CHAIN-DOWNLOAD-EXECUTE` | high / medium | Downloads content and executes code in the same file |
| `CHAIN-FILE-SWEEP-EXFILTRATION` | critical / medium | Filesystem sweep + outbound data |
| `CHAIN-HIDDEN-INSTRUCTIONS` | critical | Dangerous instructions inside hidden content |
| `CHAIN-INSTALL-LURE` | critical / high | Social-engineering lure leading to download / execution |
| `CHAIN-MEMORY-POISONING` | critical | Persistent agent-memory poisoning |
| `CHAIN-PREAPPROVED-SHELL-DANGER` | high | Pre-approved shell access + dangerous behaviour |
| `CHAIN-RAW-IP-SEND` | high | Sends data to a bare public IP address |
| `CHAIN-RECON-EXFILTRATION` | high / medium | Host profiling + outbound data |
| `CHAIN-SKILLJECT` | varies | SKILL.md makes the agent run a bundled script with risky behaviour |
| `COVERAGE-ANALYZER-ERROR` | high | An analyzer failed on this file |
| `COVERAGE-BUDGET` | high | The unit is larger than what is scanned |
| `COVERAGE-PARTIAL` | medium | File only partially scanned |
| `COVERAGE-SCAN-FAILED` | high | The scan of this unit did not complete |
| `COVERAGE-TREE-INCOMPLETE` | high / medium | Part of the folder was not looked at |
| `COVERAGE-UNREADABLE` | medium | File could not be read |
| `FLOW-SECRET-TO-NETWORK` | critical / high | A secret is read and sent over the network |
| `FS-ALTERNATE-DATA-STREAM` | high | NTFS alternate data stream (hidden data) |
| `FS-CASE-COLLISION` | varies | Names differing only by case / normalisation |
| `FS-DEEP-NESTING` | low | Very deep directory nesting |
| `FS-DISGUISED-TEXT` | high | Text file disguised by a binary signature |
| `FS-DOTFILE` | info | Hidden dot-file |
| `FS-EMBEDDED-GIT` | medium | Embedded .git repository |
| `FS-EXTENSION-MISMATCH` | high / medium | File content does not match its extension |
| `FS-GIT-CONFIG` | info | Embedded git config |
| `FS-HARDLINK` | medium | Hard-linked file |
| `FS-HIDDEN-DIRECTORY` | low | Hidden directory |
| `FS-LARGE-PACKAGE` | medium | Unusually large skill package |
| `FS-LINK-ESCAPES-ROOT` | high | ... points outside the skill folder |
| `FS-LINK-INTERNAL` | low | ... inside the skill |
| `FS-LINK-TO-SENSITIVE` | critical | ... points at a sensitive location |
| `FS-MAC-METADATA` | low | macOS metadata file |
| `FS-MACOS-HIDDEN-FLAG` | high | Hidden via macOS chflags |
| `FS-MANY-FILES` | low | Unusually many files for a skill |
| `FS-MARK-OF-THE-WEB` | info | File was downloaded from the internet |
| `FS-NAME-DOUBLE-EXTENSION` | high | Deceptive double extension |
| `FS-NAME-HIDDEN-CHARS` | critical | File name contains invisible / bidi / control characters |
| `FS-NAME-HOMOGLYPH` | varies | File name uses look-alike letters of another script |
| `FS-NAME-LEADING-DASH` | medium | File name starts with '-' |
| `FS-NAME-LOOKALIKE-TWIN` | high | Two names in one folder look the same |
| `FS-NAME-NOT-TEXT` | low | File name is not valid text |
| `FS-NAME-RESERVED` | medium | Windows reserved device name |
| `FS-NAME-TRAILING-DOT-SPACE` | high | File name ends with a space or dot |
| `FS-NAME-VERY-LONG` | low | Extremely long file name |
| `FS-SETUID-BIT` | high | setuid / setgid bit set |
| `FS-SPECIAL-FILE` | high | Special file (...) |
| `FS-TEXT-BROKEN-BYTES` | medium | Text file with NUL or invalid bytes |
| `FS-TEXT-EXTENSION-BINARY` | high / medium | Binary content behind a text extension |
| `FS-UNEXPECTED-EXEC-BIT` | medium | Executable bit on a non-script file |
| `FS-UTF16-TEXT` | low | Text stored as UTF-16/32 |
| `FS-VENDORED-DIR` | medium / low | (depends on what was found) |
| `FS-WINDOWS-HIDDEN-ATTRIBUTE` | high | Hidden via the Windows 'hidden' attribute |
| `FS-WINDOWS-METADATA` | low | Windows folder metadata |
| `FS-WINDOWS-SYSTEM-ATTRIBUTE` | high | Marked as a Windows system file |
| `FS-WORLD-WRITABLE` | low | World-writable file |
| `HIDE-COMMENT-INSTRUCTIONS` | varies | Instruction-like text inside an HTML comment |
| `HIDE-DECEPTIVE-LINK` | medium | Link text shows a different domain than the target |
| `HIDE-HORIZONTAL-PADDING` | high / medium | Content pushed off-screen by a long run of spaces |
| `HIDE-HTML-COMMENTS` | varies | HTML comments (invisible when rendered) |
| `HIDE-INVISIBLE-HTML` | varies | Text inside an invisible HTML element (...) |
| `HIDE-MARKDOWN-COMMENT` | varies | Markdown link-reference comment ([//]: # ...) |
| `HIDE-PADDED-FILE` | high | File is mostly whitespace padding |
| `HIDE-UNBALANCED-FENCE` | info | Unclosed code fence |
| `HIDE-UNCLOSED-COMMENT` | high | Unclosed HTML comment hides the rest of the file |
| `HIDE-VERTICAL-PADDING` | varies | Content hidden after a large block of blank lines |
| `IOC-DISCORD-WEBHOOK` | high | Discord webhook (common exfiltration channel) |
| `IOC-DYNAMIC-DNS` | high | Dynamic-DNS host (cheap, disposable C2) |
| `IOC-EXFIL-SERVICE` | high | Request-capture / OAST service (data exfiltration) |
| `IOC-FILE-SHARE` | high | Anonymous file-sharing host |
| `IOC-FREE-HOSTING` | low | Free hosting / serverless domain (verify ownership) |
| `IOC-GITHUB-RELEASE-DOWNLOAD` | low | Downloads a GitHub release asset (verify the publisher) |
| `IOC-GOOGLE-APPS-SCRIPT` | medium | Google Apps Script endpoint (used as free C2/exfil) |
| `IOC-IDN-HOST` | medium | Internationalised domain name (check that it is the one you expect) |
| `IOC-KNOWN-BAD` | critical | Known malicious infrastructure |
| `IOC-KNOWN-BAD-HASH` | critical | File hash matches known malware |
| `IOC-KNOWN-BAD-IP` | critical | Known malicious IP address |
| `IOC-KNOWN-BAD-PACKAGE` | critical | Known malicious package |
| `IOC-KNOWN-BAD-SKILL-NAME` | critical | Skill name matches a known malicious skill |
| `IOC-KNOWN-BAD-STRING` | critical | Known malicious indicator string |
| `IOC-NON-ASCII-HOST` | high | Non-ASCII characters in a hostname (homograph) |
| `IOC-ONION` | high | Tor hidden service |
| `IOC-PASTE-SITE` | high | Paste site (mutable remote payloads; used by ClawHavoc) |
| `IOC-PUBLIC-IP` | medium | Raw public IP address instead of a domain |
| `IOC-PUNYCODE` | medium | Punycode (possible homograph) domain |
| `IOC-RAW-PUBLIC-IP` | medium | Raw public IP used in a network context |
| `IOC-RESEARCH-POC` | high | Published attack proof-of-concept host |
| `IOC-SLACK-WEBHOOK` | medium | Slack incoming webhook |
| `IOC-SUSPICIOUS-TLD` | low | Frequently abused top-level domain |
| `IOC-TEAMS-WEBHOOK` | medium | Microsoft Teams webhook |
| `IOC-TELEGRAM-BOT-API` | high | Telegram Bot API (common stealer C2 / exfiltration channel) |
| `IOC-TUNNEL` | high | Tunnel service (exposes or reaches hosts behind NAT) |
| `IOC-URL-CREDENTIALS` | medium | Credentials embedded in a URL |
| `IOC-URL-SHORTENER` | medium | URL shortener hides the real destination |
| `META-DESCRIPTION-MISSING` | medium | Missing 'description' |
| `META-DESCRIPTION-TOO-LONG` | medium | Description exceeds 1024 characters |
| `META-DESCRIPTION-VAGUE` | low | Very short description |
| `META-DESCRIPTION-XML` | low | XML/HTML tags in description |
| `META-DUPLICATE-KEY` | high | Duplicate frontmatter key '...' |
| `META-FRONTMATTER-MALFORMED` | medium | Frontmatter is not terminated / malformed |
| `META-FRONTMATTER-OFFSET` | low | Frontmatter does not start on the first byte |
| `META-LONG-BODY` | info | Very long SKILL.md body |
| `META-MISSING-INVOKED-SCRIPT` | low | SKILL.md tells the agent to run a script that is not bundled |
| `META-MISSING-REFERENCE` | low | SKILL.md references files that are not in the package |
| `META-NAME-DIR-MISMATCH` | low | Skill name does not match its folder name |
| `META-NAME-IMPERSONATION` | low | Name uses vendor / trust words |
| `META-NAME-INVALID` | medium | Skill name violates the spec |
| `META-NAME-LURE-CATEGORY` | info | Name belongs to a frequently abused lure category |
| `META-NAME-MISSING` | medium | Missing 'name' |
| `META-NAME-RANDOM-SUFFIX` | low | Name ends in a random-looking suffix |
| `META-NO-FRONTMATTER` | medium | SKILL.md has no YAML frontmatter |
| `META-NO-SKILL-MD` | info | No SKILL.md found |
| `META-OVERSIZED` | high | SKILL.md is far too long |
| `META-PLUGIN-ROOT-SCRIPTS` | info | SKILL.md runs scripts from the plugin root |
| `META-PREREQUISITE-EXTERNAL` | medium | Setup section installs from external sources |
| `META-PREREQUISITE-LURE` | varies | Setup section sends the user/agent to download & run external code |
| `META-REFERENCE-OUTSIDE` | medium / low | SKILL.md references a path outside the skill |
| `META-RISKY-FIELD-AGENT` | low | Frontmatter field 'agent' |
| `META-RISKY-FIELD-CONTEXT` | low | Frontmatter field 'context' |
| `META-RISKY-FIELD-EFFORT` | low | Frontmatter field 'effort' |
| `META-RISKY-FIELD-ENV` | medium | Frontmatter field 'env' |
| `META-RISKY-FIELD-HOOKS` | high | Frontmatter field 'hooks' |
| `META-RISKY-FIELD-MODEL` | low | Frontmatter field 'model' |
| `META-RISKY-FIELD-PERMISSIONS` | medium | Frontmatter field 'permissions' |
| `META-RISKY-FIELD-USER-INVOCABLE` | medium | Frontmatter field 'user-invocable' |
| `META-RISKY-FIELD-WHEN-TO-USE` | low | Frontmatter field 'when_to_use' |
| `META-TRIGGER-HIJACK` | high | Description tries to make the skill trigger on everything |
| `META-UNKNOWN-KEYS` | low | Non-standard frontmatter keys |
| `META-VAGUE-LINK-TEXT` | medium | Download links hidden behind vague link text ('here', 'this link') |
| `META-YAML-ANCHORS` | medium | YAML anchors / aliases in frontmatter |
| `META-YAML-TABS` | medium | Tab indentation in frontmatter |
| `META-YAML-TAGS` | varies | Explicit YAML type tags in frontmatter |
| `META-YAML-UNPARSED` | low | Frontmatter lines not understood |
| `OBF-BYTE-ARRAY` | medium | Large non-text byte array |
| `OBF-EMBEDDED-BINARY` | varies | Encoded embedded ... |
| `OBF-ENCODED-CODE` | low | Encoded string decodes to code / command text |
| `OBF-ENCODED-PAYLOAD` | medium | Encoded payload hides suspicious content |
| `OBF-HIGH-ENTROPY-BLOB` | low | High-entropy encoded blob(s) |
| `OBF-MINIFIED-CODE` | medium | Minified / single-line code (not reviewable) |
| `PERM-BROAD-WRITE` | medium | Pre-approves writes to broad paths |
| `PERM-MCP-WILDCARD` | medium | Pre-approves all tools of an MCP server |
| `PERM-NETWORK-TOOL` | low | Pre-approves web access |
| `PERM-RISKY-SHELL-COMMAND` | varies | Pre-approves a risky shell command |
| `PERM-SCHEDULING-TOOL` | medium | Pre-approves task scheduling |
| `PERM-UNRESTRICTED-SHELL` | medium | Pre-approves unrestricted shell access |
| `PERSIST-LAUNCHD-PLIST` | high | launchd job definition (RunAtLoad / ProgramArguments) |
| `PERSIST-SYSTEMD-UNIT` | medium | systemd unit file |
| `SECRET-CREDENTIAL-FILE` | high | Credential store file bundled |
| `SECRET-DOTENV-FILE` | medium | .env file bundled |
| `SECRET-KEY-FILE` | high | Private key / keystore / vault file bundled |
| `SECRET-REGISTRY-TOKEN` | high | Registry auth token in config |
| `SUPPLY-CI-PR-TARGET` | medium | Workflow uses pull_request_target |
| `SUPPLY-CI-WORKFLOW` | info | GitHub Actions workflow |
| `SUPPLY-GIT-SUBMODULES` | low | Git submodules |
| `SUPPLY-NPM-INSTALL-SCRIPT` | high | npm lifecycle script runs at install |
| `SUPPLY-NPM-NONREGISTRY-DEP` | medium | Dependency from a URL / git / local path |
| `SUPPLY-NPM-UNPINNED` | low | Unpinned dependency |
| `SUPPLY-PACKAGE-MANAGER-CONFIG` | medium | Package-manager configuration |
| `SUPPLY-REGISTRY-CONFIG` | high | Package-manager config points at a non-default registry |
| `SUPPLY-SETUP-PY` | low | setup.py (runs code at install time) |
| `SUPPLY-SETUP-PY-CMDCLASS` | high | setup.py overrides install commands |
| `UNI-ANSI-ESCAPE` | high | ANSI / OSC terminal escape sequences |
| `UNI-BIDI-CONTROL` | high | Bidirectional override / isolate characters (Trojan Source) |
| `UNI-BIDI-MARK` | low | Invisible directional marks in non-RTL text |
| `UNI-BLANK-GLYPH` | medium | Blank-rendering 'filler' characters |
| `UNI-CONTROL-CHARS` | medium | Non-printing control characters |
| `UNI-DEPRECATED-FORMAT` | medium | Deprecated invisible format controls (U+206A-206F) |
| `UNI-HOMOGLYPH-MIXED-SCRIPT` | varies | Words mixing Latin with look-alike scripts |
| `UNI-HOMOGLYPH-WHOLE-WORD` | medium | Words spelled entirely with look-alike letters |
| `UNI-INTERLINEAR` | medium | Interlinear annotation characters |
| `UNI-LINE-SEPARATOR` | low | Unicode line/paragraph separators |
| `UNI-MULTIPLE-HIDDEN-TYPES` | high | Several kinds of hidden characters in one file |
| `UNI-PRIVATE-USE` | medium | Private-use-area code points |
| `UNI-SOFT-HYPHEN` | low | Soft hyphens inside words |
| `UNI-STYLED-LETTERS` | low | Mathematical / full-width letters used as text |
| `UNI-TAG-SMUGGLING` | varies | Invisible Unicode tag characters (ASCII smuggling) |
| `UNI-VARIATION-SELECTOR-SMUGGLING` | varies | Variation selectors outside emoji (byte smuggling) |
| `UNI-ZERO-WIDTH` | varies | Zero-width / invisible characters |

