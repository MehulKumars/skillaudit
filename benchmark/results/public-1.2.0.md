# Public skills, skillaudit 1.2.0

Measured on 31 December 2026 with `benchmark/evidence.py`, on the same 1,647 public skills as [1.1.0](public-1.1.0.md), which
says where they come from and what weakens these numbers.

| Verdict | 647 ordinary, 1.1.0 | 647 ordinary, 1.2.0 | 1,000 malicious, 1.1.0 | 1,000 malicious, 1.2.0 |
|---|---|---|---|---|
| CRITICAL | 26 | 26 | 359 | **370** |
| HIGH | 16 | 16 | 243 | **243** |
| MEDIUM | 218 | 218 | 203 | 197 |
| LOW | 104 | 104 | 92 | 87 |
| CLEAN | 283 | 283 | 103 | 103 |
| **HIGH or CRITICAL** | **6.5%** | **6.5%** | **60.2%** | **61.3%** |

- The gain comes from following secrets from file to file (`FLOW-SECRET-TO-NETWORK`): 31 malicious skills have such a finding, and no
  ordinary one.
- The new rules for the campaigns of late 2026 made no difference here. The samples are older than those campaigns.
- **4 of 10 ordinary skills still get MEDIUM or worse.** Most of these come from rules that say little alone. "Allows every shell
  command" is found in 15.8% of the ordinary skills and 14.1% of the malicious ones.

How other scanners do on a part of the same samples: [scoreboard](scoreboard-2026-12.md).
