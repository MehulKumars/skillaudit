# Roadmap

Ideas, not promises. What each release brought is in the [changelog](../CHANGELOG.md).

1. **Pre-install gate.** A Claude Code `PreToolUse` hook or a `skillaudit watch` mode that scans any new folder
   appearing under `~/.claude/skills` or a plugin cache, and blocks or warns on HIGH and above.
2. **IOC feed updates.** Keep `iocs.py` lists in a separate JSON file that can be refreshed (manually or by a
   separate, opt-in online script) without touching code.
3. **Optional dynamic stage (separate tool).** A sandboxed run (container with `--network none`, read-only mount,
   filesystem diff and syscall trace) for skills that pass static review. It stays separate so the core remains
   offline and execution-free.
4. **Python AST dataflow.** Taint tracking from secret sources to network sinks across functions, beyond the
   same-file co-occurrence used today.
5. **YARA export.** Emit the regex catalog as YARA rules for teams that already run YARA.
