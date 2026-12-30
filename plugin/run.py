"""Starts the scanner for the Claude Code plugin, which is this whole repository (.claude-plugin/plugin.json).

`run.py guard --event NAME` answers a hook (hooks.json, beside this file). Any other arguments are those of `skillaudit`, so that
the full report can be made with this file as well: run.py path/to/skill

It has to load on any Python, to be able to say that the Python is too old."""
import json
import os
import sys


def refuse(event, what):
    """An answer that does not let the skill pass, without using anything of the scanner."""
    reason = "skillaudit could not check this skill: %s." % what
    if event == "UserPromptExpansion":
        out = {"decision": "block", "reason": reason}
    else:
        out = {"hookSpecificOutput": {"hookEventName": event, "permissionDecision":
                                      "ask" if event == "PreToolUse" else "deny", "permissionDecisionReason": reason}}
    sys.stdout.write(json.dumps(out) + "\n")
    return 0


def main(argv):
    event = argv[argv.index("--event") + 1] if "--event" in argv[:-1] else ""
    try:
        if sys.version_info < (3, 9):
            if event:
                return refuse(event, "it needs Python 3.9 or newer")
            sys.stderr.write("skillaudit needs Python 3.9 or newer\n")
            return 2
        here = os.path.dirname(os.path.abspath(__file__))
        sys.path.insert(0, os.path.dirname(here))
        from skillaudit import guard
        guard.LAUNCHER = os.path.join(here, "run.py")
        if argv[:1] == ["guard"]:
            return guard.main(argv[1:])
        from skillaudit import cli
        return cli.main(argv)
    except Exception:
        if event:  # exit code 0: a failure here would start the next Python of the hook command, with no input left
            return refuse(event, "the guard could not be started")
        raise


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
