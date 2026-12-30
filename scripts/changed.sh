#!/usr/bin/env bash
# What a change can break, from the files it touches: scripts/changed.sh BASE
# Prints "docs", "web", "scanner" or several of them. Your computer and GitHub both ask this script.
set -euo pipefail
files=$(git diff --name-only "$1"...HEAD)
[[ -n "$files" ]] || { echo "docs web scanner"; exit; }   # nothing to compare with: everything
areas="docs"                                               # always, it takes seconds
grep -qE '^(web/|docs/COURSE\.md$|\.github/workflows/web\.yml$)' <<<"$files" && areas+=" web"
# Everything else can change what the scanner does, except words, pictures and forms.
grep -qvE '^web/|\.md$|^docs/|^\.github/(ISSUE_TEMPLATE/|workflows/web\.yml$|pull_request_template)|^LICENSE$' <<<"$files" && areas+=" scanner"
echo "$areas"
