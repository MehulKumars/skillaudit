#!/usr/bin/env bash
# The one check: every test of the scanner, and the single-file build. GitHub and the push guard run exactly this.
set -euo pipefail
cd "$(dirname "$0")/.."
# On Windows, python3 can be an advert for the Microsoft Store instead of Python.
python=${PYTHON:-$(python3 -c "print('python3')" 2>/dev/null || echo python)}
"$python" -m unittest discover -s tests
"$python" build_pyz.py
"$python" dist/skillaudit.pyz --version
"$python" dist/skillaudit.pyz --list-rules >/dev/null

# The website, only when it changed. On GitHub, web.yml does this and tries it in three browsers.
if [[ -z "${CI:-}" ]] && ! git diff --quiet origin/main...HEAD -- web docs/COURSE.md; then
  cd web
  [[ node_modules/.package-lock.json -nt package-lock.json ]] || npm ci
  npm test
  npm run build
fi
