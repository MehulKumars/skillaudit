#!/usr/bin/env bash
# The one check. The push guard and GitHub run exactly this. It tests what your change can break; "all" tests everything.
#   bash scripts/check.sh          compared with origin/main
#   bash scripts/check.sh all
set -euo pipefail
cd "$(dirname "$0")/.."
# On Windows, python3 can be an advert for the Microsoft Store instead of Python.
python=${PYTHON:-$(python3 -c "print('python3')" 2>/dev/null || echo python)}
areas="docs web scanner"
[[ "${1:-}" == all ]] || areas=$(bash scripts/changed.sh origin/main 2>/dev/null) || areas="docs web scanner"
echo "Checking: $areas"

# Mistakes that need no test to be found. GitHub always looks for them; here it needs: pip install -r scripts/lint.txt
if command -v ruff >/dev/null && command -v actionlint >/dev/null && command -v shellcheck >/dev/null; then
  ruff check .
  actionlint
  shellcheck scripts/*.sh .githooks/pre-push
elif [[ -z "${CI:-}" ]]; then
  echo "Not checked here, but on GitHub: small mistakes in code and workflows. To do it here: pip install -r scripts/lint.txt" >&2
fi

if [[ " $areas " == *" scanner "* ]]; then
  "$python" scripts/test.py
  "$python" build_pyz.py
  "$python" dist/skillaudit.pyz --version
  "$python" dist/skillaudit.pyz --list-rules >/dev/null
else
  "$python" scripts/test.py docs package release_notes rule_catalog site_samples writing_guide
fi

# On GitHub, web.yml does this and tries the site in three browsers.
if [[ -z "${CI:-}" && " $areas " == *" web "* ]]; then
  cd web
  [[ node_modules/.package-lock.json -nt package-lock.json ]] || npm ci
  npm test
  npm run build
fi
