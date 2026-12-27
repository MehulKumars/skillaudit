"""Makes what the film shows: a real scan of a demo skill, its terminal output and its report. python tools/demo/prepare.py"""
import json, os, pathlib, shutil, subprocess, sys
HERE = pathlib.Path(__file__).resolve().parent; WEB = HERE.parents[1]; OUT = WEB / "build/demo"; SCANNER = WEB.parent
sys.path[:0] = [str(SCANNER / "tests"), str(SCANNER)]
import fixtures  # noqa: E402
home = OUT / "home"; shutil.rmtree(home, ignore_errors=True); (home / "skills").mkdir(parents=True); fixtures.build_all(str(home / "skills"))
env = dict(os.environ, HOME=str(home), PYTHONPATH=str(SCANNER), PYTHONIOENCODING="utf-8")
ran = subprocess.run([sys.executable, "-m", "skillaudit", "code-reviewer"], cwd=home / "skills", env=env, capture_output=True, text=True, encoding="utf-8"); assert ran.returncode == 1, ran.stderr
(OUT / "terminal.txt").write_text(ran.stdout, encoding="utf-8")
shutil.copy(next((home / "skills").rglob("report.html")), OUT / "report.html")
skill = home / "skills/code-reviewer"; evidence = json.loads((WEB / "src/ui/rule-evidence.json").read_text())
(OUT / "facts.json").write_text(json.dumps({"skill": (skill / "SKILL.md").read_text(), "script": (skill / "scripts/validate.py").read_text(), "ordinary": evidence["ordinary"], "malicious": evidence["malicious"]}))
for name in ("film.html", "scenes.js"): shutil.copy(HERE / name, OUT / name)
print(ran.stdout)
