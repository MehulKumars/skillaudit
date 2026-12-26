"""Take the README's pictures of a report again, from a real scan of a demo skill.

    python tools/make_screenshots.py

Needs Microsoft Edge or Google Chrome (used headless, offline, local files only).
Writes docs/images/report-light.png and report-dark.png. The demo skills and the report go to ./skillaudit-reports/pictures
(gitignored). The report uses the fonts of the computer, so the pictures look a little different on each system.
"""
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests"))
import fixtures  # noqa: E402

IMG = os.path.join(ROOT, "docs", "images")
WORK = os.path.join(ROOT, "skillaudit-reports", "pictures")
BROWSERS = [
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser", "/usr/bin/microsoft-edge",
]


def find_browser() -> str:
    for b in BROWSERS:
        if os.path.exists(b):
            return b
    for name in ("msedge", "chrome", "google-chrome", "chromium"):
        p = shutil.which(name)
        if p:
            return p
    sys.exit("No Edge/Chrome found for headless screenshots.")


def shoot(browser, url, out, w, h, dark=False, scale=1.5):
    profile = tempfile.mkdtemp(prefix="skillaudit-shot-")
    args = [browser, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--no-first-run",
            "--no-default-browser-check", "--disable-extensions", "--user-data-dir=" + profile,
            "--window-size=%d,%d" % (w, h), "--force-device-scale-factor=%s" % scale, "--screenshot=" + out,
            "--blink-settings=preferredColorScheme=%d" % (0 if dark else 1)]
    if dark:
        args.append("--force-dark-mode")
    args.append(url)
    subprocess.run(args, capture_output=True, timeout=120)
    shutil.rmtree(profile, ignore_errors=True)
    print("  %s (%s)" % (os.path.relpath(out, ROOT), "ok" if os.path.exists(out) else "FAILED"))


def file_url(path: str) -> str:
    return "file:///" + os.path.abspath(path).replace("\\", "/")


def main():
    os.makedirs(IMG, exist_ok=True)
    shutil.rmtree(WORK, ignore_errors=True)
    fixtures.build_all(os.path.join(WORK, "skills"))
    # HOME is the work folder, so that the report shows a short path.
    env = dict(os.environ, HOME=WORK, USERPROFILE=WORK, PYTHONPATH=ROOT, PYTHONIOENCODING="utf-8")
    subprocess.run([sys.executable, "-m", "skillaudit", "code-reviewer", "-o", os.path.join(WORK, "report"), "--fail-on", "none", "-q"],
                   cwd=os.path.join(WORK, "skills"), env=env, check=True, stdout=subprocess.DEVNULL)
    report = next(os.path.join(d, f) for d, _, names in os.walk(os.path.join(WORK, "report")) for f in names if f == "report.html")
    browser = find_browser()
    print("Screenshots with", browser)
    for theme in ("light", "dark"):
        shoot(browser, file_url(report), os.path.join(IMG, "report-%s.png" % theme), 1280, 1010, dark=theme == "dark")


if __name__ == "__main__":
    main()
