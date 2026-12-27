"""Draw docs/images/architecture-light.svg and -dark.svg: python tools/make_diagram.py

It uses the drawing tool of the scanner, tools/make_diagrams.py, so that all drawings look alike.
"""
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE.parent / "tools"))
from make_diagrams import Drawing, write  # noqa: E402

d = Drawing(560, "The browser tab: the page hands files to a worker that runs Python and skillaudit, and gets a report back. The policy blocks every connection to another server")
d.zone(4, 4, 200, 330, "You hand over", "Not trusted", "red", "redbg", True)
for i, (name, note) in enumerate((("A folder", "dropped or chosen"), ("An archive", "passed on unopened"), ("Pasted text", "a SKILL.md"))):
    d.box(20, 72 + i * 86, 168, 70, name, (note,))
d.zone(244, 4, 752, 404, "One browser tab", "Everything happens in here. No file leaves it.")
d.box(260, 72, 300, 120, "The page", ("TypeScript and React", "Checks the limits before reading", "Stays usable during a scan"))
d.box(680, 72, 300, 252, "The worker", ("Replaced by a new one after a crash",), fill="panel")
d.box(696, 138, 268, 74, "Python", ("Pyodide, in WebAssembly",))
d.box(696, 228, 268, 80, "skillaudit", ("the same file as on the", "command line, checksum pinned"))
d.box(260, 238, 300, 86, "The report", ("Skill text shown only as text", "Every file ticked off, or named"), "green", "greenbg", "green")
d.line([(204, 132), (259, 132)], "red")
d.line([(560, 108), (679, 108)])
d.text(619, 98, "files", 14, "soft", anchor="middle")
d.line([(680, 281), (561, 281)], "green")
d.text(619, 271, "results", 14, "soft", anchor="middle")
d.text(260, 362, "Before the first file arrives, the worker gives up its network and storage functions.", 15, "ink", True)
d.text(260, 386, "This is the second lock. The first one is the browser’s, and our code cannot open it:", 14, "soft")
d.rect(244, 424, 752, 40, "ink", "ink")
d.text(620, 450, "Content-Security-Policy: connections only to the site itself", 15, "box", True, anchor="middle")
d.line([(420, 464), (420, 505)])
d.line([(820, 464), (820, 505)], "red", False, True)
d.blocked(820, 485)
d.box(260, 506, 320, 50, "This site: page, Python, scanner", fill="panel", stroke="rule")
d.box(660, 506, 320, 50, "Any other server", color="red", fill="redbg", stroke="red")
write("architecture", d, HERE / "docs" / "images")
