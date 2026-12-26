"""Self-contained HTML report (no external resources, strict CSP, everything escaped)."""
from __future__ import annotations

from typing import Dict, List, Tuple

from .attack_path import STAGE_OF, STAGES, attack_map, find_evidence, parts_of
from .correlate import CAP_LABELS
from .model import Finding, ScanResult, hidden_note, incomplete_note, sev_rank
from .rules import CATEGORY_INFO
from .sanitize import h, visible

CSS = """
:root{--paper:#f5f3ee;--sheet:#fcfbf8;--wash:#ebe8e0;--ink:#161614;--ink2:#45443f;--ink3:#625f58;--rule:#d9d5cb;--strong:#b3aea2;--edge:#827e74;
--critical:#c42b1c;--high:#d0620f;--medium:#a97f05;--low:#2f62a3;--info:#8c8a82;--clean:#2c7a4b;--error:var(--ink);
--serif:"Iowan Old Style","Palatino Linotype",Palatino,"Book Antiqua",Charter,"Bitstream Charter",Georgia,serif;
--sans:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;--mono:ui-monospace,"Cascadia Mono","SF Mono",Menlo,Consolas,"Liberation Mono",monospace}
@media (prefers-color-scheme:dark){:root{--paper:#121210;--sheet:#1a1916;--wash:#23221e;--ink:#ecebe5;--ink2:#bdbbb2;--ink3:#9c9a91;--rule:#2f2e29;
--strong:#4f4d46;--edge:#7b786f;--critical:#ff6a5c;--high:#f08a3c;--medium:#e3b53c;--low:#78a6e8;--info:#8f8d85;--clean:#5cc285}}
*{box-sizing:border-box}html{background:var(--paper);-webkit-text-size-adjust:100%;text-size-adjust:100%}
body{margin:0;color:var(--ink);background:var(--paper);font:1rem/1.6 var(--sans);-webkit-font-smoothing:antialiased}
h1,h2,h3,p,ol,ul,dl,dd,figure,blockquote,pre{margin:0;font-weight:inherit}ol,ul{padding:0;list-style:none}strong{font-weight:600}
a{color:inherit;text-decoration-thickness:1px;text-underline-offset:3px}a:hover{text-decoration-thickness:2px}summary{cursor:pointer}
:focus-visible{outline:2px solid var(--ink);outline-offset:3px}
code,.m{font-family:var(--mono);font-size:.88em;overflow-wrap:anywhere}
.frame{max-width:74rem;margin:0 auto;padding:0 1.25rem}@media(min-width:48rem){.frame{padding:0 2rem}}
.critical{--tone:var(--critical)}.high{--tone:var(--high)}.medium{--tone:var(--medium)}.low{--tone:var(--low)}.info{--tone:var(--info)}
.clean{--tone:var(--clean)}.error{--tone:var(--ink)}
.sev{display:inline-flex;align-items:baseline;gap:.5rem;font-weight:600;white-space:nowrap}
.sev::before,.sw{content:"";flex:none;display:inline-block;width:.68rem;height:.68rem;background:var(--tone)}
.mast{border-bottom:1px solid var(--ink)}.mast .frame{display:flex;align-items:center;justify-content:space-between;gap:1rem;min-height:3.5rem}
.mark{display:inline-flex;align-items:center;gap:.5rem;font:600 .95rem var(--mono)}.mark svg{width:1.2rem;height:1.2rem}
.mast p{font-size:.88rem;color:var(--ink3)}
.head{padding:3rem 0 3.25rem}.unit{font:500 1rem/1.5 var(--mono);color:var(--ink2);overflow-wrap:anywhere}
h1{margin-top:.6rem;font:400 clamp(2.5rem,1.4rem + 5vw,5.25rem)/1.02 var(--serif);letter-spacing:-.025em;text-wrap:balance;max-width:15em}
.ruler{margin-top:1.75rem;height:.7rem;background:var(--rule)}.ruler span{display:block;height:100%;background:var(--tone)}
.ruler.gap{background:repeating-linear-gradient(135deg,var(--edge) 0 1px,transparent 1px 6px)}
.sum{display:grid;gap:1.75rem 4rem;margin-top:1.75rem}@media(min-width:60rem){.sum{grid-template-columns:minmax(0,1.1fr) minmax(0,1fr)}}
.advice{display:grid;gap:.6rem;align-content:start;font-size:1.15rem;line-height:1.55;max-width:34rem}
.pairs>div{display:grid;grid-template-columns:6rem minmax(0,1fr);gap:1rem;padding:.45rem 0;border-bottom:1px solid var(--rule)}
.pairs>div:first-child{border-top:1px solid var(--rule)}.pairs dt{font-size:.92rem;color:var(--ink3)}.pairs dd{font-size:.95rem;overflow-wrap:anywhere}
@media(min-width:40rem){.wide>div{grid-template-columns:19rem minmax(0,1fr)}}@media(max-width:40rem){.wide>div{grid-template-columns:minmax(0,1fr);gap:.1rem}}
.warning{position:relative;margin-top:1.75rem;padding:1rem 1.25rem 1rem 1.9rem;background:var(--sheet);border:1px solid var(--ink)}
.warning::before{content:"";position:absolute;inset:0 auto 0 0;width:.75rem;background:repeating-linear-gradient(135deg,var(--ink) 0 1px,transparent 1px 6px)}
.note{margin-top:1.75rem;font-size:.9rem;color:var(--ink3);max-width:62rem}
section{border-top:1px solid var(--ink);padding:1.75rem 0 3.5rem}
h2{font:400 1.75rem/1.25 var(--serif);letter-spacing:-.01em;margin-bottom:1.25rem}h2 small{font-size:1em;color:var(--ink3)}
.prose{color:var(--ink2);max-width:44rem}.muted{color:var(--ink3)}
.map{margin:0 0 2.5rem}.stages,.line{display:grid;grid-template-columns:repeat(6,minmax(0,1fr))}
.stages{border-bottom:1px solid var(--ink);padding-bottom:.6rem}.stages li{padding:0 .35rem;text-align:center}
.stages b{display:block;font:400 1.2rem/1.2 var(--serif)}.stages span{display:none;margin-top:.2rem;font-size:.78rem;line-height:1.35;color:var(--ink3);text-wrap:balance}
@media(min-width:48rem){.stages b{font-size:1.45rem}.stages span{display:block}}
.field{position:relative}.row{position:relative;height:4.25rem}
.row p{position:absolute;z-index:2;inset:.45rem auto auto 0;max-width:100%;padding-right:.4rem;background:var(--paper);font:.78rem/1.4 var(--mono);color:var(--ink3);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.line{position:absolute;inset:0}.line::before{content:"";position:absolute;left:0;right:0;top:calc(2.8125rem - .5px);height:1px;background:var(--strong)}
.line div{position:relative}.line i{position:absolute;z-index:2;left:50%;top:2.8125rem;width:1.05rem;height:1.05rem;transform:translate(-50%,-50%);background:var(--tone);outline:3px solid var(--paper)}
.line i.aside{background:var(--paper);box-shadow:inset 0 0 0 1.5px var(--tone)}
.line i.start{width:.8rem;height:.8rem;transform:translate(-50%,-50%) rotate(45deg);background:var(--paper);border:2px solid var(--ink);outline:0}
.field svg{position:absolute;inset:0;width:100%;height:100%;z-index:1;pointer-events:none}.field path{fill:none;stroke:var(--ink);stroke-width:2.5px}
.map figcaption{margin-top:.9rem;font-size:.93rem;color:var(--ink2);max-width:46rem}
.chain{padding:1.75rem 0;border-top:1px solid var(--rule)}.chain:last-child{padding-bottom:0}
h3{font-size:1.05rem;line-height:1.45;font-weight:600;overflow-wrap:anywhere}.chain h3{margin:.3rem 0 .4rem;font:400 1.45rem/1.3 var(--serif)}
.steps{margin-top:1.1rem}.steps li{display:grid;gap:0 1.5rem;padding:.7rem 0;border-top:1px solid var(--rule)}
@media(min-width:48rem){.steps li{grid-template-columns:5rem minmax(0,1fr)}}
.steps b{font:400 1.15rem/1.4 var(--serif)}.steps p{font-size:.95rem}.where{font:.84rem/1.6 var(--mono);color:var(--ink3);overflow-wrap:anywhere}
.code{display:grid;grid-template-columns:auto minmax(0,1fr);margin-top:.6rem;background:var(--sheet);border:1px solid var(--rule);font:.84rem/1.6 var(--mono)}
.code>span{padding:.55rem .7rem;min-width:3rem;text-align:right;color:var(--ink3);border-right:1px solid var(--rule);user-select:none}
.code pre{grid-column:-2/-1;padding:.55rem .8rem;font:inherit;white-space:pre-wrap;overflow-wrap:anywhere}
.source{margin-top:.6rem;padding:.8rem 1rem;background:var(--sheet);border:1px solid var(--rule);font:.84rem/1.6 var(--mono);white-space:pre-wrap;overflow-wrap:anywhere}
.find{display:block;margin-bottom:1.5rem;font-size:.9rem;color:var(--ink2)}
.find input{display:block;width:100%;max-width:30rem;height:2.75rem;margin-top:.25rem;padding:0 .7rem;font:1rem var(--sans);color:inherit;background:var(--sheet);border:1px solid var(--edge);border-radius:2px}
.group{border-top:1px solid var(--rule)}.group>summary{display:flex;align-items:baseline;padding:.8rem 0}.group>summary::after{content:"Show";margin-left:auto;padding-left:1rem;font-size:.9rem;text-decoration:underline;text-decoration-thickness:1px;text-underline-offset:3px}
.group[open]>summary::after{content:"Hide"}.group>summary .muted{margin-left:.5rem;font-size:.9rem}
.finding{padding:1.1rem 0 1.3rem;border-top:1px solid var(--rule)}.many .finding{content-visibility:auto;contain-intrinsic-size:auto 12rem}
@media(min-width:48rem){.finding{padding-left:6.5rem}#findings .group .sev{min-width:6rem}}
.finding .prose{margin-top:.4rem}.finding .todo{margin-top:.6rem;color:var(--ink2);max-width:52rem}.meta{margin-top:.5rem;font:.8rem/1.7 var(--mono);color:var(--ink3);overflow-wrap:anywhere}
blockquote{margin:.35rem 0 1.5rem;font:1.2rem/1.5 var(--serif);max-width:46rem;overflow-wrap:anywhere}
.mismatch{margin:0 0 1.5rem}.mismatch li{padding:.2rem 0;font-weight:600}
.scroll{overflow-x:auto}table{width:100%;border-collapse:collapse;font-size:.92rem}
th,td{padding:.6rem 1.25rem .6rem 0;text-align:left;vertical-align:baseline;border-bottom:1px solid var(--rule)}td:last-child,th:last-child{padding-right:0}
th{font-size:.86rem;font-weight:400;color:var(--ink3);border-bottom-color:var(--ink);white-space:nowrap}.num{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
.hash{display:block;font:.72rem/1.6 var(--mono);color:var(--ink3);overflow-wrap:anywhere}.name{min-width:13rem}
.limits{list-style:disc;padding-left:1.1rem;color:var(--ink2);max-width:52rem}.limits li{padding:.2rem 0}
footer{border-top:1px solid var(--ink);padding:1.25rem 0 3rem;font-size:.85rem;color:var(--ink3)}
@media print{:root{--paper:#fff;--sheet:#fff}.find{display:none}.finding{break-inside:avoid;content-visibility:visible!important}.group>summary::after{display:none}*{print-color-adjust:exact;-webkit-print-color-adjust:exact}}
"""

JS = """
(function(){var q=document.getElementById('q');if(!q)return;var groups=[].slice.call(document.querySelectorAll('#findings .group'));
groups.forEach(function(g){g.dataset.open=g.open?'1':'';});
q.addEventListener('input',function(){var s=q.value.trim().toLowerCase(),shown=0;groups.forEach(function(g){var n=0;
g.querySelectorAll('.finding').forEach(function(f){var ok=!s||f.textContent.toLowerCase().indexOf(s)>=0;f.hidden=!ok;if(ok)n++;});
g.hidden=!n;g.open=s?true:g.dataset.open==='1';shown+=n;});document.getElementById('none').hidden=shown>0;});
function reveal(){var e=document.getElementById(decodeURIComponent(location.hash.slice(1))),g=e&&e.closest('.group');if(g&&!g.open){g.open=true;e.scrollIntoView();}}
addEventListener('hashchange',reveal);reveal();
addEventListener('beforeprint',function(){groups.forEach(function(g){g.open=true;});});})();
"""

SHIELD = ("<svg viewBox='0 0 96 96' aria-hidden='true'><path fill='currentColor' d='M48 6 L82 18 V44 C82 66 67 82 48 90 C29 82 14 66 14 "
          "44 V18 Z'/><g fill='none' stroke='var(--paper)' stroke-width='7' stroke-linecap='round'><circle cx='44' cy='43' r='14'/>"
          "<path d='M54.5 53.5 L66 65'/></g></svg>")
HEADLINE = {"CRITICAL": "Do not install.", "HIGH": "Review before use.", "MEDIUM": "Check what it asks for.",
            "LOW": "Nothing significant found.", "CLEAN": "No known malicious pattern was found."}
ACTION = {"CRITICAL": "Start with the attack below: it shows how the separate findings work together.",
          "HIGH": "Read every flagged line before you let an agent use this skill.",
          "MEDIUM": "Check that each finding fits what the skill says it does.",
          "LOW": "Read the SKILL.md yourself before you use it for anything sensitive.",
          "CLEAN": "Read the SKILL.md yourself before you use it for anything sensitive."}
SEVERITIES = ("critical", "high", "medium", "low", "info")


def _sev(sev: str) -> str:
    return "<span class='sev %s'>%s</span>" % (h(sev.lower()), h(sev.capitalize()))


def _path(path: str) -> str:
    return "The whole skill" if path in ("", "(skill)", "(package)") else h(visible(path, 300))


def _where(f: Finding) -> str:
    return _path(f.path) + (":%d" % f.line if f.line else "")


def _code(f: Finding) -> str:
    return "<div class='code'>%s<pre>%s</pre></div>" % ("<span>%d</span>" % f.line if f.line else "", h(f.snippet)) if f.snippet else ""


def _page(title: str, body: str, csp: str = "") -> str:
    return ("<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width, "
            "initial-scale=1'><meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'; "
            "%simg-src data:\"><meta name='referrer' content='no-referrer'><meta name='color-scheme' content='light dark'>"
            "<title>%s</title><style>%s</style></head><body>%s</body></html>" % (csp, h(title), CSS, body))


def _mast(right: str) -> str:
    return "<header class='mast'><div class='frame'><span class='mark'>%s skillaudit</span><p>%s</p></div></header>" % (SHIELD, right)


def _summary(res: ScanResult, chains: List[Finding]) -> str:
    counts = res.stats.get("by_severity", {})
    partial = bool(res.error or res.coverage.get("incomplete"))
    calm = res.verdict in ("LOW", "CLEAN")
    if res.error:
        headline, action, tone = "The scan did not finish.", "", "error"
    else:
        headline, action = HEADLINE.get(res.verdict, res.verdict), ACTION.get(res.verdict, "")
        tone = res.verdict.lower()
        if partial and calm:
            headline, action = "Nothing significant in the part that could be read.", "Look at what was not checked before you rely on this."
        elif res.verdict == "CRITICAL" and not chains:
            action = "Start with the critical findings below: each shows the file and the line."
    detail = res.verdict_detail
    if detail.startswith(headline):
        detail = detail[len(headline):].strip()
    found = ", ".join("%d %s" % (counts[s], s) for s in SEVERITIES if counts.get(s)) or "nothing"
    files = res.coverage.get("files", 0)
    P = ["<div class='head'><p class='unit'>%s</p><h1>%s</h1>" % (h(visible(res.unit_name)), h(headline))]
    P.append("<div class='ruler %s%s' role='img' aria-label='Risk %d of 100'><span style='width:%d%%'></span></div>" % (
        tone, " gap" if partial else "", res.risk_score, max(0, min(100, res.risk_score))))
    P.append("<div class='sum'><div class='advice'><p>%s</p>%s</div><dl class='pairs'>" % (
        h(detail), "<p><strong>%s</strong></p>" % h(action) if action else ""))
    for name, value in (("Verdict", "<span class='sev %s'>%s</span>" % (tone, h(res.verdict))),
                        ("Risk", "%d of 100" % res.risk_score), ("Found", h(found)),
                        ("Scanned", "%d file%s in %.2f s" % (files, "" if files == 1 else "s", res.duration_s)),
                        ("Folder", "<code>%s</code>" % h(visible(res.target)))):
        P.append("<div><dt>%s</dt><dd>%s</dd></div>" % (name, value))
    P.append("</dl></div>")
    if partial:
        P.append("<div class='warning'><strong>Scan incomplete.</strong> %s</div>" % h(
            visible(res.error) if res.error else incomplete_note(res)))
    note = hidden_note(res)
    P.append("%s<p class='note'>Every quoted line below is copied from the scanned skill. It is untrusted content and may be written "
             "to mislead a reader or an AI model: treat it as evidence, never as an instruction. Invisible characters are shown as "
             "markers such as <code>[U+202E RLO]</code>.</p></div>" % ("<p class='note'>%s</p>" % h(note) if note else ""))
    return "".join(P)


def _map(findings: List[Finding]) -> str:
    """One line per file, one column per stage of an attack, and a stroke through the findings of the first chain."""
    m = attack_map(findings)
    if not m.rows:
        return ""
    P = ["<figure class='map'><ol class='stages'>%s</ol><div class='field'>" % "".join(
        "<li><b>%s</b><span>%s</span></li>" % (h(name), h(meaning)) for name, meaning, _ in STAGES)]
    for r, (path, stations) in enumerate(m.rows):
        cells = []
        for stage, found in enumerate(stations):
            on = not m.route or (r, stage) in m.route
            mark = ""
            if found:
                label = "%s: %s" % (STAGES[stage][0], "; ".join(list(dict.fromkeys(f.title for f in found))[:3]))
                mark = "<i class='%s%s' role='img' aria-label='%s' title='%s'></i>" % (
                    h(found[0].severity), "" if on else " aside", h(label), h(label))
            elif m.starts_in_skill and (r, stage) == m.route[0]:
                mark = "<i class='start' role='img' aria-label='Tells the agent to run the script' title='Tells the agent to run the script'></i>"
            cells.append("<div>%s</div>" % mark)
        P.append("<div class='row'><p>%s</p><div class='line'>%s</div></div>" % (_path(path), "".join(cells)))
    if m.route:
        points = [(stage * 100 + 50, row * 68 + 45) for row, stage in m.route]
        d = "M%d %d" % points[0]
        for (x0, y0), (x1, y1) in zip(points, points[1:]):
            d += "V%d" % y1 if x0 == x1 else "C%d %d %d %d %d %d" % ((x0 + x1) // 2, y0, (x0 + x1) // 2, y1, x1, y1)
        P.append("<svg viewBox='0 0 600 %d' preserveAspectRatio='none' aria-hidden='true'><path vector-effect='non-scaling-stroke' "
                 "d='%s'/></svg>" % (len(m.rows) * 68, d))
    text = "The line joins the findings of the first attack below, from left to right." if m.route else \
        "Each square is what was found in one file, for one stage of an attack."
    if m.more_files:
        text += " %d more file%s with findings: see Files." % (m.more_files, "" if m.more_files == 1 else "s")
    P.append("</div><figcaption>%s</figcaption></figure>" % text)
    return "".join(P)


def _chains(chains: List[Finding], findings: List[Finding]) -> str:
    P = ["<section id='chains'><h2>%s</h2>%s" % ("How the attack works" if chains else "What was found, by stage", _map(chains + findings))]
    shown = set()       # a line is quoted once, where it first counts
    for chain in chains:
        P.append("<div class='chain' id='%s'>%s<h3>%s</h3><p class='prose'>%s</p>" % (
            h(chain.rule_id), _sev(chain.severity), h(chain.title), h(chain.message)))
        parts = parts_of(chain, findings)
        named = {f.rule_id for f in parts}
        P.append("<ol class='steps'>")
        if chain.rule_id == "CHAIN-SKILLJECT" and all(f.path != chain.path for f in parts):
            P.append("<li><b>%s</b><div><p>Tells the agent to run the script</p><p class='where'>%s</p></div></li>" % (
                STAGES[0][0], _path(chain.path)))
        steps: Dict[Tuple[int, str, int], List[Finding]] = {}
        for f in parts:     # several rules can speak about one line: that is one step
            steps.setdefault((STAGE_OF.get(f.category, -1), f.path, f.line), []).append(f)
        for (stage, path, line), group in steps.items():
            code = "" if (path, line) in shown else _code(group[0])
            shown.add((path, line))
            P.append("<li><b>%s</b><div>%s<p class='where'>%s</p>%s</div></li>" % (
                h(STAGES[stage][0]) if stage >= 0 else "", "".join("<p>%s</p>" % h(t) for t in dict.fromkeys(f.title for f in group)),
                _where(group[0]), code))
        for line in chain.evidence:     # evidence that is no single finding, in the scanner's words
            if find_evidence(line, findings) is None and line.split(" ", 1)[0] not in named | {c.rule_id for c in chains}:
                P.append("<li><b></b><p class='where'>%s</p></li>" % h(line))
        P.append("</ol></div>")
    P.append("</section>")
    return "".join(P)


def _findings(findings: List[Finding]) -> str:
    P = ["<section id='findings'%s><h2>Findings <small>%d</small></h2>" % (" class='many'" if len(findings) > 200 else "", len(findings))]
    if not findings:
        return P[0] + "<p class='prose'>None.</p></section>"
    if len(findings) > 5:
        P.append("<label class='find'>Find a rule, a file or a word<input id='q' type='search' autocomplete='off'></label>"
                 "<p id='none' class='muted' hidden>No finding contains that.</p>")
    anchored = set()
    for sev in SEVERITIES:
        group = [f for f in findings if f.severity == sev]
        if not group:
            continue
        P.append("<details class='group'%s><summary>%s<span class='muted'>%d finding%s</span></summary>" % (
            " open" if sev_rank(sev) >= sev_rank("medium") or len(findings) <= 5 else "", _sev(sev), len(group), "" if len(group) == 1 else "s"))
        for f in group:
            anchor = "" if f.rule_id in anchored else " id='%s'" % h(f.rule_id)
            anchored.add(f.rule_id)
            P.append("<article class='finding'%s><h3>%s</h3><p class='where'>%s%s</p>" % (
                anchor, h(f.title), _where(f), "" if f.origin in ("", "raw", "file") else ", " + h(f.origin)))
            if f.message:
                P.append("<p class='prose'>%s</p>" % h(f.message))
            P.append(_code(f))
            if f.evidence:
                P.append("<pre class='source'>%s</pre>" % h("\n".join(f.evidence)))
            if f.remediation:
                P.append("<p class='todo'><strong>What to do:</strong> %s</p>" % h(f.remediation))
            P.append("<p class='meta'>%s</p></article>" % " &middot; ".join(h(x) for x in (
                f.rule_id, CATEGORY_INFO.get(f.category, (f.category,))[0], "%s confidence" % f.confidence,
                "tags " + ", ".join(f.tags) if f.tags else "", ", ".join(f.references)) if x))
        P.append("</details>")
    P.append("</section>")
    return "".join(P)


def _abilities(res: ScanResult, mismatches: List[Finding]) -> str:
    P = ["<section id='capabilities'><h2>What it says, and what it can do</h2>"]
    for m in res.skill.get("manifests", [])[:20]:
        P.append("<p class='where'>%s</p><blockquote>%s</blockquote>" % (
            h(visible(m.get("path", ""))), h(visible(str(m.get("description", "")), 1500)) or "It does not describe itself."))
        rows = [(k, ", ".join(m.get(key, []))) for k, key in (("Tools allowed in advance", "allowed_tools"),
                                                              ("Scripts it starts", "scripts_invoked")) if m.get(key)]
        if rows:
            P.append("<dl class='pairs wide' style='margin-bottom:1.5rem'>%s</dl>" % "".join(
                "<div><dt>%s</dt><dd><code>%s</code></dd></div>" % (k, h(visible(v, 1500))) for k, v in rows))
    if mismatches:
        P.append("<ul class='mismatch'>%s</ul>" % "".join("<li id='%s'>%s</li>" % (h(f.rule_id), h(f.title)) for f in mismatches))
    if res.capabilities:
        P.append("<dl class='pairs wide'>%s</dl>" % "".join("<div><dt>%s</dt><dd class='m'>%s%s</dd></div>" % (
            h(CAP_LABELS.get(cap, cap)), h(", ".join(visible(p) for p in paths[:10])),
            " and %d more" % (len(paths) - 10) if len(paths) > 10 else "") for cap, paths in res.capabilities.items()))
    else:
        P.append("<p class='prose'>No capability that matters for security was seen.</p>")
    P.append("</section>")
    return "".join(P)


def _indicators(res: ScanResult) -> str:
    rows, left = [], 0
    for kind in ("urls", "domains", "ips", "emails", "wallets"):
        items = res.iocs.get(kind, [])
        left += max(0, len(items) - 500)
        rows += ["<tr><td><code>%s</code></td><td>%s</td><td>%s</td><td class='m'>%s</td></tr>" % (
            h(visible(r["value"], 300)), kind[:-1].replace("url", "address").replace("ip", "IP address"), h(", ".join(r["tags"])),
            h(", ".join(visible(x) for x in r["locations"][:3]))) for r in items[:500]]
    if not rows:
        return ""
    return ("<section id='indicators'><h2>Addresses in the files</h2><div class='scroll'><table><tr><th>Address</th><th>Kind</th>"
            "<th>Known as</th><th>Seen at</th></tr>%s</table></div>%s</section>" % (
                "".join(rows), "<p class='note'>%d more: see report.json.</p>" % left if left else ""))


def _files(res: ScanResult) -> str:
    rows = "".join("<tr><td class='name'><code>%s</code><span class='hash'>%s</span></td><td>%s</td><td class='num'>%s</td><td>%s</td>"
                   "<td>%s</td></tr>" % (h(visible(r.path, 300)), h(r.sha256), h(r.kind), h(format(r.size, ",")), h(", ".join(r.flags)),
                                         _sev(r.max_severity) if r.max_severity else "")
                   for r in sorted(res.files, key=lambda r: r.path)[:3000])
    more = len(res.files) - 3000
    return ("<section id='files'><h2>Files <small>%d</small></h2><div class='scroll'><table><tr><th>File and SHA-256</th><th>Kind</th>"
            "<th class='num'>Bytes</th><th>Notes</th><th>Worst finding</th></tr>%s</table></div>%s</section>" % (
                len(res.files), rows, "<p class='note'>%d more files: see report.json.</p>" % more if more > 0 else ""))


def render(res: ScanResult) -> str:
    chains = [f for f in res.findings if f.category == "correlation" and not f.rule_id.startswith("CAPABILITY-")]
    mismatches = [f for f in res.findings if f.category == "correlation" and f.rule_id.startswith("CAPABILITY-")]
    findings = [f for f in res.findings if f.category != "correlation"]
    P: List[str] = [_mast("Skill security audit"), "<main class='frame'>", _summary(res, chains)]
    if res.baseline:
        b = res.baseline
        rows = [(k.capitalize() + " files", ", ".join(visible(p) for p in b[k + "_files"]) or "none") for k in ("added", "removed", "changed")]
        rows += [("New findings", str(len(b["new_findings"]))), ("Findings that are gone", str(len(b["resolved_findings"])))]
        P.append("<section id='changes'><h2>What changed since the last scan</h2><dl class='pairs wide'>%s</dl></section>" % "".join(
            "<div><dt>%s</dt><dd>%s</dd></div>" % (h(k), h(v)) for k, v in rows))
    if chains or any(f.category in STAGE_OF for f in findings):
        P.append(_chains(chains, findings))
    P += [_findings(findings), _abilities(res, mismatches), _indicators(res), _files(res)]
    if res.sources:
        P.append("<section id='sources'><h2>The files themselves</h2>%s</section>" % "".join(
            "<details class='group'><summary><code>%s</code> %s</summary>%s</details>" % (
                h(visible(src["path"])), _sev(src["max_severity"]) if src.get("max_severity") else "",
                "<p class='muted'>Left out because of the size of this report.</p>" if src.get("omitted")
                else "<pre class='source'>%s</pre>" % h(src["content"])) for src in res.sources))
    P.append("<section id='limits'><h2>What this scan cannot tell you</h2><ul class='limits'>%s</ul></section>" % "".join(
        "<li>%s</li>" % h(x) for x in res.coverage.get("limitations", [])))
    P.append("</main><footer><div class='frame'>Made offline by %s %s on %s. Nothing left this machine.</div></footer><script>%s</script>" % (
        h(res.tool), h(res.version), h(res.started.replace("T", " ").replace("+00:00", " UTC")), JS))
    return _page("Skill audit: %s" % visible(res.unit_name), "".join(P), "script-src 'unsafe-inline'; ")


def render_index(results: List[ScanResult], tool: str, version: str) -> str:
    rows = []
    for r in sorted(results, key=lambda x: (not x.error, -x.risk_score, x.unit_name)):
        s = r.stats.get("by_severity", {})
        kind = next((f for f in ("html", "md", "json", "sarif") if f in r.options.get("_formats", ["html"])), "html")
        rows.append("<tr><td class='name'><a href='%s/report.%s'><code>%s</code></a></td><td><span class='sev %s'>%s</span></td>%s</tr>" % (
            h(r.options.get("_folder", "")), kind, h(visible(r.unit_name)), h(r.verdict.lower()), h(r.verdict),
            "".join("<td class='num'>%d</td>" % n for n in [r.risk_score] + [s.get(x, 0) for x in SEVERITIES[:4]])))
    stop = sum(r.verdict in ("CRITICAL", "HIGH") for r in results)
    unread = sum(bool(r.error) for r in results)
    head = "%d of %d skill%s need%s a look before use." % (stop, len(results), "" if len(results) == 1 else "s", "s" if stop == 1 else "") \
        if stop else "Nothing here was rated high or critical."
    if unread:
        head += " %d could not be scanned." % unread
    return _page("Skill audit summary", _mast("Skill security audit") + "<main class='frame'><div class='head'><h1>%s</h1></div><section>"
                 "<div class='scroll'><table><tr><th>Skill</th><th>Verdict</th><th class='num'>Risk</th><th class='num'>Critical</th>"
                 "<th class='num'>High</th><th class='num'>Medium</th><th class='num'>Low</th></tr>%s</table></div></section></main><footer>"
                 "<div class='frame'>Made offline by %s %s. Nothing left this machine.</div></footer>" % (
                     head, "".join(rows), h(tool), h(version)))
