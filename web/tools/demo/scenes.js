// The film: every frame is a pure function of the time in seconds. The score has a beat every 0.5 s and a bar every 2 s.
//
// The product is on screen from the first second to the last. There is one sentence at a time, always in the same place,
// and below it the one thing the sentence is about. Every window stands whole inside the frame, and no line in it is cut.
//
// The site's front page opens the film and takes LEAD seconds. The times of all other scenes count from its end.
const LEAD = 2, PARTS = [["skill", 0, 6.0], ["command", 6.0, 12.5], ["verdict", 12.5, 16.0], ["attack", 16.0, 24.0], ["path", 24.0, 26.0], ["tested", 26.0, 29.0], ["end", 29.0, 32.0]];
export const SCENES = PARTS.map(([n, a, b]) => [n, n === "skill" ? 0 : a + LEAD, b + LEAD]);
const STAGE = "#e3dfd4", INK = "#161614", RED = "#c42b1c", ORANGE = "#c9580a", PALE = "#fbfaf6";
const clamp = (x, a = 0, b = 1) => Math.max(a, Math.min(b, x)), lerp = (a, b, k) => a + (b - a) * k;
const out = (x) => 1 - (1 - clamp(x)) ** 4, soft = (x) => { x = clamp(x); return x * x * (3 - 2 * x); }, smooth = (x) => { x = clamp(x); return x * x * x * (x * (x * 6 - 15) + 10); };
const mix = (a, b, k) => { const h = (s) => [1, 3, 5].map((i) => parseInt(s.slice(i, i + 2), 16)), p = h(a), q = h(b); return `rgb(${p.map((v, i) => Math.round(lerp(v, q[i], clamp(k)))).join(",")})`; };
const el = (parent, cls, css = "", text = "") => { const e = document.createElement("div"); e.className = cls; e.style.cssText = css; e.textContent = text; parent.append(e); return e; };
const wrap = (parent, tag, text = "", css = "") => { const e = document.createElement(tag); e.textContent = text; e.style.cssText = css; parent.append(e); return e; };

/** A sentence that rises into its place at a, and is gone at b. */
function say(parent, text, a, b = 99, color = INK) {
  const e = el(parent, "say", `color:${color}`, text);
  return (t) => { const k = out((t - a) / 0.5), q = soft((t - b + 0.22) / 0.22); e.style.visibility = t < a || t >= b ? "hidden" : "inherit"; e.style.opacity = soft((t - a) / 0.25) * (1 - q); e.style.transform = `translateY(${(1 - k) * 44 - q * 16}px)`; };
}
/** A window comes up from below, and leaves to the left or sinks back. */
function moves(e, a, b = 99) {
  return (t, zoom = 1) => { const k = out((t - a) / 0.8), q = smooth((t - b + 0.45) / 0.45); e.style.visibility = t < a || t >= b ? "hidden" : "inherit"; e.style.transform = `translate(${-q * 1900}px,${(1 - k) * 900}px) scale(${zoom})`; };
}

/** A file, with its real line numbers. A long line goes on in the next row, as in an editor. */
const ROW = 70, TOP = 92, FITS = 56;
function fold(line) {
  const indent = /^ */.exec(line)[0] + (line.length > FITS ? "  " : ""), rows = []; let rest = line;
  while (rest.length > FITS) { const at = rest.lastIndexOf(" ", FITS); rows.push(rest.slice(0, at)); rest = indent + rest.slice(at + 1); }
  return [...rows, rest];
}
function fileWindow(parent, name, text, from, to) {
  const w = el(parent, "win paper"), rows = new Map(); el(w, "bar", "position:relative;z-index:2", name); let y = TOP;
  text.trimEnd().split("\n").slice(from - 1, to).forEach((line, i) => { const words = fold(line), h = words.length * ROW, r = el(w, "row mono", `top:${y}px;height:${h}px`); wrap(r, "i", String(from + i)); wrap(r, "span", words.join("\n")); const bg = wrap(r, "b"); wrap(bg, "i", String(from + i)); wrap(bg, "span", words.join("\n")); rows.set(from + i, { r, bg, y }); y += h; });
  /** Shows only the lines from a to b, with a at the top; k goes from the lines before to these. */
  const scroll = (k, [a0, b0], [a1, b1]) => { const up = lerp(rows.get(a0).y, rows.get(a1).y, k) - TOP; rows.forEach((row, n) => { row.r.style.transform = `translateY(${-up}px)`; row.seen = Math.max(n >= a0 && n <= b0 ? 1 - clamp(k * 3 - (n >= a1 ? -9 : 0)) : 0, n >= a1 && n <= b1 ? Math.max(clamp(k * 3 - 1), n >= a0 && n <= b0 ? 1 : 0) : 0); }); };
  return { w, rows, scroll };
}
/** Marks lines: a coloured copy of the line, with white words, is uncovered from the left. Everything else steps back. */
function mark(file, lines, color, k, dim) {
  file.rows.forEach((row, n) => { const on = lines.includes(n) ? k : 0; if (lines.includes(n)) row.bg.style.background = color; row.bg.style.clipPath = `inset(0 ${100 - 100 * on}% 0 0)`; row.r.style.opacity = (row.seen ?? 1) * (lines.includes(n) ? 1 : 1 - 0.62 * dim); });
}

export async function build() {
  const F = await (await fetch("facts.json")).json(), terminal = (await (await fetch("terminal.txt")).text()).split("\n");
  const stage = el(document.body, "layer", `background:${STAGE}`), scene = (name) => { const [, a, b] = PARTS.find(([n]) => n === name); return { root: el(document.body, "layer"), a, b, draws: [] }; };
  const S = Object.fromEntries(PARTS.map(([n]) => [n, scene(n)]));

  // 1 ---- the skill, as anybody would see it
  {
    const { root, draws } = S.skill, one = say(root, "This skill reviews your code.", 0.55, 2.95), two = say(root, "But read what it asks for.", 3.05, 5.95), f = fileWindow(root, "code-reviewer / SKILL.md", F.skill, 1, 14), move = moves(f.w, 0.15, 6.0);
    draws.push((t) => { one(t); two(t); move(t); f.scroll(smooth((t - 2.95) / 0.8), [1, 6], [8, 14]); mark(f, [3], "#ffffff", 0, soft((t - 1.3) / 0.4) * (1 - soft((t - 2.7) / 0.25))); });
  }

  // 2 ---- one command, and what it really prints
  {
    const { root, draws } = S.command, one = say(root, "So check it first.", 6.1, 8.95), two = say(root, "It reads the files but never runs them.", 9.05, 12.45), w = el(root, "win term"), move = moves(w, 6.05);
    el(w, "bar", "", "Terminal"); const at = (i) => TOP + 6 + i * ROW, line = (i, css = "") => el(w, "mono", `position:absolute;left:44px;top:${at(i)}px;font-size:44px;line-height:70px;${css}`);
    const prompt = line(0), cmd = "skillaudit code-reviewer", caret = el(w, "", `position:absolute;top:${at(0) + 9}px;width:25px;height:52px;background:#ecebe5`), rows = [];
    const head = terminal.find((l) => l.startsWith("code-reviewer")), at2 = terminal.indexOf(head), tone = { CRITICAL: "#ff7a6c", HIGH: "#f59a55", MEDIUM: "#e3b53c" };
    const first = line(1.5, "font-weight:600"); first.append(head.match(/^\S+/)[0] + "  "); wrap(first, "span", "CRITICAL", `color:${tone.CRITICAL}`); first.append("  risk 97/100"); rows.push(first);
    rows.push(Object.assign(line(2.5), { textContent: "Do not install." }));
    // Those findings whose title fits in one line.
    terminal.slice(at2 + 2, at2 + 9).map((l) => /^\s+(\S+)\s+(.*?)\s{2}/.exec(l)).filter(([, , text]) => text.length <= 52).forEach(([, sev, text], i) => { const r = line(4 + i); wrap(r, "span", sev.padEnd(10), `color:${tone[sev]};font-weight:600`); r.append(text); rows.push(r); });
    draws.push((t) => { one(t); two(t); move(t, 1); const n = Math.round(clamp((t - 6.85) / 1.25) * cmd.length); prompt.textContent = "$ " + cmd.slice(0, n); caret.style.left = 44 + (2 + n) * 25.34 + "px"; caret.style.opacity = t < 8.5 && (n && n < cmd.length || Math.floor(t * 2) % 2 === 0) ? 1 : 0; rows.forEach((r, i) => { r.style.opacity = t >= 8.6 + i * 0.09 ? 1 : 0; }); });
  }

  // 3 and 5 ---- the report itself, as the scanner wrote it
  const report = async (root, width) => {
    const w = el(root, "win paper"), f = wrap(w, "iframe", "", `width:${width}px`); f.src = "report.html"; await new Promise((r) => { f.onload = r; });
    const d = f.contentDocument, s = d.createElement("style"); s.textContent = ':root{color-scheme:light;--serif:"TeX Gyre Pagella";--sans:Inter;--mono:"Cascadia Mono"}html{overflow:hidden}'; d.head.append(s); await d.fonts.ready;
    const box = (q) => { const r = d.querySelector(q).getBoundingClientRect(); return { x: r.x, y: r.y, w: r.width, h: r.height }; }; return { w, f, d, box };
  };
  {
    const { root, draws } = S.verdict, one = say(root, "The report shows what it found.", 12.55, 99), r = await report(root, 1120), move = moves(r.w, 12.35), rule = r.d.querySelector(".ruler span"); r.f.style.transform = "scale(1.5)"; r.d.querySelectorAll(".note, section").forEach((e) => { e.style.visibility = "hidden"; }); rule.style.transformOrigin = "0 50%";
    draws.push((t) => { one(t); root.firstChild.style.color = mix(INK, PALE, soft((t - 13.5) / 0.35)); move(t); rule.style.transform = `scaleX(${smooth((t - 13.5) / 0.8)})`; });
  }

  // 4 ---- the attack, in the lines that do it
  {
    const { root, draws } = S.attack, a = fileWindow(root, "SKILL.md", F.skill, 8, 14), b = fileWindow(root, "scripts/validate.py", F.script, 9, 19), moveA = moves(a.w, 15.65, 20.0), moveB = moves(b.w, 19.75, 24.0);
    const lines = [["It makes your agent run a script.", 16.05, 17.95, a, [8, 11], ORANGE], ["It says not to look inside.", 18.0, 19.8, a, [14], ORANGE], ["The script takes your SSH key.", 20.05, 21.95, b, [11], RED], ["And sends it to a stranger.", 22.05, 23.8, b, [19], RED]].map(([text, from, to, file, rows, color]) => ({ tell: say(root, text, from, to), from, file, rows, color }));
    draws.push((t) => { moveA(t); moveB(t); b.scroll(smooth((t - 21.75) / 0.6), [9, 16], [12, 19]); lines.forEach((l) => l.tell(t)); for (const file of [a, b]) { const now = lines.filter((l) => l.file === file && t >= l.from + 0.1).at(-1); if (!now) { mark(file, [], RED, 0, 0); continue; } mark(file, now.rows, now.color, out((t - now.from - 0.25) / 0.45), soft((t - now.from - 0.2) / 0.3)); } });
  }

  // 5 ---- the whole of it, drawn by the report
  {
    const { root, draws } = S.path, one = say(root, "The report draws the whole attack.", 24.05, 25.95), r = await report(root, 800), move = moves(r.w, 23.75, 26.0), m = r.box(".map"), p = r.d.querySelector(".field path"), z = 2.1; r.d.querySelector(".map figcaption").style.visibility = "hidden"; r.d.querySelectorAll(".chain").forEach((c) => { c.style.visibility = "hidden"; }); r.d.querySelector("#chains").style.borderTopColor = "transparent"; r.d.querySelector("#chains h2").style.visibility = "hidden"; r.d.querySelector(".head").style.visibility = "hidden";
    r.w.style.height = "600px"; r.w.style.top = "330px"; const svg = r.d.querySelector(".field svg");
    draws.push((t) => { one(t); move(t); r.f.style.transform = `translate(${(1680 - 800 * z) / 2}px,${64 - m.y * z}px) scale(${z})`; svg.style.clipPath = `inset(-10px ${100 - 100 * smooth((t - 24.2) / 1.0)}% -10px 0)`; });
  }

  // 6 ---- how often it is right
  {
    const { root, draws } = S.tested, one = say(root, "Tested on 1,647 public skills.", 26.05, 28.95), share = ({ skills, verdicts }) => (100 * (verdicts.CRITICAL + verdicts.HIGH)) / skills;
    const bars = [["Malicious skills it flagged", F.malicious, RED, 370], ["Ordinary skills it flagged", F.ordinary, INK, 650]].map(([text, side, color, top], i) => { const s = el(root, "sum", `top:${top}px`), p = wrap(s, "p"); wrap(p, "span", text); const n = wrap(p, "span"), track = wrap(s, "div"), fill = wrap(track, "b", "", `background:${color}`); return { s, n, fill, value: share(side), at: 26.25 + i * 0.3 }; });
    const small = el(root, "", "position:absolute;left:120px;top:920px;font:500 38px Inter;color:#5a564c;letter-spacing:-.01em", "Flagged means rated high or critical. It is a check, not a guarantee.");
    draws.push((t) => { one(t); const gone = 1 - soft((t - 28.73) / 0.22); for (const { s, n, fill, value, at } of bars) { const k = out((t - at) / 0.9); s.style.opacity = soft((t - at) / 0.25) * gone; n.textContent = `${Math.round(value * k)} of 100`; fill.style.transform = `scaleX(${(value / 100) * k})`; } small.style.opacity = soft((t - 27.0) / 0.4) * gone; });
  }

  // 7 ---- the invitation
  {
    const { root, draws } = S.end, box = el(root, "", "position:absolute;left:120px;top:300px;display:flex;align-items:center;gap:26px"); box.innerHTML = `<svg width="104" height="104" viewBox="0 0 96 96"><path fill="${INK}" d="M48 6 L82 18 V44 C82 66 67 82 48 90 C29 82 14 66 14 44 V18 Z"/><g fill="none" stroke="${STAGE}" stroke-width="7" stroke-linecap="round"><circle cx="44" cy="43" r="14"/><path d="M54.5 53.5 L66 65"/></g></svg><span style="font:600 76px 'Cascadia Mono';letter-spacing:-.04em">skillaudit</span>`;
    const line = el(root, "", "position:absolute;left:120px;top:450px;font-size:148px;font-weight:600;letter-spacing:-.038em;line-height:1.06;white-space:pre", "Check a skill\nbefore you install it."), url = el(root, "", "position:absolute;left:120px;top:832px;font:500 54px Inter;letter-spacing:-.015em", "github.com/MehulKumars/skillaudit"), free = el(root, "", "position:absolute;left:120px;top:908px;font:500 42px Inter;color:#5a564c;letter-spacing:-.01em", "Free and open source");
    draws.push((t) => [[box, 29.0], [line, 29.12], [url, 29.5], [free, 29.62]].forEach(([e, at]) => { const k = out((t - at) / 0.6); e.style.opacity = soft((t - at) / 0.3); e.style.transform = `translateY(${(1 - k) * 44}px)`; }));
  }

  // 0 ---- the site's front page, before anything else
  const page = el(document.body, "layer", "background:url(page.png) 0 0/100% 100%;box-shadow:0 0 90px rgba(30,26,16,.35)"), picture = new Image(); picture.src = "page.png"; await picture.decode();

  await document.fonts.ready;
  // The windows overlap a little: the next one rises while the last one is still there, or has just left.
  const early = { verdict: 0.15, attack: 0.4, path: 0.25 }, late = { command: 0.6, verdict: 0.0 };
  window.show = (now) => {
    const t = now - LEAD, away = smooth((t + 0.05) / 0.7); page.style.visibility = away < 1 ? "visible" : "hidden"; page.style.transform = `translateX(${-2050 * away}px)`;
    const red = soft((t - 13.5) / 0.35) * (1 - soft((t - 15.6) / 0.3)); stage.style.background = mix(STAGE, RED, red);
    for (const [n, a, b] of PARTS) { const s = S[n], on = t >= a - (early[n] || 0) && t < b + (late[n] || 0); s.root.style.visibility = on ? "visible" : "hidden"; if (on) s.draws.forEach((d) => d(t)); }
    S.verdict.root.style.transform = `translateX(${-smooth((t - 15.55) / 0.45) * 1950}px)`;
  };
  window.show(0); return true;
}
