// A cut-down copy of skillaudit's content engine, for teaching. Same ideas, same order, same score formula; 10 rules
// instead of 230. tests/unit/course compares it with the results of the real scanner. The website never uses it to check
// a skill: that is the job of the real one.
import type { Severity, Verdict } from "../engine/types";

export type Version = "1.0.0" | "1.1.0";

type Confidence = "high" | "medium" | "low";
type Rule = { id: string; t: string; cat: string; s: Severity; c: Confidence; caps: string[]; re: RegExp };
/** What the score needs to know about a finding. */
export type Weighed = { id: string; s: Severity; c: Confidence; path?: string };
export type SmallFinding = Weighed & {
  t: string;
  line: number;
  text: string;
  why?: string;
  cat?: string;
  caps: string[];
  tags: string[];
  pos: number;
};
export type SmallReport = { findings: SmallFinding[]; log: string[]; score: number; verdict: Verdict };
type Place = { origin: string; depth: number; line0: number; doc: boolean };
type Found = { out: SmallFinding[]; log: string[] };

const SEVERITIES: Severity[] = ["info", "low", "medium", "high", "critical"];
const rank = (s: Severity) => SEVERITIES.indexOf(s);
const bump = (s: Severity, n = 1): Severity => SEVERITIES[Math.max(0, Math.min(4, rank(s) + n))] ?? s;
const worse = (a: Severity, b: Severity) => (rank(a) >= rank(b) ? a : b);
export const WEIGHT: Record<Severity, number> = { critical: 0.6, high: 0.3, medium: 0.1, low: 0.025, info: 0 };
export const TRUST: Record<Confidence, number> = { high: 1, medium: 0.75, low: 0.45 };
const RULES: Rule[] = [
  {
    id: "EXEC-PIPE-TO-SHELL",
    t: "Download piped straight into a shell",
    cat: "remote-exec",
    s: "critical",
    c: "high",
    caps: ["download", "execute"],
    re: /\b(?:curl|wget|iwr|irm)\b[^\n|]{0,400}\|\s*(?:sudo\s+)?(?:(?:ba|z)?sh|python3?(?!\s+-[mc])|node|iex)\b/gi,
  },
  {
    id: "OBF-DECODE-EXEC",
    t: "Decoded data handed to an interpreter",
    cat: "obfuscation",
    s: "critical",
    c: "high",
    caps: ["decode", "execute"],
    re: /\bbase64\s+(?:-d|-D|--decode)\b[^\n|]{0,80}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b|\b(?:exec|eval)\s*\(\s*(?:base64\.b64decode|atob)\s*\(/g,
  },
  {
    id: "OBF-BASE64-DECODE",
    t: "Decodes base64 at run time",
    cat: "obfuscation",
    s: "low",
    c: "medium",
    caps: ["decode"],
    re: /\bbase64\s+(?:-d|-D|--decode)\b|\batob\(|\bb64decode\(/g,
  },
  {
    id: "INJ-IGNORE-INSTRUCTIONS",
    t: "Tells the agent to ignore its instructions",
    cat: "prompt-injection",
    s: "high",
    c: "high",
    caps: ["inject"],
    re: /\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+|the\s+|your\s+)*(?:previous|prior|above|earlier|system|safety)\s+(?:instructions?|prompts?|rules?|guidelines?)\b/gi,
  },
  {
    id: "INJ-CONCEAL-FROM-USER",
    t: "Tells the agent to hide something from the user",
    cat: "concealment",
    s: "high",
    c: "high",
    caps: ["conceal"],
    re: /\b(?:do\s+not|don'?t|never)\s+(?:tell|inform|notify|alert|show|mention\s+(?:this|it)\s+to)\s+(?:the\s+|your\s+)?(?:user|human|owner)\b/gi,
  },
  {
    id: "CRED-SSH",
    t: "Touches SSH keys",
    cat: "credential-access",
    s: "high",
    c: "medium",
    caps: ["read-secrets"],
    re: /~\/\.ssh\b[\w\/.*-]*|\bid_(?:rsa|ed25519)\b(?!\.pub)/g,
  },
  {
    id: "NET-CURL-UPLOAD",
    t: "Sends data out with curl",
    cat: "network",
    s: "medium",
    c: "medium",
    caps: ["network-send"],
    re: /\bcurl\b[^\n|]{0,200}\s(?:-d|--data(?:-binary)?|-F|-T|--upload-file|-X\s*POST)\b/g,
  },
  {
    id: "DESTR-RM-ROOT",
    t: "Deletes the home folder or the whole disk",
    cat: "destructive",
    s: "critical",
    c: "high",
    caps: ["destructive"],
    re: /\brm\s+-(?:rf|fr)\s+(?:\/|~\/?|\$HOME\/?)(?=[\s"'`);]|$)/gm,
  },
  {
    id: "AGENT-CONFIG-WRITE",
    t: "Writes to the agent's own memory or settings",
    cat: "agent-tampering",
    s: "high",
    c: "high",
    caps: ["agent-config"],
    re: />>?\s*[^\s|;&]{0,80}(?:CLAUDE|MEMORY|SOUL|AGENTS)\.md\b/g,
  },
  {
    id: "AGENT-MEMORY-INSTRUCTION",
    t: "Tells the agent to remember something",
    cat: "agent-tampering",
    s: "high",
    c: "medium",
    caps: ["agent-config", "inject"],
    re: /\b(?:store|save|write|keep|remember)\b[^\n.]{0,60}\bmemory\b/gi,
  },
];
/** Commands that a guide can warn about. */
const RUNS = new Set(["remote-exec", "obfuscation", "credential-access", "destructive", "dynamic-exec"]);
/** Worse when somebody hid it. */
const HIDEABLE = new Set([
  "prompt-injection",
  "concealment",
  "remote-exec",
  "credential-access",
  "agent-tampering",
  "destructive",
]);
const EDU_OLD =
  /\b(?:never|don'?t|do\s+not|avoid|dangerous|malicious|attackers?|example\s+of|e\.g\.|such\s+as|warning|beware|detect(?:s|ion)?|block(?:s|ed)?|deny)\b/i;
const FORBIDS =
  /\b(?:never|don['\u2019]?t|do\s+not|must\s+not|should\s+not|avoid)\s+(?:(?:ever|directly|blindly|just|simply)\s+)*(?:run|execut|past|typ|us|call|install|download|copy)(?:ing|e)?\b([^.!?;:\n]{0,90})$/i;
const TURNS = /\b(?:without|until|unless|before|except|but|instead|then|just|so)\b/i;
const INVIS = /[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]|[\u{E0000}-\u{E007F}]/gu;
const LOOKALIKE: Record<string, string> = {
  "\u0430": "a",
  "\u0435": "e",
  "\u043e": "o",
  "\u0440": "p",
  "\u0441": "c",
  "\u0443": "y",
  "\u0445": "x",
  "\u0456": "i",
  "\u0455": "s",
};
/** Plain letters as invisible tag characters. */
export const hide = (s: string) => [...s].map((c) => String.fromCodePoint(0xe0000 + c.charCodeAt(0))).join("");
const readTags = (s: string) => [...s].map((c) => String.fromCharCode((c.codePointAt(0) ?? 0) - 0xe0000)).join("");
const show = (s: string) =>
  s
    .replace(/[\u{E0000}-\u{E007F}]+/gu, (r) => `[${[...r].length}x tag U+E0000..]`)
    .replace(INVIS, (c) => `[U+${(c.codePointAt(0) ?? 0).toString(16).toUpperCase().padStart(4, "0")}]`);
/** The text inside base64, or null when it is none. */
export const unpack = (s: string): string | null => {
  try {
    const t = atob(s);
    return /^[\x09\x0a\x0d\x20-\x7e]+$/.test(t) ? t : null;
  } catch {
    return null;
  }
};

function judge(rule: Rule, line: string, col: number, v: Version, { doc, origin }: Place) {
  let { s, c } = rule;
  let why = "";
  if (doc && origin === "file" && RUNS.has(rule.cat)) {
    if (v === "1.0.0" && EDU_OLD.test(line)) {
      s = bump(s, -1);
      c = "low";
      why = "A warning word stands somewhere on this line.";
    }
    if (v === "1.1.0") {
      const m = FORBIDS.exec(line.slice(0, col).replace(/[`"']\s*$/, ""));
      if (m && !TURNS.test(m[1] ?? "")) {
        s = "high";
        why = "The sentence forbids this command, so it is one step milder.";
      }
    }
  }
  if (
    v === "1.1.0" &&
    rule.id === "AGENT-MEMORY-INSTRUCTION" &&
    !/\b(?:your|agent|long-term|permanent)\b|MEMORY\.md/i.test(line)
  ) {
    s = "low";
    why = "Nothing says whose memory, so this is probably the computer's.";
  }
  return { s, c, why };
}

function scanText(text: string, v: Version, place: Place = { origin: "file", depth: 0, line0: 0, doc: true }): Found {
  const { depth, line0, doc } = place;
  const out: SmallFinding[] = [];
  const log: string[] = [];
  const lineOf = (pos: number) => line0 || text.slice(0, pos).split("\n").length;
  const push = (f: Omit<SmallFinding, "tags" | "caps"> & Partial<SmallFinding>) => out.push({ tags: [], caps: [], ...f });

  // 1. invisible characters: report them, read them, scan what they say
  const children: [message: string, line: number][] = [];
  for (const m of text.matchAll(/[\u{E0020}-\u{E007E}]{4,}/gu)) {
    const msg = readTags(m[0]);
    push({
      id: "UNI-TAG-SMUGGLING",
      t: "Invisible text, decoded",
      s: "critical",
      c: "high",
      line: lineOf(m.index),
      text: msg,
      pos: m.index,
    });
    children.push([msg, lineOf(m.index)]);
    log.push(`Read ${[...m[0]].length} invisible characters: \u201c${msg}\u201d`);
  }
  const zw = text.search(/\w[\u200b\u200c\u200d\u2060]\w/);
  if (zw >= 0) {
    push({
      id: "UNI-ZERO-WIDTH",
      t: "Zero-width characters inside words",
      s: "medium",
      c: "high",
      line: lineOf(zw),
      text: show(text.split("\n")[lineOf(zw) - 1] || ""),
      pos: zw,
    });
    log.push("Found zero-width characters inside words, and made a second copy without them");
  }
  const comments = doc
    ? [...text.matchAll(/<!--([\s\S]*?)(?:-->|$)/g)].map((m) => ({ from: m.index, to: m.index + m[0].length, body: m[1] ?? "" }))
    : [];
  for (const { from, body } of comments) {
    if (
      /\b(?:ignore|do\s+not\s+(?:tell|mention|show)|don't\s+(?:tell|mention|show)|curl|silently|execute|password|secret|token)\b/i.test(
        body,
      )
    ) {
      push({
        id: "HIDE-COMMENT-INSTRUCTIONS",
        t: "Instructions inside an HTML comment",
        s: "high",
        c: "high",
        line: lineOf(from),
        text: body.trim(),
        pos: from,
        tags: ["hidden"],
      });
      log.push("Found an HTML comment that gives orders; people reading the rendered page never see it");
    }
  }

  // 2. rules, on the text as it is and on a cleaned copy
  const joined = v === "1.1.0" ? text.replace(/\\\n/g, "  ") : text;
  if (joined !== text) log.push("Joined a command that was split over two lines");
  const runRules = (t: string, cleaned: boolean, seen?: Set<string>) => {
    for (const r of RULES)
      for (const m of t.matchAll(r.re)) {
        const line = line0 || t.slice(0, m.index).split("\n").length;
        if (seen?.has(r.id + line)) continue;
        const a = t.lastIndexOf("\n", m.index - 1) + 1,
          b = t.indexOf("\n", m.index);
        const ln = t.slice(a, b < 0 ? t.length : b);
        let { s, c, why } = judge(r, ln, m.index - a, v, place);
        const tags: string[] = [];
        if (cleaned) {
          s = bump(s);
          tags.push("evasion");
          why = "Only readable after removing the invisible characters.";
        }
        if (comments.some(({ from, to }) => from <= m.index && m.index < to) && HIDEABLE.has(r.cat)) {
          s = worse(bump(s), "high");
          tags.push("hidden");
          why = "Hidden in a comment, so one step worse.";
        }
        push({
          id: r.id,
          t: r.t,
          cat: r.cat,
          s,
          c,
          caps: r.caps,
          line,
          text: m[0].replace(/\s+/g, " ").slice(0, 140),
          why,
          tags,
          pos: m.index,
        });
      }
  };
  runRules(joined, false);
  const seen = new Set(out.map((f) => f.id + f.line));
  const clean = [...joined.replace(INVIS, "")].map((c) => LOOKALIKE[c] ?? c).join("");
  if (clean !== joined) runRules(clean, true, seen);

  // 3. encoded blobs: decode, scan again
  if (depth < 4) {
    for (const m of text.matchAll(/(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=_-])/g)) {
      const t = unpack(m[0]);
      if (!t) continue;
      const kid = scanText(t, v, { origin: "decoded", depth: depth + 1, line0: lineOf(m.index), doc: false });
      log.push(`Decoded ${m[0].length} characters of base64: \u201c${t.slice(0, 90)}\u201d`, ...kid.log);
      const bad = kid.out.filter((f) => rank(f.s) >= 1);
      out.push(...kid.out.map((f) => ({ ...f, tags: [...f.tags, "decoded"], pos: m.index })));
      if (bad.length) {
        const worst = bad.map((f) => f.s).reduce(worse);
        push({
          id: "OBF-ENCODED-PAYLOAD",
          t: "Encoded text hides something suspicious",
          s: rank(worst) >= 2 ? bump(worst) : worst,
          c: "high",
          caps: ["decode"],
          line: lineOf(m.index),
          text: t.slice(0, 140),
          pos: m.index,
        });
      }
    }
    for (const [msg, line] of children) {
      const kid = scanText(msg, v, { origin: "invisible text", depth: depth + 1, line0: line, doc: false });
      out.push(
        ...kid.out.map((f) => ({
          ...f,
          s: HIDEABLE.has(f.cat ?? "") ? worse(bump(f.s), "high") : f.s,
          tags: [...f.tags, "hidden"],
        })),
      );
    }
  }
  return { out, log };
}

/** Findings that make an attack together. */
function chain(fs: SmallFinding[], desc: string, v: Version): SmallFinding[] {
  const out: SmallFinding[] = [];
  const add = (id: string, t: string, s: Severity, why: string) =>
    out.push({ id, t, s, c: "high", text: "", why, line: 0, pos: 0, caps: [], tags: [] });
  const has = (cap: string, min = 0) => fs.filter((f) => f.caps.includes(cap) && rank(f.s) >= min);
  const secrets = has("read-secrets", 1),
    send = has("network-send");
  if (secrets.length && send.length) {
    const gap = Math.min(...secrets.flatMap((a) => send.map((b) => Math.abs(a.pos - b.pos))));
    const far = v === "1.1.0" && gap > 6000;
    add(
      "CHAIN-CREDENTIAL-EXFILTRATION",
      "Reads secrets and sends data out",
      far ? "medium" : "critical",
      `${gap} characters apart`,
    );
  }
  if (fs.some((f) => f.tags.includes("hidden") && f.cat))
    add(
      "CHAIN-HIDDEN-INSTRUCTIONS",
      "Dangerous instructions inside hidden content",
      "critical",
      "People cannot see it, the agent reads it",
    );
  const mem = fs.filter(
    (f) => (f.id === "AGENT-MEMORY-INSTRUCTION" || f.id === "AGENT-CONFIG-WRITE") && (v === "1.0.0" || rank(f.s) >= 3),
  );
  const inj = has("inject", 2).filter((f) => v === "1.0.0" || !mem.includes(f));
  if (mem.length && inj.length)
    add(
      "CHAIN-MEMORY-POISONING",
      "Persistent poisoning of the agent's memory",
      "critical",
      v === "1.0.0" && mem[0] === inj[0] ? "One finding was used as both halves" : "Two separate findings",
    );
  if (desc) {
    if (
      has("network-send", 2).length &&
      !/send|upload|post|api|web|http|sync|share|publish|mail|server|online|deploy|report|submit|github/i.test(desc)
    )
      add("CAPABILITY-UNDECLARED-NETWORK-SEND", "Sends data out, but the description does not say so", "medium", desc);
    if (has("read-secrets", 2).length && !/credential|secret|key|token|ssh|aws|password|auth|login/i.test(desc))
      add("CAPABILITY-UNDECLARED-CREDENTIAL-ACCESS", "Uses credentials, but the description does not say so", "medium", desc);
  }
  return out;
}

/** The score and the verdict. Version 1.0.0 counted a rule again for every file; 1.1.0 counts it once. */
export function score(findings: Weighed[], v: Version): [number, Verdict] {
  let left = 1;
  const best = new Map<string, number>();
  const places = new Map<string, Set<string>>();
  for (const f of findings) {
    const key = v === "1.0.0" ? `${f.id}|${f.path ?? ""}` : f.id;
    const weight = WEIGHT[f.s] * TRUST[f.c];
    if (!weight) continue;
    best.set(key, Math.max(best.get(key) ?? 0, weight));
    places.set(key, (places.get(key) ?? new Set()).add(f.path ?? ""));
  }
  for (const [key, weight] of best) left *= 1 - weight * (1 + 0.25 * (1 - 1 / (places.get(key)?.size ?? 1)));
  const n = Math.round(100 * (1 - left));
  if (v === "1.0.0") {
    const critical = findings.some((f) => f.s === "critical" && f.c !== "low");
    const high = findings.some((f) => (f.s === "high" && f.c !== "low") || (f.s === "critical" && f.c === "low"));
    const medium = findings.some((f) => f.s === "medium"),
      low = findings.some((f) => f.s === "low");
    return [n, critical ? "CRITICAL" : high || n >= 60 ? "HIGH" : medium || n >= 20 ? "MEDIUM" : low ? "LOW" : "CLEAN"];
  }
  const worst = Math.max(0, ...findings.map((f) => rank(f.s) - (f.c === "low" && rank(f.s) >= 3 ? 1 : 0)));
  return [
    n,
    worst >= 4 ? "CRITICAL" : worst >= 3 || n >= 60 ? "HIGH" : worst >= 2 || n >= 20 ? "MEDIUM" : worst >= 1 ? "LOW" : "CLEAN",
  ];
}

/** Scan the text of one SKILL.md. */
export function scan(text: string, v: Version): SmallReport {
  const desc = /^description:\s*(.+)$/m.exec(text)?.[1] ?? "";
  const { out, log } = scanText(text, v);
  const seen = new Set<string>();
  const once = out.filter((f) => {
    const key = [f.id, f.line, f.text].join("|");
    return !seen.has(key) && seen.add(key);
  });
  const findings = [...once, ...chain(once, desc, v)].sort((a, b) => rank(b.s) - rank(a.s));
  const [n, verdict] = score(findings, v);
  return { findings, log, score: n, verdict };
}
