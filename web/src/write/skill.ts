// Reading a SKILL.md while somebody writes it: its header, what an agent loads and when, and the checks that need no scanner.
// The limits come from https://agentskills.io/specification.

export interface Field {
  value: string;
  line: number;
}
export interface Skill {
  /** null: there is no header, or it never ends. */
  header: Map<string, Field> | null;
  /** The text below the header. */
  body: string;
  /** The line the body starts on, counted from 1. */
  bodyLine: number;
  /** Files of the skill that the body points to, each once. */
  files: string[];
}

export const LIMITS = { name: 64, description: 1024, bodyLines: 500, bodyTokens: 5000, headerTokens: 100 } as const;

const unquote = (value: string) => value.replace(/^(["'])(.*)\1$/s, "$2");

/** The header's top level: `key: value`, and text that goes on over the next, indented lines. Not a whole YAML parser. */
function readHeader(lines: string[]): Map<string, Field> {
  const fields = new Map<string, Field>();
  let open: Field | null = null;
  lines.forEach((line, i) => {
    const start = /^([\w-]+)\s*:(?:\s+(.*))?$/.exec(line);
    if (start) {
      const value = (start[2] ?? "").trim();
      open = { value: /^[>|][+-]?$/.test(value) ? "" : value, line: i + 2 };
      fields.set(start[1]!, open);
    } else if (open && /^\s+\S/.test(line)) {
      open.value = `${open.value} ${line.trim()}`.trim();
    }
  });
  for (const field of fields.values()) field.value = unquote(field.value);
  return fields;
}

const LINK = /\]\(\s*<?([^)\s>]+)/g;
const PATH = /(?<![\w/.~-])((?:\.\.?\/)*(?:scripts|references|assets)\/[\w./-]*\w)/g;

export function readSkill(text: string): Skill {
  const lines = text.replace(/^\ufeff/, "").split(/\r?\n/);
  const end = lines[0]?.trim() === "---" ? lines.findIndex((line, i) => i > 0 && line.trim() === "---") : -1;
  const rest = end < 0 ? lines : lines.slice(end + 1);
  const body = rest.join("\n");
  const links = [...body.matchAll(LINK)].map((m) => m[1]!).filter((to) => !/^(?:[a-z][\w+.-]*:|#|\/\/)/i.test(to));
  const paths = [...body.matchAll(PATH)].map((m) => m[1]!);
  return {
    header: end < 0 ? null : readHeader(lines.slice(1, end)),
    body,
    bodyLine: end < 0 ? 1 : end + 2,
    files: [...new Set([...links, ...paths].map((path) => path.replace(/#.*$/, "").replace(/^\.\//, "")))].filter(Boolean),
  };
}

/** A rule of thumb for English text. Every model counts a little differently, so it is always shown as "about". */
export const tokens = (text: string): number => Math.ceil(text.trim().length / 4);

export const lineCount = (text: string): number => (text.trim() === "" ? 0 : text.trim().split("\n").length);

/** must: agents refuse the skill or do not find it. better: it works, but not as well as it could. */
export type State = "good" | "better" | "must";
export interface Check {
  id: string;
  state: State;
  title: string;
  /** What to do, or why it matters. */
  text: string;
  line?: number;
}

const WHEN = /\b(?:use\s+(?:this|it|when|whenever|if|for|to)|when(?:ever)?\s+(?:the\s+)?(?:user|you|someone|asked|working)|if\s+the\s+user|for\s+when)\b/i;
const FIRST_PERSON = /\b(?:I|I'm|I’m|I'll|my|we|our|you can|you will)\b/;

function checkName(name: Field | undefined): Check {
  const base = { id: "name", line: name?.line ?? 1 };
  const value = name?.value ?? "";
  if (value === "") return { ...base, state: "must", title: "No name", text: "Add a line such as “name: csv-to-table”." };
  if (value.length > LIMITS.name) return { ...base, state: "must", title: "The name is too long", text: `${value.length} characters, and ${LIMITS.name} are allowed.` };
  if (!/^[\p{Ll}\p{Nd}]+(?:-[\p{Ll}\p{Nd}]+)*$/u.test(value)) {
    return { ...base, state: "must", title: "The name has characters that are not allowed", text: "Only small letters, numbers and single hyphens, as in “csv-to-table”." };
  }
  return { ...base, state: "good", title: "The name is valid", text: `Its folder has to be called ${value} too.` };
}

function checkDescription(description: Field | undefined): Check[] {
  const base = { line: description?.line ?? 1 };
  const value = description?.value ?? "";
  if (value === "") {
    return [{ ...base, id: "description", state: "must", title: "No description", text: "It is all that an agent sees before it chooses a skill." }];
  }
  const checks: Check[] = [];
  if (value.length > LIMITS.description) {
    checks.push({ ...base, id: "description", state: "must", title: "The description is too long", text: `${value.length} characters, and ${LIMITS.description} are allowed.` });
  } else if (value.length < 40) {
    checks.push({ ...base, id: "description", state: "better", title: "The description says little", text: "Name the things it works on, in the words that people use when they ask." });
  } else checks.push({ ...base, id: "description", state: "good", title: "The description has a good length", text: `${value.length} of ${LIMITS.description} characters.` });
  checks.push(
    WHEN.test(value)
      ? { ...base, id: "when", state: "good", title: "It says when to use it", text: "That is how an agent knows that this is the moment." }
      : { ...base, id: "when", state: "better", title: "It does not say when to use it", text: "Add “Use when the user …”. Without it, an agent has to guess." },
  );
  if (FIRST_PERSON.test(value)) {
    checks.push({ ...base, id: "person", state: "better", title: "It speaks as I, we or you", text: "Write “Turns CSV files into tables”. Agents read it in a list of many skills." });
  }
  return checks;
}

export function checkSkill(skill: Skill): Check[] {
  if (!skill.header) {
    return [{ id: "header", state: "must", title: "No header", text: "Start with a line of three hyphens, then name and description, then three hyphens again.", line: 1 }];
  }
  const { header, body, bodyLine, files } = skill;
  const [lines, size] = [lineCount(body), tokens(body)];
  const checks = [checkName(header.get("name")), ...checkDescription(header.get("description"))];
  if (lines === 0) checks.push({ id: "body", state: "must", title: "No instructions yet", text: "Say what to do, step by step, below the header.", line: bodyLine });
  else if (lines >= LIMITS.bodyLines || size >= LIMITS.bodyTokens) {
    checks.push({ id: "body", state: "better", title: "The page is long", text: "All of it is read each time. Move details to files in references/ and link them.", line: bodyLine });
  } else checks.push({ id: "body", state: "good", title: "The page is short enough", text: `${lines} of ${LIMITS.bodyLines} lines.` });
  if (lines > 0) {
    checks.push(
      /\bexamples?\b|\be\.g\.|\bfor instance\b|→|=>/i.test(body.replace(/\S*:\/\/\S*/g, ""))
        ? { id: "example", state: "good", title: "It has an example", text: "One input with its result explains more than a paragraph." }
        : { id: "example", state: "better", title: "No example", text: "Show one input and the result you want." },
    );
  }
  const deep = files.filter((path) => !path.startsWith("..") && path.split("/").length > 2);
  if (deep.length > 0) checks.push({ id: "deep", state: "better", title: "A file lies deep in folders", text: `${deep[0]}: keep files one folder below SKILL.md, or agents may read only part of them.` });
  return checks;
}
