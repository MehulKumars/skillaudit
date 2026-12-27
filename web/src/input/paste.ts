import type { ScanInput } from "../engine/types.ts";
import { nameInFrontmatter } from "./frontmatter.ts";
import { InputError, LIMITS } from "./types.ts";

export function fromPastedText(text: string): ScanInput {
  if (text.trim() === "") throw new InputError("empty", "Paste the text of a SKILL.md file first.");
  if (text.length > LIMITS.pastedChars) {
    throw new InputError(
      "too-large",
      `This text has ${text.length.toLocaleString("en")} characters, and the limit for pasted text is ` +
        `${LIMITS.pastedChars.toLocaleString("en")}. Save it as SKILL.md and choose the file instead.`,
    );
  }
  return {
    kind: "files",
    name: nameInFrontmatter(text) ?? "pasted-skill",
    files: [{ path: "SKILL.md", bytes: new TextEncoder().encode(text) }],
  };
}
