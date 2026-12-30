import { describe, expect, test } from "vitest";
import { readLink } from "../../../src/github/link.ts";

const place = { owner: "o", repo: "r", rest: [] as string[], file: false, skill: "" };

describe("what a link means", () => {
  test.each([
    ["https://github.com/o/r", place],
    ["  github.com/o/r.git ", place],
    ["https://www.github.com/o/r/?tab=readme#top", place],
    ["o/r", place],
    ["https://github.com/o/r/tree/main/skills/pdf", { ...place, rest: ["main", "skills", "pdf"] }],
    ["https://github.com/o/r/tree/main/my%20skill", { ...place, rest: ["main", "my skill"] }],
    ["https://github.com/o/r/blob/main/skills/pdf/SKILL.md", { ...place, rest: ["main", "skills", "pdf", "SKILL.md"], file: true }],
    ["https://raw.githubusercontent.com/o/r/refs/heads/main/a/SKILL.md", { ...place, rest: ["main", "a", "SKILL.md"], file: true }],
    ["https://skills.sh/o/r/pdf", { ...place, skill: "pdf" }],
    ["npx skills add o/r --skill pdf", { ...place, skill: "pdf" }],
    ["npx -y skills@latest add https://github.com/o/r -s pdf", { ...place, skill: "pdf" }],
    ["o/r@pdf", { ...place, skill: "pdf" }],
  ])("%s", (text, meaning) => {
    expect(readLink(text)).toEqual(meaning);
  });

  test.each([
    "", "   ", "pdf", "https://github.com/o", "https://gitlab.com/o/r", "https://github.com.evil.example/o/r", "https://evil.example/github.com/o/r",
    "https://github.com/o/r/issues/3", "https://github.com/../r", "javascript:alert(1)", "two words",
    "https://github.com/o/r/tree/main/a%00b", "https://github.com/o/r/tree/main/%E0%A4%A", "file:///etc/passwd", "https://user@evil.example/o/r",
  ])("refuses %j", (text) => {
    expect(() => readLink(text)).toThrow(expect.objectContaining({ name: "InputError", code: "bad-link" }) as Error);
  });
});
