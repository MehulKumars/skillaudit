import { describe, expect, test } from "vitest";
import { fromPastedText, listExamples, loadExample } from "../../../src/input/index.ts";
import { nameInFrontmatter } from "../../../src/input/frontmatter.ts";
import { LIMITS } from "../../../src/input/types.ts";
import { demoFolder } from "../../golden.ts";

describe("pasted text", () => {
  test("becomes a SKILL.md in a folder with the name it declares", () => {
    const text = "---\nname: my-skill\n---\nHi \u{e0041}";
    expect(fromPastedText(text)).toEqual({
      kind: "files",
      name: "my-skill",
      files: [{ path: "SKILL.md", bytes: new TextEncoder().encode(text) }],
    });
  });

  test("without a name still has a folder", () => {
    expect(fromPastedText("hello")).toMatchObject({ name: "pasted-skill" });
  });

  test("nothing, or too much", () => {
    expect(() => fromPastedText(" \n")).toThrow(expect.objectContaining({ code: "empty" }));
    expect(() => fromPastedText("x".repeat(LIMITS.pastedChars))).not.toThrow();
    expect(() => fromPastedText("x".repeat(LIMITS.pastedChars + 1))).toThrow(expect.objectContaining({ code: "too-large" }));
  });
});

describe("the name in the frontmatter", () => {
  test.each([
    ["---\nname: a-b\n---\n", "a-b"],
    ["---\r\nname: a-b\r\n---\r\n", "a-b"],
    ["\ufeff\n---\nname: a-b\n---", "a-b"],
    ["---\nname: 'a-b'\n---\n", "a-b"],
    ['---\n"name": "a-b"\n---\n', "a-b"],
    ["---\nname: one\nname: two\n---\n", "two"], // skillaudit uses the last one too
    ["---\nmetadata:\n  name: inner\n---\n", null],
    ["---\nname:\n---\n", null],
    ["---\nname: ../../etc\n---\n", null],
    ["---\nname: ..\n---\n", null],
    ["---\nname: never closed\n", null],
    ["name: a-b\n", null],
  ])("%j", (text, name) => expect(nameInFrontmatter(text)).toBe(name));
});

describe("examples", () => {
  test("are the skills in the golden files", async () => {
    const demo = demoFolder().files;
    expect(listExamples().map(({ id }) => id)).toContain("csv-formatter");
    for (const { id } of listExamples()) {
      const files = demo.filter(({ path }) => path.startsWith(`${id}/`)).map(({ path, bytes }) => ({ path: path.slice(id.length + 1), bytes }));
      expect(await loadExample(id)).toEqual({ kind: "files", name: id, files });
    }
  });

  test("an unknown one is an error a visitor can read", async () => {
    await expect(loadExample("nope")).rejects.toMatchObject({ name: "InputError", code: "unreadable" });
  });
});
