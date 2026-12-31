import { expect, test } from "vitest";
import { HABITS, insteadOf, shares } from "../../../src/write/habits";
import { checkSkill, readSkill } from "../../../src/write/skill";
import { STARTS } from "../../../src/write/starts";

const page = (header: string, body = "1. Sort the rows. Example: b, a becomes a, b.") => `---\n${header}\n---\n\n${body}\n`;
const GOOD = "name: sort-rows\ndescription: Sorts the rows of a CSV file. Use when the user asks for sorted data.";
const open = (text: string) =>
  checkSkill(readSkill(text))
    .filter(({ state }) => state !== "good")
    .map(({ id, state, line }) => [id, state, line]);

test("a good skill has nothing to improve, and the first page a visitor sees is one", () => {
  expect(open(page(GOOD))).toEqual([]);
  expect(open(STARTS[0]!.text)).toEqual([]);
});

test("each mistake is named, with its line", () => {
  expect(open("# Only text")).toEqual([["header", "must", 1]]);
  expect(open("---\nname: a\nnever ends")).toEqual([["header", "must", 1]]);
  expect(open(page("description: Sorts the rows of a CSV file. Use when the user asks for it.\nname: Sort Rows"))).toEqual([["name", "must", 3]]);
  for (const name of ["-a", "a-", "a--b", "a_b", "x".repeat(65)]) expect(open(page(GOOD.replace("sort-rows", name)))).toEqual([["name", "must", 2]]);
  expect(open(page("name: a\ndescription: I sort."))).toEqual([["description", "better", 3], ["when", "better", 3], ["person", "better", 3]]);
  expect(open(page(`name: a\ndescription: Use when ${"x".repeat(1024)}`))).toEqual([["description", "must", 3]]);
  expect(open(page("name: a"))).toEqual([["description", "must", 1]]);
  expect(open(page(GOOD, ""))).toEqual([["body", "must", 5]]);
  expect(open(page(GOOD, "Example\n".repeat(500)))).toEqual([["body", "better", 5]]);
});

test("the address example.com is not an example", () => {
  expect(open(page(GOOD, "Read https://example.com/a."))).toEqual([["example", "better", undefined]]);
});

test("a description may go on over several lines, or stand in quotes", () => {
  const folded = page("name: a\ndescription: >-\n  Sorts the rows of a file.\n  Use when the user asks.\nlicense: MIT");
  expect(readSkill(folded).header?.get("description")?.value).toBe("Sorts the rows of a file. Use when the user asks.");
  expect(readSkill(page('name: "a: b"')).header?.get("name")?.value).toBe("a: b");
});

test("the files a page names are found once, and addresses are not files", () => {
  const { files } = readSkill(page(GOOD, "See [a](references/a.md#top), [web](https://x.example/b.md) and [up](../c.md). Run `scripts/d.py` and ./references/a.md."));
  expect(files).toEqual(["references/a.md", "../c.md", "scripts/d.py"]);
  expect(open(page(GOOD, "Example: scripts/deep/er/x.py"))).toEqual([["deep", "better", undefined]]);
});

test("every habit was measured, and gives its advice for its rule", () => {
  for (const habit of HABITS) {
    const { ordinary, malicious } = shares(habit);
    expect(Math.min(ordinary, malicious), habit.id).toBeGreaterThan(0);
    expect(Math.max(ordinary, malicious), habit.id).toBeLessThan(0.2); // the longest bar
    expect(insteadOf(habit.rules[0]!)).toBe(habit.instead);
  }
  expect(insteadOf("NO-SUCH-RULE")).toBeUndefined();
});
