import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { anchor, courseMarkdown, toMarkdown } from "../../../tools/course-markdown.ts";

describe("the course as Markdown", () => {
  it("turns the tags of the chapters into Markdown, and leaves quoted HTML alone", () => {
    expect(
      toMarkdown("<p>A <b>bold</b> word and <code>&lt;script&gt;</code>.</p><ul><li>one</li><li><em>two</em></li></ul>"),
    ).toBe("A **bold** word and `<script>`.\n\n- one\n- *two*");
    expect(toMarkdown('<table class="x"><tr><th>a</th><th>b</th></tr><tr><td>1</td><td>2</td></tr></table>')).toBe(
      "| a | b |\n| --- | --- |\n| 1 | 2 |",
    );
  });

  const text = courseMarkdown((path) => path.startsWith("skillaudit/"));

  it("has a working link to each of the 24 chapters", () => {
    const headings = [...text.matchAll(/^## (.+)$/gm)].map(([, title = ""]) => anchor(title));
    const links = [...text.matchAll(/^\d+\. \[.+\]\(#(.+)\)$/gm)].map(([, to]) => to);
    expect(links).toHaveLength(24);
    expect(links).toEqual(headings);
  });

  it("never points to a live part, or to a file that is not in the repository", () => {
    expect(text).not.toMatch(/\bbelow\b|\btap\b|press the button/i);
    expect(text).toContain("(../skillaudit/correlate.py)");
    expect(text).not.toContain("src/ui/");
  });

  it("is the same as docs/COURSE.md: after a change to a chapter, run node tools/course-markdown.ts", () => {
    const repository = fileURLToPath(new URL("../../../..", import.meta.url));
    const saved = readFileSync(join(repository, "docs", "COURSE.md"), "utf8").replaceAll("\r\n", "\n");
    expect(courseMarkdown((path) => existsSync(join(repository, path)))).toBe(saved);
  });
});
