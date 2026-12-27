// What decides which scanner a visitor gets: the checksum of the vendored file, and its address.
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, test } from "vitest";
import { engineFiles, vendoredSkillaudit } from "../../../tools/engine-files.ts";

const digest = (content: string | Buffer) => createHash("sha256").update(content).digest("hex");

describe("the vendored skillaudit", () => {
  let folder: string;
  const put = (name: string, content: string) => writeFileSync(join(folder, name), content);
  beforeEach(() => {
    folder = mkdtempSync(join(tmpdir(), "vendor-"));
    put("skillaudit-9.8.7.pyz", "the tested file");
  });
  afterEach(() => rmSync(folder, { recursive: true }));

  test("is used when SHA256SUMS lists it with this content", () => {
    put("SHA256SUMS", `${digest("the tested file")} *skillaudit-9.8.7.pyz\n`);
    expect(vendoredSkillaudit(folder)).toMatchObject({ version: "9.8.7", sha256: digest("the tested file") });
  });

  test.each([
    ["the file has other content", `${digest("another file")}  skillaudit-9.8.7.pyz\n`],
    ["the checksum belongs to another name", `${digest("the tested file")}  skillaudit-9.8.6.pyz\n`],
    ["the list is empty", ""],
  ])("stops the build when %s", (_, sums) => {
    put("SHA256SUMS", sums);
    expect(() => vendoredSkillaudit(folder)).toThrow(/does not match vendor\/skillaudit\/SHA256SUMS/);
  });

  test("stops the build when there are two, or none", () => {
    put("skillaudit-9.8.8.pyz", "x");
    expect(() => vendoredSkillaudit(folder)).toThrow("exactly one");
    rmSync(join(folder, "skillaudit-9.8.7.pyz"));
    rmSync(join(folder, "skillaudit-9.8.8.pyz"));
    expect(() => vendoredSkillaudit(folder)).toThrow("exactly one");
  });
});

test("the addresses of the scanner's files change with their content, because browsers keep them for ever", () => {
  const { pyz, pyodideDir, files } = engineFiles();
  const content = (path: string) => readFileSync(files.find((file) => file.path === path)!.source);
  expect(pyz).toContain(digest(content(pyz)).slice(0, 12));

  const pyodide = files.filter(({ path }) => path !== pyz);
  expect(pyodide.length).toBeGreaterThan(3);
  expect(pyodide.every(({ path }) => path.startsWith(pyodideDir))).toBe(true);
  expect(pyodideDir).toContain(digest(Buffer.concat(pyodide.map(({ path }) => content(path)))).slice(0, 12));
});
