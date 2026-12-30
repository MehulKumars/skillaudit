// The site as `npm run build` makes it: what a host serves, and how long browsers may keep it.
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { build } from "vite";
import { afterAll, beforeAll, expect, test } from "vitest";
import { CONTENT_SECURITY_POLICY } from "../../../tools/content-security-policy.ts";
import { engineFiles } from "../../../tools/engine-files.ts";

let site: string;
const read = (path: string) => readFileSync(join(site, path), "utf8");

beforeAll(async () => {
  site = mkdtempSync(join(tmpdir(), "site-"));
  await build({ build: { outDir: site, emptyOutDir: true }, logLevel: "error" });
}, 60_000);
afterAll(() => rmSync(site, { recursive: true }));

test("every file that browsers may keep for ever has a hash of its content in its address", () => {
  const forEver = [...read("_headers").matchAll(/^(\/\S+)\n  Cache-Control: .*immutable/gm)].map(([, path]) => path!.slice(1, -1));
  expect(forEver).toEqual(["assets/", "engine/"]);
  const kept = readdirSync(site, { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile())
    .map((entry) => join(entry.parentPath, entry.name).slice(site.length + 1).replaceAll("\\", "/"))
    .filter((path) => forEver.some((folder) => path.startsWith(folder)));
  const engine = engineFiles().files.map(({ path }) => path);
  expect(kept).toEqual(expect.arrayContaining(engine));
  // Vite's own hash, eight characters before the extension; engine-files.test.ts covers the others.
  expect(kept.filter((path) => !engine.includes(path) && !/-[\w-]{8}\.\w+$/.test(path))).toEqual([]);
});

test("the page carries the policy, before anything that the policy is meant to stop", () => {
  const policy = CONTENT_SECURITY_POLICY.replaceAll("'", "&#39;");
  const html = read("index.html");
  expect(html).toContain(`<head>\n  <meta http-equiv="Content-Security-Policy" content="${policy}">`);
  expect(html).not.toMatch(/<script(?![^>]*\ssrc=)|<style|\son\w+=|\sstyle=/i);
});

test("the licences of everything the site hands out come with it", () => {
  const text = read("licences.txt");
  for (const part of ["Copyright (c) 2026 Mehul Kumar", "Copyright (c) Meta Platforms", "Mozilla Public License Version 2.0", "PYTHON SOFTWARE FOUNDATION LICENSE"]) {
    expect(text).toContain(part);
  }
  const { pyodide } = JSON.parse(readFileSync("package.json", "utf8")).dependencies as { pyodide: string };
  expect(text).toContain(`https://github.com/pyodide/pyodide/tree/${pyodide}`);
});
