import { createHash } from "node:crypto";
import { afterEach, describe, expect, test, vi } from "vitest";
import { fetchSkill } from "../../../src/github/frame.ts";
import { readLink } from "../../../src/github/link.ts";
import { framePolicy, githubFrame } from "../../../tools/github-frame.ts";

const sha = (text: string) => createHash("sha1").update(`blob ${Buffer.byteLength(text)}\0${text}`).digest("hex");

/** A GitHub that knows one repository, o/r, with these files on these branches. */
function github(files: Record<string, string>, { branches = ["HEAD", "main"], change = {} as Record<string, string>, extra = [] as object[], status = 200, truncated = false } = {}) {
  const asked: string[] = [];
  vi.stubGlobal("fetch", (address: string, options: RequestInit) => {
    asked.push(address);
    expect(options.credentials).toBe("omit");
    const url = new URL(address);
    const parts = url.pathname.split("/").slice(1).map(decodeURIComponent);
    if (url.host === "api.github.com") {
      if (status !== 200) return Promise.resolve(new Response("{}", { status, headers: { "x-ratelimit-remaining": "0" } }));
      if (parts[1] !== "o" || parts[2] !== "r" || !branches.includes(parts[5] ?? "")) return Promise.resolve(new Response("{}", { status: 404 }));
      const tree = Object.entries(files).map(([path, text]) => ({ path, type: "blob", mode: "100644", sha: sha(text), size: Buffer.byteLength(text) }));
      const folders = [...new Set(Object.keys(files).flatMap((path) => path.split("/").slice(0, -1).map((_, i, all) => all.slice(0, i + 1).join("/"))))];
      return Promise.resolve(Response.json({ truncated, tree: [...tree, ...folders.map((path) => ({ path, type: "tree", mode: "040000", sha: "0" })), ...extra] }));
    }
    const branch = branches.find((name) => parts.slice(2).join("/").startsWith(`${name}/`)) ?? "";
    const path = parts.slice(2).join("/").slice(branch.length + 1);
    const text = change[path] ?? files[path];
    return Promise.resolve(text === undefined ? new Response("", { status: 404 }) : new Response(text));
  });
  return asked;
}
const get = (link: string, limits = {}) => fetchSkill({ link: readLink(link), maxBytes: 10 * 1024 * 1024, maxFiles: 5000, ...limits });
const paths = async (link: string, limits = {}) => (await get(link, limits)).files.map(({ path }) => path);
const PAGE = "---\nname: Something else\n---\n";

afterEach(() => vi.unstubAllGlobals());

describe("fetching a skill", () => {
  const files = { "README.md": "hi", "skills/pdf/SKILL.md": PAGE, "skills/pdf/scripts/a b.py": "x = 1", "skills/xls/SKILL.md": "---\nname: tables\n---\n" };

  test("takes one folder, with paths from there", async () => {
    github(files);
    const answer = await get("https://github.com/o/r/tree/main/skills/pdf");
    expect(answer.name).toBe("pdf");
    expect(answer.files.map(({ path, bytes }) => [path, new TextDecoder().decode(bytes)])).toEqual([["SKILL.md", PAGE], ["scripts/a b.py", "x = 1"]]);
  });

  test("a link to the SKILL.md means its folder", async () => {
    github(files);
    expect(await paths("https://github.com/o/r/blob/main/skills/pdf/SKILL.md")).toEqual(["SKILL.md", "scripts/a b.py"]);
  });

  test("a branch name can hold slashes", async () => {
    github(files, { branches: ["fix/pdf"] });
    expect(await paths("https://github.com/o/r/tree/fix/pdf/skills/pdf")).toEqual(["SKILL.md", "scripts/a b.py"]);
  });

  test("a whole repository is taken whole while it is small, and only its skills when it is not", async () => {
    github(files);
    expect(await paths("o/r")).toHaveLength(4);
    github({ ...files, "docs/film.mp4": "x".repeat(5000) });
    expect(await paths("o/r", { maxBytes: 1000 })).toEqual(["skills/pdf/SKILL.md", "skills/pdf/scripts/a b.py", "skills/xls/SKILL.md"]);
  });

  test("a skill is found by its folder, or by the name in its page", async () => {
    github(files);
    expect((await get("https://skills.sh/o/r/pdf")).name).toBe("pdf");
    expect((await get("npx skills add o/r --skill tables")).name).toBe("xls");
    await expect(get("o/r@nothing")).rejects.toThrow("No skill in that repository");
  });
});

describe("never a report about something that did not arrive whole", () => {
  const files = { "SKILL.md": PAGE, "run.sh": "echo hi" };

  test("a file that differs from the listing", async () => {
    github(files, { change: { "run.sh": "echo other" } });
    await expect(get("o/r")).rejects.toThrow("is not the file that GitHub's list names");
  });
  test("a file that is missing", async () => {
    github(files, { extra: [{ path: "gone.py", type: "blob", mode: "100644", sha: "1", size: 1 }] });
    await expect(get("o/r")).rejects.toThrow("did not hand over");
  });
  test.each([
    [{ path: "link", type: "blob", mode: "120000", sha: "1", size: 4 }],
    [{ path: "other", type: "commit", mode: "160000", sha: "1" }],
  ])("a link to another place: %j", async (entry) => {
    github(files, { extra: [entry] });
    await expect(get("o/r")).rejects.toThrow("cannot follow");
  });
  test("a note that stands in for a large file", async () => {
    github({ ...files, "model.bin": "version https://git-lfs.github.com/spec/v1\noid sha256:0\nsize 9\n" });
    await expect(get("o/r")).rejects.toThrow("Git LFS");
  });
  test("a listing that GitHub cut off", async () => {
    github(files, { truncated: true });
    await expect(get("o/r")).rejects.toThrow("too large to list");
  });
  test("a skill over the limit, before any file is fetched", async () => {
    const asked = github({ ...files, "big.bin": "x".repeat(3000) });
    await expect(get("o/r", { maxBytes: 2 * 1024 })).rejects.toThrow("larger than");
    expect(asked).toHaveLength(1);
  });
  test("no SKILL.md, an unknown repository, a used-up allowance, no connection", async () => {
    github({ "README.md": "hi" });
    await expect(get("o/r")).rejects.toThrow("no SKILL.md");
    await expect(get("o/other")).rejects.toThrow("does not know that repository");
    github(files, { status: 403 });
    await expect(get("o/r")).rejects.toThrow("60 of these questions");
    vi.stubGlobal("fetch", () => Promise.reject(new TypeError("Failed to fetch")));
    await expect(get("o/r")).rejects.toThrow("could not be reached");
  });
});

test("the frame may reach GitHub and nothing else, and its policy fits its script", () => {
  const html = githubFrame();
  const script = /<script type="module">([\s\S]*)<\/script>/.exec(html)?.[1] ?? "";
  expect(script).toContain("fetchSkill");
  expect(html).toContain(framePolicy(script));
  expect(/connect-src ([^;]*)/.exec(framePolicy(script))?.[1]).toBe("https://api.github.com https://raw.githubusercontent.com");
});
