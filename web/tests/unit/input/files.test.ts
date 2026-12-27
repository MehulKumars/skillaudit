import { afterEach, describe, expect, test, vi } from "vitest";
import type { ScanInput } from "../../../src/engine/types.ts";
import { fromDrop, fromFileList } from "../../../src/input/index.ts";
import { LIMITS } from "../../../src/input/types.ts";

afterEach(() => vi.restoreAllMocks());

const file = (name: string, content: string | Uint8Array<ArrayBuffer> = name, folderPath = "") =>
  Object.defineProperty(new File([content], name), "webkitRelativePath", { value: folderPath && `${folderPath}/${name}` });

/** A file that claims a size without having the bytes, and fails the test if anybody reads it. */
const huge = (name: string, size: number) =>
  Object.assign(Object.defineProperty(file(name), "size", { value: size }), {
    arrayBuffer: () => Promise.reject(new Error("read before the limit was checked")),
  });
const locked = (name: string) => Object.assign(file(name), { arrayBuffer: () => Promise.reject(new Error("it is locked")) });

const paths = (input: ScanInput) => (input.kind === "files" ? input.files.map(({ path }) => path) : []);

// ---------------------------------------------------------------- what a browser hands over in a drop

type Tree = { [name: string]: Tree | File };

/** Chrome's behaviour: at most 100 entries per call, then an empty answer at the end. */
function entry(name: string, node: Tree | File): FileSystemEntry {
  if (node instanceof File) {
    return { name, isFile: true, isDirectory: false, file: (resolve: (file: File) => void) => resolve(node) } as unknown as FileSystemEntry;
  }
  const createReader = () => {
    const left = Object.entries(node).map(([child, inside]) => entry(child, inside));
    return { readEntries: (resolve: (batch: FileSystemEntry[]) => void) => resolve(left.splice(0, 100)) };
  };
  return { name, isFile: false, isDirectory: true, createReader } as unknown as FileSystemEntry;
}

/** Like the real thing, it is empty once the drop event is over. */
function drop(tree: Tree, extra: object[] = []): DataTransfer {
  const items = Object.entries(tree).map(([name, node]) => ({
    kind: "file",
    webkitGetAsEntry: () => entry(name, node),
    getAsFile: () => (node instanceof File ? node : null),
  }));
  const data = { items: [...items, ...extra] };
  queueMicrotask(() => {
    data.items = [];
  });
  return data as unknown as DataTransfer;
}

describe("a dropped folder", () => {
  test("keeps its name, its structure and its hidden files", async () => {
    const input = await fromDrop(
      drop({ "my-skill": { "SKILL.md": file("SKILL.md"), ".DS_Store": file(".DS_Store"), ".git": { hooks: { "pre-commit": file("pre-commit") } } } }),
    );
    expect(input).toMatchObject({ kind: "files", name: "my-skill" });
    expect(paths(input)).toEqual([".DS_Store", ".git/hooks/pre-commit", "SKILL.md"]);
  });

  test("is read to the end when it has more than 100 files", async () => {
    const names = Array.from({ length: 250 }, (_, i) => `f${i}.txt`);
    const input = await fromDrop(drop({ big: Object.fromEntries(names.map((name) => [name, file(name)])) }));
    expect(paths(input).sort()).toEqual(names.sort());
  });

  test("with nothing in it says so", async () => {
    await expect(fromDrop(drop({ empty: { inside: {} } }))).rejects.toMatchObject({ name: "InputError", code: "empty" });
  });

  test("over the file limit is refused while it is still being walked", async () => {
    const one = file("x");
    const many = Object.fromEntries(Array.from({ length: LIMITS.files + 1 }, (_, i) => [`f${i}`, one]));
    await expect(fromDrop(drop({ many }))).rejects.toMatchObject({ code: "too-many-files", message: expect.stringContaining("5,000") });
  });

  test("that cannot be listed refuses the whole input", async () => {
    const broken = { name: "x", isFile: false, createReader: () => ({ readEntries: (_: unknown, reject: (e: Error) => void) => reject(new Error("no access")) }) };
    const item = { kind: "file", webkitGetAsEntry: () => broken, getAsFile: () => null };
    await expect(fromDrop(drop({ "a.md": file("a.md") }, [item]))).rejects.toMatchObject({ code: "unreadable", message: expect.stringContaining("no access") });
  });
});

describe("other drops", () => {
  test("something the browser gives neither as entry nor as file is not skipped", async () => {
    const item = { kind: "file", webkitGetAsEntry: () => null, getAsFile: () => null };
    await expect(fromDrop(drop({ "a.md": file("a.md") }, [item]))).rejects.toMatchObject({ code: "unreadable" });
  });

  test("selected text or a link is nothing to scan", async () => {
    await expect(fromDrop(drop({}, [{ kind: "string" }]))).rejects.toMatchObject({ code: "empty" });
  });

  test("several folders are scanned together, each in its place", async () => {
    const input = await fromDrop(drop({ a: { "SKILL.md": file("SKILL.md") }, b: { "SKILL.md": file("SKILL.md") } }));
    expect(input).toMatchObject({ kind: "files", name: "dropped-files" });
    expect(paths(input)).toEqual(["a/SKILL.md", "b/SKILL.md"]);
  });
});

describe("chosen files", () => {
  test("from the folder dialog are the folder", async () => {
    const input = await fromFileList([file("SKILL.md", "x", "my-skill"), file("run.sh", "x", "my-skill/scripts")]);
    expect(input).toMatchObject({ kind: "files", name: "my-skill" });
    expect(paths(input)).toEqual(["SKILL.md", "scripts/run.sh"]);
  });

  test("a folder of many skills keeps them apart, for skillaudit to split", async () => {
    const input = await fromFileList([file("SKILL.md", "x", "skills/a"), file("SKILL.md", "x", "skills/b")]);
    expect(input).toMatchObject({ name: "skills" });
    expect(paths(input)).toEqual(["a/SKILL.md", "b/SKILL.md"]);
  });

  test("a lone SKILL.md gets a folder with the name it declares", async () => {
    const input = await fromFileList([file("SKILL.md", "---\nname: my-skill\n---\n")]);
    expect(input).toMatchObject({ kind: "files", name: "my-skill", files: [{ path: "SKILL.md" }] });
  });

  test("the loose contents of a skill's folder do too", async () => {
    const input = await fromFileList([file("notes.md"), file("SKILL.md", "---\nname: my-skill\n---\n")]);
    expect(input).toMatchObject({ kind: "files", name: "my-skill" });
    expect(paths(input)).toEqual(["SKILL.md", "notes.md"]);
  });

  test("any other lone file is scanned under its own name", async () => {
    expect(await fromFileList([file("evil.py")])).toMatchObject({ kind: "files", name: "evil.py", files: [{ path: "evil.py" }] });
  });

  test("no files", async () => {
    await expect(fromFileList([])).rejects.toMatchObject({ code: "empty" });
  });

  test("odd characters in names are left as they are", async () => {
    const names = ["\u202egnp.exe", "new\nline", "\u{1f600}.md", "a\\b"];
    expect(paths(await fromFileList(names.map((name) => file(name)))).sort()).toEqual(names.sort());
  });
});

describe("archives", () => {
  const zip = new Uint8Array([0x50, 0x4b, 3, 4, 0]);

  test.each(["x.zip", "x.skill", "x.tar.gz", "x.tgz", "x.tar", "X.ZIP"])("%s is passed on unopened", async (name) => {
    expect(await fromFileList([file(name, zip)])).toEqual({ kind: "archive", name, bytes: zip });
  });

  test("one with another name is recognised by its content", async () => {
    expect(await fromFileList([file("skill.download", zip)])).toMatchObject({ kind: "archive" });
  });

  test("something else called .zip still counts as one, so that it is reported as unreadable", async () => {
    expect(await fromFileList([file("x.zip", "hello")])).toMatchObject({ kind: "archive" });
  });

  test.each([
    ["x.rar", "anything"],
    ["x.7z", "anything"],
    ["x.bin", "Rar!\x1a\x07\x01\x00"],
  ])("%s is refused, with what to do instead", async (name, content) => {
    await expect(fromFileList([file(name, content)])).rejects.toMatchObject({
      code: "unsupported-archive",
      message: expect.stringContaining("Unpack it"),
    });
  });

  test("several at once, or one among files, are scanned together: skillaudit opens archives it finds", async () => {
    const input = await fromFileList([file("a.zip", zip), file("b.rar", "Rar!\x1a\x07"), file("notes.md")]);
    expect(input).toMatchObject({ kind: "files", name: "dropped-files" });
    expect(paths(input)).toEqual(["a.zip", "b.rar", "notes.md"]);
  });
});

describe("refuses rather than leaves something out", () => {
  test("too large, before reading a byte", async () => {
    const input = fromFileList([huge("a.bin", LIMITS.totalBytes), huge("b.bin", 1)]);
    await expect(input).rejects.toMatchObject({ code: "too-large", message: expect.stringContaining("larger than the 10 MB limit") });
  });

  test("a file that cannot be read", async () => {
    await expect(fromFileList([file("SKILL.md"), locked("secret.sh")])).rejects.toMatchObject({
      code: "unreadable",
      message: expect.stringMatching(/secret\.sh.*nothing was scanned.*it is locked/s),
    });
  });

  test("two files with the same path", async () => {
    await expect(fromFileList([file("SKILL.md", "one"), file("SKILL.md", "two")])).rejects.toMatchObject({ code: "unreadable" });
  });

  test.each(["../up", "a/../../up", "/etc", ""])("a path through %j", async (folder) => {
    const odd = Object.defineProperty(new File(["x"], "x"), "webkitRelativePath", { value: `${folder}/x` });
    await expect(fromFileList([file("SKILL.md"), odd])).rejects.toMatchObject({ code: "unreadable" });
  });
});
