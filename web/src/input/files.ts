// Turns dropped or chosen files and folders into one thing to scan. The rule throughout: a file is
// either handed to the scanner or the visitor is told that nothing was scanned. Hidden files are
// kept, since hiding is what this scanner looks for.
import { problemWithPaths } from "../engine/paths.ts";
import type { ScanInput } from "../engine/types.ts";
import { isArchive, isClosedArchive } from "./archives.ts";
import { nameInFrontmatter } from "./frontmatter.ts";
import { InputError, LIMITS } from "./types.ts";

interface Found {
  /** Starts with the dropped folder's name; just the file's name for a loose file. */
  path: string;
  file: File;
}

/** For what has no name of its own: several folders, or loose files without a SKILL.md. */
const NO_NAME = "dropped-files";
const READS_AT_ONCE = 32;

// ---------------------------------------------------------------- finding the files

export async function fromDrop(data: DataTransfer): Promise<ScanInput> {
  // The browser empties `data` as soon as this function first waits, so take everything now.
  const items = [...data.items].filter((item) => item.kind === "file");
  const dropped = items.map((item) => ({ entry: item.webkitGetAsEntry(), file: item.getAsFile() }));

  const found: Found[] = [];
  for (const { entry, file } of dropped) {
    if (entry) await collect(entry, entry.name, found);
    else if (file) found.push({ path: file.name, file });
    else throw new InputError("unreadable", "The browser would not hand over everything you dropped, so nothing was scanned.");
  }
  return toScanInput(found);
}

export async function fromFileList(files: Iterable<File>): Promise<ScanInput> {
  return toScanInput([...files].map((file) => ({ path: file.webkitRelativePath || file.name, file })));
}

async function collect(entry: FileSystemEntry, path: string, found: Found[]): Promise<void> {
  try {
    if (entry.isFile) {
      const file = await new Promise<File>((resolve, reject) => (entry as FileSystemFileEntry).file(resolve, reject));
      found.push({ path, file });
      if (found.length > LIMITS.files) throw tooManyFiles();
      return;
    }
    const reader = (entry as FileSystemDirectoryEntry).createReader();
    // One call returns at most 100 entries in Chrome. Only an empty answer means the end.
    for (;;) {
      const batch = await new Promise<FileSystemEntry[]>((resolve, reject) => reader.readEntries(resolve, reject));
      if (batch.length === 0) return;
      for (const child of batch) await collect(child, `${path}/${child.name}`, found);
    }
  } catch (error) {
    throw error instanceof InputError ? error : unreadable(path, error);
  }
}

// ---------------------------------------------------------------- deciding what they are

async function toScanInput(found: Found[]): Promise<ScanInput> {
  if (found.length === 0) {
    throw new InputError("empty", "There are no files in what you handed over. Choose the folder with the SKILL.md in it, or an archive.");
  }
  // Limits first: sizes are known without reading a single byte.
  if (found.length > LIMITS.files) throw tooManyFiles();
  const totalBytes = found.reduce((sum, { file }) => sum + file.size, 0);
  if (totalBytes > LIMITS.totalBytes) {
    throw new InputError(
      "too-large",
      `What you handed over is larger than the ${LIMITS.totalBytes / 1024 / 1024} MB limit. ` +
        "For something this large, use the skillaudit command line.",
    );
  }

  // The order files arrive in differs between browsers and ways of choosing them. Make it one.
  found.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  const problem = problemWithPaths(found.map(({ path }) => path));
  if (problem) throw new InputError("unreadable", `Nothing was scanned: ${problem}. Put the files in one folder and choose that.`);

  const files = await readAll(found);
  const [only] = files;
  if (only && files.length === 1 && !only.path.includes("/") && !isSkillMd(only.path)) return singleFile(only.path, only.bytes);

  const [folder, ...others] = new Set(files.map(({ path }) => (path.includes("/") ? path.slice(0, path.indexOf("/")) : "")));
  if (folder && others.length === 0) {
    return { kind: "files", name: folder, files: files.map(({ path, bytes }) => ({ path: path.slice(folder.length + 1), bytes })) };
  }
  // Loose files, several folders, or both. With a SKILL.md among the loose files they are the inside
  // of a skill's folder, whose name the browser does not tell: take the one the skill declares.
  const skillMd = files.find(({ path }) => isSkillMd(path));
  const name = skillMd && nameInFrontmatter(new TextDecoder().decode(skillMd.bytes));
  return { kind: "files", name: name ?? NO_NAME, files };
}

const isSkillMd = (path: string) => path.toLowerCase() === "skill.md";

function singleFile(name: string, bytes: Uint8Array): ScanInput {
  if (isClosedArchive(name, bytes)) {
    throw new InputError(
      "unsupported-archive",
      `skillaudit cannot look inside RAR and 7z archives, so ${name} was not checked. Unpack it, without opening or ` +
        "running anything in it, and drop the folder here.",
    );
  }
  return isArchive(name, bytes) ? { kind: "archive", name, bytes } : { kind: "files", name, files: [{ path: name, bytes }] };
}

// ---------------------------------------------------------------- reading them

async function readAll(found: readonly Found[]): Promise<{ path: string; bytes: Uint8Array }[]> {
  const files: { path: string; bytes: Uint8Array }[] = [];
  for (let start = 0; start < found.length; start += READS_AT_ONCE) {
    const group = found.slice(start, start + READS_AT_ONCE).map(async ({ path, file }) => {
      try {
        return { path, bytes: new Uint8Array(await file.arrayBuffer()) };
      } catch (error) {
        throw unreadable(path, error);
      }
    });
    files.push(...(await Promise.all(group)));
  }
  return files;
}

const tooManyFiles = () =>
  new InputError(
    "too-many-files",
    `There are more than ${LIMITS.files.toLocaleString("en")} files here, which is the limit. Choose the skill's own ` +
      "folder, or use the skillaudit command line.",
  );

const unreadable = (path: string, error: unknown) =>
  new InputError(
    "unreadable",
    `Your browser could not read ${path}, so nothing was scanned: a result without it could be wrong ` +
      `(${error instanceof Error ? error.message : String(error)}).`,
  );
