// What can and cannot be laid out as files in a folder. src/input asks before anything is
// downloaded, to refuse with a clear message; runtime.ts asks again before it writes, so that
// whoever builds a ScanInput, no file lands outside the scan folder and no two files silently
// become one.

const isName = (part: string) => part !== "" && part !== "." && part !== ".." && !part.includes("\0");

export const isFolderName = (name: string): boolean => isName(name) && !name.includes("/");

/** Why these files cannot be written side by side, as part of a sentence, or null if they can. */
export function problemWithPaths(paths: readonly string[]): string | null {
  const files = new Set<string>();
  const folders = new Set<string>();
  for (const path of paths) {
    const parts = path.split("/");
    if (!parts.every(isName)) return `${JSON.stringify(path)} is not a path inside a folder`;
    if (files.has(path)) return `two files are both named ${JSON.stringify(path)}`;
    files.add(path);
    for (let depth = 1; depth < parts.length; depth++) folders.add(parts.slice(0, depth).join("/"));
  }
  const both = paths.find((path) => folders.has(path));
  return both === undefined ? null : `${JSON.stringify(both)} is both a file and a folder`;
}
