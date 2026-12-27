// The files the scanner is made of, and a small Vite plugin that puts them on the site.
//
// Pyodide's files and skillaudit's .pyz are served exactly as released: not bundled and not
// transformed. Their addresses carry a part of their SHA-256 as well as the version, because hosts
// and browsers keep them for ever: a rebuilt file of the same version under its old address would
// never reach a visitor who has the old one. Nothing on the page links to them, so a visitor
// downloads them only when a scan starts.

import { createHash } from "node:crypto";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import type { Plugin } from "vite";

const root = fileURLToPath(new URL("..", import.meta.url));
const pyodideSource = join(root, "node_modules", "pyodide");
const vendor = join(root, "vendor", "skillaudit");

/** What Pyodide needs to start Python with its standard library, and nothing else (no packages). */
const PYODIDE_FILES = ["pyodide.mjs", "pyodide.asm.mjs", "pyodide.asm.wasm", "python_stdlib.zip", "pyodide-lock.json"];

export interface EngineFile {
  /** Address on the site, relative to its base. */
  path: string;
  /** Where the file is on disk. */
  source: string;
  bytes: number;
}

const sha256 = (...contents: Buffer[]) => contents.reduce((hash, bytes) => hash.update(bytes), createHash("sha256")).digest("hex");
/** Enough to tell two builds apart. */
const HASH_LENGTH = 12;

/**
 * The one skillaudit release in vendor/skillaudit/. To change version, replace the .pyz there and
 * its line in SHA256SUMS: everything else (site, tests, golden files) finds it through here.
 * `folder` is for the tests.
 */
export function vendoredSkillaudit(folder = vendor): { name: string; version: string; source: string; sha256: string } {
  const found = readdirSync(folder).filter((name) => /^skillaudit-.+\.pyz$/.test(name));
  const [name] = found;
  if (!name || found.length > 1) {
    throw new Error(`vendor/skillaudit/ must hold exactly one skillaudit-<version>.pyz, found: ${found.join(", ") || "none"}`);
  }
  const source = join(folder, name);
  const digest = sha256(readFileSync(source));
  const listed = readFileSync(join(folder, "SHA256SUMS"), "utf8").split(/\r?\n/).map((line) => line.split(/ [ *]/));
  if (!listed.some(([expected, file]) => expected === digest && file === name)) {
    throw new Error(`${name} does not match vendor/skillaudit/SHA256SUMS (its SHA-256 is ${digest})`);
  }
  return { name, version: name.slice("skillaudit-".length, -".pyz".length), source, sha256: digest };
}

function pyodideVersion(): string {
  return (JSON.parse(readFileSync(join(pyodideSource, "package.json"), "utf8")) as { version: string }).version;
}

export function engineFiles(): { pyodideDir: string; pyz: string; files: EngineFile[] } {
  const pyodide = PYODIDE_FILES.map((name) => ({ name, source: join(pyodideSource, name) }));
  const pyodideHash = sha256(...pyodide.map(({ source }) => readFileSync(source)));
  const pyodideDir = `engine/pyodide-${pyodideVersion()}-${pyodideHash.slice(0, HASH_LENGTH)}/`;
  const skillaudit = vendoredSkillaudit();
  const pyz = `engine/skillaudit-${skillaudit.version}-${skillaudit.sha256.slice(0, HASH_LENGTH)}.pyz`;
  const files = [
    ...pyodide.map(({ name, source }) => ({ path: pyodideDir + name, source })),
    { path: pyz, source: skillaudit.source },
  ].map((file) => ({ ...file, bytes: statSync(file.source).size }));
  return { pyodideDir, pyz, files };
}

const VIRTUAL = "virtual:engine-files"; // typed in src/engine/engine-files.d.ts
const CONTENT_TYPES: Record<string, string> = {
  mjs: "text/javascript",
  wasm: "application/wasm",
  json: "application/json",
};

export function engineFilesPlugin(): Plugin {
  const { pyodideDir, pyz, files } = engineFiles();
  return {
    name: "engine-files",
    resolveId: (id) => (id === VIRTUAL ? `\0${VIRTUAL}` : undefined),
    load(id) {
      if (id !== `\0${VIRTUAL}`) return undefined;
      const sizes = Object.fromEntries(files.map((file) => [file.path, file.bytes]));
      return `export default ${JSON.stringify({ pyodideDir, pyz, sizes })};`;
    },
    // `npm run dev`: serve the files from where they are, before Vite tries to transform them.
    configureServer(server) {
      server.middlewares.use((request, response, next) => {
        const path = (request.url ?? "").split("?")[0]?.replace(/^\//, "");
        const file = files.find((candidate) => candidate.path === path);
        if (!file) return next();
        const type = CONTENT_TYPES[file.path.split(".").pop() ?? ""] ?? "application/octet-stream";
        response.setHeader("Content-Type", type);
        response.end(readFileSync(file.source));
      });
    },
    // `npm run build`: copy them into dist/engine/.
    generateBundle() {
      for (const file of files) {
        this.emitFile({ type: "asset", fileName: file.path, source: readFileSync(file.source) });
      }
    },
  };
}
