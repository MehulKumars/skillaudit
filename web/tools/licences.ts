// Writes licences.txt: whose work the site hands to its visitors, and under which terms. MIT, the PSF licence and the MPL
// all ask for this when a program is passed on, and a website passes its programs on to everyone who opens it.
import { readFileSync } from "node:fs";
import type { Plugin } from "vite";

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), "utf8").trim();
const version = (name: string) => (JSON.parse(read(`node_modules/${name}/package.json`)) as { version: string }).version;

export function licences(): string {
  const pyodide = version("pyodide");
  const parts: [string, string][] = [
    ["skillaudit and this site", read("../LICENSE")],
    [`React ${version("react")} (react, react-dom, scheduler)`, read("node_modules/react/LICENSE")],
    [
      `Pyodide ${pyodide}, Python for the browser`,
      `Used unchanged. Its source code: https://github.com/pyodide/pyodide/tree/${pyodide}\n` +
        "The parts it is built from, and their licences, are listed there.\n\n" +
        read("vendor/licences/pyodide.txt"),
    ],
    ["Newsreader, the typeface of the headings", "Reduced to one weight and the letters this site uses.\n\n" + read("vendor/licences/newsreader.txt")],
    ["Python 3.14 and its standard library, inside Pyodide", read("vendor/licences/python-3.14.txt")],
  ];
  return parts.map(([title, text]) => `${title}\n${"=".repeat(title.length)}\n\n${text}\n`).join("\n\n");
}

export const licencesPlugin = (): Plugin => ({
  name: "licences",
  configureServer(server) {
    server.middlewares.use((request, response, next) => {
      if (new URL(request.url ?? "/", "http://localhost").pathname !== "/licences.txt") return next();
      response.setHeader("Content-Type", "text/plain; charset=utf-8");
      response.end(licences());
    });
  },
  generateBundle() {
    this.emitFile({ type: "asset", fileName: "licences.txt", source: licences() });
  },
});
