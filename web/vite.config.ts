import react from "@vitejs/plugin-react";
import type { Plugin } from "vite";
import { defineConfig } from "vitest/config";
import { CONTENT_SECURITY_POLICY } from "./tools/content-security-policy.ts";
import { engineFilesPlugin } from "./tools/engine-files.ts";
import { githubFramePlugin } from "./tools/github-frame.ts";
import { licencesPlugin } from "./tools/licences.ts";
import { hostHeaders } from "./tools/host-headers.ts";

/** Only in the build: the development server needs inline scripts and a websocket of its own. */
const contentSecurityPolicy = (): Plugin => ({
  name: "content-security-policy",
  apply: "build",
  transformIndexHtml: () => [
    {
      tag: "meta",
      attrs: { "http-equiv": "Content-Security-Policy", content: CONTENT_SECURITY_POLICY },
      injectTo: "head-prepend",
    },
  ],
  generateBundle() {
    this.emitFile({ type: "asset", fileName: "_headers", source: hostHeaders() });
  },
});

export default defineConfig({
  // Relative addresses, so the built site works from any folder of any host.
  base: "./",
  plugins: [react(), engineFilesPlugin(), githubFramePlugin(), licencesPlugin(), contentSecurityPolicy()],
  // Checking, writing and learning are pages of their own, so none loads what only another needs.
  build: { rolldownOptions: { input: ["index.html", "write.html", "course.html"] } },
  // Pyodide needs a module worker.
  worker: { format: "es" },
  test: {
    projects: [
      { test: { name: "engine", environment: "node", include: ["tests/unit/{engine,input,github,tools,course,write}/**/*.test.ts", "tests/parity.test.ts"] } },
      { test: { name: "ui", environment: "jsdom", include: ["tests/unit/ui/**/*.test.{ts,tsx}"] } },
    ],
  },
});
