// Builds github.html: the page that src/github opens in a sealed frame to fetch a skill. Its script is src/github/frame.ts
// with the types removed, inside the page, because a sandboxed frame has no origin that "self" could mean.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { stripTypeScriptTypes } from "node:module";
import type { Plugin } from "vite";

const SCRIPT = new URL("../src/github/frame.ts", import.meta.url);

/** GitHub, and nothing else: no other server, no other script, not even a picture. */
export const framePolicy = (script: string): string =>
  [
    "default-src 'none'",
    `script-src 'sha256-${createHash("sha256").update(script).digest("base64")}'`,
    "connect-src https://api.github.com https://raw.githubusercontent.com",
    "base-uri 'none'",
    "form-action 'none'",
  ].join("; ");

export function githubFrame(): string {
  const script = `\n${stripTypeScriptTypes(readFileSync(SCRIPT, "utf8"))}\n`;
  if (/^\s*import\b/m.test(script) || script.includes("</script")) throw new Error("src/github/frame.ts has to stand alone");
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="${framePolicy(script)}">
<meta name="referrer" content="no-referrer">
<meta name="robots" content="noindex">
<title>Fetches a skill from GitHub</title>
</head>
<body>
<script type="module">${script}</script>
</body>
</html>
`;
}

export const githubFramePlugin = (): Plugin => ({
  name: "github-frame",
  configureServer(server) {
    server.middlewares.use((request, response, next) => {
      if (new URL(request.url ?? "/", "http://localhost").pathname !== "/github.html") return next();
      response.setHeader("Content-Type", "text/html; charset=utf-8");
      response.end(githubFrame());
    });
  },
  generateBundle() {
    this.emitFile({ type: "asset", fileName: "github.html", source: githubFrame() });
  },
});
