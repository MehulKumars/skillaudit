// Serves the built test page the way different hosts would. Run by playwright.config.ts.
//
//   /none/     no Content-Security-Policy at all
//   /meta/     only the <meta> tag the build writes, as on a host that cannot set headers
//   /headers/  only headers, on every file, as on a host that can
//
// With "-hostile" added (/none-hostile/) the scanner is replaced by one that tries every known way
// out of the browser. A second port plays the attacker's server. Both count the requests they get to
// /hit/<name>, and /hits lists them.
import { createReadStream } from "node:fs";
import { readFile, stat } from "node:fs/promises";
import { createServer, type RequestListener, type ServerResponse } from "node:http";
import { extname, join, normalize } from "node:path";
import { Readable } from "node:stream";
import { fileURLToPath } from "node:url";
import { createGzip } from "node:zlib";
import { CONTENT_SECURITY_POLICY } from "../../tools/content-security-policy.ts";
import { hostileArchive } from "./hostile/archive.ts";
import { ATTACKER_PORT, SITE_PORT } from "./ports.ts";

const site = fileURLToPath(new URL("../../build/e2e/", import.meta.url));
const TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript",
  ".mjs": "text/javascript",
  ".wasm": "application/wasm",
  ".json": "application/json",
};

/** Notes requests to /hit/<name>. Returns whether it has answered. */
function countHits(hits: string[]): (path: string, response: ServerResponse) => boolean {
  return (path, response) => {
    if (path === "/hits") response.end(JSON.stringify(hits));
    else if (path === "/reset") response.end(String((hits.length = 0)));
    else if (path.startsWith("/hit/")) {
      hits.push(path.slice("/hit/".length));
      response.setHeader("Content-Type", "text/javascript");
      response.end("export default 1;");
    } else return false;
    return true;
  };
}

const countAtSite = countHits([]);
const serveSite: RequestListener = async (request, response) => {
  const { pathname } = new URL(request.url ?? "/", "http://localhost");
  if (countAtSite(pathname, response)) return;
  const [, mode = "", ...rest] = pathname.split("/");
  const [policy = "", scanner = ""] = mode.split("-");
  const file = join(site, normalize(`/${rest.join("/") || "index.html"}`));
  if (!["none", "meta", "headers"].includes(policy) || !(await stat(file).catch(() => null))?.isFile()) {
    response.writeHead(404).end("not found");
    return;
  }
  response.setHeader("Content-Type", TYPES[extname(file)] ?? "application/octet-stream");
  if (policy === "headers") response.setHeader("Content-Security-Policy", CONTENT_SECURITY_POLICY);
  if (extname(file) === ".html") {
    const html = await readFile(file, "utf8");
    response.end(policy === "meta" ? html : html.replace(/<meta http-equiv="Content-Security-Policy"[^>]*>/, ""));
    return;
  }
  response.setHeader("Cache-Control", "public, max-age=31536000, immutable"); // every name carries a hash of the content
  // Compressed, like a real host, so that a progress bar that trusts Content-Length would be wrong.
  response.setHeader("Content-Encoding", "gzip");
  const content =
    scanner === "hostile" && extname(file) === ".pyz" ? Readable.from([hostileArchive((await stat(file)).size)]) : createReadStream(file);
  content.pipe(createGzip({ level: 1 })).pipe(response);
};

const hits: string[] = [];
const countAtAttacker = countHits(hits);
const serveAttacker: RequestListener = (request, response) => {
  response.setHeader("Access-Control-Allow-Origin", "*");
  if (!countAtAttacker(request.url ?? "", response)) response.end();
};

createServer(serveSite).listen(SITE_PORT, "127.0.0.1");
createServer(serveAttacker)
  .on("upgrade", (request, socket) => {
    hits.push((request.url ?? "").slice("/hit/".length));
    socket.destroy();
  })
  .listen(ATTACKER_PORT, "127.0.0.1");
