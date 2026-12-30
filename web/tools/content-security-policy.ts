// What the built page, and the worker that inherits its policy, may do. The build writes it into
// index.html as a <meta> tag, so it holds on hosts where nobody can set headers. A host that can
// set headers should send the same text plus `frame-ancestors 'none'`, which a <meta> tag cannot
// carry.
//
// frame-src is for github.html only, which fetches a skill by its link under a policy of its own (tools/github-frame.ts).
//
// 'wasm-unsafe-eval' lets the page compile WebAssembly, which Python is delivered as. It does not
// allow eval(). data: is not used by anything on the page, so it is not allowed. blob: is allowed for workers only, because the worker is started from a blob: so
// that it inherits this policy (see src/engine/start-worker.ts).

export const CONTENT_SECURITY_POLICY = [
  "default-src 'none'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "worker-src 'self' blob:",
  "connect-src 'self'",
  "frame-src 'self'",
  "style-src 'self'",
  "img-src 'self'",
  "font-src 'self'",
  "manifest-src 'self'",
  "base-uri 'none'",
  "form-action 'none'",
].join("; ");
