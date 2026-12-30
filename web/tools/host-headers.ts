// The `_headers` file of the built site. Cloudflare Pages and Netlify send what it says; other hosts
// ignore it, and there the <meta> tag in index.html still carries the policy.
import { CONTENT_SECURITY_POLICY } from "./content-security-policy.ts";

const FOR_EVER = "public, max-age=31536000, immutable"; // every name under these paths carries a hash of the content

const RULES: [path: string, headers: Record<string, string>][] = [
  [
    "/*",
    {
      "Content-Security-Policy": `${CONTENT_SECURITY_POLICY}; frame-ancestors 'none'`,
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
      "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
      "Cross-Origin-Opener-Policy": "same-origin",
    },
  ],
  // It has a policy of its own, for GitHub. "!" takes back a header that "/*" set (Cloudflare Pages).
  ["/github.html", { "! Content-Security-Policy": "" }],
  ["/assets/*", { "Cache-Control": FOR_EVER }],
  ["/engine/*", { "Cache-Control": FOR_EVER }],
];

export const hostHeaders = (): string =>
  RULES.map(([path, headers]) =>
    [path, ...Object.entries(headers).map(([name, value]) => (value === "" ? `  ${name}` : `  ${name}: ${value}`))].join("\n"),
  ).join("\n\n") + "\n";
