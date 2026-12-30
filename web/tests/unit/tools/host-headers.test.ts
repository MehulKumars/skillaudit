import { expect, test } from "vitest";
import { CONTENT_SECURITY_POLICY } from "../../../tools/content-security-policy.ts";
import { hostHeaders } from "../../../tools/host-headers.ts";

test("the host sends the policy of the page, and forbids framing, which a <meta> tag cannot", () => {
  expect(hostHeaders()).toContain(`  Content-Security-Policy: ${CONTENT_SECURITY_POLICY}; frame-ancestors 'none'\n`);
});

test("the file keeps to the format and the 2,000 characters a line that Cloudflare Pages reads", () => {
  for (const line of hostHeaders().split("\n")) {
    expect(line).toMatch(/^$|^\/\S*$|^ {2}(?:! [A-Za-z-]+|[A-Za-z-]+: \S.*)$/);
    expect(line.length).toBeLessThan(2000);
  }
});
