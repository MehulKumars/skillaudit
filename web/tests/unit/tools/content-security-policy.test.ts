// The policy the build writes into the page itself (the <meta> half). The host-headers test covers
// what a host adds on top; this is what holds on a host that cannot set headers, so every directive
// that keeps a hostile report from reaching out has to be here.
import { expect, test } from "vitest";
import { CONTENT_SECURITY_POLICY } from "../../../tools/content-security-policy.ts";

const directives = new Map(
  CONTENT_SECURITY_POLICY.split(";").map((part) => {
    const [name, ...values] = part.trim().split(/\s+/);
    return [name ?? "", values] as const;
  }),
);

test("nothing may load or connect by default, and only the site's own scripts and connections are allowed", () => {
  expect(directives.get("default-src")).toEqual(["'none'"]);
  expect(directives.get("connect-src")).toEqual(["'self'"]);
  expect(directives.get("script-src")).toEqual(["'self'", "'wasm-unsafe-eval'"]);
  expect(directives.get("worker-src")).toEqual(["'self'", "blob:"]);
});

test("the directives a hostile report would otherwise use to reach out are all pinned", () => {
  // An <img>/<picture> a report cannot inject, a <base> that would rewrite every relative address, and
  // a <form> that would post the page's data away: each is stopped, and each needs its own directive
  // because default-src does not cover base-uri or form-action.
  expect(directives.get("img-src")).toEqual(["'self'"]);
  expect(directives.get("base-uri")).toEqual(["'none'"]);
  expect(directives.get("form-action")).toEqual(["'none'"]);
});

test("every value is one the page serves itself: no remote origin is allowed anywhere", () => {
  for (const values of directives.values()) {
    for (const value of values) {
      expect(value).toMatch(/^('self'|'none'|'wasm-unsafe-eval'|blob:)$/);
    }
  }
});
