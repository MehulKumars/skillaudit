// The test page, built the way the site is built. Playwright runs this before the tests.
import { fileURLToPath } from "node:url";
import { mergeConfig } from "vite";
import site from "../../../vite.config.ts";

export default mergeConfig(
  { ...site, build: {} }, // the site's own pages are not here, only index.html beside this file
  {
    root: fileURLToPath(new URL(".", import.meta.url)),
    build: { outDir: fileURLToPath(new URL("../../../build/e2e", import.meta.url)), emptyOutDir: true },
  },
);
