// What the page uses from a browser and jsdom does not have.
import { cleanup } from "@testing-library/react";
import { afterEach, beforeEach, vi } from "vitest";

export function useBrowserParts(): void {
  beforeEach(() => {
    window.history.replaceState(null, "", "/");
    Element.prototype.scrollIntoView = vi.fn();
    window.scrollTo = vi.fn();
    window.matchMedia = vi.fn().mockReturnValue({ matches: true });
  });
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });
}
