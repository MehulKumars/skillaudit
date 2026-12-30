import { describe, expect, test, vi } from "vitest";
import { createDownloads } from "../../../src/engine/downloads.ts";

const URL_A = "https://site.test/engine/a.wasm";
const URL_B = "https://site.test/engine/b.mjs";

/** A response whose body arrives in pieces, with the compressed size a real server would announce. */
const inPieces = (...pieces: number[]) =>
  new Response(
    new ReadableStream({
      start(controller) {
        for (const size of pieces) controller.enqueue(new Uint8Array(size));
        controller.close();
      },
    }),
    { headers: { "Content-Length": "1", "Content-Type": "application/octet-stream" } },
  );

const set = (respond: () => Promise<Response>) => {
  const progress = vi.fn();
  return { progress, downloads: createDownloads({ [URL_A]: 10, [URL_B]: 5 }, progress, respond as typeof fetch) };
};

test("counts the bytes that arrive, not the size the server announces", async () => {
  const { progress, downloads } = set(async () => inPieces(4, 6));
  const response = await downloads.fetch(new URL(URL_A));
  expect((await response.arrayBuffer()).byteLength).toBe(10);
  downloads.arrived(URL_B);
  expect(progress.mock.calls.flat()).toEqual([4, 10, 15]);
});

test("hands over the browser's own response, which Chrome needs to keep compiled WebAssembly", async () => {
  const original = inPieces(10);
  const { downloads } = set(async () => original);
  expect(await downloads.fetch(URL_A)).toBe(original);
});

describe("`failed` rejects", () => {
  test("when the server has no such file", async () => {
    const { downloads } = set(async () => new Response("not found", { status: 404 }));
    await downloads.fetch(URL_A);
    await expect(downloads.failed).rejects.toThrow("a.wasm: the server answered 404");
  });

  test("when there is no connection", async () => {
    const { downloads } = set(async () => Promise.reject(new TypeError("Failed to fetch")));
    await expect(downloads.fetch(URL_A)).rejects.toThrow("Failed to fetch");
    await expect(downloads.failed).rejects.toThrow("Failed to fetch");
  });

  test("when the connection breaks halfway", async () => {
    const broken = new ReadableStream({
      pull: (controller) => controller.error(new TypeError("network error")),
    });
    const { downloads } = set(async () => new Response(broken));
    await downloads.fetch(URL_A);
    await expect(downloads.failed).rejects.toThrow("network error");
  });

  test.each([
    ["the file is cut short", 7],
    ["a login page answers in its place", 500],
  ])("when %s", async (_, size) => {
    const { downloads } = set(async () => inPieces(size));
    await downloads.fetch(URL_A);
    await expect(downloads.failed).rejects.toThrow(`a.wasm: ${size} bytes arrived instead of 10`);
  });
});

test("refuses any address that is not one of the scanner's files", async () => {
  const respond = vi.fn(async () => inPieces(1));
  const { downloads } = set(respond);
  await expect(downloads.fetch("https://cdn.example/x.whl")).rejects.toThrow("x.whl is not one of the scanner's files");
  expect(respond).not.toHaveBeenCalled();
});

test("a file asked for early is handed to Pyodide without asking for it twice", async () => {
  const respond = vi.fn(async () => inPieces(10));
  const { downloads } = set(respond);
  downloads.prefetch(URL_A);
  const response = await downloads.fetch(URL_A);
  expect((await response.arrayBuffer()).byteLength).toBe(10);
  expect(respond).toHaveBeenCalledTimes(1);
  // Only the first call gets it: a body can be read once.
  await downloads.fetch(URL_A);
  expect(respond).toHaveBeenCalledTimes(2);
});

test("closing also forgets what was asked for early", async () => {
  const { downloads } = set(async () => inPieces(10));
  downloads.prefetch(URL_A);
  downloads.close();
  await expect(downloads.fetch(URL_A)).rejects.toThrow("is not one of the scanner's files");
});
