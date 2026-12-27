import type { ScanInput } from "../engine/types.ts";

/** A folder of files stored as JSON by tools/build_golden.py: the examples and the golden files. */
export interface Bundle {
  name: string;
  files: ({ path: string; text: string } | { path: string; base64: string })[];
}

const bytesOf = (file: Bundle["files"][number]): Uint8Array =>
  "text" in file ? new TextEncoder().encode(file.text) : Uint8Array.from(atob(file.base64), (character) => character.charCodeAt(0));

export const fromBundle = ({ name, files }: Bundle): Extract<ScanInput, { kind: "files" }> => ({
  kind: "files",
  name,
  files: files.map((file) => ({ path: file.path, bytes: bytesOf(file) })),
});
