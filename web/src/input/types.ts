// The contract between the page and the code that reads what a visitor hands over.
import type { ScanInput } from "../engine/types";

/** Proposed limits (decision 0003). Enforced before anything is read into memory where possible. */
export const LIMITS = {
  /** All files together, or the archive as handed over. */
  totalBytes: 10 * 1024 * 1024,
  files: 5000,
  /** Pasted text, in characters. */
  pastedChars: 1_000_000,
} as const;

export type InputErrorCode = "empty" | "too-large" | "too-many-files" | "unsupported-archive" | "unreadable" | "bad-link" | "not-fetched";

export class InputError extends Error {
  readonly code: InputErrorCode;
  constructor(code: InputErrorCode, message: string) {
    super(message);
    this.name = "InputError";
    this.code = code;
  }
}

/** All three reject with InputError, with a message written for the visitor. */
export interface InputReaders {
  /** From a drop: folders are walked, one archive becomes kind "archive". */
  fromDrop(data: DataTransfer): Promise<ScanInput>;
  /** From <input type="file">, with or without webkitdirectory. */
  fromFileList(files: Iterable<File>): Promise<ScanInput>;
  /** From the paste box. Named after the frontmatter's name when there is one. */
  fromPastedText(text: string): ScanInput;
  /** From the address of a public skill on GitHub. The only reader that uses the network, and only then. */
  fromLink(text: string): Promise<ScanInput>;
}
