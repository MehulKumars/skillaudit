// Which single files are archives. Archives go to skillaudit unopened (decision 0003), so this only
// has to recognise them.

/** By name too: something called .zip that is no zip must be reported as such, not as a plain file. */
const ARCHIVE_NAME = /\.(?:zip|skill|tar|tgz|tbz2?|txz|gz|bz2|xz)$/i;
const CLOSED_NAME = /\.(?:rar|7z)$/i;

const startsWith = (bytes: Uint8Array, signature: string, at = 0) =>
  [...signature].every((character, i) => bytes[at + i] === character.charCodeAt(0));

export function isArchive(name: string, bytes: Uint8Array): boolean {
  return (
    ARCHIVE_NAME.test(name) ||
    ["PK\x03\x04", "PK\x05\x06", "\x1f\x8b", "BZh", "\xfd7zXZ\0"].some((signature) => startsWith(bytes, signature)) ||
    startsWith(bytes, "ustar", 257)
  );
}

/** Formats that neither skillaudit nor the browser can open. */
export function isClosedArchive(name: string, bytes: Uint8Array): boolean {
  return CLOSED_NAME.test(name) || ["Rar!\x1a\x07", "7z\xbc\xaf\x27\x1c"].some((signature) => startsWith(bytes, signature));
}
