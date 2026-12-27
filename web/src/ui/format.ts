// Small text helpers shared by the page's components.

export const plural = (n: number, one: string, many = `${one}s`): string =>
  `${n.toLocaleString("en")} ${n === 1 ? one : many}`;

const MB = 1024 * 1024;

export function fileSize(bytes: number): string {
  if (bytes < 1024) return plural(bytes, "byte");
  if (bytes < MB) return `${(bytes / 1024).toFixed(bytes < 10 * 1024 ? 1 : 0)} KB`;
  return `${(bytes / MB).toFixed(1)} MB`;
}

export const megabytes = (bytes: number): string => (bytes / MB).toFixed(1);

export const seconds = (ms: number): string =>
  ms < 10 ? "under 0.01 s" : `${(ms / 1000).toFixed(ms < 10_000 ? 2 : 1)} s`;

const LONGEST_NAME = 60;

/**
 * A name for a downloaded report. The skill's name was chosen by its author, so only plain letters,
 * digits, dots and dashes are kept: no folders, no hidden files, no direction tricks. The fixed
 * prefix also rules out names Windows reserves, such as CON.
 */
export function downloadName(unitName: string, extension: string): string {
  const safe = unitName
    .replace(/[^A-Za-z0-9._-]+/g, "-")
    .replace(/\.{2,}/g, ".")
    .replace(/-{2,}/g, "-")
    .slice(0, LONGEST_NAME)
    .replace(/^[-.]+|[-.]+$/g, "");
  return `skillaudit-${safe || "report"}.${extension}`;
}
