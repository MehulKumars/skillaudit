// Handing a report to the visitor: as a file, or on the clipboard. Both stay on their machine.
import type { ExportFormat } from "../engine/types";
import { downloadName } from "./format";

const MIME: Record<ExportFormat, string> = {
  json: "application/json",
  sarif: "application/json",
  md: "text/markdown",
  html: "text/html",
};

export function saveReport(text: string, unitName: string, format: ExportFormat): void {
  const url = URL.createObjectURL(new Blob([text], { type: `${MIME[format]};charset=utf-8` }));
  const link = document.createElement("a");
  link.href = url;
  link.download = downloadName(unitName, format);
  document.body.append(link);
  link.click();
  link.remove();
  // Some browsers read the file only after the click has returned.
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
}

/**
 * Copy text that is still being made. Safari allows a copy only while it handles the click, so the
 * promise itself is handed over; browsers without that form get the finished text.
 */
export async function copyText(text: Promise<string>): Promise<void> {
  if (typeof ClipboardItem !== "undefined" && typeof navigator.clipboard.write === "function") {
    try {
      const blob = text.then((value) => new Blob([value], { type: "text/plain" }));
      await navigator.clipboard.write([new ClipboardItem({ "text/plain": blob })]);
      return;
    } catch {
      // Fall through: an older browser may refuse a promise here and still accept plain text.
    }
  }
  await navigator.clipboard.writeText(await text);
}
