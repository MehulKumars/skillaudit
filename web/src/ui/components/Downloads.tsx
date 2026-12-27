import { useState } from "react";
import type { ExportFormat } from "../../engine/types";
import { copyText, saveReport } from "../download";

const FORMATS: readonly { format: ExportFormat; name: string; purpose: string }[] = [
  {
    format: "md",
    name: "Markdown",
    purpose:
      "For a second opinion. Text from the skill is fenced and marked as untrusted, so that an LLM can tell it from your question.",
  },
  { format: "html", name: "HTML", purpose: "The report as one page that works offline, to keep or to send." },
  { format: "json", name: "JSON", purpose: "Every field of the report, for scripts." },
  { format: "sarif", name: "SARIF", purpose: "For GitHub code scanning and other tools that read scan results." },
];

type Status = { tone: "working" | "done" | "failed"; text: string } | null;

interface DownloadsProps {
  unitName: string;
  /** Something was not checked that skillaudit's own report, and so every file here, leaves out. */
  missed: boolean;
  exportReport: (format: ExportFormat) => Promise<string>;
}

export function Downloads({ unitName, missed, exportReport }: DownloadsProps) {
  const [status, setStatus] = useState<Status>(null);

  const attempt = async (name: string, done: string, action: () => Promise<void>) => {
    setStatus({ tone: "working", text: `Preparing the ${name} report.` });
    try {
      await action();
      setStatus({ tone: "done", text: done });
    } catch (error) {
      console.error(error);
      setStatus({ tone: "failed", text: `The ${name} report could not be made. Scan the skill again, then retry.` });
    }
  };

  const download = (format: ExportFormat, name: string) =>
    attempt(name, `${name} report downloaded.`, async () => saveReport(await exportReport(format), unitName, format));
  const copy = () => attempt("Markdown", "Markdown report copied.", () => copyText(exportReport("md")));

  return (
    <>
      {missed && (
        <p className="downloads-note">
          The files below do not mention that part of this skill was passed over. Say so when you hand one on.
        </p>
      )}
      <ul className="downloads">
        {FORMATS.map(({ format, name, purpose }) => (
          <li key={format}>
            <h3>{name}</h3>
            <p>{purpose}</p>
            <div className="actions">
              {format === "md" && (
                <button type="button" className="button button-quiet button-small" onClick={copy}>
                  Copy{" "}
                  <span className="visually-hidden">the Markdown report</span>
                </button>
              )}
              <button
                type="button"
                className="button button-quiet button-small"
                onClick={() => void download(format, name)}
              >
                Download{" "}
                <span className="visually-hidden">the {name} report</span>
              </button>
            </div>
          </li>
        ))}
        <li>
          <h3>Paper or PDF</h3>
          <p>This page is laid out to print. The filter applies on paper too, and a very long list stops at 1,000.</p>
          <div className="actions">
            <button type="button" className="button button-quiet button-small" onClick={() => window.print()}>
              Print
            </button>
          </div>
        </li>
      </ul>
      <p className="download-status" role="status" data-tone={status?.tone}>
        {status?.text}
      </p>
    </>
  );
}
