import { useMemo } from "react";
import type { FileRecord } from "../../engine/types";
import { severityRank } from "../findings";
import { fileSize } from "../format";
import { Swatch } from "./Marks";
import { ShowMore } from "./ShowMore";
import { Name } from "./Text";
import { useLimit } from "./useLimit";

const STEP = 50;
const UNREAD_FLAGS = new Map([
  ["partially-scanned", "read in part"],
  ["encrypted-unscannable", "encrypted, not checked"],
]);

const worstFirst = (files: readonly FileRecord[]): FileRecord[] => {
  const rank = (file: FileRecord) => (file.max_severity === "" ? 9 : severityRank(file.max_severity));
  return [...files].sort((a, b) => rank(a) - rank(b) || b.finding_count - a.finding_count);
};

interface FilesProps {
  files: readonly FileRecord[];
  /** Paths that the findings list can be filtered by. */
  filterable: ReadonlySet<string>;
  onShowFindings: (path: string) => void;
}

export function Files({ files, filterable, onShowFindings }: FilesProps) {
  const { limit, more } = useLimit(STEP);
  const sorted = useMemo(() => worstFirst(files), [files]);
  if (sorted.length === 0) return <p className="empty">No files.</p>;
  const shown = sorted.slice(0, limit);
  return (
    <div className="table-box">
      <table className="table">
        <caption className="visually-hidden">Every file in the scan, those with the worst findings first</caption>
        <thead>
          <tr>
            <th scope="col">File and SHA-256</th>
            <th scope="col" className="wide-only">Kind</th>
            <th scope="col" className="number wide-only">Size</th>
            <th scope="col" className="number">Findings</th>
          </tr>
        </thead>
        <tbody>
          {shown.map((file, i) => (
            <tr key={`${file.path}-${i}`}>
              <th scope="row">
                <span className="file-path">
                  <Name text={file.path} />
                </span>
                {file.flags.map((flag, j) => (
                  <span key={j} className={UNREAD_FLAGS.has(flag) ? "flag flag-unread" : "flag"}>
                    <Name text={UNREAD_FLAGS.get(flag) ?? flag.replace(/-/g, " ")} />
                  </span>
                ))}
                <span className="narrow-only file-facts">
                  <Name text={file.kind} />, {fileSize(file.size)}
                </span>
                <span className="hash">{file.sha256 === "" ? "no checksum" : <Name text={file.sha256} />}</span>
              </th>
              <td className="wide-only">
                <Name text={file.kind} />
              </td>
              <td className="number wide-only">{fileSize(file.size)}</td>
              <td className="number">
                {file.finding_count > 0 && file.max_severity !== "" ? (
                  <span className="file-findings">
                    <Swatch tone={file.max_severity} />
                    <span className="visually-hidden">worst is {file.max_severity}: </span>
                    {filterable.has(file.path) ? (
                      <button type="button" className="text-button" onClick={() => onShowFindings(file.path)}>
                        {file.finding_count}{" "}
                        <span className="visually-hidden">findings, show them</span>
                      </button>
                    ) : (
                      file.finding_count
                    )}
                  </span>
                ) : (
                  <span className="zero">0</span>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <ShowMore shown={shown.length} total={sorted.length} step={STEP} noun="file" onMore={more} />
    </div>
  );
}
