import { useEffect, useRef, useState, type FormEvent, type SyntheticEvent } from "react";
import { LIMITS } from "../../input/types";
import type { Problem, Source } from "../run";
import { ProblemBox } from "./ProblemBox";

const MB = 1024 * 1024;
const number = (n: number) => n.toLocaleString("en");

interface FilePickerProps {
  label: string;
  className: string;
  folder?: boolean;
  onFiles: (files: File[]) => void;
  onIntent: () => void;
}

/** A button that opens the browser's file dialog. */
function FilePicker({ label, className, folder = false, onFiles, onIntent }: FilePickerProps) {
  const input = useRef<HTMLInputElement>(null);
  // A browser that cannot pick a folder gets no button for it. Most phones claim they can and then
  // cannot, so for touch-only devices form.css hides it as well.
  if (folder && !("webkitdirectory" in document.createElement("input"))) return null;
  return (
    <span className={folder ? "pick-folder" : "pick-files"}>
      <button
        type="button"
        className={className}
        onClick={() => {
          onIntent();
          input.current?.click();
        }}
      >
        {label}
      </button>
      <input
        ref={input}
        type="file"
        multiple
        webkitdirectory={folder ? "" : undefined}
        hidden
        aria-hidden="true"
        tabIndex={-1}
        data-testid={folder ? "folder-input" : "file-input"}
        onChange={(event) => {
          const files = [...(event.target.files ?? [])];
          event.target.value = ""; // so that picking the same files again counts as a change
          if (files.length > 0) onFiles(files);
        }}
      />
    </span>
  );
}

interface IntakeProps {
  scannerBytes: number;
  draft: string;
  onDraft: (text: string) => void;
  onFiles: (files: File[]) => void;
  link: string;
  onLinkText: (text: string) => void;
  onLink: () => void;
  onPaste: () => void;
  /** Called when the visitor shows intent to scan, so the scanner can start downloading early. */
  onIntent: () => void;
  notice: "cancelled" | null;
  problem: Problem | null;
}

/** The form a skill is handed over on: drop or choose, give an address, or paste. */
export function Intake({
  scannerBytes,
  draft,
  onDraft,
  onFiles,
  link,
  onLinkText,
  onLink,
  onPaste,
  onIntent,
  notice,
  problem,
}: IntakeProps) {
  const problemBox = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (problem) problemBox.current?.focus();
  }, [problem]);

  const problemFor = (source: Source) => (problem?.source === source ? <ProblemBox problem={problem} ref={problemBox} /> : null);

  const submit = (event: FormEvent) => {
    event.preventDefault();
    onPaste();
  };
  const [pasting, setPasting] = useState(draft !== "");
  const nearLimit = draft.length > LIMITS.pastedChars * 0.9;

  // A mouse moving onto a control, or the keyboard reaching one, is the first sign of a scan. Once is
  // enough. Not for touch: a finger that starts to scroll also lands on controls.
  const hinted = useRef(false);
  const hint = (event: SyntheticEvent) => {
    if (hinted.current || !(event.target as Element).closest("button, input, textarea")) return;
    hinted.current = true;
    onIntent();
  };

  return (
    <div className="sheet intake" onPointerMove={(event) => event.pointerType === "mouse" && hint(event)} onFocus={hint}>
      <div className="intake-files">
        <section className="intake-part intake-drop" aria-labelledby="intake-title">
          <h2 id="intake-title" className="intake-title" tabIndex={-1}>
            <span className="for-pointer">Drop a skill anywhere</span>
            <span className="for-touch">Choose a skill to check</span>
          </h2>
          {notice === "cancelled" && <p className="notice">Scan cancelled.</p>}
          <p className="intake-help">
            <span className="for-pointer">A folder, an archive (.zip, .skill or .tar.gz), or loose files.</span>
            <span className="for-touch">An archive (.zip, .skill or .tar.gz), or single files.</span>
          </p>
          <div className="actions">
            <FilePicker folder label="Choose a folder" className="button" onFiles={onFiles} onIntent={onIntent} />
            <FilePicker
              label="Choose an archive or files"
              className="button button-quiet"
              onFiles={onFiles}
              onIntent={onIntent}
            />
          </div>
          <p className="hint">
            <span className="for-touch">A phone cannot hand over a folder: zip it, or give its address. </span>
            Up to {LIMITS.totalBytes / MB} MB and {number(LIMITS.files)} files. The first scan loads the scanner, {Math.round(scannerBytes / MB)}&nbsp;MB.
          </p>
          {problemFor("files")}
        </section>

        <form
          className="intake-part"
          onSubmit={(event) => {
            event.preventDefault();
            onLink();
          }}
        >
          <label className="intake-title" htmlFor="link">
            Or give its address
          </label>
          <div className="link-row">
            <input
              id="link"
              type="text"
              inputMode="url"
              value={link}
              placeholder="https://github.com/…"
              onFocus={onIntent}
              onChange={(event) => onLinkText(event.target.value)}
              spellCheck={false}
              autoCapitalize="off"
              autoCorrect="off"
              autoComplete="off"
              aria-describedby="link-hint"
            />
            <button type="submit" className="button button-quiet">
              Fetch and scan
            </button>
          </div>
          <p className="hint" id="link-hint">
            On GitHub or skills.sh. GitHub sees that request, and none of your files.
          </p>
          {problemFor("link")}
        </form>
      </div>

      {/* Open when the visitor comes back to a draft: it must not be out of sight. */}
      <details className="intake-part intake-paste" open={pasting || problem?.source === "paste"} onToggle={(event) => setPasting(event.currentTarget.open)}>
        <summary>Or paste a SKILL.md</summary>
        <form onSubmit={submit}>
          <label className="visually-hidden" htmlFor="paste">
            Your SKILL.md
          </label>
          <textarea
            id="paste"
            rows={4}
            value={draft}
            onFocus={onIntent}
            onChange={(event) => onDraft(event.target.value)}
            spellCheck={false}
            autoCapitalize="off"
            autoCorrect="off"
            autoComplete="off"
            aria-describedby="paste-hint"
          />
          <div className="actions">
            <button type="submit" className="button button-quiet">
              Scan this text
            </button>
            <p className="hint" id="paste-hint">
              {nearLimit
                ? `${number(draft.length)} of ${number(LIMITS.pastedChars)} characters`
                : `Up to ${number(LIMITS.pastedChars)} characters.`}
            </p>
          </div>
          {problemFor("paste")}
        </form>
      </details>

    </div>
  );
}
