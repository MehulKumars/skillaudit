// The only two ways text from a report or a file name reaches the page. Both show invisible and
// direction-changing characters as markers, and both sit in <bdi>, so that right-to-left letters
// inside cannot reorder the words around them. React writes text as text, never as HTML.
import { useState } from "react";
import { visible, visibleLine } from "../../visible";
import { plural } from "../format";

/** A name, path or title: one line, cut when it is absurdly long. */
export function Name({ text, max = 400 }: { text: string; max?: number }) {
  const shown = visibleLine(text);
  return (
    <bdi dir="ltr" className="name">
      {shown.length > max ? `${shown.slice(0, max)}… (${plural(shown.length, "character")})` : shown}
    </bdi>
  );
}

const LONG = 700;

/** Text that may span lines: a message, a snippet, decoded evidence. Long text opens on request. */
export function Passage({ text }: { text: string }) {
  const [open, setOpen] = useState(false);
  const shown = visible(text);
  const cut = !open && shown.length > LONG;
  return (
    <>
      <bdi dir="ltr" className="passage">
        {cut ? `${shown.slice(0, LONG)}…` : shown}
      </bdi>
      {cut && (
        <button type="button" className="text-button" onClick={() => setOpen(true)}>
          Show all {plural(shown.length, "character")}
        </button>
      )}
    </>
  );
}
