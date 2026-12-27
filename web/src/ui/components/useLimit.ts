// A long list starts short and grows on request, so a report with thousands of findings stays
// quick to draw. Printing shows much more, up to a limit that a browser can still lay out.
import { useEffect, useState } from "react";
import { flushSync } from "react-dom";

/** On paper. A longer list says how much of it is shown. */
const PRINTED = 1000;

export interface Limit {
  limit: number;
  more: (by: number) => void;
}

export function useLimit(step: number): Limit {
  const [limit, setLimit] = useState(step);
  const [printing, setPrinting] = useState(false);

  useEffect(() => {
    // The browser takes its picture of the page as soon as this handler returns, so the full list
    // has to be on the page by then.
    const before = () => flushSync(() => setPrinting(true));
    const after = () => setPrinting(false);
    window.addEventListener("beforeprint", before);
    window.addEventListener("afterprint", after);
    return () => {
      window.removeEventListener("beforeprint", before);
      window.removeEventListener("afterprint", after);
    };
  }, []);

  return {
    limit: printing ? Math.max(limit, PRINTED) : limit,
    more: (by) => setLimit((n) => n + by),
  };
}
