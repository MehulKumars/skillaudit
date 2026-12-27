// Keeps the view (see view.ts) and the address bar in step, in both directions.
import { useCallback, useEffect, useState } from "react";
import { formatView, parseView, type View } from "./view";

/** "push" adds a step the Back button can undo; "replace" does not. */
export type SetView = (next: View, how: "push" | "replace") => void;

export function useView(): [View, SetView] {
  const [view, setView] = useState(() => parseView(window.location.hash));

  useEffect(() => {
    const follow = () => setView(parseView(window.location.hash));
    window.addEventListener("popstate", follow);
    return () => window.removeEventListener("popstate", follow);
  }, []);

  const change = useCallback<SetView>((next, how) => {
    const address = `${window.location.pathname}${window.location.search}${formatView(next)}`;
    if (how === "push") window.history.pushState(null, "", address);
    else window.history.replaceState(null, "", address);
    setView(next);
  }, []);

  return [view, change];
}
