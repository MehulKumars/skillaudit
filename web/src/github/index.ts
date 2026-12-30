// Fetches a public skill from GitHub by its link, through a sealed frame (see frame.ts), before a scan starts.
import type { ScanInput } from "../engine/types.ts";
import { problemWithPaths } from "../engine/paths.ts";
import { InputError, LIMITS } from "../input/types.ts";
import { readLink } from "./link.ts";
import type { Answer, Question } from "./protocol.ts";

const PATIENCE = 90_000;
let close: () => void = () => {};

export async function fromLink(text: string): Promise<ScanInput> {
  const link = readLink(text);
  close(); // a link asked for earlier no longer matters

  const answer = await new Promise<Extract<Answer, { type: "files" | "refused" }>>((resolve) => {
    const frame = document.createElement("iframe");
    frame.hidden = true;
    frame.title = "Fetches a skill from GitHub";
    frame.setAttribute("sandbox", "allow-scripts"); // without allow-same-origin: it cannot touch this page
    frame.src = new URL("github.html", document.baseURI).href;

    const settle = (result: Extract<Answer, { type: "files" | "refused" }>) => {
      window.removeEventListener("message", hear);
      clearTimeout(timer);
      frame.remove(); // from here on nothing on this page can reach another server
      close = () => {};
      resolve(result);
    };
    const hear = ({ source, data }: MessageEvent<Answer>) => {
      if (source !== frame.contentWindow || typeof data !== "object" || data === null) return;
      if (data.type === "ready") {
        const question: Question = { link, maxBytes: LIMITS.totalBytes, maxFiles: LIMITS.files };
        frame.contentWindow?.postMessage(question, "*"); // its origin has no name. It holds a public link and two numbers
      } else if (data.type === "files" || data.type === "refused") settle(data);
    };
    const timer = setTimeout(
      () =>
        settle({
          type: "refused",
          message: "GitHub took too long to answer. Try again, or download the skill and choose it here.",
        }),
      PATIENCE,
    );
    close = () => settle({ type: "refused", message: "Another skill was asked for." });
    window.addEventListener("message", hear);
    document.body.append(frame);
  });

  if (answer.type === "refused") throw new InputError("not-fetched", answer.message);
  const { name, files } = answer;
  if (files.length === 0) throw new InputError("empty", "There are no files in that folder.");
  if (files.length > LIMITS.files || files.reduce((sum, { bytes }) => sum + bytes.length, 0) > LIMITS.totalBytes) {
    throw new InputError("too-large", "That skill is larger than this page can take.");
  }
  const problem = problemWithPaths(files.map(({ path }) => path));
  if (problem) throw new InputError("unreadable", `The files cannot be laid out as a folder: ${problem}.`);
  return { kind: "files", name, files };
}
