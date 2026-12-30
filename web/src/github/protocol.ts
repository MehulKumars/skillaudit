// What the page and the frame that talks to GitHub say to each other. Types only: the frame has no imports at run time.
import type { SkillLink } from "./link.ts";

export interface Question {
  link: SkillLink;
  maxBytes: number;
  maxFiles: number;
}

export type Answer =
  | { type: "ready" }
  | { type: "files"; name: string; files: { path: string; bytes: Uint8Array }[] }
  /** Written for the visitor. Names from GitHub are quoted by the frame and shown as text by the page. */
  | { type: "refused"; message: string };
