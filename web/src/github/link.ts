// What a visitor may paste to name a skill on GitHub, and what it means. Pure text work: nothing is fetched here.
import { InputError } from "../input/types.ts";

/** The place a link names. `rest` is what follows /tree/ or /blob/: a branch, whose name can hold slashes, then a path. */
export interface SkillLink {
  owner: string;
  repo: string;
  rest: string[];
  /** The link names a file, so the skill is the folder around it. */
  file: boolean;
  /** From skills.sh or `npx skills add`: the skill's name, not its folder. */
  skill: string;
}

const NAME = /^[A-Za-z0-9_.-]{1,100}$/;
const HOW =
  "Paste the address of a skill's folder on GitHub, such as https://github.com/anthropics/skills/tree/main/skills/pdf. Addresses from skills.sh and owner/repository work too.";

const refuse = (why: string) => new InputError("bad-link", `${why} ${HOW}`);

export function readLink(text: string): SkillLink {
  let words = text.trim();
  if (words === "") throw refuse("There is no address yet.");
  let skill = "";
  // npx skills add owner/repo --skill name
  const command = /^(?:npx|bunx|pnpm\s+dlx)\s+(?:-y\s+|--yes\s+)?skills(?:@\S+)?\s+add\s+(\S+)(.*)$/.exec(words);
  if (command) {
    words = command[1] ?? "";
    skill = /(?:--skill|-s)[\s=]+["']?([^\s"']+)/.exec(command[2] ?? "")?.[1] ?? "";
  }
  if (/\s/.test(words)) throw refuse("That is not one address.");

  let host = "github.com";
  let parts: string[];
  if (
    /^[\w.-]+\/[\w.-]+(?:@[\w.-]+)?$/.test(words) &&
    !/^(?:www\.)?(?:github\.com|skills\.sh|raw\.githubusercontent\.com)\//i.test(words)
  ) {
    const [place = "", name = ""] = words.split("@");
    parts = place.split("/");
    skill ||= name;
  } else {
    let url: URL;
    try {
      url = new URL(/^https?:\/\//i.test(words) ? words : `https://${words}`);
    } catch {
      throw refuse("That is not an address.");
    }
    host = url.hostname.toLowerCase().replace(/^www\./, "");
    try {
      parts = url.pathname.split("/").filter(Boolean).map(decodeURIComponent);
    } catch {
      throw refuse("That address has a broken character in it.");
    }
  }

  const [owner = "", repository = "", ...more] = parts;
  const repo = repository.replace(/\.git$/, "");
  const place = { owner, repo, skill, file: false, rest: [] as string[] };
  if (host === "skills.sh") {
    place.skill ||= more[0] ?? "";
  } else if (host === "raw.githubusercontent.com") {
    place.rest = more[0] === "refs" && more[1] === "heads" ? more.slice(2) : more;
    place.file = true;
  } else if (host !== "github.com") {
    throw refuse("Only skills on GitHub can be fetched.");
  } else if (more.length > 0) {
    if (more[0] !== "tree" && more[0] !== "blob") throw refuse("That GitHub page is not a folder or a file.");
    place.rest = more.slice(1);
    place.file = more[0] === "blob";
  }
  if (!NAME.test(owner) || !NAME.test(repo) || [owner, repo].some((name) => /^\.+$/.test(name))) {
    throw refuse("That does not name a repository.");
  }
  if ([...place.rest, place.skill].some((part) => part === "." || part === ".." || /[\0-\x1f\\]/.test(part))) {
    throw refuse("That address has a part that is not a name.");
  }
  return place;
}
