// The only part of the site that talks to another server. It is not part of the page: tools/github-frame.ts puts it into
// github.html, which the page opens in a sealed frame and closes again before a scan starts.
//
// - The page's own policy allows no other server, so nothing the page holds can be sent anywhere.
// - This frame may reach GitHub, but it is told a link and nothing else. Its origin is its own (sandbox), so it can read
//   neither the page nor its storage.
//
// It has to stand alone: types are stripped, and an import would not be found.
import type { SkillLink } from "./link.ts";
import type { Answer, Question } from "./protocol.ts";

const API = "https://api.github.com";
const RAW = "https://raw.githubusercontent.com";
const AT_ONCE = 8;
const LFS = "version https://git-lfs.github.com/spec/v1";

class Refusal extends Error {}

interface Entry {
  path: string;
  mode: string;
  type: string;
  sha: string;
  size?: number;
}

const quoted = (path: string) => `“${path.length > 80 ? `${path.slice(0, 79)}…` : path}”`;
const inUrl = (path: string) => path.split("/").map(encodeURIComponent).join("/");

async function ask(url: string): Promise<Response> {
  try {
    return await fetch(url, { credentials: "omit", referrerPolicy: "no-referrer", redirect: "follow" });
  } catch {
    throw new Refusal("GitHub could not be reached. Check your connection, or download the skill and choose it here.");
  }
}

async function listing(link: SkillLink, ref: string): Promise<Entry[] | null> {
  const response = await ask(`${API}/repos/${link.owner}/${link.repo}/git/trees/${encodeURIComponent(ref)}?recursive=1`);
  if (response.status === 404 || response.status === 422) return null;
  if (response.status === 409) throw new Refusal("That repository is empty.");
  if (response.status === 429 || (response.status === 403 && response.headers.get("x-ratelimit-remaining") === "0")) {
    throw new Refusal(
      "GitHub answers only 60 of these questions an hour for one connection, and that is used up. Try again later, or download the skill and choose it here.",
    );
  }
  if (!response.ok) throw new Refusal(`GitHub answered with an error (${response.status}). Try again in a moment.`);
  const { tree, truncated } = (await response.json()) as { tree?: Entry[]; truncated?: boolean };
  if (!Array.isArray(tree)) throw new Refusal("GitHub's answer could not be understood.");
  if (truncated) throw new Refusal("That repository is too large to list. Download the skill and choose it here.");
  return tree;
}

/** A branch name can hold slashes, so /tree/a/b/c can mean the branch a, a/b or a/b/c. */
async function resolve(link: SkillLink): Promise<{ ref: string; path: string; tree: Entry[] }> {
  if (link.rest.length === 0) {
    const tree = await listing(link, "HEAD");
    if (tree) return { ref: "HEAD", path: "", tree };
  }
  for (let parts = 1; parts <= Math.min(3, link.rest.length); parts++) {
    const ref = link.rest.slice(0, parts).join("/");
    const tree = await listing(link, ref);
    if (tree) return { ref, path: link.rest.slice(parts).join("/"), tree };
  }
  throw new Refusal("GitHub does not know that repository or branch. It may be private, renamed or deleted.");
}

const folderOf = (path: string) => path.slice(0, Math.max(0, path.lastIndexOf("/")));
const lastPart = (path: string) => path.slice(path.lastIndexOf("/") + 1);

/** Git's own checksum of a file: it proves that what arrived is what the listing named. */
async function gitSha(bytes: Uint8Array): Promise<string> {
  const head = new TextEncoder().encode(`blob ${bytes.length}\0`);
  const all = new Uint8Array(head.length + bytes.length);
  all.set(head);
  all.set(bytes, head.length);
  return [...new Uint8Array(await crypto.subtle.digest("SHA-1", all))].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

export async function fetchSkill({ link, maxBytes, maxFiles }: Question): Promise<Extract<Answer, { type: "files" }>> {
  const { ref, path, tree } = await resolve(link);

  const get = async (entry: Entry): Promise<Uint8Array> => {
    const response = await ask(`${RAW}/${link.owner}/${link.repo}/${inUrl(ref)}/${inUrl(entry.path)}`);
    if (!response.ok)
      throw new Refusal(`GitHub did not hand over ${quoted(entry.path)} (${response.status}), so nothing was scanned.`);
    const bytes = new Uint8Array(await response.arrayBuffer());
    if ((await gitSha(bytes)) !== entry.sha) {
      throw new Refusal(
        `${quoted(entry.path)} is not the file that GitHub's list names, so nothing was scanned. Try again in a moment.`,
      );
    }
    if (new TextDecoder().decode(bytes.subarray(0, LFS.length)) === LFS) {
      throw new Refusal(
        `${quoted(entry.path)} is only a note that says where the real file is kept (Git LFS). Clone the repository and use skillaudit on the command line.`,
      );
    }
    return bytes;
  };

  const skills = tree.filter(({ path: at, type }) => type === "blob" && lastPart(at).toLowerCase() === "skill.md");
  let root = link.file ? folderOf(path) : path;
  if (path !== "" && !tree.some(({ path: at }) => at === path)) throw new Refusal(`That repository has no ${quoted(path)}.`);
  if (link.skill !== "") {
    const wanted = link.skill.toLowerCase();
    let found = skills.filter(({ path: at }) => lastPart(folderOf(at)).toLowerCase() === wanted);
    if (found.length === 0 && skills.length === 1) found = skills;
    if (found.length === 0) {
      // The name in the page can differ from the folder's.
      for (const entry of skills.slice(0, 60)) {
        const text = new TextDecoder().decode(await get(entry)).slice(0, 4000);
        if (/^name:[ \t]*["']?([^"'\r\n]+?)["']?[ \t]*$/im.exec(text)?.[1]?.toLowerCase() === wanted) found.push(entry);
      }
    }
    if (found.length !== 1) {
      throw new Refusal(
        `${found.length === 0 ? "No skill" : "More than one skill"} in that repository is called ${quoted(link.skill)}. Paste the address of its folder on GitHub.`,
      );
    }
    root = folderOf(found[0]?.path ?? "");
  }

  const inside = (at: string, folder: string) => folder === "" || at.startsWith(`${folder}/`);
  const mine = skills.filter(({ path: at }) => inside(at, root));
  if (mine.length === 0) throw new Refusal("There is no SKILL.md in that folder.");

  let wanted = tree.filter(({ path: at, type }) => type !== "tree" && inside(at, root));
  const size = (entries: Entry[]) => entries.reduce((sum, entry) => sum + (entry.size ?? 0), 0);
  const tooLarge = (entries: Entry[]) => entries.length > maxFiles || size(entries) > maxBytes;
  if (tooLarge(wanted) && !mine.some(({ path: at }) => folderOf(at) === root)) {
    // A large repository around small skills: take only the skills.
    const folders = mine.map(({ path: at }) => folderOf(at));
    wanted = wanted.filter(({ path: at }) => folders.some((folder) => inside(at, folder)));
  }
  if (tooLarge(wanted)) {
    const limit = `${maxBytes / 1024 / 1024} MB and ${maxFiles.toLocaleString("en")} files`;
    throw new Refusal(
      mine.length > 1
        ? `There are ${mine.length} skills there, together more than ${limit}. Paste the address of one skill's folder.`
        : `That skill is larger than ${limit}. Use skillaudit on the command line for it.`,
    );
  }
  const odd = wanted.find(({ type, mode }) => type !== "blob" || mode === "120000");
  if (odd) {
    throw new Refusal(
      `${quoted(odd.path)} is a link to another place, which this page cannot follow. Clone the repository and use skillaudit on the command line.`,
    );
  }

  const files: { path: string; bytes: Uint8Array }[] = [];
  const queue = [...wanted];
  await Promise.all(
    Array.from({ length: AT_ONCE }, async () => {
      for (let entry = queue.shift(); entry; entry = queue.shift()) {
        files.push({ path: root === "" ? entry.path : entry.path.slice(root.length + 1), bytes: await get(entry) });
      }
    }),
  );
  files.sort((a, b) => (a.path < b.path ? -1 : 1));
  return { type: "files", name: lastPart(root) || link.repo, files };
}

if (typeof window !== "undefined" && window.parent !== window) {
  const tell = (answer: Answer) => window.parent.postMessage(answer, "*"); // the page checks that it comes from this frame
  let asked = false;
  window.addEventListener("message", (event: MessageEvent<Question>) => {
    if (asked || event.source !== window.parent) return;
    asked = true;
    fetchSkill(event.data).then(tell, (error: unknown) => {
      tell({
        type: "refused",
        message: error instanceof Refusal ? error.message : "The skill could not be fetched, so nothing was scanned.",
      });
    });
  });
  tell({ type: "ready" });
}
