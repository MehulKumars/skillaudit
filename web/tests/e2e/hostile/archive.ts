// Builds the archive that takes the place of skillaudit's .pyz in the tests: the same modules that
// src/engine/scan.py imports, with the hostile scanner.py inside. It has exactly the size of the real
// one, because the page notices when another number of bytes arrives.
import { readFileSync } from "node:fs";
import { crc32 } from "node:zlib";

const RENDERER = "from .scanner import report\n";
const MODULES: Record<string, string> = {
  "skillaudit/__init__.py": "from .scanner import __version__\n",
  "skillaudit/scanner.py": readFileSync(new URL("scanner.py", import.meta.url), "utf8"),
  "skillaudit/walker.py": "def walk(*args, **options): return iter(())\n",
  "skillaudit/report_data.py": `${RENDERER}to_json = to_sarif = report\n`,
  "skillaudit/report_md.py": `${RENDERER}render = report\n`,
  "skillaudit/report_html.py": `${RENDERER}render = report\n`,
};

/** A zip of uncompressed files, which is all Python needs to import from it. */
function zip(files: [name: string, content: Buffer][]): Buffer {
  const parts: Buffer[] = [];
  const directory: Buffer[] = [];
  let offset = 0;
  for (const [name, content] of files) {
    const common = Buffer.alloc(26); // from "version needed" to "extra length", the same in both headers
    common.writeUInt16LE(20, 0);
    common.writeUInt32LE((1 << 21) | (1 << 16), 6); // 1 January 1980
    common.writeUInt32LE(crc32(content), 10);
    common.writeUInt32LE(content.length, 14);
    common.writeUInt32LE(content.length, 18);
    common.writeUInt16LE(name.length, 22);
    parts.push(Buffer.from("PK\x03\x04"), common, Buffer.from(name), content);
    const place = Buffer.alloc(14);
    place.writeUInt32LE(offset, 10);
    directory.push(Buffer.from("PK\x01\x02\x14\x00", "latin1"), common, place, Buffer.from(name));
    offset += 30 + name.length + content.length;
  }
  const size = directory.reduce((sum, part) => sum + part.length, 0);
  const end = Buffer.alloc(22);
  end.write("PK\x05\x06", "latin1");
  end.writeUInt16LE(files.length, 8);
  end.writeUInt16LE(files.length, 10);
  end.writeUInt32LE(size, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...parts, ...directory, end]);
}

export function hostileArchive(size: number): Buffer {
  const make = (padding: number) =>
    zip([...Object.entries(MODULES).map(([name, code]): [string, Buffer] => [name, Buffer.from(code)]), ["padding", Buffer.alloc(padding)]]);
  return make(size - make(0).length);
}
