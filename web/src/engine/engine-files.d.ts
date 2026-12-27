/** Provided by the plugin in tools/engine-files.ts: where the scanner's files are on the site. */
declare module "virtual:engine-files" {
  const engineFiles: {
    /** Folder with Pyodide's files, relative to the site's base address, ending in "/". */
    pyodideDir: string;
    /** skillaudit's released .pyz, relative to the site's base address. */
    pyz: string;
    /** Exact size of each file in bytes, by the same relative address. */
    sizes: Record<string, number>;
  };
  export default engineFiles;
}
