export const SITE_PORT = 4180;
export const ATTACKER_PORT = 4181;
const PAGE_PORT = 4182;
export const SITE = `http://127.0.0.1:${SITE_PORT}`;
export const ATTACKER = `http://127.0.0.1:${ATTACKER_PORT}`;
/** The site as visitors get it, with the interface. */
export const PAGE = `http://127.0.0.1:${PAGE_PORT}`;
export const SERVE_PAGE = `vite build --outDir build/site --emptyOutDir && vite preview --outDir build/site --host 127.0.0.1 --port ${PAGE_PORT} --strictPort`;
