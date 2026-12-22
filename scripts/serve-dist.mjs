// A tiny static server for the built frontend (frontend/dist), shared by the
// browser checks (a11y-check.mjs, e2e-smoke.mjs). Unknown paths fall back to
// index.html, like the hash-routed console expects.

import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { extname, join, normalize, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

export const ROOT = resolve(fileURLToPath(new URL("..", import.meta.url)));
export const DIST = join(ROOT, "frontend", "dist");

const TYPES = {
  ".html": "text/html",
  ".js": "text/javascript",
  ".css": "text/css",
  ".json": "application/json",
  ".svg": "image/svg+xml",
  ".woff": "font/woff",
  ".woff2": "font/woff2",
};

/** Start serving `dir` on `port`; resolves to the server once it listens. */
export function serveDist(port, dir = DIST) {
  const server = createServer(async (req, res) => {
    let path = decodeURIComponent((req.url ?? "/").split("?")[0]);
    if (path === "/") path = "/index.html";
    const file = normalize(join(dir, path));
    // never serve anything outside the dist folder
    const inside = file === dir || file.startsWith(dir + sep);
    try {
      if (!inside) throw new Error("outside dist");
      const data = await readFile(file);
      res.writeHead(200, { "content-type": TYPES[extname(file)] ?? "application/octet-stream" });
      res.end(data);
    } catch {
      try {
        const data = await readFile(join(dir, "index.html"));
        res.writeHead(200, { "content-type": "text/html" });
        res.end(data);
      } catch {
        res.writeHead(404);
        res.end("not found");
      }
    }
  });
  return new Promise((r) => server.listen(port, () => r(server)));
}
