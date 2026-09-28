// Capture screenshots of the four TrustMesh UI views into docs/screenshots/.
//
//   cd frontend && npm run build && cd ..
//   npm --prefix frontend i -D playwright
//   npx --prefix frontend playwright install chromium
//   node scripts/capture_screenshots.mjs
//
// Serves the built frontend/dist over http (so sample.json / timeline.json load)
// and drives a headless Chromium through each tab.

import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { existsSync, mkdirSync } from "node:fs";
import { extname, join, resolve } from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const ROOT = resolve(fileURLToPath(new URL("..", import.meta.url)));
// Playwright is a dev dependency of the frontend package; resolve it from there
// so this script runs from the repo root without a root-level node_modules.
const require = createRequire(join(ROOT, "frontend", "package.json"));
const { chromium } = require("playwright");
const DIST = join(ROOT, "frontend", "dist");
const OUT = join(ROOT, "docs", "screenshots");
const PORT = 4178;

const TYPES = {
  ".html": "text/html",
  ".js": "text/javascript",
  ".css": "text/css",
  ".json": "application/json",
  ".svg": "image/svg+xml",
};

function serve() {
  return createServer(async (req, res) => {
    try {
      let path = decodeURIComponent(req.url.split("?")[0]);
      if (path === "/") path = "/index.html";
      const file = join(DIST, path);
      const data = await readFile(file);
      res.writeHead(200, { "content-type": TYPES[extname(file)] ?? "application/octet-stream" });
      res.end(data);
    } catch {
      res.writeHead(404);
      res.end("not found");
    }
  });
}

async function main() {
  if (!existsSync(DIST)) {
    throw new Error("frontend/dist not found; run 'npm run build' in frontend/ first");
  }
  mkdirSync(OUT, { recursive: true });

  const server = serve();
  await new Promise((r) => server.listen(PORT, r));

  const browser = await chromium.launch();
  const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
  const base = `http://localhost:${PORT}/`;

  await page.goto(base, { waitUntil: "networkidle" });
  await page.waitForSelector(".sigma-container canvas", { timeout: 15000 });
  await page.waitForTimeout(1200);
  await page.screenshot({ path: join(OUT, "graph-explorer.png") });

  await page.getByText("3D attack path").click();
  await page.waitForTimeout(1500);
  await page.screenshot({ path: join(OUT, "attack-path-3d.png") });

  await page.getByText("Dashboard").click();
  await page.waitForTimeout(800);
  await page.screenshot({ path: join(OUT, "dashboard.png") });

  await page.getByText("Timeline").click();
  await page.waitForTimeout(1000);
  await page.screenshot({ path: join(OUT, "timeline.png") });

  await browser.close();
  server.close();
  console.log(`wrote screenshots to ${OUT}`);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
