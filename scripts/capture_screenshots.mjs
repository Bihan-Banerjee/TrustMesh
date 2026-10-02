// Capture screenshots of the TrustMesh UI into docs/screenshots/.
//
//   cd frontend && npm run build && cd ..
//   npm --prefix frontend i -D playwright
//   npx --prefix frontend playwright install chromium
//   node scripts/capture_screenshots.mjs
//
// Serves the built frontend/dist over http (so sample.json / timeline.json load)
// and drives a headless Chromium through the landing page and the console views.
// The app uses a hash router, so routes are /#/ and /#/console.

import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { existsSync, mkdirSync } from "node:fs";
import { extname, join, resolve } from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const ROOT = resolve(fileURLToPath(new URL("..", import.meta.url)));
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
      res.writeHead(200, {
        "content-type": TYPES[extname(file)] ?? "application/octet-stream",
      });
      res.end(data);
    } catch {
      // single-page app: fall back to index.html for unknown paths
      try {
        const data = await readFile(join(DIST, "index.html"));
        res.writeHead(200, { "content-type": "text/html" });
        res.end(data);
      } catch {
        res.writeHead(404);
        res.end("not found");
      }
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
  // Keep animations still so screenshots are deterministic.
  await page.emulateMedia({ reducedMotion: "reduce" });
  const base = `http://localhost:${PORT}/`;
  const shot = (name) => page.screenshot({ path: join(OUT, `${name}.png`) });
  // Hide the custom cursor and trail on every navigation so they never appear in
  // a screenshot where Playwright last clicked.
  await page.addInitScript(() => {
    const hide = () => {
      const s = document.createElement("style");
      s.textContent = ".cursor-dot,.cursor-ring,.mouse-trail{display:none!important}";
      document.head?.appendChild(s);
    };
    if (document.head) hide();
    else document.addEventListener("DOMContentLoaded", hide);
  });

  // Landing page.
  await page.goto(base, { waitUntil: "networkidle" });
  await page.getByText("Map Every Cloud Identity.").waitFor({ timeout: 15000 });
  await page.waitForTimeout(1200);
  await shot("landing");

  // Console: 2D topology explorer.
  await page.goto(`${base}#/console`, { waitUntil: "networkidle" });
  await page.waitForSelector(".sigma-container canvas", { timeout: 15000 });
  await page.waitForTimeout(1500);
  await shot("graph-explorer");

  // 3D topology subtab.
  await page.getByRole("tab", { name: /3D Topology/ }).click();
  await page.waitForTimeout(2500);
  await shot("topology-3d");

  const nav = async (label) => {
    await page.getByRole("button", { name: new RegExp(label) }).first().click();
    await page.waitForTimeout(1500);
  };

  // Attack Scenarios (3D attack path).
  await nav("Attack Scenarios");
  await page.waitForTimeout(1500);
  await shot("attack-path-3d");

  // Findings.
  await nav("Findings & Flaws");
  await shot("findings");

  // Remediation dashboard.
  await nav("Remediation");
  await shot("dashboard");

  // Timeline.
  await nav("Timeline");
  await page.waitForTimeout(1000);
  await shot("timeline");

  await browser.close();
  server.close();
  console.log(`wrote screenshots to ${OUT}`);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
