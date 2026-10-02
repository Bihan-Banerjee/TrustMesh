// Accessibility smoke check: serve the built frontend, run axe-core against the
// landing page and the console, and fail on serious or critical violations.
//
//   cd frontend && npm run build && cd ..
//   npm --prefix frontend i -D playwright @axe-core/playwright
//   npx --prefix frontend playwright install chromium
//   node scripts/a11y-check.mjs

import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { extname, join, resolve } from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const ROOT = resolve(fileURLToPath(new URL("..", import.meta.url)));
const require = createRequire(join(ROOT, "frontend", "package.json"));
const { chromium } = require("playwright");
const AxeBuilder = require("@axe-core/playwright").default;
const DIST = join(ROOT, "frontend", "dist");
const PORT = 4179;
const FAIL_IMPACTS = new Set(["serious", "critical"]);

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
      const data = await readFile(join(DIST, path));
      res.writeHead(200, {
        "content-type": TYPES[extname(path)] ?? "application/octet-stream",
      });
      res.end(data);
    } catch {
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

async function audit(page, url, name) {
  await page.goto(url, { waitUntil: "networkidle" });
  await page.waitForTimeout(1500);
  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa"])
    .analyze();
  const blocking = results.violations.filter((v) => FAIL_IMPACTS.has(v.impact));
  console.log(`\n=== ${name} (${url}) ===`);
  if (results.violations.length === 0) {
    console.log("  no violations");
  }
  for (const v of results.violations) {
    const flag = FAIL_IMPACTS.has(v.impact) ? "FAIL" : "warn";
    console.log(`  [${flag}] ${v.impact}: ${v.id} (${v.nodes.length}) - ${v.help}`);
  }
  return blocking.length;
}

async function main() {
  if (!existsSync(DIST)) {
    throw new Error("frontend/dist not found; run 'npm run build' in frontend/ first");
  }
  const server = serve();
  await new Promise((r) => server.listen(PORT, r));
  const browser = await chromium.launch();
  const context = await browser.newContext({
    viewport: { width: 1440, height: 900 },
    reducedMotion: "reduce",
  });
  const page = await context.newPage();
  const base = `http://localhost:${PORT}/`;

  let failures = 0;
  failures += await audit(page, base, "landing");
  failures += await audit(page, `${base}#/console`, "console");

  await browser.close();
  server.close();

  if (failures > 0) {
    console.error(`\n${failures} serious/critical accessibility violation(s).`);
    process.exit(1);
  }
  console.log("\naccessibility check passed (no serious/critical violations).");
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
