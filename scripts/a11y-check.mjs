// Accessibility smoke check: serve the built frontend, run axe-core against the
// landing page and every console view, and fail on serious or critical
// violations.
//
//   cd frontend && npm run build && cd ..
//   npm --prefix frontend i --no-save playwright @axe-core/playwright
//   npx --prefix frontend playwright install chromium
//   node scripts/a11y-check.mjs

import { existsSync } from "node:fs";
import { join } from "node:path";
import { createRequire } from "node:module";
import { DIST, ROOT, serveDist } from "./serve-dist.mjs";

const require = createRequire(join(ROOT, "frontend", "package.json"));
const { chromium } = require("playwright");
const AxeBuilder = require("@axe-core/playwright").default;
const PORT = 4179;
const FAIL_IMPACTS = new Set(["serious", "critical"]);

// The console's views, opened by deep link; the API-only views render their
// offline state here.
const VIEWS = [
  "explorer",
  "findings",
  "sensitive",
  "reach",
  "compliance",
  "remediation",
  "timeline",
  "operations",
  "audit",
];

async function audit(page, url, name) {
  await page.goto(url, { waitUntil: "networkidle" });
  await page.waitForTimeout(1200);
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa"]).analyze();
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
  const server = await serveDist(PORT);
  // PLAYWRIGHT_CHANNEL=chrome|msedge runs an installed browser instead of Playwright's own.
  const channel = process.env.PLAYWRIGHT_CHANNEL;
  const browser = await chromium.launch(channel ? { channel } : {});
  const context = await browser.newContext({
    viewport: { width: 1440, height: 900 },
    reducedMotion: "reduce",
  });
  const page = await context.newPage();
  const base = `http://localhost:${PORT}/`;

  let failures = 0;
  failures += await audit(page, base, "landing");
  for (const view of VIEWS) {
    // a fresh query string per view, so the console mounts again with the deep link
    failures += await audit(page, `${base}?v=${view}#/console?view=${view}`, `console: ${view}`);
  }
  failures += await audit(page, `${base}?sample=federated#/console`, "console: federated sample");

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
