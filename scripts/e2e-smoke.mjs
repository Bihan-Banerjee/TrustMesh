// End-to-end smoke test of the built frontend in a real browser (Playwright):
// the landing page, every console view offline, the offline samples (federated
// styling, CloudTrail usage overlay), reach queries, the API-key dialog, and the
// API-only screens against a mocked API. Fails on any assertion, page error or
// console error.
//
//   cd frontend && npm run build && cd ..
//   npm --prefix frontend i --no-save playwright
//   npx --prefix frontend playwright install chromium
//   node scripts/e2e-smoke.mjs

import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { createRequire } from "node:module";
import { DIST, ROOT, serveDist } from "./serve-dist.mjs";

const require = createRequire(join(ROOT, "frontend", "package.json"));
const { chromium } = require("playwright");
const PORT = 4180;
const BASE = `http://localhost:${PORT}/`;
// The mocked API lives under the page's own origin, so no CORS is involved.
const API = `${BASE}api`;
const TEST_KEY = "tm_e2e_smoke_key";

const results = [];

async function step(name, fn) {
  const started = Date.now();
  try {
    await fn();
    results.push({ name, ok: true });
    console.log(`  ok    ${name} (${Date.now() - started} ms)`);
  } catch (err) {
    results.push({ name, ok: false });
    console.log(`  FAIL  ${name}: ${err instanceof Error ? err.message.split("\n")[0] : err}`);
  }
}

function expect(cond, message) {
  if (!cond) throw new Error(message);
}

async function openConsole(page, query, view) {
  const hash = view ? `#/console?view=${view}` : "#/console";
  await page.goto(`${BASE}${query}${hash}`, { waitUntil: "domcontentloaded" });
  await page.waitForSelector("main#main .view", { timeout: 15000 });
}

const NAV = [
  ["Topology Explorer", "Topology Explorer"],
  ["Findings & Flaws", "Findings"],
  ["Sensitive Access", "Sensitive Access"],
  ["Reach Queries", "Reach Queries"],
  ["Compliance", "Compliance Mapping"],
  ["Remediation", "Remediation"],
  ["Timeline", "Timeline"],
  ["Schedules & Alerts", "Schedules & Integrations"],
  ["Audit Log", "Audit Log"],
];

function mockApi(page, sample) {
  const calls = [];
  return page
    .route(`${API}/**`, async (route) => {
      const req = route.request();
      const url = new URL(req.url());
      const path = url.pathname.replace(/^\/api/, "");
      calls.push(`${req.method()} ${path}`);
      const json = (body, status = 200) =>
        route.fulfill({ status, contentType: "application/json", body: JSON.stringify(body) });
      if (req.headers()["x-api-key"] !== TEST_KEY) {
        return json({ title: "Unauthorized", detail: "missing or invalid API key", status: 401 }, 401);
      }
      if (path === "/environments/starter-org/report") return json(sample);
      if (path === "/environments/starter-org/query/reach") {
        return json({
          direction: "who-can-reach",
          subject: url.searchParams.get("target"),
          subject_label: "admin",
          admin: false,
          count: 0,
          hits: [],
        });
      }
      if (path === "/schedules") {
        return json({
          schedules: [
            {
              id: "s1",
              name: "nightly",
              environment_id: "starter-org",
              cron: "0 6 * * *",
              source: { kind: "environment" },
              enabled: true,
              next_run_at: "2026-12-23T06:00:00+00:00",
              last_run_at: null,
              last_status: null,
              last_error: null,
              last_summary: null,
            },
          ],
        });
      }
      if (path === "/integrations") return json({ integrations: [] });
      if (path === "/audit") {
        return json({
          events: [
            {
              id: 1,
              created_at: "2026-12-22T10:00:00+00:00",
              tenant: "acme",
              key_id: "e2e00001",
              method: "GET",
              route: "/environments/{environment_id}/report",
              status: 200,
              environment_id: "starter-org",
              request_id: "req-1",
              client_ip: "127.0.0.1",
              duration_ms: 4,
            },
          ],
          total: 1,
          limit: 50,
          offset: 0,
        });
      }
      return json({ detail: `not mocked: ${req.method()} ${path}` }, 404);
    })
    .then(() => calls);
}

async function main() {
  if (!existsSync(DIST)) {
    throw new Error("frontend/dist not found; run 'npm run build' in frontend/ first");
  }
  const sample = JSON.parse(await readFile(join(DIST, "sample.json"), "utf-8"));
  const server = await serveDist(PORT);
  // PLAYWRIGHT_CHANNEL=chrome|msedge runs an installed browser instead of Playwright's own.
  const channel = process.env.PLAYWRIGHT_CHANNEL;
  const browser = await chromium.launch(channel ? { channel } : {});
  const context = await browser.newContext({
    viewport: { width: 1440, height: 900 },
    reducedMotion: "reduce",
  });
  const page = await context.newPage();
  const problems = [];
  page.on("pageerror", (err) => problems.push(`page error: ${err.message}`));
  page.on("console", (msg) => {
    // A 401 from the mocked API is part of the auth-dialog step.
    if (msg.type() === "error" && !msg.text().includes("401")) problems.push(`console error: ${msg.text()}`);
  });

  console.log("frontend smoke test");

  await step("landing page links to the console", async () => {
    await page.goto(BASE, { waitUntil: "domcontentloaded" });
    expect((await page.title()).includes("TrustMesh"), "title should name TrustMesh");
    await page.getByRole("link", { name: "Launch Web Console" }).first().click();
    await page.waitForSelector("main#main .view", { timeout: 15000 });
    expect(page.url().includes("#/console"), "should be on the console");
  });

  await step("graph explorer renders a canvas and legend", async () => {
    await openConsole(page, "?s=1");
    await page.waitForSelector(".sigma-container canvas", { timeout: 15000 });
    const legend = await page.getByLabel("Graph legend").innerText();
    expect(legend.includes("selected path"), "legend should list the selected path");
  });

  await step("every console view opens from the rail", async () => {
    await openConsole(page, "?s=2");
    for (const [nav, heading] of NAV) {
      await page.getByRole("navigation", { name: "Views" }).getByRole("button", { name: nav }).click();
      await page.getByRole("heading", { level: 2, name: heading }).first().waitFor({ timeout: 10000 });
    }
  });

  await step("findings view lists the sample findings", async () => {
    await openConsole(page, "?s=3", "findings");
    const rows = await page.locator("tr.selectable").count();
    expect(rows === sample.findings.length, `expected ${sample.findings.length} rows, saw ${rows}`);
  });

  await step("reach query runs offline and saves", async () => {
    await openConsole(page, "?s=4", "reach");
    await page.getByPlaceholder("e.g. admin, alice, or a full ARN").fill("admin");
    await page.getByRole("button", { name: "Run query" }).click();
    await page.getByText("4 principals can reach admin").waitFor({ timeout: 5000 });
    await page.getByRole("button", { name: "Save query" }).click();
    await page.getByRole("button", { name: "who can reach admin", exact: true }).waitFor({ timeout: 5000 });
  });

  await step("compliance view maps controls and opens a finding", async () => {
    await openConsole(page, "?s=5", "compliance");
    await page.getByRole("button", { name: "nist-800-53-r5" }).click();
    await page.getByRole("table", { name: "nist-800-53-r5 controls" }).waitFor();
    await page.locator(".related-finding").first().click();
    await page.getByRole("heading", { level: 2, name: "Findings" }).first().waitFor({ timeout: 5000 });
  });

  await step("federated sample is colored by cloud with bridges", async () => {
    await openConsole(page, "?sample=federated");
    await page.waitForSelector(".sigma-container canvas", { timeout: 15000 });
    const legend = await page.getByLabel("Graph legend").innerText();
    expect(legend.includes("Kubernetes") && legend.includes("AWS"), `legend: ${legend}`);
    expect(legend.includes("cross-cloud bridge"), "legend should list bridges");
  });

  await step("usage sample toggles the CloudTrail overlay", async () => {
    await openConsole(page, "?sample=usage");
    const toggle = page.getByRole("button", { name: "usage overlay" });
    await toggle.click();
    expect((await toggle.getAttribute("aria-pressed")) === "true", "overlay should be on");
    const legend = await page.getByLabel("Graph legend").innerText();
    expect(legend.includes("exercised"), `legend: ${legend}`);
  });

  await step("API-only screens explain they need the API offline", async () => {
    await openConsole(page, "?s=6", "operations");
    await page.getByText("Needs the live API").waitFor();
    await openConsole(page, "?s=7", "audit");
    await page.getByText("Needs the live API").waitFor();
  });

  const calls = await mockApi(page, sample);

  await step("a 401 opens the API key dialog and the key unlocks the API", async () => {
    await page.goto(`${BASE}?api=${encodeURIComponent(API)}&env=starter-org#/console`);
    const field = page.getByLabel("API key", { exact: true });
    await field.waitFor({ timeout: 10000 });
    await field.fill(TEST_KEY);
    await field.press("Enter");
    await page.getByText("Live API").first().waitFor({ timeout: 10000 });
    await page.waitForSelector("main#main .view", { timeout: 10000 });
  });

  await step("schedules and the audit log read the API", async () => {
    await page.getByRole("button", { name: "Schedules & Alerts" }).click();
    await page.getByRole("table", { name: "Schedules" }).getByText("nightly").waitFor({ timeout: 5000 });
    await page.getByRole("tab", { name: "integrations" }).click();
    await page.getByText("No integrations yet").waitFor({ timeout: 5000 });
    await page.getByRole("button", { name: "Audit Log" }).click();
    await page.getByRole("table", { name: "Audit events" }).getByText("e2e00001").waitFor({ timeout: 5000 });
    expect(calls.includes("GET /audit"), `API calls: ${calls.join(", ")}`);
  });

  await step("reach queries go to the API in live mode", async () => {
    await page.getByRole("button", { name: "Reach Queries" }).click();
    await page.getByText("Answered by the API").waitFor();
    await page.getByPlaceholder("e.g. admin, alice, or a full ARN").fill("admin");
    await page.getByRole("button", { name: "Run query" }).click();
    await page.getByText("0 principals can reach admin").waitFor({ timeout: 5000 });
    expect(calls.includes("GET /environments/starter-org/query/reach"), `API calls: ${calls.join(", ")}`);
  });

  await step("no page or console errors", async () => {
    expect(problems.length === 0, problems.join(" | "));
  });

  await browser.close();
  server.close();

  const failed = results.filter((r) => !r.ok);
  console.log(`\n${results.length - failed.length} passed, ${failed.length} failed`);
  if (failed.length) process.exit(1);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
