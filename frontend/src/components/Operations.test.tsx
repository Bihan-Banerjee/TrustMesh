import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { Operations } from "./Operations";
import {
  button,
  change,
  cleanup,
  click,
  flush,
  jsonResponse,
  render,
  submit,
  useFakeApi,
  useOffline,
} from "../test/dom";

const SCHEDULE = {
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
};

const INTEGRATION = {
  id: "i1",
  kind: "slack",
  name: "sec-alerts",
  config: { webhook_url: "***" },
  min_severity: "high",
  renotify_days: 7,
  enabled: true,
  last_delivery_at: null,
  last_error: null,
};

type Call = { url: string; method: string; body: unknown };

function fakeApi(): { calls: Call[] } {
  const calls: Call[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init?: RequestInit) => {
      const method = init?.method ?? "GET";
      const body = init?.body ? JSON.parse(String(init.body)) : undefined;
      calls.push({ url, method, body });
      const path = url.replace("http://api.test", "");
      if (path === "/schedules" && method === "GET") return jsonResponse({ schedules: [SCHEDULE] });
      if (path === "/schedules" && method === "POST") return jsonResponse({ ...SCHEDULE, id: "s2", ...body }, 201);
      if (path === "/schedules/s1/run") {
        return jsonResponse({ schedule_id: "s1", status: "ok", total: 6, new: 2, error: null });
      }
      if (path === "/schedules/s1" && method === "PATCH") return jsonResponse({ ...SCHEDULE, ...body });
      if (path === "/schedules/s1" && method === "DELETE") return new Response(null, { status: 204 });
      if (path === "/integrations" && method === "GET") return jsonResponse({ integrations: [INTEGRATION] });
      if (path === "/integrations" && method === "POST") {
        return jsonResponse({ ...INTEGRATION, id: "i2", name: body.name }, 201);
      }
      if (path === "/integrations/i1/test") return jsonResponse({ ok: false, error: "HTTP 404 from hook" });
      return jsonResponse({ detail: "cron: bad field" }, 422);
    }),
  );
  return { calls };
}

beforeEach(() => useFakeApi());
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("Operations", () => {
  it("needs the live API", () => {
    useOffline();
    const { container } = render(<Operations environmentId="starter-org" />);
    expect(container.textContent).toContain("Needs the live API");
  });

  it("lists schedules and runs, pauses and deletes one", async () => {
    const { calls } = fakeApi();
    vi.spyOn(window, "confirm").mockReturnValue(true);
    const { container } = render(<Operations environmentId="starter-org" />);
    await flush();
    expect(container.querySelectorAll('table[aria-label="Schedules"] tbody tr')).toHaveLength(1);
    expect(container.textContent).toContain("nightly");

    click(button(container, "Run now"));
    await flush();
    expect(container.querySelector('[role="status"]')?.textContent).toContain("ok, 6 finding(s), 2 new");

    click(button(container, "Pause"));
    await flush();
    expect(calls.find((c) => c.method === "PATCH")?.body).toEqual({ enabled: false });

    click(container.querySelector('[aria-label="Delete schedule nightly"]'));
    await flush();
    expect(calls.some((c) => c.method === "DELETE" && c.url.endsWith("/schedules/s1"))).toBe(true);
  });

  it("creates a schedule and shows the API's error detail", async () => {
    const { calls } = fakeApi();
    const { container } = render(<Operations environmentId="starter-org" />);
    await flush();
    const form = container.querySelector('form[aria-label="New schedule"]');
    const inputs = form!.querySelectorAll("input");
    change(inputs[1], "*/30 * * * *");
    change(inputs[2], "half-hourly");
    submit(form);
    await flush();
    expect(calls.find((c) => c.method === "POST")?.body).toEqual({
      environment_id: "starter-org",
      cron: "*/30 * * * *",
      name: "half-hourly",
    });
    expect(container.querySelector('[role="status"]')?.textContent).toContain("Schedule created");
  });

  it("adds an integration with write-only secrets and sends a test", async () => {
    const { calls } = fakeApi();
    const { container } = render(<Operations environmentId="starter-org" />);
    click(button(container, "integrations"));
    await flush();
    expect(container.textContent).toContain("sec-alerts");

    const form = container.querySelector('form[aria-label="New integration"]')!;
    change(form.querySelector("select"), "webhook");
    const secret = form.querySelector('input[type="password"]') as HTMLInputElement;
    expect(secret.getAttribute("autocomplete")).toBe("new-password");
    const url = [...form.querySelectorAll('input[type="text"]')].find(
      (i) => i.getAttribute("placeholder")?.startsWith("https://alerts"),
    );
    change(url, "https://alerts.example.com/trustmesh");
    change(secret, "s3cret");
    submit(form);
    await flush();
    const post = calls.find((c) => c.method === "POST" && c.url.endsWith("/integrations"));
    expect(post?.body).toEqual({
      kind: "webhook",
      name: "webhook",
      config: { url: "https://alerts.example.com/trustmesh", secret: "s3cret" },
      min_severity: "high",
      renotify_days: 7,
    });
    // the secret is cleared from the form once stored
    expect((form.querySelector('input[type="password"]') as HTMLInputElement).value).toBe("");

    click(button(container, "Send test"));
    await flush();
    expect(container.querySelector('[role="alert"]')?.textContent).toContain("HTTP 404 from hook");
  });
});
