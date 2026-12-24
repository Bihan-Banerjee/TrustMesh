import { afterEach, describe, expect, it, vi } from "vitest";
import { AUDIT_PAGE_SIZE, AuditLog } from "./AuditLog";
import { button, change, cleanup, click, flush, jsonResponse, render, useFakeApi, useOffline } from "../test/dom";

function event(i: number, status = 200) {
  return {
    id: i,
    created_at: "2026-12-22T10:00:00+00:00",
    tenant: "acme",
    key_id: "ab12cd34",
    method: i % 2 ? "POST" : "GET",
    route: "/environments/{environment_id}/report",
    status,
    environment_id: "starter-org",
    request_id: `req-${i}`,
    client_ip: "10.0.0.1",
    duration_ms: 12.4,
  };
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("AuditLog", () => {
  it("needs the live API", () => {
    useOffline();
    const { container } = render(<AuditLog />);
    expect(container.textContent).toContain("Needs the live API");
  });

  it("pages through events and filters the page", async () => {
    useFakeApi();
    const fetchMock = vi.fn(async (url: string) => {
      const offset = Number(new URL(url).searchParams.get("offset"));
      const events = [event(offset + 1, 401), event(offset + 2)];
      return jsonResponse({ events, total: 120, limit: AUDIT_PAGE_SIZE, offset });
    });
    vi.stubGlobal("fetch", fetchMock);
    const { container } = render(<AuditLog />);
    await flush();
    expect(fetchMock.mock.calls[0][0]).toBe("http://api.test/audit?limit=50&offset=0");
    expect(container.textContent).toContain("120 events");
    expect(container.textContent).toContain("page 1 of 3");
    expect(container.querySelector(".sev.high")?.textContent).toBe("401");

    click(button(container, "Next"));
    await flush();
    expect(fetchMock.mock.calls[fetchMock.mock.calls.length - 1][0]).toBe("http://api.test/audit?limit=50&offset=50");
    expect(container.textContent).toContain("page 2 of 3");

    change(container.querySelector('input[type="search"]'), "401");
    expect(container.querySelectorAll('table[aria-label="Audit events"] tbody tr')).toHaveLength(1);
    change(container.querySelector('input[type="search"]'), "zzz");
    expect(container.textContent).toContain("Nothing on this page matches.");
  });

  it("shows an API error", async () => {
    useFakeApi();
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response("nope", { status: 500 })));
    const { container } = render(<AuditLog />);
    await flush();
    expect(container.querySelector('[role="alert"]')?.textContent).toContain("HTTP 500");
  });
});
