import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  SAMPLES,
  createIntegration,
  currentSample,
  deleteSchedule,
  listAudit,
  listSchedules,
  loadReport,
  queryReach,
  setApiKey,
} from "./api";

function jsonResponse(body: unknown, status = 200, type = "application/json") {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": type } });
}

function setQuery(query: string) {
  window.history.replaceState(null, "", `/${query}`);
}

let fetchMock: ReturnType<typeof vi.fn>;

beforeEach(() => {
  window.sessionStorage.clear();
  fetchMock = vi.fn();
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => vi.unstubAllGlobals());

describe("offline samples", () => {
  it("picks the bundle named by ?sample=", async () => {
    setQuery("?sample=federated");
    expect(currentSample()).toBe("federated");
    fetchMock.mockResolvedValueOnce(jsonResponse({ environment_id: "federated" }));
    await loadReport();
    expect(fetchMock.mock.calls[0][0]).toBe(SAMPLES.federated.file);
  });

  it("falls back to the starter org for an unknown sample", () => {
    setQuery("?sample=../../etc/passwd");
    expect(currentSample()).toBe("starter");
    setQuery("");
    expect(currentSample()).toBe("starter");
  });
});

describe("live API calls", () => {
  beforeEach(() => {
    setQuery("?api=http://api.test");
    setApiKey("tm_key");
  });

  it("encodes the reach query and sends the key", async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse({ hits: [] }));
    await queryReach("my env", "who-can-reach", "arn:aws:iam::1:role/a b");
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe(
      "http://api.test/environments/my%20env/query/reach?target=arn%3Aaws%3Aiam%3A%3A1%3Arole%2Fa%20b",
    );
    expect((init as RequestInit).headers).toMatchObject({ "X-API-Key": "tm_key" });
  });

  it("surfaces the problem+json detail of an error", async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse({ title: "Unprocessable", detail: "unknown integration kind 'fax'" }, 422, "application/problem+json"),
    );
    await expect(
      createIntegration({ kind: "fax", name: "x", config: {}, min_severity: "high", renotify_days: 7 }),
    ).rejects.toThrow("Create integration: unknown integration kind 'fax' (HTTP 422)");
  });

  it("joins validation error lists", async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse({ detail: [{ msg: "field required" }, { msg: "bad cron" }] }, 422),
    );
    await expect(listSchedules()).rejects.toThrow("Schedules: field required; bad cron (HTTP 422)");
  });

  it("accepts 204 No Content", async () => {
    fetchMock.mockResolvedValueOnce(new Response(null, { status: 204 }));
    await expect(deleteSchedule("s 1")).resolves.toBeUndefined();
    expect(fetchMock.mock.calls[0][0]).toBe("http://api.test/schedules/s%201");
    expect((fetchMock.mock.calls[0][1] as RequestInit).method).toBe("DELETE");
  });

  it("pages the audit log", async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse({ events: [], total: 0, limit: 25, offset: 75 }));
    await listAudit(25, 75);
    expect(fetchMock.mock.calls[0][0]).toBe("http://api.test/audit?limit=25&offset=75");
  });
});

describe("offline guard", () => {
  it("refuses API-only features without an API", async () => {
    setQuery("");
    await expect(listSchedules()).rejects.toThrow(/needs the live API/);
    await expect(listAudit()).rejects.toThrow(/needs the live API/);
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
