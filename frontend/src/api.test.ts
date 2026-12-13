import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  API_KEY_STORAGE,
  AUTH_REQUIRED_EVENT,
  AuthRequiredError,
  apiBase,
  authHeaders,
  getApiKey,
  isApiMode,
  loadCloudReport,
  loadReport,
  setApiKey,
} from "./api";

function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", ...headers },
  });
}

function setQuery(query: string) {
  window.history.replaceState(null, "", `/${query}`);
}

describe("API key storage", () => {
  beforeEach(() => {
    window.sessionStorage.clear();
    window.localStorage.clear();
  });

  it("round-trips a trimmed key in sessionStorage only", () => {
    expect(getApiKey()).toBeNull();
    setApiKey("  tm_abc  ");
    expect(getApiKey()).toBe("tm_abc");
    expect(window.sessionStorage.getItem(API_KEY_STORAGE)).toBe("tm_abc");
    expect(window.localStorage.length).toBe(0);
    expect(authHeaders()).toEqual({ "X-API-Key": "tm_abc" });
  });

  it("forgets the key on null or blank", () => {
    setApiKey("tm_abc");
    setApiKey(null);
    expect(getApiKey()).toBeNull();
    setApiKey("tm_abc");
    setApiKey("   ");
    expect(getApiKey()).toBeNull();
    expect(authHeaders()).toEqual({});
  });
});

describe("API requests", () => {
  const fetchMock = vi.fn();

  beforeEach(() => {
    window.sessionStorage.clear();
    fetchMock.mockReset();
    vi.stubGlobal("fetch", fetchMock);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    setQuery("");
  });

  it("sends the API key to the live API", async () => {
    setQuery("?api=http://localhost:8000/&env=my env");
    setApiKey("tm_live");
    fetchMock.mockResolvedValue(jsonResponse({ environment_id: "x" }));

    await loadReport();

    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe("http://localhost:8000/environments/my%20env/report");
    expect((init as RequestInit).headers).toMatchObject({ "X-API-Key": "tm_live" });
  });

  it("never sends the key to the offline sample", async () => {
    setQuery("");
    setApiKey("tm_live");
    fetchMock.mockResolvedValue(jsonResponse({ environment_id: "x" }));

    await loadReport();

    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe("sample.json");
    expect((init as RequestInit).headers).not.toHaveProperty("X-API-Key");
  });

  it("turns a 401 into AuthRequiredError and asks the UI for a key", async () => {
    setQuery("?api=http://localhost:8000");
    fetchMock.mockResolvedValue(jsonResponse({ detail: "invalid or missing API key" }, 401));
    const listener = vi.fn();
    window.addEventListener(AUTH_REQUIRED_EVENT, listener);

    await expect(loadReport()).rejects.toBeInstanceOf(AuthRequiredError);
    expect(listener).toHaveBeenCalledTimes(1);
    window.removeEventListener(AUTH_REQUIRED_EVENT, listener);
  });

  it("explains a 429 with the retry delay", async () => {
    setQuery("?api=http://localhost:8000");
    fetchMock.mockResolvedValue(jsonResponse({}, 429, { "Retry-After": "17" }));

    await expect(loadReport()).rejects.toThrow(/rate limited.*17s/);
  });

  it("posts cloud exports with both content type and key", async () => {
    setQuery("?api=http://localhost:8000");
    setApiKey("tm_cloud");
    fetchMock.mockResolvedValue(jsonResponse({ environment_id: "azure" }));

    await loadCloudReport("azure", { principals: [] });

    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe("http://localhost:8000/clouds/azure/report");
    expect((init as RequestInit).method).toBe("POST");
    expect((init as RequestInit).headers).toMatchObject({
      "Content-Type": "application/json",
      "X-API-Key": "tm_cloud",
    });
  });

  it("refuses cloud analysis when offline", async () => {
    setQuery("");
    await expect(loadCloudReport("gcp", {})).rejects.toThrow(/needs the live API/);
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe("console served by the API (trustmesh serve --ui)", () => {
  const fetchMock = vi.fn();

  function setMeta(content: string | null) {
    document.querySelector('meta[name="trustmesh-api"]')?.remove();
    if (content === null) return;
    const meta = document.createElement("meta");
    meta.name = "trustmesh-api";
    meta.content = content;
    document.head.appendChild(meta);
  }

  beforeEach(() => {
    window.sessionStorage.clear();
    fetchMock.mockReset();
    vi.stubGlobal("fetch", fetchMock);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    setMeta(null);
    setQuery("");
  });

  it("uses its own origin when the server marks the page", () => {
    setQuery("");
    expect(isApiMode()).toBe(false);
    setMeta("same-origin");
    expect(apiBase()).toBe(window.location.origin);
    expect(isApiMode()).toBe(true);
  });

  it("ignores any other meta value", () => {
    setQuery("");
    setMeta("https://elsewhere.example");
    expect(apiBase()).toBeNull();
  });

  it("lets ?api= override the meta tag", () => {
    setMeta("same-origin");
    setQuery("?api=http://localhost:9000/");
    expect(apiBase()).toBe("http://localhost:9000");
  });

  it("opens the most recently stored environment when ?env= is absent", async () => {
    setQuery("");
    setMeta("same-origin");
    setApiKey("tm_ui");
    fetchMock
      .mockResolvedValueOnce(
        jsonResponse({ environments: [{ id: "older" }, { id: "newest env" }], total: 2 }),
      )
      .mockResolvedValueOnce(jsonResponse({ environment_id: "newest env" }));

    await loadReport();

    const origin = window.location.origin;
    expect(fetchMock.mock.calls[0][0]).toBe(`${origin}/environments?limit=500`);
    expect(fetchMock.mock.calls[1][0]).toBe(`${origin}/environments/newest%20env/report`);
    for (const [, init] of fetchMock.mock.calls) {
      expect((init as RequestInit).headers).toMatchObject({ "X-API-Key": "tm_ui" });
    }
  });

  it("says how to add an environment when the API has none", async () => {
    setQuery("");
    setMeta("same-origin");
    fetchMock.mockResolvedValueOnce(jsonResponse({ environments: [], total: 0 }));

    await expect(loadReport()).rejects.toThrow(/no environments yet/);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
});
