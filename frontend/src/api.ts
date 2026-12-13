import type { Report, Timeline } from "./types";

// Load data either from a running API or, by default, from the bundled offline
// sample so the UI works with no backend. The API is chosen by, in order:
//   1. ?api=http://localhost:8000 (and optionally ?env=<id>) in the URL;
//   2. a <meta name="trustmesh-api" content="same-origin"> tag, which the server
//      adds when it serves this console itself (trustmesh serve --ui).

const TIMEOUT_MS = 12000;

/** sessionStorage key for the API key: per browser tab, gone when it closes. */
export const API_KEY_STORAGE = "trustmesh.apiKey";
/** Window event fired when the API rejects the request for authentication. */
export const AUTH_REQUIRED_EVENT = "trustmesh:auth-required";

/** The API rejected the request: no key, or a wrong one (HTTP 401). */
export class AuthRequiredError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AuthRequiredError";
  }
}

function params() {
  return new URLSearchParams(window.location.search);
}

/** Whether the UI is pointed at a live API (vs. the bundled offline sample). */
export function isApiMode(): boolean {
  return apiBase() !== null;
}

/** The environment / scenario id in use. */
export function currentEnv(): string {
  return params().get("env") ?? "starter-org";
}

/** The API named by the page's trustmesh-api meta tag, if any. */
function metaApiBase(): string | null {
  const meta = document.querySelector<HTMLMetaElement>('meta[name="trustmesh-api"]');
  return meta?.content === "same-origin" ? window.location.origin : null;
}

/** The API base URL (no trailing slash), or null when running offline. */
export function apiBase(): string | null {
  const api = params().get("api");
  if (api) return api.replace(/\/$/, "");
  return metaApiBase();
}

/** The environment to open: ?env=, or else the API's most recently stored one. */
async function resolveEnv(base: string): Promise<string> {
  const env = params().get("env");
  if (env) return env;
  const page = await request<{ environments: { id: string }[] }>(
    `${base}/environments?limit=500`,
    "Environment list",
    { auth: true },
  );
  const latest = page.environments[page.environments.length - 1];
  if (!latest) {
    throw new Error(
      "The API has no environments yet. POST an environment JSON to /environments, then reload.",
    );
  }
  return latest.id;
}

/**
 * The API key for this tab, if one was entered. It lives in sessionStorage only
 * (never localStorage, never the URL), so it is scoped to the tab and is
 * discarded when the tab closes.
 */
export function getApiKey(): string | null {
  try {
    const key = window.sessionStorage.getItem(API_KEY_STORAGE);
    return key && key.trim() ? key.trim() : null;
  } catch {
    return null; // storage disabled (privacy mode)
  }
}

/** Store (or, with null or empty, forget) the API key for this tab. */
export function setApiKey(key: string | null): void {
  try {
    if (key && key.trim()) window.sessionStorage.setItem(API_KEY_STORAGE, key.trim());
    else window.sessionStorage.removeItem(API_KEY_STORAGE);
  } catch {
    // storage disabled: the key simply is not remembered
  }
}

/** Request headers that authenticate against the API, when a key is set. */
export function authHeaders(): Record<string, string> {
  const key = getApiKey();
  return key ? { "X-API-Key": key } : {};
}

function signalAuthRequired(url: string): void {
  window.dispatchEvent(new CustomEvent(AUTH_REQUIRED_EVENT, { detail: { url } }));
}

/** Turn a non-OK response into a clear error (and signal 401s to the UI). */
function responseError(response: Response, what: string, url: string): Error {
  if (response.status === 401) {
    signalAuthRequired(url);
    return new AuthRequiredError(
      getApiKey()
        ? `${what}: the API rejected the API key (HTTP 401). Enter a valid key.`
        : `${what}: this API requires an API key (HTTP 401).`,
    );
  }
  if (response.status === 429) {
    const retry = response.headers.get("Retry-After");
    return new Error(
      `${what}: rate limited by the API (HTTP 429)${retry ? `; retry in ${retry}s` : ""}.`,
    );
  }
  return new Error(`${what} request failed (HTTP ${response.status}) from ${url}`);
}

async function request<T>(
  url: string,
  what: string,
  init: RequestInit & { auth: boolean },
): Promise<T> {
  const { auth, headers, ...rest } = init;
  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const response = await fetch(url, {
      ...rest,
      headers: { ...(headers as Record<string, string> | undefined), ...(auth ? authHeaders() : {}) },
      signal: controller.signal,
    });
    if (!response.ok) throw responseError(response, what, url);
    return (await response.json()) as T;
  } catch (err) {
    if (err instanceof DOMException && err.name === "AbortError") {
      throw new Error(`${what} timed out after ${TIMEOUT_MS / 1000}s (${url})`);
    }
    if (err instanceof SyntaxError) {
      throw new Error(`${what} returned malformed JSON from ${url}`);
    }
    if (err instanceof TypeError) {
      throw new Error(`Could not reach ${url}. Is the API running and CORS allowed?`);
    }
    throw err;
  } finally {
    window.clearTimeout(timer);
  }
}

export async function loadReport(): Promise<Report> {
  const base = apiBase();
  if (!base) return request<Report>("sample.json", "Report", { auth: false });
  const env = await resolveEnv(base);
  return request<Report>(`${base}/environments/${encodeURIComponent(env)}/report`, "Report", {
    auth: true,
  });
}

/** POST an Azure or GCP export to the API and return its report payload. */
export async function loadCloudReport(
  cloud: "azure" | "gcp",
  exportObj: unknown,
): Promise<Report> {
  const base = apiBase();
  if (!base) {
    throw new Error(
      "Cloud analysis needs the live API. Open the console with ?api=http://localhost:8000",
    );
  }
  return request<Report>(`${base}/clouds/${cloud}/report`, "Cloud report", {
    auth: true,
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(exportObj),
  });
}

export async function loadTimeline(): Promise<Timeline> {
  const base = apiBase();
  const scenario = currentEnv();
  if (!base) return request<Timeline>("timeline.json", "Timeline", { auth: false });
  return request<Timeline>(`${base}/timelines/${encodeURIComponent(scenario)}`, "Timeline", {
    auth: true,
  });
}
