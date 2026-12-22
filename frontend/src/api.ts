import type {
  AuditPage,
  Integration,
  ReachDirection,
  ReachResult,
  Report,
  Schedule,
  Timeline,
} from "./types";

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

/** The problem+json `detail` of an error response, when it has one. */
async function errorDetail(response: Response): Promise<string | null> {
  try {
    const body = (await response.clone().json()) as { detail?: unknown };
    if (typeof body.detail === "string") return body.detail;
    if (Array.isArray(body.detail)) {
      return body.detail
        .map((d) => (d && typeof d === "object" && "msg" in d ? String(d.msg) : String(d)))
        .join("; ");
    }
  } catch {
    // not JSON: fall back to the status line
  }
  return null;
}

/** Turn a non-OK response into a clear error (and signal 401s to the UI). */
function responseError(
  response: Response,
  what: string,
  url: string,
  detail: string | null = null,
): Error {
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
  if (detail) return new Error(`${what}: ${detail} (HTTP ${response.status})`);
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
    if (!response.ok) {
      const detail = response.status === 401 ? null : await errorDetail(response);
      throw responseError(response, what, url, detail);
    }
    if (response.status === 204) return undefined as T;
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

/** The offline sample bundles, chosen with ?sample= when no API is connected. */
export const SAMPLES = {
  starter: { file: "sample.json", label: "Starter org (AWS)" },
  usage: { file: "usage.json", label: "Starter org with CloudTrail usage" },
  federated: { file: "federated.json", label: "EKS + IRSA (federated)" },
} as const;

export type SampleId = keyof typeof SAMPLES;

/** The offline sample in use: ?sample=, or the starter org. */
export function currentSample(): SampleId {
  const wanted = params().get("sample");
  return wanted && wanted in SAMPLES ? (wanted as SampleId) : "starter";
}

export async function loadReport(): Promise<Report> {
  const base = apiBase();
  if (!base) return request<Report>(SAMPLES[currentSample()].file, "Report", { auth: false });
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

/** The API base, or a clear error for features that only exist with a live API. */
function requireApi(feature: string): string {
  const base = apiBase();
  if (!base) {
    throw new Error(`${feature} needs the live API. Open the console with ?api=http://localhost:8000`);
  }
  return base;
}

function jsonBody(method: string, body: unknown): RequestInit & { auth: boolean } {
  return {
    auth: true,
    method,
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  };
}

const enc = encodeURIComponent;

/** Who can reach `subject`, or what it can reach, as the server computes it. */
export async function queryReach(
  environmentId: string,
  direction: ReachDirection,
  subject: string,
): Promise<ReachResult> {
  const base = requireApi("Reach queries");
  const param = direction === "who-can-reach" ? "target" : "source";
  return request<ReachResult>(
    `${base}/environments/${enc(environmentId)}/query/reach?${param}=${enc(subject)}`,
    "Reach query",
    { auth: true },
  );
}

export interface ScheduleCreate {
  environment_id: string;
  cron: string;
  name?: string;
  enabled?: boolean;
}

export async function listSchedules(): Promise<Schedule[]> {
  const base = requireApi("Schedules");
  const page = await request<{ schedules: Schedule[] }>(`${base}/schedules`, "Schedules", {
    auth: true,
  });
  return page.schedules;
}

export async function createSchedule(body: ScheduleCreate): Promise<Schedule> {
  const base = requireApi("Schedules");
  return request<Schedule>(`${base}/schedules`, "Create schedule", jsonBody("POST", body));
}

export async function updateSchedule(
  id: string,
  patch: Partial<Pick<Schedule, "cron" | "name" | "enabled">>,
): Promise<Schedule> {
  const base = requireApi("Schedules");
  return request<Schedule>(`${base}/schedules/${enc(id)}`, "Update schedule", jsonBody("PATCH", patch));
}

export async function deleteSchedule(id: string): Promise<void> {
  const base = requireApi("Schedules");
  await request<void>(`${base}/schedules/${enc(id)}`, "Delete schedule", {
    auth: true,
    method: "DELETE",
  });
}

export async function runSchedule(id: string): Promise<Record<string, unknown>> {
  const base = requireApi("Schedules");
  return request<Record<string, unknown>>(`${base}/schedules/${enc(id)}/run`, "Run schedule", {
    auth: true,
    method: "POST",
  });
}

export interface IntegrationCreate {
  kind: string;
  name: string;
  config: Record<string, string>;
  min_severity: string;
  renotify_days: number;
}

export async function listIntegrations(): Promise<Integration[]> {
  const base = requireApi("Integrations");
  const page = await request<{ integrations: Integration[] }>(
    `${base}/integrations`,
    "Integrations",
    { auth: true },
  );
  return page.integrations;
}

export async function createIntegration(body: IntegrationCreate): Promise<Integration> {
  const base = requireApi("Integrations");
  return request<Integration>(`${base}/integrations`, "Create integration", jsonBody("POST", body));
}

export async function deleteIntegration(id: string): Promise<void> {
  const base = requireApi("Integrations");
  await request<void>(`${base}/integrations/${enc(id)}`, "Delete integration", {
    auth: true,
    method: "DELETE",
  });
}

export async function testIntegration(id: string): Promise<{ ok: boolean; error: string | null }> {
  const base = requireApi("Integrations");
  return request<{ ok: boolean; error: string | null }>(
    `${base}/integrations/${enc(id)}/test`,
    "Test integration",
    { auth: true, method: "POST" },
  );
}

/** One page of the caller's audit trail, newest first. */
export async function listAudit(limit = 50, offset = 0): Promise<AuditPage> {
  const base = requireApi("The audit log");
  return request<AuditPage>(`${base}/audit?limit=${limit}&offset=${offset}`, "Audit log", {
    auth: true,
  });
}
