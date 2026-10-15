import type { Report, Timeline } from "./types";

// Load data either from a running API (pass ?api=http://localhost:8000 and
// optionally ?env=<id>) or, by default, from the bundled offline sample so the
// UI works with no backend.

const TIMEOUT_MS = 12000;

function params() {
  return new URLSearchParams(window.location.search);
}

/** Whether the UI is pointed at a live API (vs. the bundled offline sample). */
export function isApiMode(): boolean {
  return params().get("api") !== null;
}

/** The environment / scenario id in use. */
export function currentEnv(): string {
  return params().get("env") ?? "starter-org";
}

/** The API base URL (no trailing slash), or null when running offline. */
export function apiBase(): string | null {
  const api = params().get("api");
  return api ? api.replace(/\/$/, "") : null;
}

async function fetchJson<T>(url: string, what: string): Promise<T> {
  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const response = await fetch(url, { signal: controller.signal });
    if (!response.ok) {
      throw new Error(`${what} request failed (HTTP ${response.status}) from ${url}`);
    }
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
  const api = params().get("api");
  const env = currentEnv();
  const url = api ? `${api.replace(/\/$/, "")}/environments/${env}/report` : "sample.json";
  return fetchJson<Report>(url, "Report");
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
  const url = `${base}/clouds/${cloud}/report`;
  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const response = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(exportObj),
      signal: controller.signal,
    });
    if (!response.ok) {
      throw new Error(`Cloud report failed (HTTP ${response.status}) from ${url}`);
    }
    return (await response.json()) as Report;
  } catch (err) {
    if (err instanceof DOMException && err.name === "AbortError") {
      throw new Error(`Cloud report timed out after ${TIMEOUT_MS / 1000}s (${url})`);
    }
    if (err instanceof TypeError) {
      throw new Error(`Could not reach ${url}. Is the API running and CORS allowed?`);
    }
    throw err;
  } finally {
    window.clearTimeout(timer);
  }
}

export async function loadTimeline(): Promise<Timeline> {
  const api = params().get("api");
  const scenario = currentEnv();
  const url = api ? `${api.replace(/\/$/, "")}/timelines/${scenario}` : "timeline.json";
  return fetchJson<Timeline>(url, "Timeline");
}
