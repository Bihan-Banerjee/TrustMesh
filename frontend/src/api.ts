import type { Report } from "./types";

// Load the report either from a running API (pass ?api=http://localhost:8000 and
// optionally ?env=<id>) or, by default, from the bundled offline sample so the
// UI works with no backend.
export async function loadReport(): Promise<Report> {
  const params = new URLSearchParams(window.location.search);
  const api = params.get("api");
  const env = params.get("env") ?? "starter-org";

  const url = api ? `${api.replace(/\/$/, "")}/environments/${env}/report` : "sample.json";
  const response = await fetch(url);
  if (!response.ok) {
    throw new Error(`failed to load report from ${url}: ${response.status}`);
  }
  return (await response.json()) as Report;
}
