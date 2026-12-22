import type { ReachDirection } from "../types";

// Saved "who can reach X" / "what can P reach" queries, per browser, kept in
// localStorage like the saved views. They hold node names only, never results.

export interface SavedQuery {
  id: string;
  environment: string;
  direction: ReachDirection;
  subject: string;
  label: string;
}

export const SAVED_QUERIES_KEY = "trustmesh-saved-reach-queries";
const LIMIT = 30;

function isSavedQuery(v: unknown): v is SavedQuery {
  if (!v || typeof v !== "object") return false;
  const q = v as Record<string, unknown>;
  return (
    typeof q.id === "string" &&
    typeof q.environment === "string" &&
    (q.direction === "who-can-reach" || q.direction === "what-can") &&
    typeof q.subject === "string" &&
    typeof q.label === "string"
  );
}

export function readSavedQueries(): SavedQuery[] {
  try {
    const raw = localStorage.getItem(SAVED_QUERIES_KEY);
    const parsed: unknown = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed) ? parsed.filter(isSavedQuery) : [];
  } catch {
    return [];
  }
}

function write(queries: SavedQuery[]): void {
  try {
    localStorage.setItem(SAVED_QUERIES_KEY, JSON.stringify(queries.slice(0, LIMIT)));
  } catch {
    // storage disabled: the query simply is not remembered
  }
}

export function queryLabel(direction: ReachDirection, subject: string): string {
  return direction === "who-can-reach" ? `who can reach ${subject}` : `what can ${subject} reach`;
}

/** Save a query (newest first); saving the same query again moves it to the top. */
export function saveQuery(
  environment: string,
  direction: ReachDirection,
  subject: string,
): SavedQuery[] {
  const trimmed = subject.trim();
  const rest = readSavedQueries().filter(
    (q) => !(q.environment === environment && q.direction === direction && q.subject === trimmed),
  );
  const next = [
    {
      id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
      environment,
      direction,
      subject: trimmed,
      label: queryLabel(direction, trimmed),
    },
    ...rest,
  ];
  write(next);
  return next.slice(0, LIMIT);
}

export function removeQuery(id: string): SavedQuery[] {
  const next = readSavedQueries().filter((q) => q.id !== id);
  write(next);
  return next;
}
