import { useCallback, useEffect, useState } from "react";
import { isApiMode, listAudit } from "../api";
import type { AuditPage } from "../types";
import { EmptyState } from "./EmptyState";
import { Icon } from "../lib/icons";

// The caller's audit trail from GET /audit: every API request the tenant made,
// newest first, with the key id (never the key), route template and status.

export const AUDIT_PAGE_SIZE = 50;

function statusClass(status: number): string {
  if (status >= 500) return "critical";
  if (status >= 400) return "high";
  if (status >= 300) return "medium";
  return "low";
}

export function AuditLog() {
  const [page, setPage] = useState(0);
  const [data, setData] = useState<AuditPage | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState("");

  const load = useCallback(() => {
    setError(null);
    listAudit(AUDIT_PAGE_SIZE, page * AUDIT_PAGE_SIZE).then(setData, (e) =>
      setError(e instanceof Error ? e.message : String(e)),
    );
  }, [page]);

  useEffect(() => {
    if (isApiMode()) load();
  }, [load]);

  if (!isApiMode()) {
    return (
      <>
        <div className="view-head">
          <h2>Audit Log</h2>
        </div>
        <EmptyState
          icon="activity"
          title="Needs the live API"
          message="The audit log records requests to the TrustMesh API. Open the console with ?api=http://localhost:8000 to read it."
        />
      </>
    );
  }

  const q = filter.trim().toLowerCase();
  const events = (data?.events ?? []).filter(
    (e) =>
      !q ||
      [e.method, e.route, String(e.status), e.environment_id ?? "", e.key_id ?? "", e.request_id ?? ""].some(
        (v) => v.toLowerCase().includes(q),
      ),
  );
  const pageCount = data ? Math.max(1, Math.ceil(data.total / AUDIT_PAGE_SIZE)) : 1;

  return (
    <>
      <div className="view-head">
        <h2>Audit Log</h2>
      </div>
      <p className="view-sub">
        Requests made with this tenant's API keys, newest first. Keys appear only as their
        non-secret id.
      </p>
      {error && (
        <p className="reach-error" role="alert">
          <Icon name="warn" /> {error}
        </p>
      )}
      <div className="card">
        <div className="list-toolbar">
          <span className="muted mono" style={{ fontSize: 12 }}>
            {data ? `${data.total} event${data.total === 1 ? "" : "s"}` : "loading..."}
          </span>
          <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
            <input
              type="search"
              aria-label="Filter this page"
              placeholder="filter this page"
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
            />
            <button className="btn btn-ghost sm" type="button" onClick={load}>
              Refresh
            </button>
          </div>
        </div>
        {data && events.length === 0 ? (
          <p className="muted" style={{ fontSize: 13 }}>
            {data.total === 0 ? "No requests recorded yet." : "Nothing on this page matches."}
          </p>
        ) : (
          <table aria-label="Audit events">
            <thead>
              <tr>
                <th scope="col">time (UTC)</th>
                <th scope="col">request</th>
                <th scope="col">status</th>
                <th scope="col">environment</th>
                <th scope="col">key id</th>
                <th scope="col">ms</th>
              </tr>
            </thead>
            <tbody>
              {events.map((e) => (
                <tr key={String(e.id)}>
                  <td className="mono faint">{e.created_at ? e.created_at.replace("T", " ").slice(0, 19) : "-"}</td>
                  <td className="mono" title={e.request_id ?? undefined}>
                    <span className="faint">{e.method}</span> {e.route}
                  </td>
                  <td>
                    <span className={`sev ${statusClass(e.status)}`}>{e.status}</span>
                  </td>
                  <td className="mono">{e.environment_id ?? "-"}</td>
                  <td className="mono faint">{e.key_id ?? "anonymous"}</td>
                  <td className="mono faint">{e.duration_ms === null ? "-" : Math.round(e.duration_ms)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {pageCount > 1 && (
          <div className="pager">
            <button className="btn btn-ghost sm" disabled={page === 0} onClick={() => setPage(page - 1)}>
              Prev
            </button>
            <span className="mono faint" style={{ fontSize: 12 }}>
              page {page + 1} of {pageCount}
            </span>
            <button
              className="btn btn-ghost sm"
              disabled={page >= pageCount - 1}
              onClick={() => setPage(page + 1)}
            >
              Next
            </button>
          </div>
        )}
      </div>
    </>
  );
}
