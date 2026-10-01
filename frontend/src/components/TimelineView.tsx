import { useCallback, useEffect, useState } from "react";
import { loadTimeline } from "../api";
import type { Timeline } from "../types";
import { shortName } from "../types";
import { Icon } from "../lib/icons";
import { EmptyState } from "./EmptyState";
import { useToast } from "./Toast";

export function TimelineView() {
  const toast = useToast();
  const [timeline, setTimeline] = useState<Timeline | null>(null);
  const [index, setIndex] = useState(0);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(() => {
    setError(null);
    setTimeline(null);
    loadTimeline()
      .then((t) => {
        setTimeline(t);
        setIndex(Math.max(0, t.points.length - 1));
      })
      .catch((e) => {
        const msg = e instanceof Error ? e.message : String(e);
        setError(msg);
        toast.notify({ kind: "error", title: "Could not load timeline", message: msg });
      });
  }, [toast]);

  useEffect(() => {
    load();
  }, [load]);

  if (error) {
    return (
      <EmptyState
        icon="warn"
        title="Could not load timeline"
        message={error}
        action={
          <button className="btn btn-primary" onClick={load}>
            <Icon name="activity" /> Retry
          </button>
        }
      />
    );
  }
  if (!timeline) {
    return (
      <div className="center" role="status">
        Loading timeline...
      </div>
    );
  }
  if (timeline.points.length === 0) {
    return (
      <EmptyState
        icon="clock"
        title="No snapshots"
        message="This scenario has no captured history to scrub through."
      />
    );
  }

  const point = timeline.points[index];
  const maxPaths = Math.max(1, ...timeline.points.map((p) => p.escalation_paths));

  return (
    <>
      <div className="view-head">
        <h2>Attack-Surface Timeline</h2>
      </div>
      <p className="view-sub">
        Scrub through captured snapshots to see how the environment's escalation exposure
        drifted as permissions were added and removed over time.
      </p>

      <div className="card">
        <div className="bars" style={{ height: 150, marginBottom: 18 }}>
          {timeline.points.map((p, i) => (
            <div key={p.captured_at} style={{ textAlign: "center", flex: 1 }}>
              <div
                className="bar"
                style={{
                  height: `${(p.escalation_paths / maxPaths) * 130 + 4}px`,
                  background: i === index ? "#38bdf8" : "#334155",
                  boxShadow: i === index ? "0 0 20px rgba(56,189,248,.5)" : "none",
                  width: "100%",
                  cursor: "pointer",
                }}
                onClick={() => setIndex(i)}
              >
                {p.escalation_paths}
              </div>
              <div className="muted mono" style={{ marginTop: 6, fontSize: 10 }}>
                {p.captured_at.slice(0, 10)}
              </div>
            </div>
          ))}
        </div>

        <input
          type="range"
          min={0}
          max={timeline.points.length - 1}
          value={index}
          onChange={(e) => setIndex(Number(e.target.value))}
          aria-label="Timeline snapshot"
          aria-valuetext={`${point.captured_at.slice(0, 10)}, ${point.escalation_paths} paths`}
          style={{ width: "100%" }}
        />
      </div>

      <div className="grid" style={{ gridTemplateColumns: "repeat(3, 1fr)", margin: "14px 0" }}>
        <div className="metric">
          <div className="v">{point.escalation_paths}</div>
          <div className="k" style={{ marginTop: 6 }}>
            escalation paths
          </div>
        </div>
        <div className="metric">
          <div className="v" style={{ color: "var(--rose-text)" }}>
            +{point.added}
          </div>
          <div className="k" style={{ marginTop: 6 }}>
            new since previous
          </div>
        </div>
        <div className="metric">
          <div className="v" style={{ color: "var(--emerald)" }}>
            -{point.removed}
          </div>
          <div className="k" style={{ marginTop: 6 }}>
            closed since previous
          </div>
        </div>
      </div>

      <div className="card">
        <h3>Findings at {point.captured_at.slice(0, 10)}</h3>
        {point.findings.length === 0 && (
          <p className="muted">No escalation paths at this point in time.</p>
        )}
        {point.findings.length > 0 && (
          <table>
            <thead>
              <tr>
                <th>severity</th>
                <th>source</th>
                <th>target</th>
                <th>techniques</th>
              </tr>
            </thead>
            <tbody>
              {point.findings.map((f) => (
                <tr key={f.signature.join(">")}>
                  <td>
                    <span className={`sev ${f.severity}`}>{f.severity}</span>
                  </td>
                  <td className="mono">{shortName(f.source_id)}</td>
                  <td className="mono">{shortName(f.target_id)}</td>
                  <td className="mono faint">{f.technique_ids.join(", ") || "-"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </>
  );
}
