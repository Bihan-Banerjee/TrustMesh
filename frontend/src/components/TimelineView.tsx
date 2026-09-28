import { useEffect, useState } from "react";
import { loadTimeline } from "../api";
import type { Timeline } from "../types";
import { shortName } from "../types";

const SEV_COLOR: Record<string, string> = {
  critical: "#ff5d5d",
  high: "#ff9f43",
  medium: "#ffd23f",
  low: "#7bd88f",
};

export function TimelineView() {
  const [timeline, setTimeline] = useState<Timeline | null>(null);
  const [index, setIndex] = useState(0);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    loadTimeline()
      .then((t) => {
        setTimeline(t);
        setIndex(t.points.length - 1);
      })
      .catch((e) => setError(String(e)));
  }, []);

  if (error) return <div className="center">Could not load timeline: {error}</div>;
  if (!timeline) return <div className="center">Loading timeline...</div>;

  const point = timeline.points[index];
  const maxPaths = Math.max(1, ...timeline.points.map((p) => p.escalation_paths));

  return (
    <div className="dashboard">
      <div className="card">
        <h3>Attack-surface over time</h3>
        <p className="muted" style={{ marginTop: 0 }}>
          Scrub the timeline to see how the environment's escalation exposure
          changed as permissions were added.
        </p>

        <div className="bars" style={{ height: 140, marginBottom: 16 }}>
          {timeline.points.map((p, i) => (
            <div key={p.captured_at} style={{ textAlign: "center" }}>
              <div
                className="bar"
                style={{
                  height: `${(p.escalation_paths / maxPaths) * 120 + 4}px`,
                  background: i === index ? "#4d8cff" : "#31405c",
                  width: 54,
                  cursor: "pointer",
                }}
                onClick={() => setIndex(i)}
              >
                {p.escalation_paths}
              </div>
              <div className="muted" style={{ marginTop: 6, fontSize: 11 }}>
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
          style={{ width: "100%" }}
        />
      </div>

      <div className="grid" style={{ gridTemplateColumns: "repeat(3, 1fr)" }}>
        <div className="card" style={{ textAlign: "center" }}>
          <div className="big-number">{point.escalation_paths}</div>
          <div className="muted">escalation paths</div>
        </div>
        <div className="card" style={{ textAlign: "center" }}>
          <div className="big-number" style={{ color: "#ff5d5d" }}>+{point.added}</div>
          <div className="muted">new since previous</div>
        </div>
        <div className="card" style={{ textAlign: "center" }}>
          <div className="big-number" style={{ color: "#7bd88f" }}>-{point.removed}</div>
          <div className="muted">closed since previous</div>
        </div>
      </div>

      <div className="card">
        <h3>Findings at {point.captured_at.slice(0, 10)}</h3>
        {point.findings.length === 0 && (
          <p className="muted">No escalation paths at this point in time.</p>
        )}
        <table>
          <tbody>
            {point.findings.map((f) => (
              <tr key={f.signature.join(">")}>
                <td>
                  <span
                    className="sev"
                    style={{ background: SEV_COLOR[f.severity], color: "#05101f" }}
                  >
                    {f.severity}
                  </span>
                </td>
                <td>{shortName(f.source_id)}</td>
                <td className="muted">to</td>
                <td>{shortName(f.target_id)}</td>
                <td className="muted">{f.technique_ids.join(", ")}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
