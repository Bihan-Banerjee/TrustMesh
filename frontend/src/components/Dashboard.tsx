import { useState } from "react";
import type { Report } from "../types";
import { shortName } from "../types";

interface Props {
  report: Report;
}

const SEV_COLOR: Record<string, string> = {
  critical: "#ff5d5d",
  high: "#ff9f43",
  medium: "#ffd23f",
  low: "#7bd88f",
};

export function Dashboard({ report }: Props) {
  const [after, setAfter] = useState(false);
  const rem = report.remediation;
  const current = after ? rem.final_paths : rem.initial_paths;
  const maxPaths = Math.max(rem.initial_paths, 1);

  const severities = ["critical", "high", "medium", "low"];
  const maxSev = Math.max(1, ...severities.map((s) => report.severity_counts[s] ?? 0));

  return (
    <div className="dashboard">
      <div className="grid">
        <Stat label="Escalation findings" value={report.findings.length} />
        <Stat label="Sensitive-access findings" value={report.sensitive_access.length} />
        <Stat label="Graph nodes" value={report.graph.nodes.length} />
        <Stat label="Graph edges" value={report.graph.edges.length} />
      </div>

      <div className="card">
        <h3>Findings by severity</h3>
        <div className="bars">
          {severities.map((s) => {
            const count = report.severity_counts[s] ?? 0;
            return (
              <div key={s} style={{ textAlign: "center" }}>
                <div
                  className="bar"
                  style={{
                    height: `${(count / maxSev) * 100}px`,
                    background: SEV_COLOR[s],
                  }}
                >
                  {count > 0 ? count : ""}
                </div>
                <div className="muted" style={{ marginTop: 6 }}>
                  {s}
                </div>
              </div>
            );
          })}
        </div>
      </div>

      <div className="card">
        <h3>Remediation simulation</h3>
        <div className="toggle">
          <button className={after ? "" : "active"} onClick={() => setAfter(false)}>
            Before
          </button>
          <button className={after ? "active" : ""} onClick={() => setAfter(true)}>
            After remediation
          </button>
        </div>
        <div style={{ display: "flex", gap: 30, alignItems: "flex-end" }}>
          <div className="bars" style={{ height: 140 }}>
            <div style={{ textAlign: "center" }}>
              <div
                className="bar"
                style={{
                  height: `${(current / maxPaths) * 130}px`,
                  background: after ? "#7bd88f" : "#ff5d5d",
                  width: 90,
                }}
              >
                {current}
              </div>
              <div className="muted" style={{ marginTop: 6 }}>
                escalation paths
              </div>
            </div>
          </div>
          <div>
            <div className="big-number">{rem.reduction_pct}%</div>
            <div className="muted">
              reduction: {rem.initial_paths} to {rem.final_paths} paths across{" "}
              {rem.steps.length} targeted edits
            </div>
          </div>
        </div>

        <table style={{ marginTop: 16 }}>
          <thead>
            <tr>
              <th>edit</th>
              <th>paths after</th>
              <th>eliminated</th>
            </tr>
          </thead>
          <tbody>
            {rem.steps.map((step, i) => (
              <tr key={i}>
                <td>{step.edit}</td>
                <td>{step.paths_after}</td>
                <td>{step.paths_eliminated}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="card">
        <h3>Top findings</h3>
        <table>
          <thead>
            <tr>
              <th>risk</th>
              <th>severity</th>
              <th>conf</th>
              <th>source</th>
              <th>target</th>
              <th>techniques</th>
            </tr>
          </thead>
          <tbody>
            {report.findings.slice(0, 10).map((f) => (
              <tr key={f.signature.join(">")}>
                <td>{f.risk_score.toFixed(0)}</td>
                <td>
                  <span className={`sev ${f.severity}`}>{f.severity}</span>
                </td>
                <td>{f.confidence.toFixed(2)}</td>
                <td>{shortName(f.source_id)}</td>
                <td>{shortName(f.target_id)}</td>
                <td>{f.technique_ids.join(", ")}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function Stat({ label, value }: { label: string; value: number }) {
  return (
    <div className="card" style={{ textAlign: "center" }}>
      <div className="big-number">{value}</div>
      <div className="muted">{label}</div>
    </div>
  );
}
