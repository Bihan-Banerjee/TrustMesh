import { useState } from "react";
import type { Report } from "../types";
import { shortName } from "../types";
import { Icon } from "../lib/icons";

interface Props {
  report: Report;
}

const SEV_COLOR: Record<string, string> = {
  critical: "#f43f5e",
  high: "#fb923c",
  medium: "#fbbf24",
  low: "#38bdf8",
};

export function Dashboard({ report }: Props) {
  const [after, setAfter] = useState(false);
  const rem = report.remediation;
  const current = after ? rem.final_paths : rem.initial_paths;
  const maxPaths = Math.max(rem.initial_paths, 1);

  const severities = ["critical", "high", "medium", "low"];
  const maxSev = Math.max(1, ...severities.map((s) => report.severity_counts[s] ?? 0));

  return (
    <>
      <div className="view-head">
        <h2>Remediation &amp; Blast Radius</h2>
      </div>
      <p className="view-sub">
        Least-privilege what-if simulation. Each edit is applied to a copy of the graph
        and the analysis is re-run, so the reduction is measured, not estimated.
      </p>

      <div className="metric-row">
        <Metric v={report.findings.length} k="Escalation findings" />
        <Metric v={report.sensitive_access.length} k="Sensitive-access findings" />
        <Metric v={report.graph.nodes.length} k="Graph nodes" />
        <Metric v={report.graph.edges.length} k="Graph edges" />
      </div>

      <div className="stack">
        <div className="card">
          <h3>Findings by severity</h3>
          <div className="bars">
            {severities.map((s) => {
              const count = report.severity_counts[s] ?? 0;
              return (
                <div key={s} style={{ textAlign: "center", width: 72 }}>
                  <div
                    className="bar"
                    style={{
                      height: `${(count / maxSev) * 110 + 4}px`,
                      background: SEV_COLOR[s],
                      width: 72,
                      boxShadow: `0 0 18px ${SEV_COLOR[s]}40`,
                    }}
                  >
                    {count > 0 ? count : ""}
                  </div>
                  <div className="muted" style={{ marginTop: 6, fontSize: 12 }}>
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
          <div style={{ display: "flex", gap: 40, alignItems: "flex-end", flexWrap: "wrap" }}>
            <div className="bars" style={{ height: 150 }}>
              <div style={{ textAlign: "center" }}>
                <div
                  className="bar"
                  style={{
                    height: `${(current / maxPaths) * 140 + 4}px`,
                    background: after ? "#34d399" : "#f43f5e",
                    width: 96,
                    boxShadow: `0 0 22px ${after ? "#34d39955" : "#f43f5e55"}`,
                  }}
                >
                  {current}
                </div>
                <div className="muted" style={{ marginTop: 6, fontSize: 12 }}>
                  escalation paths
                </div>
              </div>
            </div>
            <div>
              <div className="big-number" style={{ color: "var(--emerald)" }}>
                {rem.reduction_pct}%
              </div>
              <div className="muted">
                reduction: {rem.initial_paths} to {rem.final_paths} paths across{" "}
                {rem.steps.length} targeted edits
              </div>
            </div>
          </div>

          <table style={{ marginTop: 18 }}>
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
                  <td className="mono">{step.edit}</td>
                  <td className="mono">{step.paths_after}</td>
                  <td className="mono" style={{ color: "var(--emerald)" }}>
                    {step.paths_eliminated}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <div className="card">
          <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 10 }}>
            <Icon name="chart" style={{ color: "var(--primary)" }} />
            <h3 style={{ margin: 0 }}>Top findings</h3>
          </div>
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
                  <td className="mono">{f.risk_score.toFixed(0)}</td>
                  <td>
                    <span className={`sev ${f.severity}`}>{f.severity}</span>
                  </td>
                  <td className="mono">{f.confidence.toFixed(2)}</td>
                  <td className="mono">{shortName(f.source_id)}</td>
                  <td className="mono">{shortName(f.target_id)}</td>
                  <td className="mono faint">{f.technique_ids.join(", ") || "-"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </>
  );
}

function Metric({ v, k }: { v: number; k: string }) {
  return (
    <div className="metric">
      <div className="v">{v}</div>
      <div className="k" style={{ marginTop: 6 }}>
        {k}
      </div>
    </div>
  );
}
