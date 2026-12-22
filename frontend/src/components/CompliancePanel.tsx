import { useMemo, useState } from "react";
import type { ComplianceControl, Report } from "../types";
import { shortName } from "../types";
import { EmptyState } from "./EmptyState";
import { Icon } from "../lib/icons";

// Findings related to each control of CIS AWS Foundations and NIST SP 800-53, as
// the report's `compliance` section maps them. "Clear" means TrustMesh found no
// related escalation path, never that the control is met; the notice says so.

export function CompliancePanel({
  report,
  onOpenFinding,
}: {
  report: Report;
  onOpenFinding: (index: number) => void;
}) {
  const frameworks = useMemo(() => report.compliance ?? [], [report]);
  const [frameworkId, setFrameworkId] = useState(() => frameworks[0]?.framework ?? "");
  const [onlyFindings, setOnlyFindings] = useState(false);
  const [selected, setSelected] = useState<string | null>(null);

  const framework = frameworks.find((f) => f.framework === frameworkId) ?? frameworks[0];
  const findingIndex = useMemo(
    () => new Map(report.findings.map((f, i) => [f.id, i])),
    [report],
  );

  if (!framework) {
    return (
      <>
        <div className="view-head">
          <h2>Compliance Mapping</h2>
        </div>
        <EmptyState
          icon="shieldCheck"
          title="No compliance section"
          message="This report has no compliance mapping. Reports from TrustMesh 1.15 and later include one."
        />
      </>
    );
  }

  const rows = framework.results.filter((c) => !onlyFindings || c.status === "findings");
  const control: ComplianceControl | undefined =
    framework.results.find((c) => c.id === selected) ??
    framework.results.find((c) => c.status === "findings");

  return (
    <>
      <div className="view-head" style={{ flexWrap: "wrap" }}>
        <h2>Compliance Mapping</h2>
        <div className="segmented" role="group" aria-label="Framework">
          {frameworks.map((f) => (
            <button
              key={f.framework}
              type="button"
              className={`seg mono${f.framework === framework.framework ? " active" : ""}`}
              style={{ textTransform: "none" }}
              title={`${f.title} ${f.version}`}
              aria-pressed={f.framework === framework.framework}
              onClick={() => {
                setFrameworkId(f.framework);
                setSelected(null);
              }}
            >
              {f.framework}
            </button>
          ))}
        </div>
      </div>
      <p className="view-sub">
        {framework.title} {framework.version}:{" "}
        <a href={framework.source} target="_blank" rel="noreferrer noopener">
          official source <Icon name="external" />
        </a>
      </p>

      <div className="metric-row">
        <div className="metric">
          <div className="k">controls with findings</div>
          <div className="v" style={{ color: framework.controls_with_findings ? "var(--rose-text)" : undefined }}>
            {framework.controls_with_findings}
          </div>
          <div className="sub">of {framework.results.length} mapped</div>
        </div>
        <div className="metric">
          <div className="k">none found</div>
          <div className="v">{framework.controls_clear}</div>
          <div className="sub">no related path</div>
        </div>
        <div className="metric">
          <div className="k">findings in scope</div>
          <div className="v">{framework.findings_in_scope}</div>
          <div className="sub">of {report.findings.length} total</div>
        </div>
      </div>

      <p className="muted" role="note" style={{ fontSize: 12, margin: "12px 0" }}>
        <Icon name="info" /> {framework.notice}
      </p>

      <div className="grid" style={{ gridTemplateColumns: "minmax(0, 3fr) minmax(0, 2fr)", gap: 14 }}>
        <div className="card">
          <div className="list-toolbar">
            <span className="muted mono" style={{ fontSize: 12 }}>
              {rows.length} control{rows.length === 1 ? "" : "s"}
            </span>
            <label className="faint" style={{ fontSize: 12, display: "flex", gap: 6, alignItems: "center" }}>
              <input
                type="checkbox"
                checked={onlyFindings}
                onChange={(e) => setOnlyFindings(e.target.checked)}
              />
              only controls with findings
            </label>
          </div>
          <table aria-label={`${framework.framework} controls`}>
            <thead>
              <tr>
                <th scope="col">control</th>
                <th scope="col">title</th>
                <th scope="col">status</th>
                <th scope="col">open</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((c) => (
                <tr
                  key={c.id}
                  className={`selectable ${control?.id === c.id ? "active" : ""}`}
                  tabIndex={0}
                  role="button"
                  aria-pressed={control?.id === c.id}
                  aria-label={`${c.id} ${c.title}: ${c.status === "findings" ? `${c.open} open findings` : "none found"}`}
                  onClick={() => setSelected(c.id)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      setSelected(c.id);
                    }
                  }}
                >
                  <td className="mono">{c.id}</td>
                  <td>{c.title}</td>
                  <td>
                    {c.status === "findings" ? (
                      <span className={`sev ${c.max_severity ?? "high"}`}>{c.max_severity ?? "findings"}</span>
                    ) : (
                      <span className="faint mono">none found</span>
                    )}
                  </td>
                  <td className="mono">
                    {c.open}
                    {c.suppressed > 0 && <span className="faint"> (+{c.suppressed} suppressed)</span>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <div className="card" aria-live="polite">
          {control ? (
            <>
              <h3 className="panel-title">
                <span className="mono">{control.id}</span> {control.title}
              </h3>
              {control.finding_ids.length === 0 ? (
                <p className="muted" style={{ fontSize: 13 }}>
                  No escalation path in this report relates to this control.
                </p>
              ) : (
                <ul className="stack" style={{ listStyle: "none", padding: 0, margin: 0 }}>
                  {control.finding_ids.map((id) => {
                    const index = findingIndex.get(id);
                    const f = index === undefined ? undefined : report.findings[index];
                    if (!f || index === undefined) return null;
                    return (
                      <li key={id}>
                        <button
                          type="button"
                          className="related-finding"
                          onClick={() => onOpenFinding(index)}
                          aria-label={`Open finding ${id}`}
                        >
                          <span className={`sev ${f.severity}`}>{f.severity}</span>
                          <span className="mono">
                            {shortName(f.source_id)} <Icon name="arrowRight" /> {shortName(f.target_id)}
                          </span>
                          {f.suppressed && <span className="faint">suppressed</span>}
                        </button>
                      </li>
                    );
                  })}
                </ul>
              )}
            </>
          ) : (
            <p className="muted" style={{ fontSize: 13 }}>
              Select a control to see its related findings.
            </p>
          )}
        </div>
      </div>
    </>
  );
}
