import { Suspense, lazy, useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { loadReport } from "../api";
import type { GraphEdge, Report } from "../types";
import { edgeSignature, shortName } from "../types";
import { Logo } from "../components/Logo";
import { Icon } from "../lib/icons";
import type { IconName } from "../lib/icons";
import { GraphExplorer } from "../components/GraphExplorer";
import { Dashboard } from "../components/Dashboard";
import { TimelineView } from "../components/TimelineView";
import { PolicyInspector } from "../components/PolicyInspector";

// The 3D views pull in three.js / r3f; load them only when opened so they stay
// out of the initial bundle.
const PathView3D = lazy(() =>
  import("../components/PathView3D").then((m) => ({ default: m.PathView3D })),
);
const Topology3D = lazy(() =>
  import("../components/Topology3D").then((m) => ({ default: m.Topology3D })),
);

type ViewId = "explorer" | "findings" | "sensitive" | "path3d" | "remediation" | "timeline";

const NAV: { id: ViewId; label: string; icon: IconName }[] = [
  { id: "explorer", label: "Topology Explorer", icon: "nodes" },
  { id: "findings", label: "Findings & Flaws", icon: "shield" },
  { id: "sensitive", label: "Sensitive Access", icon: "lock" },
  { id: "path3d", label: "Attack Scenarios", icon: "target" },
  { id: "remediation", label: "Remediation", icon: "wrench" },
  { id: "timeline", label: "Timeline", icon: "clock" },
];

export function Console() {
  const [report, setReport] = useState<Report | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [view, setView] = useState<ViewId>("explorer");
  const [selectedEdge, setSelectedEdge] = useState<GraphEdge | null>(null);
  const [activeFinding, setActiveFinding] = useState(0);

  useEffect(() => {
    loadReport().then(setReport).catch((e) => setError(String(e)));
  }, []);

  const highlighted = useMemo(
    () => new Set(report ? report.findings.flatMap((f) => f.signature) : []),
    [report],
  );
  const activeSignature = useMemo(
    () => new Set(report?.findings[activeFinding]?.signature ?? []),
    [report, activeFinding],
  );

  const critCount = report?.severity_counts.critical ?? 0;

  return (
    <div className="console">
      <header className="topbar">
        <Link className="brand" to="/" style={{ color: "inherit" }}>
          <Logo className="logo" animated />
          <span>TrustMesh</span>
          <span className="verbadge">V2.4-SPEC</span>
        </Link>

        <div className="env-pill">
          <span className="dot" />
          {report ? shortName(report.environment_id) : "loading"}
          <span className="faint">&middot; Offline Bundle</span>
        </div>

        <div className="searchbar">
          <Icon name="search" />
          <input placeholder="Search principals, roles, ARN, or policy statements..." />
        </div>

        <div className="status">
          <span className="chip crit">
            <span className="sev-dot" /> {critCount} CRIT
          </span>
          <span className="chip">
            <Icon name="nodes" /> {report ? report.graph.nodes.length : 0} Nodes
          </span>
          <button className="iconbtn">
            <Icon name="bell" />
          </button>
        </div>
      </header>

      <div className="console-body">
        <nav className="rail">
          <div className="rail-head">
            <span>Workstation Intelligence</span>
            <span className="live" />
          </div>
          {NAV.map((n) => (
            <div
              key={n.id}
              className={`navitem${view === n.id ? " active" : ""}`}
              onClick={() => {
                setView(n.id);
                setSelectedEdge(null);
              }}
            >
              <Icon name={n.icon} className="icon" />
              <span className="lbl">{n.label}</span>
              {n.id === "findings" && report && report.findings.length > 0 && (
                <span className="count">{report.findings.length}</span>
              )}
            </div>
          ))}
          <div className="guard">
            <div style={{ display: "flex", justifyContent: "space-between", fontSize: 11 }}>
              <span className="eyebrow">Blast Radius Guard</span>
              <span style={{ color: "var(--emerald)" }} className="mono">
                ACTIVE
              </span>
            </div>
            <div className="grow">
              <i />
            </div>
          </div>
        </nav>

        <main className="main">
          {error && <div className="center">Could not load analysis: {error}</div>}
          {!error && !report && <div className="center">Initializing IAM graph runtime...</div>}
          {report && (
            <div className="view">
              {view === "explorer" && (
                <ExplorerView
                  report={report}
                  highlighted={highlighted}
                  emphasized={activeSignature}
                  selectedEdge={selectedEdge}
                  onSelectEdge={setSelectedEdge}
                  activeFinding={activeFinding}
                  onSelectFinding={setActiveFinding}
                />
              )}
              {view === "findings" && (
                <FindingsView
                  report={report}
                  active={activeFinding}
                  onSelect={setActiveFinding}
                />
              )}
              {view === "sensitive" && <SensitiveView report={report} />}
              {view === "path3d" && (
                <Suspense fallback={<div className="center">Loading 3D engine...</div>}>
                  <PathView3D report={report} active={activeFinding} onSelect={setActiveFinding} />
                </Suspense>
              )}
              {view === "remediation" && <Dashboard report={report} />}
              {view === "timeline" && <TimelineView />}
            </div>
          )}
        </main>
      </div>
    </div>
  );
}

/* ------------------------------ Explorer ------------------------------ */

function ExplorerView({
  report,
  highlighted,
  emphasized,
  selectedEdge,
  onSelectEdge,
  activeFinding,
  onSelectFinding,
}: {
  report: Report;
  highlighted: Set<string>;
  emphasized: Set<string>;
  selectedEdge: GraphEdge | null;
  onSelectEdge: (e: GraphEdge | null) => void;
  activeFinding: number;
  onSelectFinding: (i: number) => void;
}) {
  const [mode, setMode] = useState<"2d" | "3d">("2d");
  const sc = report.severity_counts;
  const traverse = report.graph.edges.filter((e) => e.attributes.verb === "can-assume").length;
  return (
    <>
      <div className="view-head">
        <h2>Topology Explorer</h2>
      </div>
      <p className="view-sub">
        Force-directed identity mesh. Escalation chains are highlighted; click any edge
        to inspect the exact policy statement that grants it.
      </p>

      <div className="metric-row">
        <Metric k="Total Graph Nodes" v={report.graph.nodes.length} sub="identities + resources" />
        <Metric k="Active Attack Edges" v={report.graph.edges.length} sub={`${traverse} traverse trust`} />
        <Metric
          k="Severity Distribution"
          v={report.findings.length}
          sub={`${sc.critical ?? 0} crit / ${sc.high ?? 0} high / ${sc.medium ?? 0} med`}
          accent="var(--rose)"
        />
        <Metric
          k="Sensitive Access"
          v={report.sensitive_access.length}
          sub="paths to tagged resources"
          accent="var(--amber)"
        />
      </div>

      <div className="explorer">
        <div className="graph-col">
          <div className="subtabs">
            <button
              className={`subtab ${mode === "2d" ? "active" : ""}`}
              onClick={() => setMode("2d")}
            >
              <Icon name="nodes" /> 2D Force Graph
            </button>
            <button
              className={`subtab ${mode === "3d" ? "active" : ""}`}
              onClick={() => setMode("3d")}
            >
              <Icon name="layers" /> 3D Topology
            </button>
            <span className="subtabs-note mono faint">
              {mode === "2d" ? "click an edge to inspect" : "drag to orbit"}
            </span>
          </div>
          <div className="graph-wrap">
            {mode === "2d" ? (
              <GraphExplorer
                report={report}
                highlighted={highlighted}
                emphasized={emphasized}
                onSelectEdge={onSelectEdge}
              />
            ) : (
              <Suspense fallback={<div className="center">Loading 3D engine...</div>}>
                <Topology3D report={report} highlighted={highlighted} emphasized={emphasized} />
              </Suspense>
            )}
          </div>
        </div>
        <div className="inspector">
          {selectedEdge ? (
            <div className="card">
              <PolicyInspector
                edge={selectedEdge}
                statements={report.statements ?? {}}
                onClose={() => onSelectEdge(null)}
              />
            </div>
          ) : (
            <FindingDetail report={report} active={activeFinding} onSelect={onSelectFinding} />
          )}
        </div>
      </div>

      <div className="card" style={{ marginTop: 14 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 6 }}>
          <Icon name="route" style={{ color: "var(--rose-text)" }} />
          <h3 style={{ margin: 0 }}>Identified sensitive access paths &amp; blast radius chains</h3>
        </div>
        <table>
          <thead>
            <tr>
              <th>severity</th>
              <th>source principal</th>
              <th>target resource</th>
              <th>sensitivity</th>
            </tr>
          </thead>
          <tbody>
            {report.sensitive_access.slice(0, 8).map((s, i) => (
              <tr key={i}>
                <td>
                  <span className={`sev ${s.sensitivity === "none" ? "low" : "critical"}`}>
                    {s.conditional ? "conditional" : "direct"}
                  </span>
                </td>
                <td className="mono">{shortName(s.source_id)}</td>
                <td className="mono" style={{ color: "var(--rose-text)" }}>
                  {shortName(s.resource_arn)}
                </td>
                <td className="mono faint">{s.sensitivity}</td>
              </tr>
            ))}
            {report.sensitive_access.length === 0 && (
              <tr>
                <td colSpan={4} className="muted">
                  No sensitive-resource access paths detected.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </>
  );
}

function FindingDetail({
  report,
  active,
  onSelect,
}: {
  report: Report;
  active: number;
  onSelect: (i: number) => void;
}) {
  const finding = report.findings[active];
  const edgeBySig = useMemo(() => {
    const m = new Map<string, GraphEdge>();
    report.graph.edges.forEach((e) => m.set(edgeSignature(e), e));
    return m;
  }, [report]);

  if (!finding) {
    return (
      <div className="card">
        <h3>No escalation findings</h3>
        <p className="muted">This environment has no privilege-escalation paths.</p>
      </div>
    );
  }

  const statements = report.statements ?? {};
  const stmtRefs = new Map<string, { policy_id: string; sid: string; kind: string }>();
  finding.signature.forEach((sig) => {
    const edge = edgeBySig.get(sig);
    edge?.attributes.granted_by.forEach((r) => stmtRefs.set(`${r.policy_id}#${r.sid}`, r));
  });

  return (
    <>
      <div className="card">
        <div className="inspect-head">
          <div>
            <span className={`sev ${finding.severity}`}>{finding.severity} risk</span>
            <div style={{ fontSize: 17, fontWeight: 600, marginTop: 8 }}>
              {shortName(finding.target_id)}
            </div>
          </div>
          <div className="idx">
            <b style={{ color: "var(--rose-text)" }}>{finding.risk_score.toFixed(0)}</b>
            <div className="eyebrow">blast index</div>
          </div>
        </div>
        <div className="arn" style={{ marginTop: 10 }}>
          <span>{finding.target_id}</span>
        </div>

        <div style={{ display: "flex", gap: 16, marginTop: 12 }}>
          <Mini k="confidence" v={finding.confidence.toFixed(2)} />
          <Mini k="hops" v={String(finding.length)} />
          <Mini k="reachable" v={String(finding.components.reachable_resource_count)} />
        </div>

        <select
          value={active}
          onChange={(e) => onSelect(Number(e.target.value))}
          style={{ width: "100%", marginTop: 14 }}
        >
          {report.findings.map((f, i) => (
            <option key={f.signature.join(">")} value={i}>
              {f.severity.toUpperCase()} {f.risk_score.toFixed(0)} : {shortName(f.source_id)} to{" "}
              {shortName(f.target_id)}
            </option>
          ))}
        </select>

        <p className="narrative" style={{ marginTop: 12 }}>
          {finding.narrative}
        </p>
        {finding.technique_ids.length > 0 && (
          <div style={{ display: "flex", gap: 6, flexWrap: "wrap", marginTop: 10 }}>
            {finding.technique_ids.map((t) => (
              <span key={t} className="badge" style={{ color: "var(--secondary)", borderColor: "rgba(129,140,248,.3)" }}>
                {t}
              </span>
            ))}
          </div>
        )}
      </div>

      {[...stmtRefs.entries()].slice(0, 4).map(([key, ref]) => {
        const stmt = statements[key];
        return (
          <div className="stmt-card crit" key={key}>
            <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 8 }}>
              <span className="mono" style={{ fontSize: 11, color: "var(--rose-text)" }}>
                {key}
              </span>
              <span className="badge" style={{ color: "var(--rose-text)", borderColor: "rgba(244,63,94,.3)" }}>
                {ref.kind}
              </span>
            </div>
            {stmt ? (
              <pre>{JSON.stringify(stmt, null, 2)}</pre>
            ) : (
              <p className="muted">Statement body derived (no raw document).</p>
            )}
          </div>
        );
      })}

      <div className="remediation-panel">
        <h3>
          <Icon name="shieldCheck" /> Remediation engine available
        </h3>
        <p className="muted" style={{ margin: "0 0 12px" }}>
          Constrain the resource statement to a strict whitelist. Applying{" "}
          {report.remediation.steps.length} targeted edits eliminates{" "}
          {report.remediation.initial_paths - report.remediation.final_paths} attack chains.
        </p>
        <div style={{ display: "flex", gap: 8 }}>
          <button className="btn btn-primary sm">
            <Icon name="layers" /> Review Diff
          </button>
          <button className="btn btn-ghost sm">
            <Icon name="play" /> Simulate Revocation
          </button>
        </div>
      </div>
    </>
  );
}

/* ------------------------------ Findings ------------------------------ */

function FindingsView({
  report,
  active,
  onSelect,
}: {
  report: Report;
  active: number;
  onSelect: (i: number) => void;
}) {
  const sc = report.severity_counts;
  return (
    <>
      <div className="view-head">
        <h2>Findings &amp; Policy Rule Violations</h2>
        <span className="badge" style={{ color: "var(--rose-text)", borderColor: "rgba(244,63,94,.3)" }}>
          {sc.critical ?? 0} unmitigated criticals
        </span>
      </div>
      <p className="view-sub">
        Deterministic policy-evaluation pipeline. Every finding is traced to the exact
        statement provenance that grants the escalation.
      </p>

      <div className="metric-row">
        <Metric k="Critical" v={sc.critical ?? 0} sub="immediate fix" accent="var(--rose)" />
        <Metric k="High" v={sc.high ?? 0} sub="stage escalation" accent="var(--orange)" />
        <Metric k="Medium" v={sc.medium ?? 0} sub="policy wildcards" accent="var(--amber)" />
        <Metric
          k="Remediation Readiness"
          v={report.remediation.reduction_pct}
          sub={`${report.remediation.steps.length} auto-patches`}
          accent="var(--emerald)"
          suffix="%"
        />
      </div>

      <div className="card">
        <table>
          <thead>
            <tr>
              <th>severity</th>
              <th>risk</th>
              <th>source principal</th>
              <th>target resource</th>
              <th>techniques</th>
              <th>conf</th>
            </tr>
          </thead>
          <tbody>
            {report.findings.map((f, i) => (
              <tr
                key={f.signature.join(">")}
                className={`selectable ${i === active ? "active" : ""}`}
                onClick={() => onSelect(i)}
              >
                <td>
                  <span className={`sev ${f.severity}`}>{f.severity}</span>
                </td>
                <td className="mono">{f.risk_score.toFixed(0)}</td>
                <td className="mono">{shortName(f.source_id)}</td>
                <td className="mono" style={{ color: "var(--rose-text)" }}>
                  {shortName(f.target_id)}
                </td>
                <td className="mono faint">{f.technique_ids.join(", ") || "-"}</td>
                <td className="mono">{f.confidence.toFixed(2)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {report.findings[active] && (
        <div className="card" style={{ marginTop: 14 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 10 }}>
            <span className={`sev ${report.findings[active].severity}`}>
              {report.findings[active].severity} finding
            </span>
            <b>
              {shortName(report.findings[active].source_id)} &rarr;{" "}
              {shortName(report.findings[active].target_id)}
            </b>
          </div>
          <p className="narrative">{report.findings[active].narrative}</p>
        </div>
      )}
    </>
  );
}

/* ---------------------------- Sensitive access ---------------------------- */

function SensitiveView({ report }: { report: Report }) {
  return (
    <>
      <div className="view-head">
        <h2>Sensitive Access &amp; Entitlements</h2>
      </div>
      <p className="view-sub">
        Non-administrative principals with a reachable path to a tagged sensitive
        resource, and whether that path is gated by an unproven condition.
      </p>
      <div className="card">
        <table>
          <thead>
            <tr>
              <th>reachability</th>
              <th>source principal</th>
              <th>target resource</th>
              <th>sensitivity</th>
            </tr>
          </thead>
          <tbody>
            {report.sensitive_access.map((s, i) => (
              <tr key={i}>
                <td>
                  <span className={`sev ${s.conditional ? "medium" : "critical"}`}>
                    {s.conditional ? "conditional" : "direct"}
                  </span>
                </td>
                <td className="mono">{shortName(s.source_id)}</td>
                <td className="mono" style={{ color: "var(--rose-text)" }}>
                  {shortName(s.resource_arn)}
                </td>
                <td className="mono faint">{s.sensitivity}</td>
              </tr>
            ))}
            {report.sensitive_access.length === 0 && (
              <tr>
                <td colSpan={4} className="muted">
                  No sensitive-resource access paths detected.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </>
  );
}

/* ------------------------------ small bits ------------------------------ */

function Metric({
  k,
  v,
  sub,
  accent,
  suffix,
}: {
  k: string;
  v: number;
  sub?: string;
  accent?: string;
  suffix?: string;
}) {
  return (
    <div className="metric">
      <div className="k">{k}</div>
      <div className="v" style={accent ? { color: accent } : undefined}>
        {v}
        {suffix}
      </div>
      {sub && <div className="sub">{sub}</div>}
    </div>
  );
}

function Mini({ k, v }: { k: string; v: string }) {
  return (
    <div>
      <div style={{ fontSize: 16, fontWeight: 700 }}>{v}</div>
      <div className="eyebrow">{k}</div>
    </div>
  );
}
