import {
  Suspense,
  lazy,
  useCallback,
  useDeferredValue,
  useEffect,
  useMemo,
  useState,
} from "react";
import { Link, useSearchParams } from "react-router";
import { SAMPLES, currentSample, isApiMode, loadReport } from "../api";
import type { SampleId } from "../api";
import type { Finding, GraphEdge, Report } from "../types";
import { edgeSignature, shortName } from "../types";
import { Logo } from "../components/Logo";
import { Icon } from "../lib/icons";
import type { IconName } from "../lib/icons";
import { GraphExplorer } from "../components/GraphExplorer";
import { Dashboard } from "../components/Dashboard";
import { TimelineView } from "../components/TimelineView";
import { PolicyInspector } from "../components/PolicyInspector";
import { EmptyState } from "../components/EmptyState";
import { useToast } from "../components/Toast";
import { ThemeToggle } from "../components/ThemeToggle";
import { SavedViews } from "../components/SavedViews";
import { CommandPalette } from "../components/CommandPalette";
import type { PaletteAction } from "../components/CommandPalette";
import { CloudUpload } from "../components/CloudUpload";
import { ApiKeyDialog, useAuthRequired } from "../components/ApiKeyDialog";
import { CompliancePanel } from "../components/CompliancePanel";
import { ReachQuery } from "../components/ReachQuery";
import { currentTheme, setTheme } from "../lib/theme";
import { exportFindingsCsv, exportFindingsJson, exportFindingsSarif } from "../lib/export";

// The 3D views pull in three.js / r3f; load them only when opened so they stay
// out of the initial bundle.
const PathView3D = lazy(() =>
  import("../components/PathView3D").then((m) => ({ default: m.PathView3D })),
);
const Topology3D = lazy(() =>
  import("../components/Topology3D").then((m) => ({ default: m.Topology3D })),
);
// Schedules and the audit log exist only with a live API: load them on demand.
const Operations = lazy(() =>
  import("../components/Operations").then((m) => ({ default: m.Operations })),
);
const AuditLog = lazy(() =>
  import("../components/AuditLog").then((m) => ({ default: m.AuditLog })),
);

type ViewId =
  | "explorer"
  | "findings"
  | "sensitive"
  | "path3d"
  | "reach"
  | "compliance"
  | "remediation"
  | "timeline"
  | "operations"
  | "audit";

const NAV: { id: ViewId; label: string; icon: IconName }[] = [
  { id: "explorer", label: "Topology Explorer", icon: "nodes" },
  { id: "findings", label: "Findings & Flaws", icon: "shield" },
  { id: "sensitive", label: "Sensitive Access", icon: "lock" },
  { id: "path3d", label: "Attack Scenarios", icon: "target" },
  { id: "reach", label: "Reach Queries", icon: "route" },
  { id: "compliance", label: "Compliance", icon: "shieldCheck" },
  { id: "remediation", label: "Remediation", icon: "wrench" },
  { id: "timeline", label: "Timeline", icon: "clock" },
  { id: "operations", label: "Schedules & Alerts", icon: "bell" },
  { id: "audit", label: "Audit Log", icon: "activity" },
];

/** True if any of the given text fields contains the (lowercased) query. */
function matches(query: string, ...fields: string[]): boolean {
  if (!query) return true;
  const q = query.toLowerCase();
  return fields.some((f) => f.toLowerCase().includes(q));
}

const VIEW_IDS: ViewId[] = NAV.map((n) => n.id);

type GroupBy = "none" | "source" | "technique";

const SEVERITY_RANK: Record<string, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

interface FindingRow {
  f: Finding;
  i: number;
}

/** Cluster findings so a large environment reads as a handful of groups. */
function groupFindings(rows: FindingRow[], by: GroupBy): { key: string; rows: FindingRow[] }[] {
  const groups = new Map<string, FindingRow[]>();
  for (const row of rows) {
    const key =
      by === "source"
        ? shortName(row.f.source_id)
        : row.f.technique_ids[0] ?? "no-technique";
    const bucket = groups.get(key);
    if (bucket) bucket.push(row);
    else groups.set(key, [row]);
  }
  const worst = (rs: FindingRow[]) => Math.max(...rs.map((r) => r.f.risk_score));
  return [...groups.entries()]
    .map(([key, grs]) => ({ key, rows: grs }))
    .sort((a, b) => worst(b.rows) - worst(a.rows));
}

function worstSeverity(rows: FindingRow[]): string {
  return rows.reduce(
    (acc, r) => ((SEVERITY_RANK[r.f.severity] ?? 0) > (SEVERITY_RANK[acc] ?? 0) ? r.f.severity : acc),
    "low",
  );
}

function findingRowKey(f: Finding): string {
  return f.id ?? f.signature.join(">");
}

/** The findings table, shared by the flat and grouped layouts. */
function FindingsTable({
  rows,
  active,
  onSelect,
}: {
  rows: FindingRow[];
  active: number;
  onSelect: (i: number) => void;
}) {
  return (
    <table>
      <thead>
        <tr>
          <th scope="col">severity</th>
          <th scope="col">risk</th>
          <th scope="col">source principal</th>
          <th scope="col">target resource</th>
          <th scope="col">techniques</th>
          <th scope="col">conf</th>
        </tr>
      </thead>
      <tbody>
        {rows.map(({ f, i }) => (
          <tr
            key={findingRowKey(f)}
            className={`selectable ${i === active ? "active" : ""}`}
            tabIndex={0}
            role="button"
            aria-pressed={i === active}
            aria-label={`${f.severity} finding, ${shortName(f.source_id)} to ${shortName(f.target_id)}`}
            onClick={() => onSelect(i)}
            onKeyDown={(e) => {
              if (e.key === "Enter" || e.key === " ") {
                e.preventDefault();
                onSelect(i);
              }
            }}
          >
            <td>
              <span className={`sev ${f.severity}`}>{f.severity}</span>
            </td>
            <td className="mono">{f.risk_score.toFixed(0)}</td>
            <td className="mono">{shortName(f.source_id)}</td>
            <td className="mono" style={{ color: "var(--rose-text)" }}>
              {shortName(f.target_id)}
            </td>
            <td className="mono faint">
              {f.technique_ids.join(", ") || "-"}
              {f.usage?.exercised && (
                <span className="sev critical" style={{ marginLeft: 6 }} title={f.usage.label}>
                  exercised
                </span>
              )}
              {f.suppressed && (
                <span className="faint" style={{ marginLeft: 6 }} title={f.suppressed.reason}>
                  suppressed
                </span>
              )}
            </td>
            <td className="mono">{f.confidence.toFixed(2)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export function Console() {
  const toast = useToast();
  const [searchParams, setSearchParams] = useSearchParams();
  const [report, setReport] = useState<Report | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [view, setView] = useState<ViewId>(() => {
    const v = searchParams.get("view");
    return v && VIEW_IDS.includes(v as ViewId) ? (v as ViewId) : "explorer";
  });
  const [selectedEdge, setSelectedEdge] = useState<GraphEdge | null>(null);
  const [selectedNode, setSelectedNode] = useState<string | null>(null);
  const [activeFinding, setActiveFinding] = useState(0);
  const [query, setQuery] = useState(() => searchParams.get("q") ?? "");
  const deferredQuery = useDeferredValue(query);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [keyDialogOpen, setKeyDialogOpen] = useState(false);
  const openKeyDialog = useCallback(() => setKeyDialogOpen(true), []);
  useAuthRequired(openKeyDialog);

  // Keep the URL in sync with the current view and search so a link reproduces
  // exactly what is on screen (shareable deep links). `api`/`env` live in the
  // real query string (read by api.ts); view/q live in the hash route's query.
  const syncUrl = useCallback(
    (nextView: ViewId, nextQuery: string) => {
      const p = new URLSearchParams(searchParams);
      if (nextView === "explorer") p.delete("view");
      else p.set("view", nextView);
      if (nextQuery) p.set("q", nextQuery);
      else p.delete("q");
      setSearchParams(p, { replace: true });
    },
    [searchParams, setSearchParams],
  );

  const changeQuery = (value: string) => {
    setQuery(value);
    syncUrl(view, value);
  };

  const load = useCallback(() => {
    setError(null);
    setReport(null);
    loadReport()
      .then((r) => {
        setReport(r);
        setActiveFinding(0);
        const crit = r.severity_counts.critical ?? 0;
        if (crit > 0) {
          toast.notify({
            kind: "warning",
            title: `${crit} critical escalation ${crit === 1 ? "path" : "paths"} found`,
            message: `${shortName(r.environment_id)} has unmitigated privilege-escalation risk.`,
          });
        } else {
          toast.notify({
            kind: "success",
            title: "Analysis loaded",
            message: isApiMode()
              ? `Live API: ${r.environment_id}`
              : "Offline sample bundle (no backend needed).",
          });
        }
      })
      .catch((e) => {
        const msg = e instanceof Error ? e.message : String(e);
        setError(msg);
        toast.notify({
          kind: "error",
          title: "Could not load analysis",
          message: msg,
          actionLabel: "Retry",
          onAction: load,
        });
      });
  }, [toast]);

  useEffect(() => {
    load();
  }, [load]);

  const highlighted = useMemo(
    () => new Set(report ? report.findings.flatMap((f) => f.signature) : []),
    [report],
  );
  const activeSignature = useMemo(
    () => new Set(report?.findings[activeFinding]?.signature ?? []),
    [report, activeFinding],
  );

  const critCount = report?.severity_counts.critical ?? 0;

  const selectView = (id: ViewId) => {
    setView(id);
    setSelectedEdge(null);
    setSelectedNode(null);
    syncUrl(id, query);
  };

  const applySavedView = (v: string, q: string) => {
    const vid = VIEW_IDS.includes(v as ViewId) ? (v as ViewId) : "explorer";
    setView(vid);
    setQuery(q);
    setSelectedEdge(null);
    setSelectedNode(null);
    syncUrl(vid, q);
  };

  const share = () => {
    if (!navigator.clipboard) {
      toast.notify({ kind: "warning", title: "Clipboard unavailable" });
      return;
    }
    navigator.clipboard.writeText(window.location.href).then(
      () =>
        toast.notify({
          kind: "success",
          title: "Link copied",
          message: "Shareable deep link copied to clipboard.",
          duration: 2500,
        }),
      () => toast.notify({ kind: "warning", title: "Could not copy link" }),
    );
  };

  const jumpToFinding = (index: number) => {
    setActiveFinding(index);
    selectView("findings");
  };

  const openSample = (id: SampleId) => {
    const url = new URL(window.location.href);
    if (id === "starter") url.searchParams.delete("sample");
    else url.searchParams.set("sample", id);
    window.history.replaceState(window.history.state, "", url);
    load();
  };

  const runExport = (fn: (r: Report) => void, label: string) => {
    if (!report) return;
    fn(report);
    toast.notify({ kind: "success", title: `Exported ${label}`, duration: 2500 });
  };

  // Global command palette hotkey (Cmd/Ctrl+K).
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((o) => !o);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const paletteActions = useMemo<PaletteAction[]>(() => {
    const acts: PaletteAction[] = [];
    for (const n of NAV) {
      acts.push({
        id: `view-${n.id}`,
        label: `Go to ${n.label}`,
        group: "Navigate",
        icon: n.icon,
        keywords: n.id,
        run: () => selectView(n.id),
      });
    }
    acts.push({
      id: "theme",
      label: "Toggle light / dark theme",
      group: "Appearance",
      icon: currentTheme() === "dark" ? "sun" : "moon",
      keywords: "dark light mode appearance",
      run: () => setTheme(currentTheme() === "dark" ? "light" : "dark"),
    });
    acts.push({
      id: "share",
      label: "Copy shareable link",
      group: "Share",
      icon: "share",
      keywords: "url deep link copy",
      run: share,
    });
    acts.push({
      id: "reload",
      label: "Reload analysis",
      group: "Data",
      icon: "activity",
      keywords: "refresh fetch",
      run: load,
    });
    if (!isApiMode()) {
      for (const [id, sample] of Object.entries(SAMPLES)) {
        acts.push({
          id: `sample-${id}`,
          label: `Open sample: ${sample.label}`,
          group: "Data",
          icon: "layers",
          keywords: "offline bundle demo federated kubernetes cloudtrail usage",
          run: () => openSample(id as SampleId),
        });
      }
    }
    if (isApiMode()) {
      acts.push({
        id: "api-key",
        label: "Set API key",
        group: "Data",
        icon: "lock",
        keywords: "auth authentication token credentials login",
        run: openKeyDialog,
      });
    }
    if (report) {
      acts.push({
        id: "export-csv",
        label: "Export findings as CSV",
        group: "Export",
        icon: "download",
        keywords: "download spreadsheet",
        run: () => runExport(exportFindingsCsv, "CSV"),
      });
      acts.push({
        id: "export-json",
        label: "Export findings as JSON",
        group: "Export",
        icon: "download",
        keywords: "download",
        run: () => runExport(exportFindingsJson, "JSON"),
      });
      acts.push({
        id: "export-sarif",
        label: "Export findings as SARIF",
        group: "Export",
        icon: "download",
        keywords: "download github security",
        run: () => runExport(exportFindingsSarif, "SARIF"),
      });
      report.findings.forEach((f, i) => {
        acts.push({
          id: `finding-${f.id ?? i}`,
          label: `${f.severity.toUpperCase()} ${f.risk_score.toFixed(0)} : ${shortName(
            f.source_id,
          )} to ${shortName(f.target_id)}`,
          group: "Finding",
          icon: "target",
          keywords: `${f.technique_ids.join(" ")} ${f.id ?? ""} ${f.severity}`,
          run: () => jumpToFinding(i),
        });
      });
    }
    return acts;
    // selectView/share/load/jumpToFinding/runExport close over the current
    // render; recompute when the data or current view/query change.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [report, view, query]);

  return (
    <div className="console">
      <header className="topbar">
        <Link className="brand" to="/" aria-label="TrustMesh home" style={{ color: "inherit" }}>
          <Logo className="logo" animated />
          <span>TrustMesh</span>
          <span className="verbadge">V2.4-SPEC</span>
        </Link>

        <div className="env-pill" title={isApiMode() ? "Connected to live API" : "Offline bundle"}>
          <span className="dot" style={isApiMode() ? undefined : { background: "var(--muted-2)", boxShadow: "none" }} />
          <span className="env-name" title={report?.environment_id}>
            {report ? shortName(report.environment_id) : "loading"}
          </span>
          {isApiMode() ? (
            <span className="faint">&middot; Live API</span>
          ) : (
            <select
              className="sample-select"
              aria-label="Offline sample"
              value={currentSample()}
              onChange={(e) => openSample(e.target.value as SampleId)}
            >
              {Object.entries(SAMPLES).map(([id, s]) => (
                <option key={id} value={id}>
                  {s.label}
                </option>
              ))}
            </select>
          )}
        </div>

        <form className="searchbar" role="search" onSubmit={(e) => e.preventDefault()}>
          <Icon name="search" />
          <input
            type="search"
            value={query}
            onChange={(e) => changeQuery(e.target.value)}
            aria-label="Search principals, roles, ARNs, and findings"
            placeholder="Search principals, roles, ARN, or findings..."
          />
          {query && (
            <button
              type="button"
              className="search-clear"
              aria-label="Clear search"
              onClick={() => changeQuery("")}
            >
              &times;
            </button>
          )}
        </form>

        <div className="status">
          <span className="chip crit" title="Critical findings">
            <span className="sev-dot" /> {critCount} CRIT
          </span>
          <span className="chip" title="Graph nodes">
            <Icon name="nodes" /> {report ? report.graph.nodes.length : 0} Nodes
          </span>
          <CloudUpload
            onReport={(r) => {
              setReport(r);
              setActiveFinding(0);
              setSelectedEdge(null);
              setSelectedNode(null);
            }}
          />
          <SavedViews
            current={{ view, q: query, label: query ? `${view} · "${query}"` : view }}
            onApply={applySavedView}
          />
          <button
            className="cmdk-trigger"
            aria-label="Open command palette"
            title="Command palette (Ctrl+K)"
            onClick={() => setPaletteOpen(true)}
          >
            <Icon name="search" />
            <span className="cmdk-trigger-label">Commands</span>
            <kbd>Ctrl K</kbd>
          </button>
          <button className="iconbtn" aria-label="Copy shareable link" title="Copy link" onClick={share}>
            <Icon name="share" />
          </button>
          <ThemeToggle />
          <button
            className="iconbtn"
            aria-label="Show finding summary"
            onClick={() =>
              report
                ? toast.notify({
                    kind: critCount > 0 ? "warning" : "info",
                    title: `${report.findings.length} escalation findings`,
                    message: `${critCount} critical, ${report.sensitive_access.length} sensitive-access paths.`,
                  })
                : undefined
            }
          >
            <Icon name="bell" />
          </button>
        </div>
      </header>

      <div className="console-body">
        <nav className="rail" aria-label="Views">
          <div className="rail-head">
            <span>Workstation Intelligence</span>
            <span className="live" aria-hidden="true" />
          </div>
          {NAV.map((n) => (
            <button
              key={n.id}
              type="button"
              className={`navitem${view === n.id ? " active" : ""}`}
              aria-current={view === n.id ? "page" : undefined}
              onClick={() => selectView(n.id)}
            >
              <Icon name={n.icon} className="icon" />
              <span className="lbl">{n.label}</span>
              {n.id === "findings" && report && report.findings.length > 0 && (
                <span className="count" aria-label={`${report.findings.length} findings`}>
                  {report.findings.length}
                </span>
              )}
            </button>
          ))}
          <div className="guard">
            <div style={{ display: "flex", justifyContent: "space-between", fontSize: 11 }}>
              <span className="eyebrow">Blast Radius Guard</span>
              <span style={{ color: "var(--emerald)" }} className="mono">
                ACTIVE
              </span>
            </div>
            <div className="grow" aria-hidden="true">
              <i />
            </div>
          </div>
        </nav>

        <main className="main" id="main" tabIndex={-1}>
          {error && (
            <div className="view">
              <EmptyState
                icon="warn"
                title="Could not load analysis"
                message={error}
                action={
                  <button className="btn btn-primary" onClick={load}>
                    <Icon name="activity" /> Retry
                  </button>
                }
              />
            </div>
          )}
          {!error && !report && (
            <div className="center" role="status">
              Initializing IAM graph runtime...
            </div>
          )}
          {report && (
            <div className="view">
              {view === "explorer" && (
                <ExplorerView
                  report={report}
                  query={deferredQuery}
                  highlighted={highlighted}
                  emphasized={activeSignature}
                  selectedEdge={selectedEdge}
                  onSelectEdge={setSelectedEdge}
                  selectedNode={selectedNode}
                  onSelectNode={setSelectedNode}
                  activeFinding={activeFinding}
                  onSelectFinding={setActiveFinding}
                />
              )}
              {view === "findings" && (
                <FindingsView
                  report={report}
                  query={deferredQuery}
                  active={activeFinding}
                  onSelect={setActiveFinding}
                />
              )}
              {view === "sensitive" && <SensitiveView report={report} query={deferredQuery} />}
              {view === "path3d" && (
                <Suspense fallback={<div className="center" role="status">Loading 3D engine...</div>}>
                  <PathView3D report={report} active={activeFinding} onSelect={setActiveFinding} />
                </Suspense>
              )}
              {view === "reach" && <ReachQuery report={report} />}
              {view === "compliance" && (
                <CompliancePanel report={report} onOpenFinding={jumpToFinding} />
              )}
              {view === "remediation" && <Dashboard report={report} />}
              {view === "timeline" && <TimelineView />}
              {(view === "operations" || view === "audit") && (
                <Suspense fallback={<div className="center" role="status">Loading...</div>}>
                  {view === "operations" ? (
                    <Operations environmentId={report.environment_id} />
                  ) : (
                    <AuditLog />
                  )}
                </Suspense>
              )}
            </div>
          )}
        </main>
      </div>

      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        actions={paletteActions}
      />
      <ApiKeyDialog
        open={keyDialogOpen}
        onClose={() => setKeyDialogOpen(false)}
        onSaved={load}
      />
    </div>
  );
}

/* ------------------------------ Explorer ------------------------------ */

function ExplorerView({
  report,
  query,
  highlighted,
  emphasized,
  selectedEdge,
  onSelectEdge,
  selectedNode,
  onSelectNode,
  activeFinding,
  onSelectFinding,
}: {
  report: Report;
  query: string;
  highlighted: Set<string>;
  emphasized: Set<string>;
  selectedEdge: GraphEdge | null;
  onSelectEdge: (e: GraphEdge | null) => void;
  selectedNode: string | null;
  onSelectNode: (id: string | null) => void;
  activeFinding: number;
  onSelectFinding: (i: number) => void;
}) {
  const [mode, setMode] = useState<"2d" | "3d">("2d");
  const pickEdge = (e: GraphEdge | null) => {
    onSelectEdge(e);
    if (e) onSelectNode(null);
  };
  const pickNode = (id: string | null) => {
    onSelectNode(id);
    if (id) onSelectEdge(null);
  };
  const sc = report.severity_counts;
  const traverse = report.graph.edges.filter((e) => e.attributes.verb === "can-assume").length;
  const sensitive = report.sensitive_access
    .filter((s) => matches(query, shortName(s.source_id), shortName(s.resource_arn), s.sensitivity))
    .slice(0, 8);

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
          <div className="subtabs" role="tablist" aria-label="Graph view mode">
            <button
              type="button"
              role="tab"
              aria-selected={mode === "2d"}
              className={`subtab ${mode === "2d" ? "active" : ""}`}
              onClick={() => setMode("2d")}
            >
              <Icon name="nodes" /> 2D Force Graph
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={mode === "3d"}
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
                onSelectEdge={pickEdge}
                onSelectNode={pickNode}
              />
            ) : (
              <Suspense fallback={<div className="center" role="status">Loading 3D engine...</div>}>
                <Topology3D
                  report={report}
                  highlighted={highlighted}
                  emphasized={emphasized}
                  onSelectNode={pickNode}
                />
              </Suspense>
            )}
          </div>
        </div>
        <div className="inspector" aria-label="Inspector">
          {selectedEdge ? (
            <div className="card">
              <PolicyInspector
                edge={selectedEdge}
                statements={report.statements ?? {}}
                onClose={() => onSelectEdge(null)}
              />
            </div>
          ) : selectedNode ? (
            <NodeInspector
              report={report}
              nodeId={selectedNode}
              onClose={() => onSelectNode(null)}
              onSelectFinding={(i) => {
                onSelectFinding(i);
                onSelectNode(null);
              }}
            />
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
        {sensitive.length === 0 ? (
          <p className="muted" style={{ margin: 0 }}>
            {query
              ? "No sensitive-access paths match your search."
              : "No sensitive-resource access paths detected."}
          </p>
        ) : (
          <table>
            <thead>
              <tr>
                <th scope="col">reachability</th>
                <th scope="col">source principal</th>
                <th scope="col">target resource</th>
                <th scope="col">sensitivity</th>
              </tr>
            </thead>
            <tbody>
              {sensitive.map((s, i) => (
                <tr key={`${s.source_id}-${s.resource_arn}-${i}`}>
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
            </tbody>
          </table>
        )}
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
  const toast = useToast();
  const finding = report.findings[active];
  const edgeBySig = useMemo(() => {
    const m = new Map<string, GraphEdge>();
    report.graph.edges.forEach((e) => m.set(edgeSignature(e), e));
    return m;
  }, [report]);

  if (!finding) {
    return (
      <EmptyState
        icon="shieldCheck"
        title="No escalation findings"
        message="This environment has no privilege-escalation paths. Zero standing privilege."
      />
    );
  }

  const statements = report.statements ?? {};
  const stmtRefs = new Map<string, { policy_id: string; sid: string; kind: string }>();
  finding.signature.forEach((sig) => {
    const edge = edgeBySig.get(sig);
    edge?.attributes.granted_by.forEach((r) => stmtRefs.set(`${r.policy_id}#${r.sid}`, r));
  });

  const eliminated = report.remediation.initial_paths - report.remediation.final_paths;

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
        {finding.id && (
          <div className="finding-id mono faint" title="Pass this id to 'trustmesh explain'">
            {finding.id}
          </div>
        )}

        <div style={{ display: "flex", gap: 16, marginTop: 12 }}>
          <Mini k="confidence" v={finding.confidence.toFixed(2)} />
          <Mini k="hops" v={String(finding.length)} />
          <Mini k="reachable" v={String(finding.components.reachable_resource_count)} />
        </div>

        <label className="sr-only" htmlFor="finding-select">
          Select escalation finding
        </label>
        <select
          id="finding-select"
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
        {finding.preconditions && finding.preconditions.length > 0 && (
          <div className="preconds">
            <div className="eyebrow" style={{ marginBottom: 6 }}>
              exploit preconditions
            </div>
            <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
              {finding.preconditions.map((pc) => (
                <span
                  key={`${pc.operator}-${pc.key}`}
                  className={`precond ${pc.attacker_controllable ? "weak" : "barrier"}`}
                  title={
                    pc.attacker_controllable
                      ? "Attacker can likely satisfy this from their own position"
                      : "A real barrier the attacker must overcome"
                  }
                >
                  <span className="mono">{pc.key}</span>
                  <span className="precond-cat">{pc.category}</span>
                </span>
              ))}
            </div>
          </div>
        )}
      </div>

      {[...stmtRefs.entries()].slice(0, 4).map(([key, ref]) => {
        const stmt = statements[key];
        return (
          <div className="stmt-card crit" key={key}>
            <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 8, gap: 8 }}>
              <span className="mono" style={{ fontSize: 11, color: "var(--rose-text)", overflowWrap: "anywhere" }}>
                {key}
              </span>
              <span className="badge" style={{ color: "var(--rose-text)", borderColor: "rgba(244,63,94,.3)", flex: "none" }}>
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
          {report.remediation.steps.length} targeted edits eliminates {eliminated} attack{" "}
          {eliminated === 1 ? "chain" : "chains"}.
        </p>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          <button
            className="btn btn-primary sm"
            onClick={() =>
              toast.notify({
                kind: "info",
                title: "Policy diff ready",
                message: `${report.remediation.steps.length} edits. Run 'trustmesh remediate <env> --diff' for the full unified diff.`,
              })
            }
          >
            <Icon name="layers" /> Review Diff
          </button>
          <button
            className="btn btn-ghost sm"
            onClick={() =>
              toast.notify({
                kind: "success",
                title: "Revocation simulated",
                message: `Escalation paths ${report.remediation.initial_paths} to ${report.remediation.final_paths} (${report.remediation.reduction_pct}% reduction).`,
              })
            }
          >
            <Icon name="play" /> Simulate Revocation
          </button>
        </div>
      </div>
    </>
  );
}

function NodeInspector({
  report,
  nodeId,
  onClose,
  onSelectFinding,
}: {
  report: Report;
  nodeId: string;
  onClose: () => void;
  onSelectFinding: (i: number) => void;
}) {
  const node = report.graph.nodes.find((n) => n.key === nodeId);
  const related = report.findings
    .map((f, i) => ({ f, i }))
    .filter(({ f }) => f.source_id === nodeId || f.target_id === nodeId);

  if (!node) {
    return (
      <div className="card">
        <p className="muted">Node not found.</p>
      </div>
    );
  }
  const a = node.attributes;
  const isResource = a.kind === "resource";

  return (
    <div className="card">
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
        <h3 style={{ margin: 0 }}>Node inspector</h3>
        <button className="link" onClick={onClose}>
          <Icon name="arrowRight" /> back to finding
        </button>
      </div>
      <div style={{ display: "flex", alignItems: "center", gap: 10, margin: "10px 0" }}>
        <span className="badge" style={{ color: isResource ? "var(--emerald)" : "var(--primary)", borderColor: "currentColor" }}>
          {isResource ? a.service ?? "resource" : a.type ?? "identity"}
        </span>
        <b>{a.label}</b>
      </div>
      <div className="arn">
        <span>{nodeId}</span>
      </div>
      <table style={{ marginTop: 12 }}>
        <tbody>
          <tr>
            <th scope="row">kind</th>
            <td className="mono">{a.kind}</td>
          </tr>
          {a.account && (
            <tr>
              <th scope="row">account</th>
              <td className="mono">{a.account}</td>
            </tr>
          )}
          {isResource && a.sensitivity && (
            <tr>
              <th scope="row">sensitivity</th>
              <td className="mono" style={{ color: a.sensitivity !== "none" ? "var(--rose-text)" : undefined }}>
                {a.sensitivity}
              </td>
            </tr>
          )}
          {!isResource && a.externally_assumable && (
            <tr>
              <th scope="row">externally assumable</th>
              <td className="mono">{a.externally_assumable}</td>
            </tr>
          )}
        </tbody>
      </table>

      <h3 style={{ marginTop: 16 }}>Related findings ({related.length})</h3>
      {related.length === 0 ? (
        <p className="muted">This node is not part of any escalation finding.</p>
      ) : (
        <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
          {related.map(({ f, i }) => (
            <button
              key={f.signature.join(">")}
              className="related-finding"
              onClick={() => onSelectFinding(i)}
            >
              <span className={`sev ${f.severity}`}>{f.severity}</span>
              <span className="mono" style={{ fontSize: 12 }}>
                {shortName(f.source_id)} &rarr; {shortName(f.target_id)}
              </span>
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

/* ------------------------------ Findings ------------------------------ */

const PAGE_SIZE = 100;

function FindingsView({
  report,
  query,
  active,
  onSelect,
}: {
  report: Report;
  query: string;
  active: number;
  onSelect: (i: number) => void;
}) {
  const toast = useToast();
  const sc = report.severity_counts;
  const [page, setPage] = useState(0);
  const [groupBy, setGroupBy] = useState<GroupBy>("none");
  const rows = report.findings
    .map((f, i) => ({ f, i }))
    .filter(({ f }) =>
      matches(
        query,
        f.severity,
        shortName(f.source_id),
        shortName(f.target_id),
        f.technique_ids.join(" "),
        f.risk_score.toFixed(0),
      ),
    );

  useEffect(() => {
    setPage(0);
  }, [query]);

  const pageCount = Math.max(1, Math.ceil(rows.length / PAGE_SIZE));
  const safePage = Math.min(page, pageCount - 1);
  const pageRows = rows.slice(safePage * PAGE_SIZE, (safePage + 1) * PAGE_SIZE);

  const doExport = (fn: (r: Report) => void, label: string) => {
    fn(report);
    toast.notify({ kind: "success", title: `Exported ${label}`, duration: 2500 });
  };

  return (
    <>
      <div className="view-head" style={{ flexWrap: "wrap" }}>
        <h2>Findings &amp; Policy Rule Violations</h2>
        <span className="badge" style={{ color: "var(--rose-text)", borderColor: "rgba(244,63,94,.3)" }}>
          {sc.critical ?? 0} unmitigated criticals
        </span>
        {report.findings.length > 0 && (
          <div style={{ marginLeft: "auto", display: "flex", gap: 6 }}>
            <button className="btn btn-ghost sm" onClick={() => doExport(exportFindingsCsv, "CSV")}>
              <Icon name="download" /> CSV
            </button>
            <button className="btn btn-ghost sm" onClick={() => doExport(exportFindingsJson, "JSON")}>
              <Icon name="download" /> JSON
            </button>
            <button className="btn btn-ghost sm" onClick={() => doExport(exportFindingsSarif, "SARIF")}>
              <Icon name="download" /> SARIF
            </button>
          </div>
        )}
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

      {report.findings.length === 0 ? (
        <EmptyState
          icon="shieldCheck"
          title="No escalation findings"
          message="No privilege-escalation paths were found in this environment."
        />
      ) : rows.length === 0 ? (
        <EmptyState icon="search" title="No matching findings" message={`Nothing matches "${query}".`} />
      ) : (
        <div className="card">
          <div className="list-toolbar">
            <span className="muted mono" style={{ fontSize: 12 }}>
              {query ? `${rows.length} of ${report.findings.length} findings` : `${rows.length} findings`}
              {groupBy === "none" &&
                rows.length > PAGE_SIZE &&
                ` · showing ${safePage * PAGE_SIZE + 1} to ${Math.min(
                  (safePage + 1) * PAGE_SIZE,
                  rows.length,
                )}`}
            </span>
            <div className="segmented" role="group" aria-label="Group findings by">
              <span className="faint" style={{ fontSize: 11, marginRight: 2 }}>
                group by
              </span>
              {(["none", "source", "technique"] as GroupBy[]).map((g) => (
                <button
                  key={g}
                  type="button"
                  className={`seg${groupBy === g ? " active" : ""}`}
                  aria-pressed={groupBy === g}
                  onClick={() => setGroupBy(g)}
                >
                  {g}
                </button>
              ))}
            </div>
          </div>

          {groupBy === "none" ? (
            <>
              <FindingsTable rows={pageRows} active={active} onSelect={onSelect} />
              {pageCount > 1 && (
                <div className="pager">
                  <button
                    className="btn btn-ghost sm"
                    disabled={safePage === 0}
                    onClick={() => setPage(safePage - 1)}
                  >
                    Prev
                  </button>
                  <span className="mono faint" style={{ fontSize: 12 }}>
                    page {safePage + 1} of {pageCount}
                  </span>
                  <button
                    className="btn btn-ghost sm"
                    disabled={safePage >= pageCount - 1}
                    onClick={() => setPage(safePage + 1)}
                  >
                    Next
                  </button>
                </div>
              )}
            </>
          ) : (
            <div className="group-list">
              {groupFindings(rows, groupBy).map((group, gi) => {
                const sev = worstSeverity(group.rows);
                const maxRisk = Math.max(...group.rows.map((r) => r.f.risk_score));
                return (
                  <details key={group.key} open={gi === 0} className="group">
                    <summary>
                      <span className={`sev ${sev}`}>{sev}</span>
                      <span className="group-key mono">{group.key}</span>
                      <span className="group-count mono faint">
                        {group.rows.length} {group.rows.length === 1 ? "finding" : "findings"}
                      </span>
                      <span className="group-risk mono">max {maxRisk.toFixed(0)}</span>
                    </summary>
                    <FindingsTable rows={group.rows} active={active} onSelect={onSelect} />
                  </details>
                );
              })}
            </div>
          )}
        </div>
      )}

      {report.findings[active] && <FindingNarrative finding={report.findings[active]} />}
    </>
  );
}

function FindingNarrative({ finding }: { finding: Finding }) {
  return (
    <div className="card" style={{ marginTop: 14 }}>
      <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 10 }}>
        <span className={`sev ${finding.severity}`}>{finding.severity} finding</span>
        <b>
          {shortName(finding.source_id)} &rarr; {shortName(finding.target_id)}
        </b>
      </div>
      <p className="narrative">{finding.narrative}</p>
    </div>
  );
}

/* ---------------------------- Sensitive access ---------------------------- */

function SensitiveView({ report, query }: { report: Report; query: string }) {
  const rows = report.sensitive_access.filter((s) =>
    matches(query, shortName(s.source_id), shortName(s.resource_arn), s.sensitivity),
  );

  return (
    <>
      <div className="view-head">
        <h2>Sensitive Access &amp; Entitlements</h2>
      </div>
      <p className="view-sub">
        Non-administrative principals with a reachable path to a tagged sensitive
        resource, and whether that path is gated by an unproven condition.
      </p>
      {report.sensitive_access.length === 0 ? (
        <EmptyState
          icon="lock"
          title="No sensitive access paths"
          message="No non-admin principal can reach a tagged sensitive resource."
        />
      ) : rows.length === 0 ? (
        <EmptyState icon="search" title="No matches" message={`Nothing matches "${query}".`} />
      ) : (
        <div className="card">
          <table>
            <thead>
              <tr>
                <th scope="col">reachability</th>
                <th scope="col">source principal</th>
                <th scope="col">target resource</th>
                <th scope="col">sensitivity</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((s, i) => (
                <tr key={`${s.source_id}-${s.resource_arn}-${i}`}>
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
            </tbody>
          </table>
        </div>
      )}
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
