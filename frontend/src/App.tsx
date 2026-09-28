import { useEffect, useMemo, useState } from "react";
import { loadReport } from "./api";
import type { GraphEdge, Report } from "./types";
import { GraphExplorer } from "./components/GraphExplorer";
import { PolicyInspector } from "./components/PolicyInspector";
import { PathView3D } from "./components/PathView3D";
import { Dashboard } from "./components/Dashboard";
import { FindingList } from "./components/FindingList";
import { TimelineView } from "./components/TimelineView";

type Tab = "explorer" | "path3d" | "dashboard" | "timeline";

export function App() {
  const [report, setReport] = useState<Report | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState<Tab>("explorer");
  const [selectedEdge, setSelectedEdge] = useState<GraphEdge | null>(null);
  const [activeFinding, setActiveFinding] = useState(0);

  useEffect(() => {
    loadReport()
      .then(setReport)
      .catch((e) => setError(String(e)));
  }, []);

  const highlighted = useMemo(
    () => new Set(report ? report.findings.flatMap((f) => f.signature) : []),
    [report],
  );
  const activeSignature = useMemo(
    () => new Set(report?.findings[activeFinding]?.signature ?? []),
    [report, activeFinding],
  );

  if (error) {
    return <div className="center">Could not load report: {error}</div>;
  }
  if (!report) {
    return <div className="center">Loading analysis...</div>;
  }

  return (
    <div className="app">
      <div className="topbar">
        <h1>TrustMesh</h1>
        <span className="env">
          {report.name} ({report.findings.length} escalation findings)
        </span>
        <div className="tabs">
          <div
            className={`tab ${tab === "explorer" ? "active" : ""}`}
            onClick={() => setTab("explorer")}
          >
            Graph explorer
          </div>
          <div
            className={`tab ${tab === "path3d" ? "active" : ""}`}
            onClick={() => setTab("path3d")}
          >
            3D attack path
          </div>
          <div
            className={`tab ${tab === "dashboard" ? "active" : ""}`}
            onClick={() => setTab("dashboard")}
          >
            Dashboard
          </div>
          <div
            className={`tab ${tab === "timeline" ? "active" : ""}`}
            onClick={() => setTab("timeline")}
          >
            Timeline
          </div>
        </div>
      </div>

      <div className="content">
        {tab === "explorer" && (
          <>
            <div className="main-view">
              <GraphExplorer
                report={report}
                highlighted={highlighted}
                emphasized={activeSignature}
                onSelectEdge={setSelectedEdge}
              />
            </div>
            <div className="sidebar">
              {selectedEdge ? (
                <PolicyInspector
                  edge={selectedEdge}
                  statements={report.statements}
                  onClose={() => setSelectedEdge(null)}
                />
              ) : (
                <FindingList
                  findings={report.findings}
                  active={activeFinding}
                  onSelect={setActiveFinding}
                />
              )}
            </div>
          </>
        )}

        {tab === "path3d" && (
          <PathView3D
            report={report}
            active={activeFinding}
            onSelect={setActiveFinding}
          />
        )}

        {tab === "dashboard" && <Dashboard report={report} />}

        {tab === "timeline" && <TimelineView />}
      </div>
    </div>
  );
}
