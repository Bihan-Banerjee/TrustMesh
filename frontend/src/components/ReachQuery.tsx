import { useMemo, useState } from "react";
import type { FormEvent } from "react";
import { isApiMode, queryReach } from "../api";
import type { ReachDirection, ReachResult, Report } from "../types";
import { runReach } from "../lib/reach";
import { queryLabel, readSavedQueries, removeQuery, saveQuery } from "../lib/savedQueries";
import type { SavedQuery } from "../lib/savedQueries";
import { EmptyState } from "./EmptyState";
import { Icon } from "../lib/icons";

// "Who can reach X" (reverse reachability) and "what can P reach" (forward), with
// saved queries. With a live API the server answers; offline the same walk runs
// over the report graph in the browser.

const DIRECTIONS: { id: ReachDirection; label: string; field: string }[] = [
  { id: "who-can-reach", label: "who can reach", field: "Target (principal or resource)" },
  { id: "what-can", label: "what can", field: "Principal" },
];

export function ReachQuery({ report }: { report: Report }) {
  const [direction, setDirection] = useState<ReachDirection>("who-can-reach");
  const [subject, setSubject] = useState("");
  const [result, setResult] = useState<ReachResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [saved, setSaved] = useState<SavedQuery[]>(() => readSavedQueries());
  const env = report.environment_id;
  const mine = saved.filter((q) => q.environment === env);

  const names = useMemo(() => {
    const labels = new Map<string, number>();
    for (const n of report.graph.nodes) {
      labels.set(n.attributes.label, (labels.get(n.attributes.label) ?? 0) + 1);
    }
    return report.graph.nodes
      .filter((n) => n.attributes.kind !== "resource" || direction === "who-can-reach")
      .map((n) => ((labels.get(n.attributes.label) ?? 0) > 1 ? n.key : n.attributes.label))
      .sort();
  }, [report, direction]);

  const run = async (dir: ReachDirection, name: string) => {
    if (!name.trim()) {
      setError("Enter a principal or resource name, or a full id.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const r = isApiMode() ? await queryReach(env, dir, name.trim()) : runReach(report, dir, name);
      setResult(r);
    } catch (e) {
      setResult(null);
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const submit = (e: FormEvent) => {
    e.preventDefault();
    void run(direction, subject);
  };

  const applySaved = (q: SavedQuery) => {
    setDirection(q.direction);
    setSubject(q.subject);
    void run(q.direction, q.subject);
  };

  const field = DIRECTIONS.find((d) => d.id === direction)!;
  const alreadySaved = mine.some((q) => q.direction === direction && q.subject === subject.trim());

  return (
    <>
      <div className="view-head">
        <h2>Reach Queries</h2>
      </div>
      <p className="view-sub">
        Every principal that can come to control a node, or everything a principal can come to
        control and access, each with its shortest route.{" "}
        {isApiMode() ? "Answered by the API." : "Computed in the browser from this report."}
      </p>

      <form className="card reach-form" onSubmit={submit} aria-label="Reach query">
        <div className="segmented" role="group" aria-label="Query direction">
          {DIRECTIONS.map((d) => (
            <button
              key={d.id}
              type="button"
              className={`seg${direction === d.id ? " active" : ""}`}
              aria-pressed={direction === d.id}
              onClick={() => setDirection(d.id)}
            >
              {d.label}
            </button>
          ))}
        </div>
        <label className="field" style={{ flex: 1 }}>
          <span className="eyebrow">{field.field}</span>
          <input
            type="text"
            list="reach-subjects"
            value={subject}
            placeholder="e.g. admin, alice, or a full ARN"
            onChange={(e) => setSubject(e.target.value)}
          />
          <datalist id="reach-subjects">
            {names.map((n) => (
              <option key={n} value={n} />
            ))}
          </datalist>
        </label>
        <button className="btn btn-primary" type="submit" disabled={busy}>
          <Icon name="search" /> {busy ? "Running..." : "Run query"}
        </button>
        <button
          className="btn btn-ghost"
          type="button"
          disabled={!subject.trim() || alreadySaved}
          onClick={() => setSaved(saveQuery(env, direction, subject))}
        >
          <Icon name="star" /> {alreadySaved ? "Saved" : "Save query"}
        </button>
      </form>

      {mine.length > 0 && (
        <div className="saved-queries" aria-label="Saved queries">
          <span className="eyebrow">saved</span>
          {mine.map((q) => (
            <span className="saved-query" key={q.id}>
              <button type="button" className="chip" onClick={() => applySaved(q)}>
                {q.label}
              </button>
              <button
                type="button"
                className="saved-del"
                aria-label={`Delete saved query ${q.label}`}
                onClick={() => setSaved(removeQuery(q.id))}
              >
                &times;
              </button>
            </span>
          ))}
        </div>
      )}

      {error && (
        <p className="reach-error" role="alert">
          <Icon name="warn" /> {error}
        </p>
      )}

      {result && <ReachResults result={result} />}
      {!result && !error && (
        <EmptyState
          icon="route"
          title="Ask a reachability question"
          message="Pick a direction, name a node, and run the query. Saved queries stay in this browser."
        />
      )}
    </>
  );
}

function ReachResults({ result }: { result: ReachResult }) {
  const heading =
    result.direction === "who-can-reach"
      ? `${result.count} principal${result.count === 1 ? "" : "s"} can reach ${result.subject_label}`
      : `${result.subject_label} can reach ${result.count} node${result.count === 1 ? "" : "s"}`;

  return (
    <div className="card" style={{ marginTop: 14 }}>
      <div className="list-toolbar">
        <h3 className="panel-title" style={{ margin: 0 }} aria-live="polite">
          {heading}
        </h3>
        {result.admin && result.direction === "what-can" && (
          <span className="sev critical">admin-equivalent</span>
        )}
      </div>
      {result.hits.length === 0 ? (
        <p className="muted" style={{ fontSize: 13 }}>
          {queryLabel(result.direction, result.subject_label)}: nothing found.
        </p>
      ) : (
        <table aria-label="Reach results">
          <thead>
            <tr>
              <th scope="col">node</th>
              <th scope="col">kind</th>
              <th scope="col">hops</th>
              <th scope="col">route</th>
            </tr>
          </thead>
          <tbody>
            {result.hits.map((h) => (
              <tr key={h.node_id}>
                <td className="mono" title={h.node_id}>
                  {h.label}
                  {h.admin && <span className="sev critical" style={{ marginLeft: 6 }}>admin</span>}
                  {h.sensitivity && h.sensitivity !== "none" && (
                    <span className="sev high" style={{ marginLeft: 6 }}>
                      {h.sensitivity}
                    </span>
                  )}
                </td>
                <td className="faint">{h.kind}</td>
                <td className="mono">
                  {h.hops}
                  {h.conditional && (
                    <span className="sev medium" style={{ marginLeft: 6 }} title="gated by an unproven condition">
                      conditional
                    </span>
                  )}
                </td>
                <td className="hop-chain mono">
                  {h.via.length === 0
                    ? "direct"
                    : h.via.map((step, i) => (
                        <span key={`${step.src}-${step.dst}-${i}`} title={step.granted_by.join(", ")}>
                          <span className="faint">{step.verb}</span> {step.dst_label}
                          {i < h.via.length - 1 && <Icon name="arrowRight" />}
                        </span>
                      ))}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
