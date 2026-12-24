import { useCallback, useEffect, useState } from "react";
import type { FormEvent } from "react";
import {
  createIntegration,
  createSchedule,
  deleteIntegration,
  deleteSchedule,
  isApiMode,
  listIntegrations,
  listSchedules,
  runSchedule,
  testIntegration,
  updateSchedule,
} from "../api";
import type { Integration, Schedule } from "../types";
import { EmptyState } from "./EmptyState";
import { Icon } from "../lib/icons";

// Scheduled scans and alert integrations (the /schedules and /integrations API).
// Integration secrets are write-only: the API stores them encrypted and lists
// them masked, so this screen never shows one back.

type Tab = "schedules" | "integrations";

interface FieldSpec {
  name: string;
  label: string;
  secret?: boolean;
  optional?: boolean;
  placeholder?: string;
}

/** The settings each integration kind takes (mirrors trustmesh.monitor.integrations.KINDS). */
export const INTEGRATION_FIELDS: Record<string, FieldSpec[]> = {
  slack: [{ name: "webhook_url", label: "Webhook URL", secret: true, placeholder: "https://hooks.slack.com/..." }],
  teams: [{ name: "webhook_url", label: "Webhook URL", secret: true, placeholder: "https://..." }],
  pagerduty: [
    { name: "routing_key", label: "Routing key", secret: true },
    { name: "url", label: "Events API URL", optional: true, placeholder: "https://events.pagerduty.com/v2/enqueue" },
  ],
  jira: [
    { name: "url", label: "Site URL", placeholder: "https://example.atlassian.net" },
    { name: "project", label: "Project key", placeholder: "SEC" },
    { name: "api_token", label: "API token", secret: true },
    { name: "email", label: "Account email", optional: true },
    { name: "issue_type", label: "Issue type", optional: true, placeholder: "Bug" },
  ],
  webhook: [
    { name: "url", label: "URL", placeholder: "https://alerts.example.com/trustmesh" },
    { name: "secret", label: "HMAC signing secret", secret: true },
  ],
};

const SEVERITIES = ["low", "medium", "high", "critical"];

function when(iso: string | null): string {
  if (!iso) return "-";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toISOString().replace("T", " ").slice(0, 16) + " UTC";
}

function message(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

export function Operations({ environmentId }: { environmentId: string }) {
  const [tab, setTab] = useState<Tab>("schedules");

  if (!isApiMode()) {
    return (
      <>
        <div className="view-head">
          <h2>Schedules &amp; Integrations</h2>
        </div>
        <EmptyState
          icon="clock"
          title="Needs the live API"
          message="Scheduled scans and alert integrations are stored by the TrustMesh API. Start it with 'trustmesh serve --dev' (or with API keys) and open the console with ?api=http://localhost:8000"
        />
      </>
    );
  }

  return (
    <>
      <div className="view-head">
        <h2>Schedules &amp; Integrations</h2>
        <div className="subtabs" role="tablist" aria-label="Operations section">
          {(["schedules", "integrations"] as Tab[]).map((t) => (
            <button
              key={t}
              type="button"
              role="tab"
              aria-selected={tab === t}
              className={`subtab${tab === t ? " active" : ""}`}
              onClick={() => setTab(t)}
            >
              <Icon name={t === "schedules" ? "clock" : "bell"} /> {t}
            </button>
          ))}
        </div>
      </div>
      <p className="view-sub">
        {tab === "schedules"
          ? "Scans that run on a cron schedule (UTC). The first run sets a baseline; later runs alert on new findings only."
          : "Where new findings are sent. Secrets are encrypted at rest and never shown again."}
      </p>
      <div role="tabpanel">
        {tab === "schedules" ? (
          <Schedules environmentId={environmentId} />
        ) : (
          <Integrations />
        )}
      </div>
    </>
  );
}

function useList<T>(load: () => Promise<T[]>) {
  const [items, setItems] = useState<T[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const refresh = useCallback(() => {
    setError(null);
    load().then(setItems, (e) => {
      setItems([]);
      setError(message(e));
    });
  }, [load]);
  useEffect(refresh, [refresh]);
  return { items, error, refresh };
}

function Schedules({ environmentId }: { environmentId: string }) {
  const { items, error: loadError, refresh } = useList<Schedule>(listSchedules);
  const [status, setStatus] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [form, setForm] = useState({ environment_id: environmentId, cron: "0 6 * * *", name: "" });

  const act = async (what: string, fn: () => Promise<unknown>) => {
    setStatus(null);
    setError(null);
    try {
      const out = await fn();
      if (out && typeof out === "object" && "status" in out) {
        const r = out as { status: string; new?: number; total?: number; error?: string | null };
        setStatus(
          r.error
            ? `${what}: ${r.status} (${r.error})`
            : `${what}: ${r.status}, ${r.total ?? 0} finding(s), ${r.new ?? 0} new`,
        );
      } else {
        setStatus(`${what}: done`);
      }
      refresh();
    } catch (e) {
      setError(message(e));
    }
  };

  const submit = (e: FormEvent) => {
    e.preventDefault();
    void act("Schedule created", () =>
      createSchedule({
        environment_id: form.environment_id.trim(),
        cron: form.cron.trim(),
        ...(form.name.trim() ? { name: form.name.trim() } : {}),
      }),
    );
  };

  return (
    <div className="stack">
      <form className="card form-grid" onSubmit={submit} aria-label="New schedule">
        <label className="field">
          <span className="eyebrow">Environment</span>
          <input
            type="text"
            required
            value={form.environment_id}
            onChange={(e) => setForm({ ...form, environment_id: e.target.value })}
          />
        </label>
        <label className="field">
          <span className="eyebrow">Cron (UTC)</span>
          <input
            type="text"
            required
            value={form.cron}
            onChange={(e) => setForm({ ...form, cron: e.target.value })}
          />
        </label>
        <label className="field">
          <span className="eyebrow">Name (optional)</span>
          <input type="text" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
        </label>
        <button className="btn btn-primary" type="submit">
          <Icon name="clock" /> Add schedule
        </button>
      </form>

      <Feedback status={status} error={error ?? loadError} />

      <div className="card">
        <div className="list-toolbar">
          <span className="muted mono" style={{ fontSize: 12 }}>
            {items === null ? "loading..." : `${items.length} schedule${items.length === 1 ? "" : "s"}`}
          </span>
          <button className="btn btn-ghost sm" type="button" onClick={refresh}>
            Refresh
          </button>
        </div>
        {items && items.length > 0 && (
          <table aria-label="Schedules">
            <thead>
              <tr>
                <th scope="col">name</th>
                <th scope="col">environment</th>
                <th scope="col">cron</th>
                <th scope="col">next run</th>
                <th scope="col">last run</th>
                <th scope="col">actions</th>
              </tr>
            </thead>
            <tbody>
              {items.map((s) => (
                <tr key={s.id}>
                  <td>
                    {s.name}
                    {!s.enabled && <span className="faint"> (paused)</span>}
                  </td>
                  <td className="mono">{s.environment_id}</td>
                  <td className="mono">{s.cron}</td>
                  <td className="mono faint">{s.enabled ? when(s.next_run_at) : "-"}</td>
                  <td className="mono">
                    {s.last_status ? (
                      <span className={`sev ${s.last_status === "ok" ? "low" : "high"}`} title={s.last_error ?? undefined}>
                        {s.last_status}
                      </span>
                    ) : (
                      <span className="faint">never</span>
                    )}{" "}
                    <span className="faint">{when(s.last_run_at)}</span>
                  </td>
                  <td className="row-actions">
                    <button className="btn btn-ghost sm" type="button" onClick={() => void act(`Ran ${s.name}`, () => runSchedule(s.id))}>
                      <Icon name="play" /> Run now
                    </button>
                    <button
                      className="btn btn-ghost sm"
                      type="button"
                      onClick={() =>
                        void act(s.enabled ? `Paused ${s.name}` : `Resumed ${s.name}`, () =>
                          updateSchedule(s.id, { enabled: !s.enabled }),
                        )
                      }
                    >
                      {s.enabled ? "Pause" : "Resume"}
                    </button>
                    <button
                      className="btn btn-danger sm"
                      type="button"
                      aria-label={`Delete schedule ${s.name}`}
                      onClick={() => {
                        if (window.confirm(`Delete the schedule "${s.name}"?`)) {
                          void act(`Deleted ${s.name}`, () => deleteSchedule(s.id));
                        }
                      }}
                    >
                      Delete
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {items && items.length === 0 && !loadError && (
          <p className="muted" style={{ fontSize: 13 }}>
            No schedules yet. Add one above, or with 'trustmesh schedule add'.
          </p>
        )}
      </div>
    </div>
  );
}

function Integrations() {
  const { items, error: loadError, refresh } = useList<Integration>(listIntegrations);
  const [status, setStatus] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [kind, setKind] = useState("slack");
  const [name, setName] = useState("");
  const [minSeverity, setMinSeverity] = useState("high");
  const [renotify, setRenotify] = useState(7);
  const [config, setConfig] = useState<Record<string, string>>({});
  const fields = INTEGRATION_FIELDS[kind] ?? [];

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setStatus(null);
    setError(null);
    const settings: Record<string, string> = {};
    for (const f of fields) {
      const v = (config[f.name] ?? "").trim();
      if (v) settings[f.name] = v;
    }
    try {
      const created = await createIntegration({
        kind,
        name: name.trim() || kind,
        config: settings,
        min_severity: minSeverity,
        renotify_days: renotify,
      });
      setConfig({}); // drop secrets from memory as soon as they are stored
      setName("");
      setStatus(`Integration ${created.name} added`);
      refresh();
    } catch (err) {
      setError(message(err));
    }
  };

  const test = async (i: Integration) => {
    setStatus(null);
    setError(null);
    try {
      const r = await testIntegration(i.id);
      if (r.ok) setStatus(`Test alert delivered to ${i.name}`);
      else setError(`Test alert to ${i.name} failed: ${r.error ?? "unknown error"}`);
      refresh();
    } catch (err) {
      setError(message(err));
    }
  };

  const remove = async (i: Integration) => {
    if (!window.confirm(`Delete the integration "${i.name}"?`)) return;
    setStatus(null);
    setError(null);
    try {
      await deleteIntegration(i.id);
      setStatus(`Deleted ${i.name}`);
      refresh();
    } catch (err) {
      setError(message(err));
    }
  };

  return (
    <div className="stack">
      <form className="card form-grid" onSubmit={(e) => void submit(e)} aria-label="New integration" autoComplete="off">
        <label className="field">
          <span className="eyebrow">Kind</span>
          <select
            value={kind}
            onChange={(e) => {
              setKind(e.target.value);
              setConfig({});
            }}
          >
            {Object.keys(INTEGRATION_FIELDS).map((k) => (
              <option key={k} value={k}>
                {k}
              </option>
            ))}
          </select>
        </label>
        <label className="field">
          <span className="eyebrow">Name</span>
          <input type="text" value={name} placeholder={kind} onChange={(e) => setName(e.target.value)} />
        </label>
        {fields.map((f) => (
          <label className="field" key={`${kind}-${f.name}`}>
            <span className="eyebrow">
              {f.label}
              {f.optional ? " (optional)" : ""}
            </span>
            <input
              type={f.secret ? "password" : "text"}
              required={!f.optional}
              autoComplete={f.secret ? "new-password" : "off"}
              placeholder={f.placeholder}
              value={config[f.name] ?? ""}
              onChange={(e) => setConfig({ ...config, [f.name]: e.target.value })}
            />
          </label>
        ))}
        <label className="field">
          <span className="eyebrow">Minimum severity</span>
          <select value={minSeverity} onChange={(e) => setMinSeverity(e.target.value)}>
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
        </label>
        <label className="field">
          <span className="eyebrow">Re-alert after (days, 0 = never)</span>
          <input
            type="number"
            min={0}
            max={365}
            value={renotify}
            onChange={(e) => setRenotify(Math.max(0, Number(e.target.value) || 0))}
          />
        </label>
        <button className="btn btn-primary" type="submit">
          <Icon name="bell" /> Add integration
        </button>
      </form>

      <Feedback status={status} error={error ?? loadError} />

      <div className="card">
        <div className="list-toolbar">
          <span className="muted mono" style={{ fontSize: 12 }}>
            {items === null ? "loading..." : `${items.length} integration${items.length === 1 ? "" : "s"}`}
          </span>
          <button className="btn btn-ghost sm" type="button" onClick={refresh}>
            Refresh
          </button>
        </div>
        {items && items.length > 0 && (
          <table aria-label="Integrations">
            <thead>
              <tr>
                <th scope="col">name</th>
                <th scope="col">kind</th>
                <th scope="col">alerts from</th>
                <th scope="col">last delivery</th>
                <th scope="col">actions</th>
              </tr>
            </thead>
            <tbody>
              {items.map((i) => (
                <tr key={i.id}>
                  <td>{i.name}</td>
                  <td className="mono">{i.kind}</td>
                  <td>
                    <span className={`sev ${i.min_severity}`}>{i.min_severity}</span>
                  </td>
                  <td className="mono">
                    {when(i.last_delivery_at)}
                    {i.last_error && (
                      <span className="sev high" style={{ marginLeft: 6 }} title={i.last_error}>
                        error
                      </span>
                    )}
                  </td>
                  <td className="row-actions">
                    <button className="btn btn-ghost sm" type="button" onClick={() => void test(i)}>
                      <Icon name="bolt" /> Send test
                    </button>
                    <button
                      className="btn btn-danger sm"
                      type="button"
                      aria-label={`Delete integration ${i.name}`}
                      onClick={() => void remove(i)}
                    >
                      Delete
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {items && items.length === 0 && !loadError && (
          <p className="muted" style={{ fontSize: 13 }}>
            No integrations yet. Add one above, or with 'trustmesh integrations add'.
          </p>
        )}
      </div>
    </div>
  );
}

function Feedback({ status, error }: { status: string | null; error: string | null }) {
  return (
    <>
      {status && (
        <p className="ops-status" role="status">
          <Icon name="check" /> {status}
        </p>
      )}
      {error && (
        <p className="reach-error" role="alert">
          <Icon name="warn" /> {error}
        </p>
      )}
    </>
  );
}
