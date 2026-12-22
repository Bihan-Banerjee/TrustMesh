# TrustMesh frontend contract

Reference for building or redesigning the TrustMesh UI. The backend is UI-agnostic:
any frontend that consumes the two payloads below works against it unchanged. A full
visual redesign needs to touch nothing in `packages/trustmesh`. This document is the
source of truth for that boundary.

Grounded in `frontend/src/api.ts`, `frontend/src/types.ts`, and `frontend/src/App.tsx`
as of the current build.

## 1. Data sources

The UI reads two payloads. Each has a live API form and an offline bundled form, and a
query parameter selects between them.

| Payload | Live API | Offline bundle |
| --- | --- | --- |
| Report | `GET {api}/environments/{env}/report` | `sample.json` (in `frontend/public/`) |
| Timeline | `GET {api}/timelines/{scenario}` | `timeline.json` (in `frontend/public/`) |
| Reach query | `GET {api}/environments/{env}/query/reach?target=`or`source=` | computed in the browser from the report graph (`src/lib/reach.ts`) |
| Audit log | `GET {api}/audit?limit=&offset=` | none (live API only) |

Selection is by URL query parameters, read in `api.ts`:

- `?api=<base-url>` sets the API base (trailing slash trimmed). When absent, the UI
  loads the offline bundles and needs no backend.
- `?env=<id>` sets both the environment id (for the report) and the scenario name (for
  the timeline). Defaults to `starter-org`.
- `?sample=usage|federated` picks another offline report bundle (`usage.json`: the
  starter org with CloudTrail usage applied; `federated.json`: EKS + IRSA). Without it,
  `sample.json`. `scripts/regen_bundles.py` writes every bundle.

Example live URL: `http://localhost:5173/?api=http://localhost:8000&env=starter-org`.

A redesign should keep this offline-by-default switch. It is what makes the app demoable
with no server, and it is how the screenshots and the shipped sample are produced.

Azure and GCP use the same Report shape (plus a `cloud` field): `POST` an export to
`{api}/clouds/{azure|gcp|k8s}/report` and render the response exactly like the AWS report.
A cloud selector that posts an uploaded export to that endpoint is all a multi-cloud
UI needs; the backend already produces the graph, findings, and a measured remediation.

Every report also carries `compliance`: one entry per framework (`framework`, `title`,
`version`, `source`, `notice`, `controls_with_findings`, and `results`, a list of
`{id, title, status: findings|clear, finding_ids, open, suppressed, max_severity}`). Show the
`notice`: `clear` means no related escalation path was found, not that a control is met.
`{api}/environments/{id}/export?format=` downloads the findings as ocsf, asff (with
`account_id`), csv, md, html, junit, splunk or sarif.

Reports built with CloudTrail usage give every edge `usage`: `exercised` (the hop was seen
in order), `used` (the action was seen), `unused`, or `structural` (no API call to see),
findings a `usage` object (`label`, `exercised`, `used_edges`, `unused_edges`, `factor`),
and the report a `usage` window summary. Federated reports give nodes `cloud` (`aws`,
`azure`, `gcp`, `k8s`) and cross-cloud edges `bridge: true`.

A reach query returns `{direction, subject, subject_label, admin, count, hits}`, each hit
`{node_id, label, kind, admin, sensitivity, hops, conditional, via}` with `via` the route as
`{src, dst, dst_label, verb, action, granted_by}` steps. Error responses are problem+json;
show their `detail`.

Schedules and alert integrations are plain tenant-scoped JSON: `GET|POST {api}/schedules`,
`GET|PATCH|DELETE {api}/schedules/{id}`, `POST {api}/schedules/{id}/run`, and
`GET|POST {api}/integrations`, `DELETE {api}/integrations/{id}`,
`POST {api}/integrations/{id}/test`. Integration listings mask every secret (`********`), so a
management screen can show them but never needs, or receives, the values.

## 2. The Report payload

The central object. Shape (from `types.ts`, `Report`):

```
Report {
  environment_id: string
  name: string
  graph: Graphology                 // pre-computed; the UI never recomputes it
  statements: Record<string, unknown>   // keyed "policy_id#sid" -> raw statement body
  findings: Finding[]
  severity_counts: Record<string, number>
  sensitive_access: SensitiveAccess[]
  remediation: Remediation
}
```

### graph (`Graphology`)

Graphology-compatible `{ nodes: GraphNode[], edges: GraphEdge[] }`. Sigma.js renders it
directly. The server builds it so the client does no graph construction.

```
GraphNode {
  key: string
  attributes: {
    label: string
    kind: "identity" | "resource"
    type?, service?, sensitivity?, account?, externally_assumable?: string
    external?: string               // "true" for external-account / public principal nodes
  }
}

GraphEdge {
  key: string
  source: string
  target: string
  attributes: {
    verb: string                    // can-assume, can-attach-policy-to, can-access, ...
    action: string                  // the IAM action that granted the edge
    confidence: string
    cross_account?: boolean         // endpoints are in different accounts
    granted_by: StatementRef[]      // { policy_id, sid, kind }
    gating_conditions: string[]     // unproven/unsupported conditions on the edge
  }
}
```

For very large graphs the backend also exposes a bounded, summarized view at
`GET {api}/environments/{env}/graph/tile?focus=&radius=&limit=`: the escalation
nodes and their neighborhood are kept, the rest collapse into `kind: "summary"`
super-nodes, and a `meta` block reports what was shown and collapsed. The frontend
mirrors this (`frontend/src/lib/tiling.ts`) and tiles client-side above 1,500 nodes.

### findings (`Finding[]`)

Each escalation path, already scored and explained by the backend:

```
Finding {
  id: string                        // stable "tm-xxxxxxxxxx" handle (also for `trustmesh explain`)
  risk_score: number
  severity: "critical" | "high" | "medium" | "low"
  confidence: number
  source_id, target_id, kind: string
  length: number
  technique_ids: string[]           // Rhino Security Labs technique ids
  signature: string[]               // ordered edge keys that make up this path
  narrative: string                 // deterministic, provenance-backed explanation
  components: {
    blast_radius, target_sensitivity, ease, exposure: number
    reachable_resource_count: number
    max_sensitivity: string
  }
  preconditions?: {                 // unproven conditions gating the path
    operator, key, category: string
    attacker_controllable: boolean
  }[]
}
```

`signature` is the join between a finding and the graph: it is the list of edge keys
that form the path, used to highlight or emphasize that path on the graph. It must match
the key format the backend emits (see `edgeSignature` below).

### statements

A map keyed `"{policy_id}#{sid}"` to the raw policy statement body. Clicking an edge
looks up each of its `granted_by` refs here to show the exact JSON that permitted it.
Values are opaque (`unknown`); render as formatted JSON.

### remediation (`Remediation`)

Drives the before/after view:

```
Remediation {
  initial_paths: number
  final_paths: number
  reduction_pct: number
  edits: Record<string, unknown>[]  // JSON-patch style edits
  steps: RemediationStep[]          // { edit, rationale, paths_after, paths_eliminated }
}
```

### sensitive_access

Non-admin principals that can reach a sensitive resource:
`{ source_id, resource_arn, sensitivity, conditional }[]`.

## 3. The Timeline payload

For the time-travel view (from `types.ts`, `Timeline`):

```
Timeline {
  scenario: string
  points: TimelinePoint[]
}

TimelinePoint {
  captured_at: string               // ISO timestamp
  escalation_paths: number
  severity_counts: Record<string, number>
  findings: Finding[]               // same Finding shape as the report
  graph: Graphology                 // full graph snapshot at this point
  added: number                     // edges added vs the previous point
  removed: number                   // edges removed vs the previous point
}
```

Each point is a self-contained snapshot: scrubbing the slider swaps the whole graph and
finding set, and `added`/`removed` give the per-step drift.

## 4. Behaviors to preserve

The current UI (`App.tsx` plus the components in `frontend/src/components/`) implements
these. A redesign can change the visuals entirely but should keep the behaviors, or it
stops being a tool and becomes a mockup.

- Four views: Graph explorer, 3D attack path, Dashboard, Timeline.
- Highlight the union of every finding's `signature` on the graph (all attack paths).
- Emphasize the currently active finding distinctly from the rest.
- Click an edge to inspect the granting policy statement(s), resolved through
  `report.statements` from the edge's `granted_by` refs.
- A single "active finding" index is shared state: selecting a finding drives both the
  3D path view and the policy inspector / finding list.
- Dashboard shows the remediation before/after bound to the real `remediation` numbers,
  not a static image.
- Timeline slider swaps graph and findings per snapshot and shows the drift counts.
- Loading and error states: the app renders a plain message while the report loads and a
  readable failure message (including the failed URL) if the fetch fails.

The current console also adds (a redesign may keep or drop these): a command palette
(`Ctrl`/`Cmd`+K) to jump views, export, toggle theme, or jump to a finding; group-by
source/technique clustering in the findings view; a step-by-step replay of the active
path in the 3D view, showing the governing statement at each hop; a toast/notification
system; and light/dark themes.

## 5. Helpers to carry over

Two small pure functions in `types.ts` that any UI needs:

- `shortName(id)` trims an ARN or slash/colon-delimited id to a readable label
  (`split("/").pop()` then `split(":").pop()`).
- `edgeSignature(edge)` produces `` `${source}|${verb}|${target}|${action}` ``. This
  must stay byte-for-byte compatible with the backend's edge key format, or finding
  `signature` highlighting silently breaks. If you change it, change the backend export
  to match.

## 6. Current stack (for reference, not a constraint)

React 18 + Vite + TypeScript (strict). Sigma.js over graphology for the WebGL 2D graph,
react-three-fiber + @react-three/drei for the 3D path, `graphology-layout-forceatlas2`
for layout. A redesign is free to swap any of these as long as it still consumes the two
payloads above. Dev server: `npm run dev` in `frontend/`; production build: `npm run build`.

## 7. Regenerating design data

The offline `sample.json` / `timeline.json` in `frontend/public/` are the bundles the UI
loads by default; replace them to change what the no-backend demo shows. They hold the
full Report / Timeline shape above, which is what `reporting.build_report` produces (not
the findings-only JSON that `trustmesh analyze -o` writes).

Regenerate both offline bundles (and keep them consistent with the engine) with:

```
.venv\Scripts\python scripts/regen_bundles.py
```

This writes `frontend/public/sample.json` (the starter-org report) and
`timeline.json` from the same `reporting.build_report` the API serves. The scenario
golden files are regenerated separately with `scripts/regen_goldens.py`.

Or serve it live from the API and let the UI fetch it:

```
.venv\Scripts\trustmesh serve
# then open the UI with ?api=http://localhost:8000&env=<id>
```

(The live path needs the environment posted to `POST /environments` first.)
