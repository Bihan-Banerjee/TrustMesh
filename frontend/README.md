# TrustMesh frontend

React + Vite single-page app: a landing page and a console with these views:

- Graph explorer: a WebGL identity-resource graph (graphology + Sigma.js) with
  escalation edges highlighted and the selected finding's path emphasized. Click
  any edge to inspect the exact policy statement that grants it.
- 3D attack path: a react-three-fiber view of the selected escalation path as a
  chain of nodes and labeled edges, with orbit controls.
- Dashboard: severity summary, the remediation before/after simulation, and the
  top findings.
- Findings, sensitive access, and the attack-surface timeline.
- Reach queries (who can reach X, what can P reach) with saved queries.
- Compliance: CIS AWS 3.0 and NIST SP 800-53 Rev. 5 controls per finding.
- Schedules and alert integrations, and the audit log (live API only).

The graph explorer colors nodes by type or by cloud, highlights cross-cloud
bridges, and has a CloudTrail usage overlay for reports built with `--usage`.

## Run

```
npm install
npm run dev      # http://localhost:5173
npm run build    # type-check and production build
```

By default the app loads the bundled `public/sample.json`, so it works with no
backend. To point it at a running API instead:

```
http://localhost:5173/?api=http://localhost:8000&env=starter-org
```

Offline, `?sample=usage` and `?sample=federated` (or the picker in the top bar)
open the other bundled reports: the starter org with CloudTrail usage applied,
and the EKS + IRSA federated scenario.

Regenerate every offline bundle from the backend (the Python test suite fails
when they are stale):

```
python scripts/regen_bundles.py
```

## Tests

```
npm test          # Vitest: api client, reach walk, graph styles, components (jsdom)
npm run typecheck
```

Browser checks run against the production build with Playwright, as in CI:

```
npm run build
npm i --no-save playwright @axe-core/playwright
npx playwright install chromium        # or set PLAYWRIGHT_CHANNEL=chrome|msedge
node ../scripts/e2e-smoke.mjs           # every view, samples, auth dialog, mocked API
node ../scripts/a11y-check.mjs          # axe-core on the landing page and every view
```

Lighthouse (accessibility at least 0.9) runs in CI with `.lighthouserc.json`.