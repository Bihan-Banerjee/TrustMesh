# TrustMesh frontend

React + Vite single-page app with three views:

- Graph explorer: a WebGL identity-resource graph (graphology + Sigma.js) with
  escalation edges highlighted and the selected finding's path emphasized. Click
  any edge to inspect the exact policy statement that grants it.
- 3D attack path: a react-three-fiber view of the selected escalation path as a
  chain of nodes and labeled edges, with orbit controls.
- Dashboard: severity summary, the remediation before/after simulation, and the
  top findings.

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

Regenerate the offline sample from the backend:

```
python -c "import json; from trustmesh.ingest.scenarios import build_starter_org; \
from trustmesh.reporting import build_report; \
open('frontend/public/sample.json','w').write(json.dumps(build_report(build_starter_org()), indent=2))"
```
