# HTTP API reference

Generated from the FastAPI app by `scripts/gen_docs.py`. The full schema is [openapi.json](openapi.json); a running server also serves it at `/openapi.json` and interactive docs at `/docs`.

Every endpoint except `/healthz`, `/readyz`, `/metrics` and `/version` needs an API key (`X-API-Key` or `Authorization: Bearer`), and errors are `application/problem+json`.

## ops

| Method | Path | Summary |
| --- | --- | --- |
| GET | `/audit` | Audit Events |
| GET | `/healthz` | Healthz |
| GET | `/readyz` | Readyz |
| GET | `/version` | Version |

## other

| Method | Path | Summary |
| --- | --- | --- |
| POST | `/clouds/{cloud}/report` | Cloud Report |
| GET | `/environments` | List Environments Endpoint |
| POST | `/environments` | Post Environment |
| GET | `/environments/{environment_id}` | Get Environment |
| POST | `/environments/{environment_id}/analyze` | Analyze Environment |
| GET | `/environments/{environment_id}/compliance` | Environment Compliance |
| GET | `/environments/{environment_id}/export` | Environment Export |
| GET | `/environments/{environment_id}/graph` | Environment Graph |
| GET | `/environments/{environment_id}/graph/tile` | Environment Graph Tile |
| POST | `/environments/{environment_id}/jobs` | Submit Job |
| GET | `/environments/{environment_id}/query/reach` | Environment Reach Query |
| POST | `/environments/{environment_id}/remediate` | Remediate Environment |
| GET | `/environments/{environment_id}/report` | Environment Report |
| POST | `/federate/report` | Federated Report |
| GET | `/metrics` | Metrics |
| GET | `/runs/{run_id}` | Read Run |
| GET | `/timelines/{scenario}` | Scenario Timeline |

## schedules

| Method | Path | Summary |
| --- | --- | --- |
| GET | `/integrations` | List Integrations |
| POST | `/integrations` | Create Integration |
| DELETE | `/integrations/{integration_id}` | Delete Integration |
| POST | `/integrations/{integration_id}/test` | Test Integration |
| GET | `/schedules` | List Schedules |
| POST | `/schedules` | Create Schedule |
| GET | `/schedules/{schedule_id}` | Read Schedule |
| PATCH | `/schedules/{schedule_id}` | Update Schedule |
| DELETE | `/schedules/{schedule_id}` | Delete Schedule |
| POST | `/schedules/{schedule_id}/run` | Run Schedule |
