"""SARIF output conforms to 2.1.0 and carries finding provenance."""

from __future__ import annotations

from trustmesh.formats import findings_to_sarif
from trustmesh.ingest.scenarios import build_starter_org
from trustmesh.risk import score_environment


def test_sarif_shape_and_content() -> None:
    _, scored = score_environment(build_starter_org())
    sarif = findings_to_sarif("starter-org", scored)

    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "TrustMesh"
    assert len(run["results"]) == len(scored)

    first = run["results"][0]
    assert first["level"] in {"error", "warning", "note"}
    assert first["properties"]["finding_id"].startswith("tm-")
    assert first["properties"]["environment"] == "starter-org"
    # Every result's rule is declared in the tool driver.
    declared = {rule["id"] for rule in run["tool"]["driver"]["rules"]}
    assert all(r["ruleId"] in declared for r in run["results"])


def test_sarif_empty_when_no_findings() -> None:
    sarif = findings_to_sarif("empty", [])
    assert sarif["runs"][0]["results"] == []
