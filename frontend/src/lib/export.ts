import type { Report } from "../types";

// Client-side exporters: turn the in-memory report into downloadable files. No
// server round-trip, so they work against the offline bundle too.

function download(filename: string, content: string, type: string): void {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function csvCell(value: string | number): string {
  const s = String(value);
  return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

export function exportFindingsJson(report: Report): void {
  download(
    `${report.environment_id}-findings.json`,
    JSON.stringify(report.findings, null, 2),
    "application/json",
  );
}

export function exportFindingsCsv(report: Report): void {
  const header = [
    "severity",
    "risk_score",
    "confidence",
    "source",
    "target",
    "kind",
    "hops",
    "techniques",
    "blast_radius",
    "max_sensitivity",
  ];
  const lines = [header.join(",")];
  for (const f of report.findings) {
    lines.push(
      [
        f.severity,
        f.risk_score.toFixed(1),
        f.confidence.toFixed(2),
        f.source_id,
        f.target_id,
        f.kind,
        f.length,
        f.technique_ids.join(" "),
        f.components.blast_radius,
        f.components.max_sensitivity,
      ]
        .map(csvCell)
        .join(","),
    );
  }
  download(`${report.environment_id}-findings.csv`, lines.join("\n"), "text/csv");
}

const SARIF_LEVEL: Record<string, string> = {
  critical: "error",
  high: "error",
  medium: "warning",
  low: "note",
};

/** Minimal, valid SARIF 2.1.0 so findings drop into the GitHub Security tab. */
export function exportFindingsSarif(report: Report): void {
  const ruleIds = new Set<string>();
  const results = report.findings.map((f) => {
    const ruleId = f.technique_ids[0] ?? "privilege-escalation-path";
    ruleIds.add(ruleId);
    return {
      ruleId,
      level: SARIF_LEVEL[f.severity] ?? "warning",
      message: { text: f.narrative },
      properties: {
        risk_score: f.risk_score,
        confidence: f.confidence,
        severity: f.severity,
        source: f.source_id,
        target: f.target_id,
        techniques: f.technique_ids,
      },
      locations: [
        {
          logicalLocations: [{ fullyQualifiedName: f.target_id, kind: "resource" }],
        },
      ],
    };
  });
  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "TrustMesh",
            informationUri: "https://github.com/Bihan-Banerjee/TrustMesh",
            rules: [...ruleIds].map((id) => ({ id, name: id })),
          },
        },
        results,
      },
    ],
  };
  download(
    `${report.environment_id}-findings.sarif`,
    JSON.stringify(sarif, null, 2),
    "application/sarif+json",
  );
}
