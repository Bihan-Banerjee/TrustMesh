import type { Finding } from "../types";
import { shortName } from "../types";

interface Props {
  findings: Finding[];
  active: number;
  onSelect: (index: number) => void;
}

export function FindingList({ findings, active, onSelect }: Props) {
  return (
    <div className="card">
      <h3>Escalation findings</h3>
      <p className="muted" style={{ marginTop: 0 }}>
        Select a finding to emphasize its path in the graph. Click any edge to
        inspect the policy statement that grants it.
      </p>
      <table>
        <thead>
          <tr>
            <th>risk</th>
            <th>severity</th>
            <th>source</th>
            <th>target</th>
          </tr>
        </thead>
        <tbody>
          {findings.map((f, i) => (
            <tr
              key={f.signature.join(">")}
              className={`selectable ${i === active ? "active" : ""}`}
              onClick={() => onSelect(i)}
            >
              <td>{f.risk_score.toFixed(0)}</td>
              <td>
                <span className={`sev ${f.severity}`}>{f.severity}</span>
              </td>
              <td>{shortName(f.source_id)}</td>
              <td>{shortName(f.target_id)}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {findings[active] && (
        <p className="narrative" style={{ marginTop: 12 }}>
          {findings[active].narrative}
        </p>
      )}
    </div>
  );
}
