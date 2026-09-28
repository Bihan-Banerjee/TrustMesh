import type { GraphEdge } from "../types";
import { shortName } from "../types";

interface Props {
  edge: GraphEdge;
  statements: Record<string, unknown>;
  onClose: () => void;
}

export function PolicyInspector({ edge, statements, onClose }: Props) {
  const attrs = edge.attributes;
  return (
    <div className="card">
      <div style={{ display: "flex", justifyContent: "space-between" }}>
        <h3>Edge detail</h3>
        <button className="link" onClick={onClose}>
          back to findings
        </button>
      </div>
      <p className="muted" style={{ marginTop: 0 }}>
        {shortName(edge.source)} <b>{attrs.verb}</b> {shortName(edge.target)}
      </p>
      <table>
        <tbody>
          <tr>
            <th>action</th>
            <td>{attrs.action}</td>
          </tr>
          <tr>
            <th>confidence</th>
            <td>{attrs.confidence}</td>
          </tr>
          {attrs.gating_conditions.length > 0 && (
            <tr>
              <th>conditions</th>
              <td>{attrs.gating_conditions.join("; ")}</td>
            </tr>
          )}
        </tbody>
      </table>

      <h3 style={{ marginTop: 16 }}>Granting statements</h3>
      {attrs.granted_by.length === 0 && <p className="muted">Derived edge.</p>}
      {attrs.granted_by.map((ref) => {
        const key = `${ref.policy_id}#${ref.sid}`;
        const statement = statements[key];
        return (
          <div key={key} style={{ marginBottom: 12 }}>
            <div className="muted" style={{ fontSize: 12 }}>
              {ref.kind} policy {shortName(ref.policy_id)} / Sid {ref.sid}
            </div>
            {statement ? (
              <pre>{JSON.stringify(statement, null, 2)}</pre>
            ) : (
              <p className="muted">statement body not available</p>
            )}
          </div>
        );
      })}
    </div>
  );
}
