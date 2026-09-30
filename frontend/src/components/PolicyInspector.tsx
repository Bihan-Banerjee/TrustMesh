import type { GraphEdge } from "../types";
import { shortName } from "../types";
import { Icon } from "../lib/icons";

interface Props {
  edge: GraphEdge;
  statements: Record<string, unknown>;
  onClose: () => void;
}

export function PolicyInspector({ edge, statements, onClose }: Props) {
  const attrs = edge.attributes;
  return (
    <>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
        <h3 style={{ margin: 0 }}>Edge inspector</h3>
        <button className="link" onClick={onClose}>
          <Icon name="arrowRight" /> back to finding
        </button>
      </div>
      <p className="muted mono" style={{ marginTop: 8, fontSize: 12 }}>
        {shortName(edge.source)} <b style={{ color: "var(--primary)" }}>{attrs.verb}</b>{" "}
        {shortName(edge.target)}
      </p>
      <table>
        <tbody>
          <tr>
            <th>action</th>
            <td className="mono">{attrs.action}</td>
          </tr>
          <tr>
            <th>confidence</th>
            <td className="mono">{attrs.confidence}</td>
          </tr>
          {attrs.gating_conditions.length > 0 && (
            <tr>
              <th>conditions</th>
              <td className="mono">{attrs.gating_conditions.join("; ")}</td>
            </tr>
          )}
        </tbody>
      </table>

      <h3 style={{ marginTop: 18 }}>Granting statements</h3>
      {attrs.granted_by.length === 0 && <p className="muted">Derived edge (no raw document).</p>}
      {attrs.granted_by.map((ref) => {
        const key = `${ref.policy_id}#${ref.sid}`;
        const statement = statements[key];
        return (
          <div key={key} style={{ marginBottom: 12 }}>
            <div className="muted mono" style={{ fontSize: 11, marginBottom: 6 }}>
              {ref.kind} &middot; {shortName(ref.policy_id)} &middot; Sid {ref.sid}
            </div>
            {statement ? (
              <pre>{JSON.stringify(statement, null, 2)}</pre>
            ) : (
              <p className="muted">statement body not available</p>
            )}
          </div>
        );
      })}
    </>
  );
}
