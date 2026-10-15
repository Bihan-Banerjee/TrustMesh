// Shapes returned by the TrustMesh /report endpoint and the offline sample.json.

export interface StatementRef {
  policy_id: string;
  sid: string;
  kind: string;
}

export interface GraphNode {
  key: string;
  attributes: {
    label: string;
    kind: "identity" | "resource";
    type?: string;
    service?: string;
    sensitivity?: string;
    account?: string;
    externally_assumable?: string;
    external?: string;
  };
}

export interface GraphEdge {
  key: string;
  source: string;
  target: string;
  attributes: {
    verb: string;
    action: string;
    confidence: string;
    cross_account?: boolean;
    granted_by: StatementRef[];
    gating_conditions: string[];
  };
}

export interface Graphology {
  nodes: GraphNode[];
  edges: GraphEdge[];
}

export interface Finding {
  id: string;
  risk_score: number;
  severity: "critical" | "high" | "medium" | "low";
  confidence: number;
  source_id: string;
  target_id: string;
  kind: string;
  length: number;
  technique_ids: string[];
  signature: string[];
  narrative: string;
  components: {
    blast_radius: number;
    target_sensitivity: number;
    ease: number;
    exposure: number;
    reachable_resource_count: number;
    max_sensitivity: string;
  };
  preconditions?: Precondition[];
}

export interface Precondition {
  operator: string;
  key: string;
  category: string;
  attacker_controllable: boolean;
}

export interface RemediationStep {
  edit: string;
  rationale: string;
  paths_after: number;
  paths_eliminated: number;
}

export interface Remediation {
  initial_paths: number;
  final_paths: number;
  reduction_pct: number;
  edits: Record<string, unknown>[];
  steps: RemediationStep[];
}

export interface Report {
  environment_id: string;
  name: string;
  cloud?: string;
  graph: Graphology;
  statements: Record<string, unknown>;
  findings: Finding[];
  severity_counts: Record<string, number>;
  sensitive_access: {
    source_id: string;
    resource_arn: string;
    sensitivity: string;
    conditional: boolean;
  }[];
  remediation: Remediation;
}

export interface TimelinePoint {
  captured_at: string;
  escalation_paths: number;
  severity_counts: Record<string, number>;
  findings: Finding[];
  graph: Graphology;
  added: number;
  removed: number;
}

export interface Timeline {
  scenario: string;
  points: TimelinePoint[];
}

export function shortName(id: string): string {
  const slashed = id.split("/").pop() ?? id;
  return slashed.split(":").pop() ?? slashed;
}

export function edgeSignature(edge: GraphEdge): string {
  return `${edge.source}|${edge.attributes.verb}|${edge.target}|${edge.attributes.action}`;
}
