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
    /** Which cloud the node lives in (federated and multi-cloud reports). */
    cloud?: string;
  };
}

/** How CloudTrail saw an edge used in the usage window (reports built with --usage). */
export type UsageStatus = "exercised" | "used" | "unused" | "structural";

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
    /** A cross-cloud bridge (IRSA, Pod Identity, aws-auth, workload identity). */
    bridge?: boolean;
    usage?: UsageStatus;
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
  fingerprint?: string;
  suppressed?: { reason: string; owner: string; expires: string };
  usage?: FindingUsage;
}

export interface FindingUsage {
  label: string;
  exercised: boolean;
  used_edges: number;
  unused_edges: number;
  factor: number;
  static_score?: number;
}

export interface UsageSummary {
  events: number;
  denied: number;
  principals: number;
  actions: number;
  assume_role_calls: number;
  window_start: string | null;
  window_end: string | null;
}

export interface ComplianceControl {
  id: string;
  title: string;
  status: "findings" | "clear";
  finding_ids: string[];
  open: number;
  suppressed: number;
  max_severity: string | null;
}

export interface ComplianceFramework {
  framework: string;
  title: string;
  version: string;
  source: string;
  notice: string;
  environment_id: string;
  findings_in_scope: number;
  controls_with_findings: number;
  controls_clear: number;
  results: ComplianceControl[];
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
  compliance?: ComplianceFramework[];
  usage?: UsageSummary;
  suppressed_count?: number;
}

export type ReachDirection = "who-can-reach" | "what-can";

export interface ReachHop {
  src: string;
  dst: string;
  dst_label: string;
  verb: string;
  action: string;
  granted_by: string[];
}

export interface ReachHit {
  node_id: string;
  label: string;
  kind: string;
  admin: boolean;
  sensitivity: string | null;
  hops: number;
  conditional: boolean;
  via: ReachHop[];
}

export interface ReachResult {
  direction: ReachDirection;
  subject: string;
  subject_label: string;
  admin: boolean;
  count: number;
  hits: ReachHit[];
}

export interface ScheduleSource {
  kind: "environment" | "aws";
  profile?: string | null;
  region?: string | null;
}

export interface Schedule {
  id: string;
  name: string;
  environment_id: string;
  cron: string;
  source: ScheduleSource;
  enabled: boolean;
  next_run_at: string | null;
  last_run_at: string | null;
  last_status: string | null;
  last_error: string | null;
  last_summary: Record<string, unknown> | null;
}

export interface Integration {
  id: string;
  kind: string;
  name: string;
  config: Record<string, string>;
  min_severity: string;
  renotify_days: number;
  enabled: boolean;
  last_delivery_at: string | null;
  last_error: string | null;
}

export interface AuditEvent {
  id: number | string;
  created_at: string | null;
  tenant: string;
  key_id: string | null;
  method: string;
  route: string;
  status: number;
  environment_id: string | null;
  request_id: string | null;
  client_ip: string | null;
  duration_ms: number | null;
}

export interface AuditPage {
  events: AuditEvent[];
  total: number;
  limit: number;
  offset: number;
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
