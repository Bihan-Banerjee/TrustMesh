import type { Graphology, UsageStatus } from "../types";

// Colors and sizes for the 2D explorer, kept free of sigma so they can be tested.

export const COLORS = {
  identity: "#38bdf8",
  role: "#818cf8",
  service: "#a855f7",
  external: "#f59e0b",
  summary: "#64748b",
  resource: "#34d399",
  resourceSensitive: "#f43f5e",
  mutedEdge: "rgba(71, 85, 105, 0.55)",
  highlightEdge: "#fb923c",
  emphasisEdge: "#f43f5e",
  bridgeEdge: "#c084fc",
} as const;

/** One color per cloud, for graphs that span several (federated reports). */
export const CLOUD_COLORS: Record<string, string> = {
  aws: "#fb923c",
  azure: "#38bdf8",
  gcp: "#34d399",
  k8s: "#818cf8",
};

export const CLOUD_LABELS: Record<string, string> = {
  aws: "AWS",
  azure: "Azure",
  gcp: "Google Cloud",
  k8s: "Kubernetes",
};

/** Edge colors and sizes for the CloudTrail usage overlay. */
export const USAGE_STYLE: Record<UsageStatus, { color: string; size: number; label: string }> = {
  exercised: { color: "#f43f5e", size: 4, label: "exercised (whole hop seen in order)" },
  used: { color: "#fbbf24", size: 2.6, label: "used (action seen)" },
  unused: { color: "rgba(100, 116, 139, 0.35)", size: 1, label: "unused in the window" },
  structural: { color: "rgba(100, 116, 139, 0.6)", size: 1.5, label: "structural (no API call)" },
};

export type ColorBy = "type" | "cloud";

export interface NodeLike {
  kind: string;
  type?: string;
  sensitivity?: string;
  cloud?: string;
}

/** A node's color: by its type (the default) or by the cloud it lives in. */
export function nodeColor(node: NodeLike, by: ColorBy = "type"): string {
  if (node.kind === "summary") return COLORS.summary;
  const sensitive = node.sensitivity !== undefined && node.sensitivity !== "none";
  if (node.kind === "resource" && sensitive) return COLORS.resourceSensitive;
  if (by === "cloud" && node.cloud && CLOUD_COLORS[node.cloud]) return CLOUD_COLORS[node.cloud];
  if (node.kind === "resource") return COLORS.resource;
  if (node.type === "external") return COLORS.external;
  if (node.type === "role" || node.type === "group") return COLORS.role;
  if (node.type === "service" || node.type === "federated" || node.type === "serviceaccount") {
    return COLORS.service;
  }
  return COLORS.identity;
}

export interface EdgeLike {
  bridge?: boolean;
  usage?: UsageStatus;
}

export interface EdgeStyle {
  color: string;
  size: number;
}

/**
 * An edge's resting style: usage colors when the overlay is on and the edge
 * carries usage, otherwise a highlight for cross-cloud bridges, otherwise muted.
 * Finding highlights and the selected path are layered on top by the renderer.
 */
export function edgeStyle(edge: EdgeLike, usageOverlay: boolean): EdgeStyle {
  if (usageOverlay && edge.usage && USAGE_STYLE[edge.usage]) {
    const { color, size } = USAGE_STYLE[edge.usage];
    return { color, size };
  }
  if (edge.bridge) return { color: COLORS.bridgeEdge, size: 2.2 };
  return { color: COLORS.mutedEdge, size: 1.5 };
}

/** The clouds a graph's nodes live in, in a stable order. */
export function cloudsOf(graph: Graphology): string[] {
  const seen = new Set<string>();
  for (const n of graph.nodes) if (n.attributes.cloud) seen.add(n.attributes.cloud);
  return [...seen].sort();
}

export function hasUsage(graph: Graphology): boolean {
  return graph.edges.some((e) => e.attributes.usage !== undefined);
}

export function hasBridges(graph: Graphology): boolean {
  return graph.edges.some((e) => e.attributes.bridge === true);
}

/** Edge counts per usage status, for the overlay legend. */
export function usageCounts(graph: Graphology): Record<UsageStatus, number> {
  const counts: Record<UsageStatus, number> = { exercised: 0, used: 0, unused: 0, structural: 0 };
  for (const e of graph.edges) {
    const status = e.attributes.usage;
    if (status && status in counts) counts[status] += 1;
  }
  return counts;
}
