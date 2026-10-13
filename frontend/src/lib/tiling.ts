import type { GraphEdge, GraphNode, Graphology } from "../types";

// Client-side mirror of the server's graph tiling (trustmesh/graph/tiling.py):
// keep the escalation-relevant nodes and their immediate neighbors, collapse the
// rest into grouped super-nodes, so the WebGL explorer stays smooth on a graph
// with thousands of nodes. The offline bundle is small, so this only activates on
// large (API-loaded) graphs.

export interface TileMeta {
  totalNodes: number;
  shown: number;
  collapsed: number;
  supernodes: number;
  tiled: boolean;
}

export interface TiledGraph extends Graphology {
  meta: TileMeta;
}

function adjacency(edges: GraphEdge[]): Map<string, Set<string>> {
  const adj = new Map<string, Set<string>>();
  const link = (a: string, b: string) => {
    if (!adj.has(a)) adj.set(a, new Set());
    adj.get(a)!.add(b);
  };
  for (const e of edges) {
    link(e.source, e.target);
    link(e.target, e.source);
  }
  return adj;
}

function groupKey(node: GraphNode): string {
  const a = node.attributes;
  let label: string;
  if (a.kind === "resource") label = a.service ?? "resource";
  else if (a.external === "true") label = "external";
  else label = a.type ?? "identity";
  return a.account ? `${label}@${a.account}` : label;
}

/** Keep priority nodes and one hop out, up to `limit` nodes. */
function select(
  nodes: Map<string, GraphNode>,
  adj: Map<string, Set<string>>,
  priority: Set<string>,
  limit: number,
): Set<string> {
  const seeds = [...nodes.keys()].filter((k) => priority.has(k));
  const ordered =
    seeds.length > 0
      ? seeds
      : [...nodes.keys()].sort((a, b) => (adj.get(b)?.size ?? 0) - (adj.get(a)?.size ?? 0));

  const included = new Set<string>();
  const queue: string[] = [];
  for (const seed of ordered) {
    if (included.size >= limit) break;
    if (!included.has(seed)) {
      included.add(seed);
      queue.push(seed);
    }
  }
  // One hop out from the seeds.
  for (const node of queue) {
    if (included.size >= limit) break;
    for (const nb of adj.get(node) ?? []) {
      if (!included.has(nb) && included.size < limit) included.add(nb);
    }
  }
  return included;
}

export function tileGraph(
  graphology: Graphology,
  priority: Set<string>,
  limit: number,
): TiledGraph {
  const nodes = new Map(graphology.nodes.map((n) => [n.key, n]));
  const total = nodes.size;
  const included = select(nodes, adjacency(graphology.edges), priority, limit);

  if (included.size >= total) {
    return {
      nodes: graphology.nodes,
      edges: graphology.edges,
      meta: { totalNodes: total, shown: total, collapsed: 0, supernodes: 0, tiled: false },
    };
  }

  const superOf = new Map<string, string>();
  const superNodes = new Map<string, GraphNode>();
  for (const [key, node] of nodes) {
    if (included.has(key)) continue;
    const group = groupKey(node);
    const sid = `summary:${group}`;
    superOf.set(key, sid);
    const bucket =
      superNodes.get(sid) ??
      ({ key: sid, attributes: { label: "", kind: "summary", group, count: 0 } } as unknown as GraphNode);
    (bucket.attributes as Record<string, unknown>).count =
      ((bucket.attributes as Record<string, unknown>).count as number) + 1;
    superNodes.set(sid, bucket);
  }
  for (const bucket of superNodes.values()) {
    const attrs = bucket.attributes as Record<string, unknown>;
    attrs.label = `+${attrs.count} ${attrs.group}`;
  }

  const aggregated = new Map<string, GraphEdge>();
  for (const e of graphology.edges) {
    const src = included.has(e.source) ? e.source : superOf.get(e.source);
    const dst = included.has(e.target) ? e.target : superOf.get(e.target);
    if (!src || !dst) continue;
    if (src === dst && superNodes.has(src)) continue;
    const key = `${src}|${e.attributes.verb}|${dst}`;
    if (!aggregated.has(key)) {
      aggregated.set(key, { ...e, key: `t${aggregated.size}`, source: src, target: dst });
    }
  }

  const resultNodes = [...included].map((k) => nodes.get(k)!).concat([...superNodes.values()]);
  return {
    nodes: resultNodes,
    edges: [...aggregated.values()],
    meta: {
      totalNodes: total,
      shown: included.size,
      collapsed: total - included.size,
      supernodes: superNodes.size,
      tiled: true,
    },
  };
}
