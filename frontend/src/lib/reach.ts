import type { GraphEdge, Graphology, ReachDirection, ReachHit, ReachHop, ReachResult, Report } from "../types";

// "Who can reach X" and "what can P reach", computed in the browser from a
// report's graph when no API is connected. It mirrors the server's query
// (trustmesh query / GET /environments/{id}/query/reach): breadth-first over the
// control edges, so every hit carries a shortest route, and admin-equivalent
// principals reach everything without being expanded.

const CONTROL_VERBS = new Set([
  "can-assume",
  "can-run-as",
  "can-create-credential",
  "can-modify-policy-of",
]);
const ADMIN_GRANT_VERBS = new Set(["can-attach-policy-to"]);
const ACCESS_VERB = "can-access";

export class UnknownNodeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "UnknownNodeError";
  }
}

/** Principals treated as admin-equivalent offline: the targets of reach-admin findings. */
export function adminIds(report: Report): Set<string> {
  return new Set(report.findings.filter((f) => f.kind === "reach-admin").map((f) => f.target_id));
}

/** A node id from its exact id, or from a label (or short name) that matches exactly one node. */
export function resolveNode(graph: Graphology, name: string): string {
  const wanted = name.trim();
  if (!wanted) throw new UnknownNodeError("enter a principal or resource");
  if (graph.nodes.some((n) => n.key === wanted)) return wanted;
  const lower = wanted.toLowerCase();
  const matches = graph.nodes.filter(
    (n) =>
      n.attributes.label.toLowerCase() === lower ||
      (n.key.split("/").pop() ?? "").toLowerCase() === lower,
  );
  if (matches.length === 1) return matches[0].key;
  if (matches.length === 0) throw new UnknownNodeError(`no node named ${wanted}`);
  throw new UnknownNodeError(
    `${wanted} matches ${matches.length} nodes; use the full id (${matches
      .slice(0, 3)
      .map((m) => m.key)
      .join(", ")})`,
  );
}

function index(graph: Graphology) {
  const incoming = new Map<string, GraphEdge[]>();
  const outgoing = new Map<string, GraphEdge[]>();
  for (const e of graph.edges) {
    (incoming.get(e.target) ?? incoming.set(e.target, []).get(e.target)!).push(e);
    (outgoing.get(e.source) ?? outgoing.set(e.source, []).get(e.source)!).push(e);
  }
  const nodes = new Map(graph.nodes.map((n) => [n.key, n]));
  return { incoming, outgoing, nodes };
}

function hop(edge: GraphEdge, label: (id: string) => string): ReachHop {
  return {
    src: edge.source,
    dst: edge.target,
    dst_label: label(edge.target),
    verb: edge.attributes.verb,
    action: edge.attributes.action,
    granted_by: edge.attributes.granted_by.map((r) => `${r.policy_id}#${r.sid}`),
  };
}

/** Run a reachability query against a report's graph. */
export function runReach(report: Report, direction: ReachDirection, subject: string): ReachResult {
  const graph = report.graph;
  const node = resolveNode(graph, subject);
  const { incoming, outgoing, nodes } = index(graph);
  const admins = adminIds(report);
  const label = (id: string) => nodes.get(id)?.attributes.label ?? id.split("/").pop() ?? id;
  const kind = (id: string) => (nodes.get(id)?.attributes.kind === "resource" ? "resource" : "identity");
  const sensitivity = (id: string) => {
    const s = nodes.get(id)?.attributes.sensitivity;
    return s && s !== "none" ? s : null;
  };
  const makeHit = (id: string, via: GraphEdge[]): ReachHit => ({
    node_id: id,
    label: label(id),
    kind: kind(id),
    admin: admins.has(id),
    sensitivity: sensitivity(id),
    hops: via.length,
    conditional: via.some((e) => e.attributes.confidence === "conditional"),
    via: via.map((e) => hop(e, label)),
  });

  const hits: ReachHit[] = [];
  let isAdmin = false;

  if (direction === "who-can-reach") {
    // parent: node -> the edge one hop closer to the target
    const parent = new Map<string, GraphEdge>();
    const seeds: string[] = [];
    if (kind(node) === "resource") {
      for (const e of incoming.get(node) ?? []) {
        if (e.attributes.verb === ACCESS_VERB && !parent.has(e.source)) {
          parent.set(e.source, e);
          seeds.push(e.source);
        }
      }
    } else {
      seeds.push(node);
    }
    for (const id of admins) if (!seeds.includes(id) && id !== node) seeds.push(id);
    const visited = new Set(seeds);
    const queue = [...seeds];
    while (queue.length) {
      const current = queue.shift()!;
      for (const e of incoming.get(current) ?? []) {
        if (!CONTROL_VERBS.has(e.attributes.verb) || visited.has(e.source)) continue;
        visited.add(e.source);
        parent.set(e.source, e);
        queue.push(e.source);
      }
    }
    const chain = (start: string) => {
      const out: GraphEdge[] = [];
      let cur = start;
      const seen = new Set<string>();
      while (parent.has(cur) && !seen.has(cur)) {
        seen.add(cur);
        const e = parent.get(cur)!;
        out.push(e);
        cur = e.target;
      }
      return out;
    };
    for (const id of [...visited].filter((v) => v !== node).sort()) hits.push(makeHit(id, chain(id)));
    // Same order as the server: nearest first, admin-equivalent seeds last.
    hits.sort(
      (a, b) =>
        Number(a.hops === 0 && a.admin) - Number(b.hops === 0 && b.admin) ||
        a.hops - b.hops ||
        a.node_id.localeCompare(b.node_id),
    );
  } else {
    if (kind(node) === "resource") {
      throw new UnknownNodeError(`${label(node)} is a resource; "what can" needs a principal`);
    }
    const parent = new Map<string, GraphEdge>(); // node -> edge one hop closer to the source
    const order = [node];
    const controlled = new Set([node]);
    for (let i = 0; i < order.length; i++) {
      for (const e of outgoing.get(order[i]) ?? []) {
        if (!CONTROL_VERBS.has(e.attributes.verb) || controlled.has(e.target)) continue;
        controlled.add(e.target);
        parent.set(e.target, e);
        order.push(e.target);
      }
    }
    const route = (id: string) => {
      const out: GraphEdge[] = [];
      let cur = id;
      while (parent.has(cur)) {
        const e = parent.get(cur)!;
        out.unshift(e);
        cur = e.source;
      }
      return out;
    };
    const resources = new Map<string, GraphEdge[]>();
    for (const identity of order) {
      const path = route(identity);
      if (identity !== node) hits.push(makeHit(identity, path));
      for (const e of outgoing.get(identity) ?? []) {
        if (e.attributes.verb === ACCESS_VERB && !resources.has(e.target)) {
          resources.set(e.target, [...path, e]);
        }
        if (ADMIN_GRANT_VERBS.has(e.attributes.verb) && controlled.has(e.target)) isAdmin = true;
      }
    }
    const nearestAdmin = order.find((id) => admins.has(id));
    if (nearestAdmin !== undefined) {
      isAdmin = true;
      const path = route(nearestAdmin);
      for (const n of graph.nodes) {
        if (n.attributes.kind === "resource" && !resources.has(n.key)) resources.set(n.key, path);
      }
    }
    for (const [id, path] of [...resources.entries()].sort(([a], [b]) => a.localeCompare(b))) {
      hits.push(makeHit(id, path));
    }
  }

  return {
    direction,
    subject: node,
    subject_label: label(node),
    admin: isAdmin,
    count: hits.length,
    hits,
  };
}
