import { useEffect, useMemo, useRef } from "react";
import Graph from "graphology";
import forceAtlas2 from "graphology-layout-forceatlas2";
import Sigma from "sigma";
import { EdgeArrowProgram } from "sigma/rendering";
import type { GraphEdge, Report } from "../types";
import { edgeSignature } from "../types";
import { tileGraph } from "../lib/tiling";
import { Icon } from "../lib/icons";

// Above this node count the 2D explorer renders a tiled, summarized view so WebGL
// stays smooth; the escalation-relevant nodes are always kept.
const TILE_LIMIT = 1500;

interface Props {
  report: Report;
  highlighted: Set<string>;
  emphasized: Set<string>;
  onSelectEdge: (edge: GraphEdge) => void;
  onSelectNode?: (nodeId: string) => void;
}

const IDENTITY = "#38bdf8";
const ROLE = "#818cf8";
const SERVICE = "#a855f7";
const EXTERNAL = "#f59e0b";
const SUMMARY = "#64748b";
const RESOURCE = "#34d399";
const RESOURCE_SENSITIVE = "#f43f5e";
const MUTED_EDGE = "rgba(71, 85, 105, 0.55)";
const HIGHLIGHT_EDGE = "#fb923c";
const EMPHASIS_EDGE = "#f43f5e";

function nodeColor(kind: string, type?: string, sensitivity?: string): string {
  if (kind === "summary") return SUMMARY;
  if (kind === "resource") {
    return sensitivity && sensitivity !== "none" ? RESOURCE_SENSITIVE : RESOURCE;
  }
  if (type === "external") return EXTERNAL;
  if (type === "role") return ROLE;
  if (type === "service" || type === "federated") return SERVICE;
  return IDENTITY;
}

function nodesInSignatures(sigs: Set<string>): Set<string> {
  const out = new Set<string>();
  sigs.forEach((s) => {
    const [src, , dst] = s.split("|");
    if (src) out.add(src);
    if (dst) out.add(dst);
  });
  return out;
}

export function GraphExplorer({
  report,
  highlighted,
  emphasized,
  onSelectEdge,
  onSelectNode,
}: Props) {
  const containerRef = useRef<HTMLDivElement>(null);
  const sigmaRef = useRef<Sigma | null>(null);
  const emphasizedRef = useRef(emphasized);
  emphasizedRef.current = emphasized;
  const onSelectNodeRef = useRef(onSelectNode);
  onSelectNodeRef.current = onSelectNode;
  const emphasizedNodes = useMemo(() => nodesInSignatures(emphasized), [emphasized]);
  const emphasizedNodesRef = useRef(emphasizedNodes);
  emphasizedNodesRef.current = emphasizedNodes;

  // Tile large graphs to a budget, keeping the escalation-relevant nodes.
  const view = useMemo(() => {
    if (report.graph.nodes.length <= TILE_LIMIT) {
      return { graph: report.graph, tiled: false, total: report.graph.nodes.length };
    }
    const priority = nodesInSignatures(highlighted);
    const tiled = tileGraph(report.graph, priority, TILE_LIMIT);
    return { graph: tiled, tiled: true, total: tiled.meta.totalNodes };
  }, [report, highlighted]);

  useEffect(() => {
    if (!containerRef.current) return;

    const edgeByKey = new Map<string, GraphEdge>();
    view.graph.edges.forEach((e) => edgeByKey.set(e.key, e));

    const graph = new Graph({ multi: true, type: "directed" });
    view.graph.nodes.forEach((n) => {
      const a = n.attributes;
      const isResource = a.kind === "resource";
      graph.addNode(n.key, {
        label: a.label,
        x: Math.random(),
        y: Math.random(),
        size: isResource ? 9 : 7,
        color: nodeColor(a.kind, a.type, a.sensitivity),
        baseColor: nodeColor(a.kind, a.type, a.sensitivity),
        kind: a.kind,
      });
    });
    view.graph.edges.forEach((e) => {
      graph.addDirectedEdgeWithKey(e.key, e.source, e.target, {
        size: 1.5,
        color: MUTED_EDGE,
        sig: edgeSignature(e),
      });
    });

    // Level of detail: a large graph gets fewer layout iterations and shows
    // labels only when zoomed in, so rendering stays smooth at scale.
    const n = view.graph.nodes.length;
    const iterations = n > 2000 ? 80 : n > 500 ? 180 : 320;
    const labelThreshold = n > 1500 ? 16 : n > 500 ? 10 : n > 150 ? 7 : 5;
    forceAtlas2.assign(graph, {
      iterations,
      settings: { gravity: 2.2, scalingRatio: 22, adjustSizes: n <= 500 },
    });

    const renderer = new Sigma(graph, containerRef.current, {
      defaultEdgeType: "arrow",
      edgeProgramClasses: { arrow: EdgeArrowProgram },
      renderEdgeLabels: false,
      labelColor: { color: "#cbd5e1" },
      labelFont: "JetBrains Mono, monospace",
      labelSize: 11,
      labelRenderedSizeThreshold: labelThreshold,
      hideEdgesOnMove: n > 1500,
      hideLabelsOnMove: n > 800,
    });
    sigmaRef.current = renderer;

    renderer.setSetting("edgeReducer", (edge, data) => {
      const sig = graph.getEdgeAttribute(edge, "sig") as string;
      const res = { ...data };
      if (emphasizedRef.current.has(sig)) {
        res.color = EMPHASIS_EDGE;
        res.size = 4.5;
        res.zIndex = 2;
      } else if (highlighted.has(sig)) {
        res.color = HIGHLIGHT_EDGE;
        res.size = 2.6;
        res.zIndex = 1;
      }
      return res;
    });

    renderer.setSetting("nodeReducer", (node, data) => {
      const res = { ...data };
      if (emphasizedNodesRef.current.has(node)) {
        res.size = (data.size as number) * 1.5;
        res.highlighted = true;
        res.zIndex = 3;
      }
      return res;
    });

    renderer.on("clickEdge", ({ edge }) => {
      const original = edgeByKey.get(edge);
      if (original) onSelectEdge(original);
    });

    renderer.on("clickNode", ({ node }) => {
      if (node.startsWith("summary:")) return; // collapsed cluster, nothing to inspect
      onSelectNodeRef.current?.(node);
    });

    return () => {
      renderer.kill();
      sigmaRef.current = null;
    };
  }, [view, highlighted, onSelectEdge]);

  useEffect(() => {
    sigmaRef.current?.refresh();
  }, [emphasized]);

  const zoom = (dir: "in" | "out" | "reset") => {
    const cam = sigmaRef.current?.getCamera();
    if (!cam) return;
    if (dir === "in") cam.animatedZoom({ duration: 300 });
    else if (dir === "out") cam.animatedUnzoom({ duration: 300 });
    else cam.animatedReset({ duration: 400 });
  };

  return (
    <>
      <div className="graph-toolbar">
        <span className="badge">
          <Icon name="nodes" /> {view.graph.nodes.length} nodes &middot;{" "}
          {view.graph.edges.length} edges
        </span>
        {view.tiled && (
          <span
            className="badge"
            style={{ color: SUMMARY, borderColor: "rgba(100,116,139,.4)" }}
            title={`Summarized view of ${view.total} nodes`}
          >
            <Icon name="layers" /> tiled from {view.total}
          </span>
        )}
        <span className="badge" style={{ color: "#fb7185", borderColor: "rgba(244,63,94,.3)" }}>
          <span className="sev-dot" /> attack chains: on
        </span>
        <div style={{ marginLeft: "auto", display: "flex", gap: 6 }}>
          <button className="iconbtn" aria-label="Zoom in" title="Zoom in" onClick={() => zoom("in")}>
            <Icon name="zoomIn" />
          </button>
          <button className="iconbtn" aria-label="Zoom out" title="Zoom out" onClick={() => zoom("out")}>
            <Icon name="zoomOut" />
          </button>
          <button className="iconbtn" aria-label="Fit graph to view" title="Fit" onClick={() => zoom("reset")}>
            <Icon name="fit" />
          </button>
        </div>
      </div>
      <div ref={containerRef} className="sigma-container" />
      <div className="legend">
        <div className="row">
          <span className="swatch" style={{ background: IDENTITY }} /> identity / user
        </div>
        <div className="row">
          <span className="swatch" style={{ background: ROLE }} /> IAM role
        </div>
        <div className="row">
          <span className="swatch" style={{ background: EXTERNAL }} /> external principal
        </div>
        <div className="row">
          <span className="swatch" style={{ background: RESOURCE_SENSITIVE }} /> sensitive resource
        </div>
        <div className="row">
          <span className="swatch" style={{ background: HIGHLIGHT_EDGE }} /> escalation edge
        </div>
        <div className="row">
          <span className="swatch" style={{ background: EMPHASIS_EDGE }} /> selected path
        </div>
        {view.tiled && (
          <div className="row">
            <span className="swatch" style={{ background: SUMMARY }} /> summarized cluster
          </div>
        )}
      </div>
    </>
  );
}
