import { useEffect, useMemo, useRef, useState } from "react";
import Graph from "graphology";
import forceAtlas2 from "graphology-layout-forceatlas2";
import Sigma from "sigma";
import { EdgeArrowProgram } from "sigma/rendering";
import type { EdgeDisplayData, NodeDisplayData } from "sigma/types";
import type { GraphEdge, Report, UsageStatus } from "../types";
import { edgeSignature } from "../types";
import { tileGraph } from "../lib/tiling";
import { Icon } from "../lib/icons";
import {
  CLOUD_COLORS,
  CLOUD_LABELS,
  COLORS,
  USAGE_STYLE,
  cloudsOf,
  edgeStyle,
  hasBridges,
  hasUsage,
  nodeColor,
  usageCounts,
} from "../lib/graphStyle";
import type { ColorBy } from "../lib/graphStyle";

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

function nodesInSignatures(sigs: Set<string>): Set<string> {
  const out = new Set<string>();
  sigs.forEach((s) => {
    const [src, , dst] = s.split("|");
    if (src) out.add(src);
    if (dst) out.add(dst);
  });
  return out;
}

const USAGE_ORDER: UsageStatus[] = ["exercised", "used", "unused", "structural"];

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

  const clouds = useMemo(() => cloudsOf(report.graph), [report]);
  const multiCloud = clouds.length > 1;
  const usageAvailable = useMemo(() => hasUsage(report.graph), [report]);
  const bridges = useMemo(() => hasBridges(report.graph), [report]);
  const counts = useMemo(() => usageCounts(report.graph), [report]);

  const [colorBy, setColorBy] = useState<ColorBy>(multiCloud ? "cloud" : "type");
  const [usageOverlay, setUsageOverlay] = useState(false);
  useEffect(() => setColorBy(multiCloud ? "cloud" : "type"), [multiCloud]);
  useEffect(() => {
    if (!usageAvailable) setUsageOverlay(false);
  }, [usageAvailable]);
  const colorByRef = useRef(colorBy);
  colorByRef.current = colorBy;
  const usageRef = useRef(usageOverlay);
  usageRef.current = usageOverlay;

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
      graph.addNode(n.key, {
        label: a.label,
        x: Math.random(),
        y: Math.random(),
        size: a.kind === "resource" ? 9 : 7,
        color: nodeColor(a),
        kind: a.kind,
        nodeType: a.type,
        sensitivity: a.sensitivity,
        cloud: a.cloud,
      });
    });
    view.graph.edges.forEach((e) => {
      const style = edgeStyle(e.attributes, false);
      graph.addDirectedEdgeWithKey(e.key, e.source, e.target, {
        size: style.size,
        color: style.color,
        sig: edgeSignature(e),
        bridge: e.attributes.bridge === true,
        usage: e.attributes.usage,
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
      const attrs = graph.getEdgeAttributes(edge);
      const sig = attrs.sig as string;
      const base = edgeStyle(
        { bridge: attrs.bridge as boolean, usage: attrs.usage as UsageStatus | undefined },
        usageRef.current,
      );
      const res: Partial<EdgeDisplayData> = { ...data, color: base.color, size: base.size };
      if (emphasizedRef.current.has(sig)) {
        // The selected path keeps its usage color under the overlay, so the
        // overlay stays readable; it is drawn thicker and on top either way.
        if (!usageRef.current || !attrs.usage) res.color = COLORS.emphasisEdge;
        res.size = 4.5;
        res.zIndex = 2;
      } else if (!usageRef.current && highlighted.has(sig)) {
        res.color = COLORS.highlightEdge;
        res.size = 2.6;
        res.zIndex = 1;
      }
      return res;
    });

    renderer.setSetting("nodeReducer", (node, data) => {
      const attrs = graph.getNodeAttributes(node);
      const res: Partial<NodeDisplayData> = {
        ...data,
        color: nodeColor(
          {
            kind: attrs.kind as string,
            type: attrs.nodeType as string | undefined,
            sensitivity: attrs.sensitivity as string | undefined,
            cloud: attrs.cloud as string | undefined,
          },
          colorByRef.current,
        ),
      };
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
  }, [emphasized, colorBy, usageOverlay]);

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
            style={{ color: COLORS.summary, borderColor: "rgba(100,116,139,.4)" }}
            title={`Summarized view of ${view.total} nodes`}
          >
            <Icon name="layers" /> tiled from {view.total}
          </span>
        )}
        <span className="badge" style={{ color: "#fb7185", borderColor: "rgba(244,63,94,.3)" }}>
          <span className="sev-dot" /> attack chains: on
        </span>
        {clouds.length > 0 && (
          <div className="segmented" role="group" aria-label="Color nodes by">
            {(["type", "cloud"] as ColorBy[]).map((c) => (
              <button
                key={c}
                type="button"
                className={`seg${colorBy === c ? " active" : ""}`}
                aria-pressed={colorBy === c}
                onClick={() => setColorBy(c)}
              >
                {c === "type" ? "by type" : "by cloud"}
              </button>
            ))}
          </div>
        )}
        {usageAvailable && (
          <button
            type="button"
            className={`seg${usageOverlay ? " active" : ""}`}
            aria-pressed={usageOverlay}
            title="Color edges by how CloudTrail saw them used"
            onClick={() => setUsageOverlay((v) => !v)}
          >
            <Icon name="activity" /> usage overlay
          </button>
        )}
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
      <div className="legend" aria-label="Graph legend">
        {colorBy === "cloud" ? (
          clouds.map((c) => (
            <div className="row" key={c}>
              <span className="swatch" style={{ background: CLOUD_COLORS[c] ?? COLORS.identity }} />{" "}
              {CLOUD_LABELS[c] ?? c}
            </div>
          ))
        ) : (
          <>
            <div className="row">
              <span className="swatch" style={{ background: COLORS.identity }} /> identity / user
            </div>
            <div className="row">
              <span className="swatch" style={{ background: COLORS.role }} /> role / group
            </div>
            {clouds.includes("k8s") && (
              <div className="row">
                <span className="swatch" style={{ background: COLORS.service }} /> service account
              </div>
            )}
            <div className="row">
              <span className="swatch" style={{ background: COLORS.external }} /> external principal
            </div>
          </>
        )}
        <div className="row">
          <span className="swatch" style={{ background: COLORS.resourceSensitive }} /> sensitive
          resource
        </div>
        {usageOverlay ? (
          USAGE_ORDER.filter((s) => counts[s] > 0).map((s) => (
            <div className="row" key={s}>
              <span className="swatch" style={{ background: USAGE_STYLE[s].color }} />{" "}
              {USAGE_STYLE[s].label} ({counts[s]})
            </div>
          ))
        ) : (
          <div className="row">
            <span className="swatch" style={{ background: COLORS.highlightEdge }} /> escalation edge
          </div>
        )}
        {bridges && (
          <div className="row">
            <span className="swatch" style={{ background: COLORS.bridgeEdge }} /> cross-cloud bridge
          </div>
        )}
        <div className="row">
          <span className="swatch" style={{ background: COLORS.emphasisEdge }} /> selected path
        </div>
        {view.tiled && (
          <div className="row">
            <span className="swatch" style={{ background: COLORS.summary }} /> summarized cluster
          </div>
        )}
      </div>
    </>
  );
}
