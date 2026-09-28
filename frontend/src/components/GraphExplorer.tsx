import { useEffect, useRef } from "react";
import Graph from "graphology";
import forceAtlas2 from "graphology-layout-forceatlas2";
import Sigma from "sigma";
import { EdgeArrowProgram } from "sigma/rendering";
import type { GraphEdge, Report } from "../types";
import { edgeSignature } from "../types";

interface Props {
  report: Report;
  highlighted: Set<string>;
  emphasized: Set<string>;
  onSelectEdge: (edge: GraphEdge) => void;
}

const IDENTITY_COLOR = "#4d8cff";
const RESOURCE_COLOR = "#2ec4b6";
const MUTED_EDGE = "#3a4763";
const HIGHLIGHT_EDGE = "#ff9f43";
const EMPHASIS_EDGE = "#ff5d5d";

export function GraphExplorer({ report, highlighted, emphasized, onSelectEdge }: Props) {
  const containerRef = useRef<HTMLDivElement>(null);
  const sigmaRef = useRef<Sigma | null>(null);
  const emphasizedRef = useRef(emphasized);
  emphasizedRef.current = emphasized;

  useEffect(() => {
    if (!containerRef.current) return;

    const edgeByKey = new Map<string, GraphEdge>();
    report.graph.edges.forEach((e) => edgeByKey.set(e.key, e));

    const graph = new Graph({ multi: true, type: "directed" });
    report.graph.nodes.forEach((n) => {
      const isResource = n.attributes.kind === "resource";
      graph.addNode(n.key, {
        label: n.attributes.label,
        x: Math.random(),
        y: Math.random(),
        size: isResource ? 9 : 7,
        color: isResource ? RESOURCE_COLOR : IDENTITY_COLOR,
        kind: n.attributes.kind,
      });
    });
    report.graph.edges.forEach((e) => {
      graph.addDirectedEdgeWithKey(e.key, e.source, e.target, {
        size: 1.5,
        color: MUTED_EDGE,
        sig: edgeSignature(e),
      });
    });

    forceAtlas2.assign(graph, {
      iterations: 300,
      settings: { gravity: 2, scalingRatio: 20, adjustSizes: true },
    });

    const renderer = new Sigma(graph, containerRef.current, {
      defaultEdgeType: "arrow",
      edgeProgramClasses: { arrow: EdgeArrowProgram },
      renderEdgeLabels: false,
      labelColor: { color: "#e6ecf5" },
      labelRenderedSizeThreshold: 4,
    });
    sigmaRef.current = renderer;

    renderer.setSetting("edgeReducer", (edge, data) => {
      const sig = graph.getEdgeAttribute(edge, "sig") as string;
      const res = { ...data };
      if (emphasizedRef.current.has(sig)) {
        res.color = EMPHASIS_EDGE;
        res.size = 4;
        res.zIndex = 2;
      } else if (highlighted.has(sig)) {
        res.color = HIGHLIGHT_EDGE;
        res.size = 2.5;
        res.zIndex = 1;
      }
      return res;
    });

    renderer.on("clickEdge", ({ edge }) => {
      const original = edgeByKey.get(edge);
      if (original) onSelectEdge(original);
    });

    return () => {
      renderer.kill();
      sigmaRef.current = null;
    };
  }, [report, highlighted, onSelectEdge]);

  useEffect(() => {
    sigmaRef.current?.refresh();
  }, [emphasized]);

  return (
    <>
      <div ref={containerRef} className="sigma-container" />
      <div className="legend">
        <div className="row">
          <span className="swatch" style={{ background: IDENTITY_COLOR }} /> identity
        </div>
        <div className="row">
          <span className="swatch" style={{ background: RESOURCE_COLOR }} /> resource
        </div>
        <div className="row">
          <span className="swatch" style={{ background: HIGHLIGHT_EDGE }} /> escalation edge
        </div>
        <div className="row">
          <span className="swatch" style={{ background: EMPHASIS_EDGE }} /> selected path
        </div>
      </div>
    </>
  );
}
