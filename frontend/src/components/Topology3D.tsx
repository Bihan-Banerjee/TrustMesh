import { useMemo, useRef, useState } from "react";
import { Canvas, useFrame } from "@react-three/fiber";
import { Html, OrbitControls, Stars, Line } from "@react-three/drei";
import { Bloom, EffectComposer } from "@react-three/postprocessing";
import * as THREE from "three";
import type { Report } from "../types";
import { edgeSignature, shortName } from "../types";

interface Props {
  report: Report;
  highlighted: Set<string>;
  emphasized: Set<string>;
  onSelectNode?: (nodeId: string) => void;
}

type Vec = [number, number, number];

const IDENTITY = "#38bdf8";
const ROLE = "#818cf8";
const SERVICE = "#a855f7";
const RESOURCE = "#34d399";
const RESOURCE_SENSITIVE = "#f43f5e";

function nodeColor(kind: string, type?: string, sensitivity?: string): string {
  if (kind === "resource") {
    return sensitivity && sensitivity !== "none" ? RESOURCE_SENSITIVE : RESOURCE;
  }
  if (type === "role") return ROLE;
  if (type === "service" || type === "federated") return SERVICE;
  return IDENTITY;
}

/** Deterministic 3D spring-electrical layout. Cheap enough for demo-scale graphs;
 *  falls back to a plain spherical placement for very large ones. */
function computeLayout(
  ids: string[],
  edges: [number, number][],
): Vec[] {
  const n = ids.length;
  const R = Math.max(4, Math.cbrt(n) * 3.2);
  // Fibonacci sphere seed (deterministic).
  const pos: Vec[] = ids.map((_, i) => {
    const phi = Math.acos(1 - (2 * (i + 0.5)) / n);
    const theta = Math.PI * (1 + Math.sqrt(5)) * i;
    return [
      R * Math.sin(phi) * Math.cos(theta),
      R * Math.sin(phi) * Math.sin(theta),
      R * Math.cos(phi),
    ];
  });
  if (n > 800) return pos;

  const iters = n > 160 ? 70 : 240;
  const kRep = R * R * 0.9;
  const kAtt = 0.02;
  for (let it = 0; it < iters; it++) {
    const disp: Vec[] = ids.map(() => [0, 0, 0]);
    for (let i = 0; i < n; i++) {
      for (let j = i + 1; j < n; j++) {
        let dx = pos[i][0] - pos[j][0];
        let dy = pos[i][1] - pos[j][1];
        let dz = pos[i][2] - pos[j][2];
        let d2 = dx * dx + dy * dy + dz * dz + 0.01;
        const f = kRep / d2;
        const d = Math.sqrt(d2);
        dx /= d;
        dy /= d;
        dz /= d;
        disp[i][0] += dx * f;
        disp[i][1] += dy * f;
        disp[i][2] += dz * f;
        disp[j][0] -= dx * f;
        disp[j][1] -= dy * f;
        disp[j][2] -= dz * f;
      }
    }
    for (const [a, b] of edges) {
      const dx = pos[a][0] - pos[b][0];
      const dy = pos[a][1] - pos[b][1];
      const dz = pos[a][2] - pos[b][2];
      disp[a][0] -= dx * kAtt;
      disp[a][1] -= dy * kAtt;
      disp[a][2] -= dz * kAtt;
      disp[b][0] += dx * kAtt;
      disp[b][1] += dy * kAtt;
      disp[b][2] += dz * kAtt;
    }
    const cool = 0.9 * (1 - it / iters) + 0.05;
    for (let i = 0; i < n; i++) {
      const dl = Math.hypot(disp[i][0], disp[i][1], disp[i][2]) + 1e-6;
      const step = Math.min(dl, R * 0.25) * cool;
      pos[i][0] += (disp[i][0] / dl) * step;
      pos[i][1] += (disp[i][1] / dl) * step;
      pos[i][2] += (disp[i][2] / dl) * step;
    }
  }

  // Recenter on the centroid and rescale so the graph always fills a fixed
  // radius, keeping framing consistent no matter how the simulation settled.
  const c: Vec = [0, 0, 0];
  for (const p of pos) {
    c[0] += p[0];
    c[1] += p[1];
    c[2] += p[2];
  }
  c[0] /= n;
  c[1] /= n;
  c[2] /= n;
  let maxR = 0.001;
  for (const p of pos) {
    maxR = Math.max(maxR, Math.hypot(p[0] - c[0], p[1] - c[1], p[2] - c[2]));
  }
  const target = 7;
  const s = target / maxR;
  for (const p of pos) {
    p[0] = (p[0] - c[0]) * s;
    p[1] = (p[1] - c[1]) * s;
    p[2] = (p[2] - c[2]) * s;
  }
  return pos;
}

function Packet({ from, to }: { from: Vec; to: Vec }) {
  const ref = useRef<THREE.Mesh>(null);
  const a = useMemo(() => new THREE.Vector3(...from), [from]);
  const b = useMemo(() => new THREE.Vector3(...to), [to]);
  useFrame(({ clock }) => {
    if (!ref.current) return;
    const t = (clock.getElapsedTime() * 0.4) % 1;
    ref.current.position.lerpVectors(a, b, t);
  });
  return (
    <mesh ref={ref}>
      <sphereGeometry args={[0.12, 12, 12]} />
      <meshBasicMaterial color="#f43f5e" />
    </mesh>
  );
}

function Graph({ report, highlighted, emphasized, onSelectNode }: Props) {
  const [hover, setHover] = useState<string | null>(null);
  const big = report.graph.nodes.length > 400;

  const { positions, nodes, mutedGeom, hotEdges, emphEdges } = useMemo(() => {
    const nodes = report.graph.nodes;
    const idIndex = new Map(nodes.map((nd, i) => [nd.key, i]));
    const edgePairs: [number, number][] = [];
    report.graph.edges.forEach((e) => {
      const a = idIndex.get(e.source);
      const b = idIndex.get(e.target);
      if (a !== undefined && b !== undefined) edgePairs.push([a, b]);
    });
    const positions = computeLayout(
      nodes.map((nd) => nd.key),
      edgePairs,
    );

    const muted: number[] = [];
    const hot: { from: Vec; to: Vec }[] = [];
    const emph: { from: Vec; to: Vec }[] = [];
    report.graph.edges.forEach((e) => {
      const a = idIndex.get(e.source);
      const b = idIndex.get(e.target);
      if (a === undefined || b === undefined) return;
      const sig = edgeSignature(e);
      if (emphasized.has(sig)) {
        emph.push({ from: positions[a], to: positions[b] });
      } else if (highlighted.has(sig)) {
        hot.push({ from: positions[a], to: positions[b] });
      } else {
        muted.push(...positions[a], ...positions[b]);
      }
    });
    const mutedGeom = new Float32Array(muted);
    return { positions, nodes, mutedGeom, hotEdges: hot, emphEdges: emph };
  }, [report, highlighted, emphasized]);

  return (
    <>
      <color attach="background" args={["#070b12"]} />
      <ambientLight intensity={0.65} />
      <pointLight position={[12, 12, 12]} intensity={1.2} color="#7dd3fc" />
      <pointLight position={[-12, -8, -10]} intensity={0.7} color="#818cf8" />
      <Stars radius={80} depth={50} count={2200} factor={3} saturation={0} fade speed={0.5} />
      <fog attach="fog" args={["#070a11", 18, 60]} />

      {/* muted edges as a single draw call */}
      {mutedGeom.length > 0 && (
        <lineSegments>
          <bufferGeometry>
            <bufferAttribute
              attach="attributes-position"
              args={[mutedGeom, 3]}
              count={mutedGeom.length / 3}
            />
          </bufferGeometry>
          <lineBasicMaterial color="#334155" transparent opacity={0.35} />
        </lineSegments>
      )}

      {hotEdges.map((e, i) => (
        <Line key={`h${i}`} points={[e.from, e.to]} color="#fb923c" lineWidth={1.6} transparent opacity={0.8} />
      ))}
      {emphEdges.map((e, i) => (
        <group key={`e${i}`}>
          <Line points={[e.from, e.to]} color="#f43f5e" lineWidth={3} />
          <Packet from={e.from} to={e.to} />
        </group>
      ))}

      {nodes.map((nd, i) => {
        const color = nodeColor(nd.attributes.kind, nd.attributes.type, nd.attributes.sensitivity);
        const isResource = nd.attributes.kind === "resource";
        const r = isResource ? 0.55 : 0.42;
        const showLabel = hover === nd.key;
        // Level of detail: drop the glow halo and lower the sphere tessellation
        // for large graphs so the scene stays smooth.
        const seg = big ? 12 : 24;
        return (
          <group key={nd.key} position={positions[i]}>
            <mesh
              onPointerOver={(ev) => {
                ev.stopPropagation();
                setHover(nd.key);
                document.body.style.cursor = "pointer";
              }}
              onPointerOut={() => {
                setHover(null);
                document.body.style.cursor = "auto";
              }}
              onClick={(ev) => {
                ev.stopPropagation();
                onSelectNode?.(nd.key);
              }}
            >
              <sphereGeometry args={[r, seg, seg]} />
              <meshStandardMaterial
                color={color}
                emissive={color}
                emissiveIntensity={hover === nd.key ? 1.8 : 1}
                roughness={0.3}
                metalness={0.4}
              />
            </mesh>
            {!big && (
              <mesh>
                <sphereGeometry args={[r * 2, 16, 16]} />
                <meshBasicMaterial
                  color={color}
                  transparent
                  opacity={0.1}
                  blending={THREE.AdditiveBlending}
                  depthWrite={false}
                />
              </mesh>
            )}
            {showLabel && (
              <Html center distanceFactor={14} position={[0, r + 0.5, 0]}>
                <div className="node3d-label">{shortName(nd.key)}</div>
              </Html>
            )}
          </group>
        );
      })}
    </>
  );
}

export function Topology3D({ report, highlighted, emphasized, onSelectNode }: Props) {
  return (
    <Canvas
      camera={{ position: [0, 2, 16], fov: 50 }}
      gl={{ antialias: true, alpha: true }}
      dpr={[1, 2]}
    >
      <Graph
        report={report}
        highlighted={highlighted}
        emphasized={emphasized}
        onSelectNode={onSelectNode}
      />
      <OrbitControls
        makeDefault
        enableDamping
        dampingFactor={0.08}
        autoRotate
        autoRotateSpeed={0.45}
        minDistance={6}
        maxDistance={48}
      />
      <EffectComposer>
        <Bloom
          intensity={1.0}
          luminanceThreshold={0.25}
          luminanceSmoothing={0.35}
          mipmapBlur
          radius={0.7}
        />
      </EffectComposer>
    </Canvas>
  );
}
