import { useEffect, useMemo, useRef, useState } from "react";
import { Canvas, useFrame } from "@react-three/fiber";
import {
  Float,
  Html,
  OrbitControls,
  QuadraticBezierLine,
  Stars,
} from "@react-three/drei";
import { Bloom, EffectComposer } from "@react-three/postprocessing";
import * as THREE from "three";
import type { GraphEdge, Report } from "../types";
import { edgeSignature, shortName } from "../types";
import { Icon } from "../lib/icons";

interface Props {
  report: Report;
  active: number;
  onSelect: (index: number) => void;
}

interface Step {
  src: string;
  verb: string;
  dst: string;
  action: string;
}

const SOURCE = "#38bdf8";
const MID = "#fb923c";
const TARGET = "#f43f5e";
const CURRENT = "#38bdf8";
const TRAVERSED = "#f43f5e";
const PENDING = "#334155";
const STEP_MS = 1700;

type EdgeState = "all" | "traversed" | "current" | "pending";

function parseSteps(signature: string[]): Step[] {
  return signature.map((s) => {
    const [src, verb, dst, action] = s.split("|");
    return { src, verb, dst, action };
  });
}

function prefersReducedMotion(): boolean {
  return (
    typeof window !== "undefined" &&
    window.matchMedia?.("(prefers-reduced-motion: reduce)").matches
  );
}

type Vec3 = [number, number, number];

function GlowNode({
  position,
  color,
  label,
  radius,
  dim,
}: {
  position: Vec3;
  color: string;
  label: string;
  radius: number;
  dim: boolean;
}) {
  const ring = useRef<THREE.Mesh>(null);
  useFrame((_, dt) => {
    if (ring.current) ring.current.rotation.z += dt * 0.6;
  });
  const shown = dim ? PENDING : color;
  return (
    <Float speed={1.5} rotationIntensity={0.2} floatIntensity={0.5}>
      <group position={position}>
        <mesh>
          <sphereGeometry args={[radius, 48, 48]} />
          <meshStandardMaterial
            color={shown}
            emissive={shown}
            emissiveIntensity={dim ? 0.3 : 1.4}
            roughness={0.25}
            metalness={0.4}
          />
        </mesh>
        {/* soft additive glow halo */}
        <mesh>
          <sphereGeometry args={[radius * 2.1, 32, 32]} />
          <meshBasicMaterial
            color={shown}
            transparent
            opacity={dim ? 0.04 : 0.12}
            blending={THREE.AdditiveBlending}
            depthWrite={false}
          />
        </mesh>
        {/* orbiting ring */}
        <mesh ref={ring} rotation={[Math.PI / 2.4, 0, 0]}>
          <torusGeometry args={[radius * 1.7, 0.02, 12, 64]} />
          <meshBasicMaterial color={shown} transparent opacity={dim ? 0.15 : 0.5} />
        </mesh>
        <Html center distanceFactor={11} position={[0, -radius - 0.55, 0]}>
          <div className="node3d-label" style={dim ? { opacity: 0.45 } : undefined}>
            {label}
          </div>
        </Html>
      </group>
    </Float>
  );
}

function Packet({ curve, color, offset, speed }: { curve: THREE.QuadraticBezierCurve3; color: string; offset: number; speed: number }) {
  const ref = useRef<THREE.Mesh>(null);
  useFrame(({ clock }) => {
    if (!ref.current) return;
    const t = (clock.getElapsedTime() * speed + offset) % 1;
    const p = curve.getPoint(t);
    ref.current.position.set(p.x, p.y, p.z);
  });
  return (
    <mesh ref={ref}>
      <sphereGeometry args={[0.12, 16, 16]} />
      <meshBasicMaterial color={color} />
    </mesh>
  );
}

function EdgeFlow({
  from,
  to,
  state,
  offset,
}: {
  from: Vec3;
  to: Vec3;
  state: EdgeState;
  offset: number;
}) {
  const start = useMemo(() => new THREE.Vector3(...from), [from]);
  const end = useMemo(() => new THREE.Vector3(...to), [to]);
  const mid = useMemo(() => {
    const m = start.clone().add(end).multiplyScalar(0.5);
    m.y += 1.1;
    return m;
  }, [start, end]);
  const curve = useMemo(
    () => new THREE.QuadraticBezierCurve3(start, mid, end),
    [start, mid, end],
  );

  const color =
    state === "current"
      ? CURRENT
      : state === "traversed"
        ? TRAVERSED
        : state === "pending"
          ? PENDING
          : TARGET;
  const opacity = state === "pending" ? 0.25 : state === "current" ? 1 : 0.85;
  const lineWidth = state === "current" ? 4 : 2.5;
  const showPacket = state === "current" || state === "all" || state === "traversed";
  const speed = state === "current" ? 0.7 : 0.35;

  return (
    <>
      <QuadraticBezierLine
        start={from}
        end={to}
        mid={[mid.x, mid.y, mid.z]}
        color={color}
        lineWidth={lineWidth}
        transparent
        opacity={opacity}
      />
      {showPacket && <Packet curve={curve} color={color} offset={offset} speed={speed} />}
    </>
  );
}

function Scene({ steps, activeStep }: { steps: Step[]; activeStep: number }) {
  const sequence = steps.length > 0 ? [steps[0].src, ...steps.map((s) => s.dst)] : [];
  const positions = useMemo<Vec3[]>(
    () =>
      sequence.map((_, i) => [
        i * 3.4 - (sequence.length - 1) * 1.7,
        i % 2 === 0 ? 0.5 : -0.5,
        i % 2 === 0 ? 0.7 : -0.7,
      ]),
    [sequence],
  );

  const edgeState = (i: number): EdgeState => {
    if (activeStep < 0) return "all";
    if (i < activeStep) return "traversed";
    if (i === activeStep) return "current";
    return "pending";
  };
  const nodeDim = (i: number): boolean => activeStep >= 0 && i > activeStep + 1;

  return (
    <>
      <color attach="background" args={["#070b12"]} />
      <ambientLight intensity={0.6} />
      <pointLight position={[8, 8, 8]} intensity={1.4} color="#7dd3fc" />
      <pointLight position={[-8, -4, -6]} intensity={0.8} color="#818cf8" />
      <Stars radius={60} depth={40} count={1800} factor={3} saturation={0} fade speed={0.6} />
      <gridHelper args={[60, 60, "#1e293b", "#0f172a"]} position={[0, -3, 0]} />
      <fog attach="fog" args={["#070a11", 12, 34]} />

      {steps.map((_, i) => (
        <EdgeFlow
          key={`e-${i}`}
          from={positions[i]}
          to={positions[i + 1]}
          state={edgeState(i)}
          offset={i * 0.25}
        />
      ))}

      {positions.map((pos, i) => {
        const isSource = i === 0;
        const isTarget = i === positions.length - 1;
        const color = isSource ? SOURCE : isTarget ? TARGET : MID;
        return (
          <GlowNode
            key={`n-${i}`}
            position={pos}
            color={color}
            radius={isTarget ? 0.62 : 0.46}
            label={shortName(sequence[i])}
            dim={nodeDim(i)}
          />
        );
      })}
    </>
  );
}

export function PathView3D({ report, active, onSelect }: Props) {
  const finding = report.findings[active];
  const steps = useMemo(() => (finding ? parseSteps(finding.signature) : []), [finding]);

  const edgeBySig = useMemo(() => {
    const m = new Map<string, GraphEdge>();
    report.graph.edges.forEach((e) => m.set(edgeSignature(e), e));
    return m;
  }, [report]);

  // Replay state. -1 means "show the whole path"; 0..N-1 walks the chain.
  const [step, setStep] = useState(-1);
  const [playing, setPlaying] = useState(false);

  // Reset replay when the selected finding changes.
  useEffect(() => {
    setStep(-1);
    setPlaying(false);
  }, [active]);

  // Auto-advance while playing. Honors reduced-motion by not auto-stepping.
  useEffect(() => {
    if (!playing || steps.length === 0) return;
    if (prefersReducedMotion()) {
      setPlaying(false);
      return;
    }
    const id = window.setInterval(() => {
      setStep((s) => {
        if (s >= steps.length - 1) {
          setPlaying(false);
          return s;
        }
        return s + 1;
      });
    }, STEP_MS);
    return () => window.clearInterval(id);
  }, [playing, steps.length]);

  const startReplay = () => {
    if (steps.length === 0) return;
    setStep(0);
    setPlaying(!prefersReducedMotion());
  };
  const stopReplay = () => {
    setPlaying(false);
    setStep(-1);
  };
  const stepTo = (next: number) => {
    setPlaying(false);
    setStep(Math.max(0, Math.min(steps.length - 1, next)));
  };

  const replaying = step >= 0;
  const currentStep = replaying ? steps[step] : undefined;
  const currentEdge = currentStep
    ? edgeBySig.get(
        `${currentStep.src}|${currentStep.verb}|${currentStep.dst}|${currentStep.action}`,
      )
    : undefined;
  const currentGrants = currentEdge?.attributes.granted_by ?? [];

  return (
    <div className="view3d">
      <Canvas
        camera={{ position: [0, 3, 12], fov: 48 }}
        gl={{ antialias: true, alpha: true }}
        dpr={[1, 2]}
      >
        <Scene steps={steps} activeStep={step} />
        <OrbitControls
          makeDefault
          enableDamping
          dampingFactor={0.08}
          autoRotate={!replaying}
          autoRotateSpeed={0.5}
          minDistance={5}
          maxDistance={26}
          enablePan
        />
        <EffectComposer>
          <Bloom
            intensity={1.15}
            luminanceThreshold={0.2}
            luminanceSmoothing={0.35}
            mipmapBlur
            radius={0.75}
          />
        </EffectComposer>
      </Canvas>

      <div className="hud tl">
        <div className="glasscard">
          <div className="eyebrow" style={{ marginBottom: 8 }}>
            // most critical escalation vector
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 10 }}>
            <span className={`sev ${finding?.severity ?? "low"}`}>
              {finding?.severity ?? "n/a"}
            </span>
            <b style={{ fontSize: 15 }}>
              {finding ? `${finding.risk_score.toFixed(0)} risk index` : "no findings"}
            </b>
          </div>
          <select
            value={active}
            onChange={(e) => onSelect(Number(e.target.value))}
            style={{ width: "100%", marginBottom: 10 }}
          >
            {report.findings.map((f, i) => (
              <option key={f.id ?? f.signature.join(">")} value={i}>
                {f.severity.toUpperCase()} {f.risk_score.toFixed(0)} : {shortName(f.source_id)} to{" "}
                {shortName(f.target_id)}
              </option>
            ))}
          </select>

          {finding && steps.length > 0 && (
            <div className="replay">
              <div className="replay-controls">
                {!replaying ? (
                  <button className="btn btn-primary sm" onClick={startReplay}>
                    <Icon name="play" /> Replay attack
                  </button>
                ) : (
                  <>
                    <button
                      className="btn btn-ghost sm"
                      onClick={() => stepTo(step - 1)}
                      disabled={step <= 0}
                      aria-label="Previous step"
                    >
                      Prev
                    </button>
                    <button
                      className="btn btn-primary sm"
                      onClick={() => (playing ? setPlaying(false) : setPlaying(true))}
                      aria-label={playing ? "Pause replay" : "Play replay"}
                    >
                      <Icon name={playing ? "activity" : "play"} /> {playing ? "Pause" : "Play"}
                    </button>
                    <button
                      className="btn btn-ghost sm"
                      onClick={() => stepTo(step + 1)}
                      disabled={step >= steps.length - 1}
                      aria-label="Next step"
                    >
                      Next
                    </button>
                    <button className="btn btn-ghost sm" onClick={stopReplay} aria-label="Reset replay">
                      Reset
                    </button>
                  </>
                )}
              </div>

              {replaying && currentStep && (
                <div className="replay-step">
                  <div className="eyebrow" style={{ marginBottom: 4 }}>
                    step {step + 1} of {steps.length}
                  </div>
                  <div className="mono" style={{ fontSize: 12 }}>
                    <span style={{ color: SOURCE }}>{shortName(currentStep.src)}</span>
                    {" -> "}
                    <span style={{ color: TARGET }}>{shortName(currentStep.dst)}</span>
                  </div>
                  <div className="mono faint" style={{ fontSize: 11, marginTop: 2 }}>
                    {currentStep.action}
                  </div>
                  {currentGrants.length > 0 && (
                    <div className="mono faint" style={{ fontSize: 11, marginTop: 4 }}>
                      granted by{" "}
                      {currentGrants.map((g) => `${g.policy_id}#${g.sid}`).join("; ")}
                    </div>
                  )}
                </div>
              )}
            </div>
          )}

          {finding && !replaying && <div className="narrative">{finding.narrative}</div>}
        </div>
      </div>

      <div className="hud bl">
        <div className="glasscard" style={{ display: "flex", gap: 18, flexWrap: "wrap" }}>
          <Legend3D color={SOURCE} label="entry principal" />
          <Legend3D color={MID} label="escalation hop" />
          <Legend3D color={TARGET} label="critical target" />
          <span className="faint mono" style={{ marginLeft: "auto", fontSize: 11 }}>
            <Icon name="route" /> drag to orbit &middot; scroll to zoom
          </span>
        </div>
      </div>
    </div>
  );
}

function Legend3D({ color, label }: { color: string; label: string }) {
  return (
    <span style={{ display: "inline-flex", alignItems: "center", gap: 8, fontSize: 12 }}>
      <span
        style={{
          width: 10,
          height: 10,
          borderRadius: "50%",
          background: color,
          boxShadow: `0 0 8px ${color}`,
        }}
      />
      <span className="muted">{label}</span>
    </span>
  );
}
