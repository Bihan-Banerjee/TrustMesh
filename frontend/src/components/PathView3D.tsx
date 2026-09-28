import { useMemo } from "react";
import { Canvas } from "@react-three/fiber";
import { Html, Line, OrbitControls } from "@react-three/drei";
import type { Report } from "../types";
import { shortName } from "../types";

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

function parseSteps(signature: string[]): Step[] {
  return signature.map((s) => {
    const [src, verb, dst, action] = s.split("|");
    return { src, verb, dst, action };
  });
}

export function PathView3D({ report, active, onSelect }: Props) {
  const finding = report.findings[active];
  const steps = useMemo(() => parseSteps(finding.signature), [finding]);

  const sequence = steps.length > 0 ? [steps[0].src, ...steps.map((s) => s.dst)] : [];
  const positions = sequence.map<[number, number, number]>((_, i) => [
    i * 3 - (sequence.length - 1) * 1.5,
    i % 2 === 0 ? 0.4 : -0.4,
    0,
  ]);

  return (
    <div className="main-view">
      <Canvas camera={{ position: [0, 2.5, 9], fov: 50 }} style={{ background: "#0b0f18" }}>
        <ambientLight intensity={0.7} />
        <pointLight position={[10, 10, 10]} intensity={1.2} />
        <OrbitControls autoRotate autoRotateSpeed={0.6} enablePan />

        {positions.map((pos, i) => {
          const id = sequence[i];
          const isSource = i === 0;
          const isTarget = i === sequence.length - 1;
          const color = isSource ? "#4d8cff" : isTarget ? "#ff5d5d" : "#ff9f43";
          return (
            <group key={`${id}-${i}`} position={pos}>
              <mesh>
                <sphereGeometry args={[isTarget ? 0.55 : 0.42, 32, 32]} />
                <meshStandardMaterial color={color} emissive={color} emissiveIntensity={0.3} />
              </mesh>
              <Html center distanceFactor={12} style={{ pointerEvents: "none" }}>
                <div style={{ color: "#e6ecf5", fontSize: 12, textAlign: "center" }}>
                  {shortName(id)}
                </div>
              </Html>
            </group>
          );
        })}

        {steps.map((step, i) => (
          <group key={`edge-${i}`}>
            <Line points={[positions[i], positions[i + 1]]} color="#ff5d5d" lineWidth={3} />
            <Html
              position={[
                (positions[i][0] + positions[i + 1][0]) / 2,
                (positions[i][1] + positions[i + 1][1]) / 2 + 0.5,
                0,
              ]}
              center
              distanceFactor={14}
              style={{ pointerEvents: "none" }}
            >
              <div style={{ color: "#ff9f43", fontSize: 11, whiteSpace: "nowrap" }}>
                {step.verb}
              </div>
            </Html>
          </group>
        ))}
      </Canvas>

      <div className="legend" style={{ maxWidth: 420 }}>
        <div style={{ marginBottom: 6 }}>
          <select value={active} onChange={(e) => onSelect(Number(e.target.value))}>
            {report.findings.map((f, i) => (
              <option key={f.signature.join(">")} value={i}>
                {f.severity.toUpperCase()} {f.risk_score.toFixed(0)} :{" "}
                {shortName(f.source_id)} to {shortName(f.target_id)}
              </option>
            ))}
          </select>
        </div>
        <div className="narrative">{finding.narrative}</div>
      </div>
    </div>
  );
}
