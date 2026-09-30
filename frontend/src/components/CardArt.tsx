// Animated, CSS-driven SVG art. Each piece uses classed elements whose keyframes
// live in landing.css, so hover state (on the parent card) can accelerate them and
// prefers-reduced-motion can pause them. All strokes inherit currentColor.

export type ArtVariant = "mesh" | "shield" | "diff" | "blast";

export function CardArt({ variant }: { variant: ArtVariant }) {
  return (
    <svg
      className="card-art"
      viewBox="0 0 200 160"
      fill="none"
      preserveAspectRatio="xMidYMid slice"
      aria-hidden="true"
    >
      {variant === "mesh" && <Mesh />}
      {variant === "shield" && <Shield />}
      {variant === "diff" && <Diff />}
      {variant === "blast" && <Blast />}
    </svg>
  );
}

function Mesh() {
  const nodes = [
    [40, 40],
    [150, 30],
    [100, 80],
    [30, 120],
    [165, 115],
    [90, 140],
  ];
  const edges = [
    [0, 2],
    [1, 2],
    [2, 3],
    [2, 4],
    [2, 5],
    [0, 3],
    [1, 4],
  ];
  return (
    <g stroke="currentColor">
      {edges.map(([a, b], i) => (
        <line
          key={i}
          className="art-flow"
          x1={nodes[a][0]}
          y1={nodes[a][1]}
          x2={nodes[b][0]}
          y2={nodes[b][1]}
          strokeWidth={1}
          strokeDasharray="4 6"
          style={{ animationDelay: `${i * -0.4}s` }}
        />
      ))}
      {nodes.map(([x, y], i) => (
        <circle
          key={i}
          className="art-pulse"
          cx={x}
          cy={y}
          r={i === 2 ? 4 : 2.6}
          fill="currentColor"
          stroke="none"
          style={{ animationDelay: `${i * -0.5}s` }}
        />
      ))}
    </g>
  );
}

function Shield() {
  return (
    <g stroke="currentColor" fill="none">
      {[0, 1, 2].map((i) => (
        <circle
          key={i}
          className="art-ping"
          cx={100}
          cy={80}
          r={22}
          strokeWidth={1.2}
          style={{ animationDelay: `${i * -1.3}s` }}
        />
      ))}
      <path
        d="M100 54 L120 63 V83 c0 12 -8 22 -20 26 c-12 -4 -20 -14 -20 -26 V63 Z"
        strokeWidth={1.5}
        opacity={0.9}
      />
      <path className="art-scan" d="M80 80 h40" strokeWidth={1.4} />
    </g>
  );
}

function Diff() {
  return (
    <g stroke="currentColor">
      {Array.from({ length: 7 }, (_, i) => (
        <line
          key={i}
          className="art-rise"
          x1={20 + i * 26}
          y1={170}
          x2={20 + i * 26}
          y2={130}
          strokeWidth={1.2}
          strokeDasharray="3 7"
          style={{ animationDelay: `${i * -0.35}s` }}
        />
      ))}
    </g>
  );
}

function Blast() {
  return (
    <g stroke="currentColor" fill="none">
      {[0, 1, 2].map((i) => (
        <circle
          key={i}
          className="art-ping"
          cx={100}
          cy={80}
          r={18}
          strokeWidth={1.3}
          style={{ animationDelay: `${i * -1.1}s` }}
        />
      ))}
      <g className="art-spin" style={{ transformOrigin: "100px 80px" }}>
        {Array.from({ length: 8 }, (_, i) => {
          const a = (i / 8) * Math.PI * 2;
          return (
            <line
              key={i}
              x1={100}
              y1={80}
              x2={100 + Math.cos(a) * 60}
              y2={80 + Math.sin(a) * 60}
              strokeWidth={0.8}
              opacity={0.5}
            />
          );
        })}
      </g>
      <circle cx={100} cy={80} r={3.4} fill="currentColor" stroke="none" className="art-pulse" />
    </g>
  );
}

// The large "engine core": a live hexagonal identity mesh with a rotating ring,
// pulsing satellites, and packets travelling the spokes.
export function EngineCore() {
  const pts = [
    [110, 30],
    [180, 70],
    [180, 150],
    [110, 190],
    [40, 150],
    [40, 70],
  ];
  const cx = 110;
  const cy = 110;
  return (
    <svg className="engine-core" viewBox="0 0 220 220" fill="none" aria-hidden="true">
      <g className="ec-rot" style={{ transformOrigin: "110px 110px" }}>
        <polygon
          points={pts.map((p) => p.join(",")).join(" ")}
          stroke="var(--secondary)"
          strokeWidth={1.2}
          opacity={0.4}
          fill="none"
        />
      </g>
      {pts.map((p, i) => (
        <line
          key={`s${i}`}
          className="art-flow"
          x1={cx}
          y1={cy}
          x2={p[0]}
          y2={p[1]}
          stroke="var(--primary)"
          strokeWidth={1.1}
          strokeDasharray="3 7"
          style={{ animationDelay: `${i * -0.4}s` }}
        />
      ))}
      {pts.map((p, i) => (
        <circle
          key={`n${i}`}
          className="art-pulse"
          cx={p[0]}
          cy={p[1]}
          r={5}
          fill={i % 2 === 0 ? "var(--primary)" : "var(--secondary)"}
          style={{ animationDelay: `${i * -0.6}s` }}
        />
      ))}
      <circle
        className="ec-ring"
        cx={cx}
        cy={cy}
        r={30}
        stroke="var(--primary)"
        strokeWidth={1.4}
        strokeDasharray="6 8"
        fill="none"
        style={{ transformOrigin: "110px 110px" }}
      />
      <circle cx={cx} cy={cy} r={9} fill="var(--canvas)" stroke="var(--primary)" strokeWidth={2} />
      <circle className="art-pulse" cx={cx} cy={cy} r={4} fill="var(--primary)" />
    </svg>
  );
}
