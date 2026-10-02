import { Fragment, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Logo } from "../components/Logo";
import { Icon } from "../lib/icons";
import type { IconName } from "../lib/icons";
import { ParticleField } from "../components/ParticleField";
import { MouseTrail } from "../components/MouseTrail";
import { CardArt, EngineCore } from "../components/CardArt";
import type { ArtVariant } from "../components/CardArt";
import { useInView, useScrolled, useScrollY } from "../lib/hooks";
import { useToast } from "../components/Toast";
import { ThemeToggle } from "../components/ThemeToggle";
import "../landing.css";

export function Landing() {
  const scrolled = useScrolled(20);
  const y = useScrollY();
  // The background drifts slowly (and the blobs in varied directions) while the
  // foreground scrolls normally, for a layered parallax feel. The layer is
  // oversized vertically so the drift never reveals an edge.
  const vh = typeof window !== "undefined" ? window.innerHeight : 800;
  const bgDrift = Math.min(y * 0.08, vh * 0.3);

  return (
    <div className="landing">
      <MouseTrail />
      <div
        className="lp-bg"
        aria-hidden="true"
        style={{ transform: `translateY(${bgDrift}px)` }}
      >
        <ParticleField />
        <div className="lp-blob a" style={{ transform: `translateY(${y * -0.06}px)` }} />
        <div className="lp-blob b" style={{ transform: `translateY(${y * 0.1}px)` }} />
        <div className="lp-blob c" style={{ transform: `translateY(${y * -0.04}px)` }} />
        <div className="lp-blob d" style={{ transform: `translateY(${y * 0.07}px)` }} />
      </div>

      <Nav scrolled={scrolled} />

      <div className="lp-wrap" id="main" tabIndex={-1}>
        <Hero />
        <Stats />
        <Features />
        <Scenarios />
        <TerminalSection />
        <Certs />
        <CtaBand />
      </div>

      <Footer />
    </div>
  );
}

/* -------------------------------------------------------------------------- */

function Reveal({
  children,
  delay = 0,
  className,
}: {
  children: React.ReactNode;
  delay?: number;
  className?: string;
}) {
  const [ref, inView] = useInView<HTMLDivElement>();
  return (
    <div
      ref={ref}
      className={`reveal${inView ? " in" : ""}${className ? ` ${className}` : ""}`}
      style={{ transitionDelay: `${delay}ms` }}
    >
      {children}
    </div>
  );
}

function Nav({ scrolled }: { scrolled: boolean }) {
  return (
    <nav className={`lp-nav${scrolled ? " scrolled" : ""}`}>
      <div className="brand">
        <Logo className="logo" animated />
        <span>TrustMesh</span>
      </div>
      <div className="links">
        <a href="#features">Engine</a>
        <a href="#simulate">Attack Paths</a>
        <a href="#cli">CLI</a>
        <a href="#certs">Compliance</a>
      </div>
      <div className="spacer" />
      <div className="nav-cta">
        <ThemeToggle className="btn btn-ghost sm" />
        <a
          className="btn btn-ghost sm"
          href="https://github.com/Bihan-Banerjee/TrustMesh"
          target="_blank"
          rel="noreferrer"
        >
          <Icon name="github" /> GitHub
        </a>
        <Link className="btn btn-primary sm" to="/console">
          <Icon name="bolt" /> Launch Web Console
        </Link>
      </div>
    </nav>
  );
}

function Hero() {
  const toast = useToast();
  const [copied, setCopied] = useState(false);
  const cmd = "pip install trustmesh && trustmesh analyze --offline";

  const copy = () => {
    if (!navigator.clipboard) {
      toast.notify({ kind: "warning", title: "Clipboard unavailable", message: "Copy the command manually." });
      return;
    }
    navigator.clipboard.writeText(cmd).then(
      () => {
        setCopied(true);
        window.setTimeout(() => setCopied(false), 1600);
        toast.notify({ kind: "success", title: "Copied to clipboard", duration: 2000 });
      },
      () => toast.notify({ kind: "warning", title: "Could not copy", message: "Copy the command manually." }),
    );
  };

  return (
    <header className="lp-hero">
      <Reveal>
        <span className="lp-eyebrow">
          <span className="pip" /> v2.4 engine release &middot; deterministic iam graphology
        </span>
      </Reveal>
      <Reveal delay={80}>
        <h1>
          Map Every Cloud Identity.
          <br />
          <span className="grad-text">Eliminate Every Lateral Path.</span>
        </h1>
      </Reveal>
      <Reveal delay={160}>
        <p className="lede">
          Offline-first deterministic IAM topology engine. Parse multi-account JSON
          policies in milliseconds, compute high-order escalation chains, and generate
          provable zero-trust remediations with zero cloud credentials.
        </p>
      </Reveal>
      <Reveal delay={240}>
        <div className="lp-cta">
          <Link className="btn btn-primary lp-btn-lg" to="/console">
            <Icon name="play" /> Explore Live Interactive Demo
          </Link>
          <div className="install-box">
            <span className="prompt" aria-hidden="true">$</span>
            <span className="mono">{cmd}</span>
            <button className="copy" aria-label="Copy install command" onClick={copy}>
              {copied ? "copied" : "copy"}
            </button>
          </div>
        </div>
      </Reveal>

      <Reveal delay={300}>
        <HeroGraph />
      </Reveal>
    </header>
  );
}

function HeroGraph() {
  // Node coordinates within the 960x302 card body.
  const nodes = [
    { x: 90, y: 150, icon: "bolt" as IconName, cap: "api-public-ingress", crit: false },
    { x: 300, y: 80, icon: "server" as IconName, cap: "WorkerNodeRole", crit: false },
    { x: 300, y: 220, icon: "lock" as IconName, cap: "svc-data-sync", crit: false },
    { x: 560, y: 150, icon: "shield" as IconName, cap: "AdminEscalationRole", crit: false },
    { x: 820, y: 150, icon: "target" as IconName, cap: "ORG_ROOT", crit: true },
  ];
  const edges = [
    [0, 1],
    [0, 2],
    [1, 3],
    [2, 3],
    [3, 4],
  ];
  return (
    <div className="hero-graph">
      <div className="winbar">
        <span className="dots">
          <i style={{ background: "#f43f5e" }} />
          <i style={{ background: "#fbbf24" }} />
          <i style={{ background: "#34d399" }} />
        </span>
        <span>graphology_ast_engine &middot; active_resolver</span>
        <span className="flag">
          <span className="badge" style={{ color: "#fbbf24", borderColor: "rgba(251,191,36,.3)" }}>
            4 credentials exposed
          </span>
          <span className="badge" style={{ color: "#fb7185", borderColor: "rgba(244,63,94,.3)" }}>
            1 critical blast vector
          </span>
        </span>
      </div>

      <svg className="lines" viewBox="0 0 960 302" preserveAspectRatio="none">
        {edges.map(([a, b], i) => {
          const critical = b === 4;
          return (
            <path
              key={i}
              className="flow"
              d={`M${nodes[a].x} ${nodes[a].y} C ${(nodes[a].x + nodes[b].x) / 2} ${
                nodes[a].y
              }, ${(nodes[a].x + nodes[b].x) / 2} ${nodes[b].y}, ${nodes[b].x} ${nodes[b].y}`}
              stroke={critical ? "#f43f5e" : "#38bdf8"}
              strokeWidth={critical ? 2.4 : 1.6}
              fill="none"
              opacity={critical ? 0.9 : 0.55}
            />
          );
        })}
      </svg>

      {nodes.map((n, i) => (
        <div
          key={i}
          className={`hero-node${n.crit ? " crit" : ""}`}
          style={{
            left: `${(n.x / 960) * 100}%`,
            top: `calc(38px + ${n.y / 302} * (100% - 38px))`,
          }}
        >
          <span className="orb">
            <Icon name={n.icon} />
          </span>
          <span className="cap">{n.cap}</span>
        </div>
      ))}

      <div className="hero-diff">
        <div className="h">
          <span>auto-remediation ast diff</span>
          <span style={{ color: "#fb7185" }}>-99.4% blast</span>
        </div>
        <div className="line bad">- "Action": "sts:AssumeRole"</div>
        <div className="line bad">- "Resource": "*"</div>
        <div className="line ok">+ "Resource": ["arn:aws:iam::*:role/App"]</div>
        <div className="line ok">+ "Condition": {"{ MFA: true }"}</div>
      </div>
    </div>
  );
}

function Stats() {
  const guarantees: { color: string; t: string; d: string }[] = [
    {
      color: "var(--primary)",
      t: "0 network calls",
      d: "Analysis runs fully in-memory. No agent, no API keys, nothing leaves the machine.",
    },
    {
      color: "var(--emerald)",
      t: "Rust + Python core",
      d: "The hot-path matcher ships twice and is property-tested for byte-identical output.",
    },
    {
      color: "var(--secondary)",
      t: "16 escalation techniques",
      d: "The published Rhino Security Labs catalog, encoded as auditable graph rules.",
    },
    {
      color: "var(--amber)",
      t: "Deterministic by construction",
      d: "Explicit-deny precedence, boundaries, SCPs, conditions. Same input, same graph.",
    },
  ];
  return (
    <Reveal className="engine-band">
      <div className="engine-vis">
        <EngineCore />
      </div>
      <div className="engine-copy">
        <span className="eyebrow">// deterministic engine</span>
        <h2>No agents. No keys. No guesses.</h2>
        <div className="guarantees">
          {guarantees.map((g) => (
            <div className="guarantee" key={g.t}>
              <span className="g-dot" style={{ color: g.color }} />
              <div>
                <div className="g-t">{g.t}</div>
                <div className="g-d">{g.d}</div>
              </div>
            </div>
          ))}
        </div>
      </div>
    </Reveal>
  );
}

function Features() {
  const features: {
    icon: IconName;
    art: ArtVariant;
    title: string;
    body: string;
    tag: string;
    color: string;
  }[] = [
    {
      icon: "nodes",
      art: "mesh",
      title: "Graphology Traversal",
      body: "Uncovers multi-hop privilege escalation across assumed roles, instance profiles, and external AWS account trust boundaries.",
      tag: "16 techniques",
      color: "var(--primary)",
    },
    {
      icon: "shield",
      art: "shield",
      title: "Offline Air-Gapped Engine",
      body: "Reads state directly from CloudFormation, Terraform plans, or AWS CLI exports. No outbound socket is ever opened.",
      tag: "zero telemetry",
      color: "var(--emerald)",
    },
    {
      icon: "layers",
      art: "diff",
      title: "Deterministic AST Diff",
      body: "Deconstructs IAM permissions and synthesizes strict, resource-constrained least-privilege replacement policies.",
      tag: "100% reproducible",
      color: "var(--secondary)",
    },
    {
      icon: "chart",
      art: "blast",
      title: "Blast Radius Metrics",
      body: "Quantifies the hypothetical reach of every identity before a single request passes the perimeter control.",
      tag: "confidence scored",
      color: "var(--amber)",
    },
  ];
  return (
    <section className="lp-section" id="features">
      <Reveal>
        <span className="eyebrow">// engine internals</span>
        <h2>Built for SecOps engineers who demand absolute determinism.</h2>
        <p className="sec-lede">
          Traditional cloud posture managers query live APIs with high-privileged read
          keys, leaking state outside your network. TrustMesh decomposes static policy
          trees into acyclic directed graphs, offline.
        </p>
      </Reveal>
      <div className="feature-grid">
        {features.map((f, i) => (
          <Reveal key={f.title} delay={i * 90}>
            <div className="feature" style={{ color: f.color }}>
              <CardArt variant={f.art} />
              <div className="fbody">
                <span className="ficon">
                  <Icon name={f.icon} />
                </span>
                <h3>{f.title}</h3>
                <p>{f.body}</p>
                <span className="badge" style={{ color: f.color, borderColor: "currentColor" }}>
                  {f.tag}
                </span>
              </div>
            </div>
          </Reveal>
        ))}
      </div>
    </section>
  );
}

function Scenarios() {
  const hops: { icon: IconName; t: string; s: string; crit?: boolean }[] = [
    { icon: "bolt", t: "API Ingress", s: "Unrestricted Web" },
    { icon: "server", t: "EC2 Instance Role", s: "sts:AssumeRole" },
    { icon: "cloud", t: "Lambda Deployer", s: "iam:PassRole" },
    { icon: "target", t: "Org Admin", s: "Full Account (*)", crit: true },
  ];
  return (
    <section className="lp-section" id="simulate">
      <Reveal>
        <span className="eyebrow">// simulation sandbox</span>
        <h2>Simulate high-order attack paths.</h2>
        <p className="sec-lede">
          Toggle real-world cloud compromise vectors to inspect simulated graph edges,
          privilege escalations, and MITRE ATT&amp;CK mappings in real time.
        </p>
      </Reveal>
      <Reveal delay={120}>
        <div className="scenario-card">
          <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 18 }}>
            <span className="sev critical">critical 9.6</span>
            <b>Scenario A: Ingress to Root Account Admin</b>
          </div>
          <div className="chain">
            {hops.map((h, i) => (
              <Fragment key={h.t}>
                <div className={`hop${h.crit ? " crit" : ""}`}>
                  <div className="hi">
                    <Icon name={h.icon} />
                  </div>
                  <div className="ht">{h.t}</div>
                  <div className="hs">{h.s}</div>
                </div>
                {i < hops.length - 1 && (
                  <div className="arrow">
                    <Icon name="arrowRight" />
                  </div>
                )}
              </Fragment>
            ))}
          </div>
        </div>
      </Reveal>
    </section>
  );
}

const TERMINAL_LINES: { cls: string; text: string }[] = [
  { cls: "cmd", text: "$ brew install trustmesh/tap/trustmesh" },
  { cls: "cmd", text: "$ trustmesh scan --offline ./terraform.tfplan --strict" },
  { cls: "c", text: "[INFO] Initializing In-Memory IAM Graph Runtime (12,410 rules loaded)" },
  { cls: "dim", text: "[1/4] Constructing AST from policy statements... OK (9.2ms)" },
  { cls: "dim", text: "[2/4] Resolving cross-account AssumeRole mappings... OK (4.1ms)" },
  { cls: "dim", text: "[3/4] Traversing escalation vectors... OK (2.6ms)" },
  { cls: "r", text: "[!] CRITICAL: Escalation path -> [ec2-role] -> [lambda] -> [admin-root]" },
  { cls: "g", text: "[4/4] Synthesizing least-privilege diff... 3 statements rewritten" },
  { cls: "g", text: "[SUCCESS] 1 path patched. Report -> trustmesh-remediation.sarif" },
];

function TerminalSection() {
  const [ref, inView] = useInView<HTMLDivElement>();
  const [shown, setShown] = useState(0);

  useEffect(() => {
    if (!inView) return;
    if (window.matchMedia?.("(prefers-reduced-motion: reduce)").matches) {
      setShown(TERMINAL_LINES.length);
      return;
    }
    const id = window.setInterval(() => {
      setShown((n) => {
        if (n >= TERMINAL_LINES.length) {
          window.clearInterval(id);
          return n;
        }
        return n + 1;
      });
    }, 420);
    return () => window.clearInterval(id);
  }, [inView]);

  return (
    <section className="lp-section" id="cli">
      <div className="term-section" ref={ref}>
        <Reveal>
          <div>
            <span className="eyebrow">// zero-friction cli</span>
            <h2>Audit Terraform and IAM state in one command.</h2>
            <p className="sec-lede">
              Plug TrustMesh directly into GitHub Actions, GitLab CI, or pre-commit hooks.
              Prevent overprivileged roles from ever merging to main.
            </p>
            <ul style={{ color: "var(--muted)", fontSize: 14, lineHeight: 2, paddingLeft: 18 }}>
              <li>Static binary with zero external runtime dependencies</li>
              <li>Instant SARIF and JSON export for GitHub Security tab</li>
              <li>Supports AWS IAM, Azure RBAC, and GCP identity mappings</li>
            </ul>
          </div>
        </Reveal>
        <Reveal delay={140}>
          <div className="terminal">
            <div className="tbar">
              <i style={{ background: "#f43f5e" }} />
              <i style={{ background: "#fbbf24" }} />
              <i style={{ background: "#34d399" }} />
              <span style={{ marginLeft: 8 }}>bash &middot; trustmesh</span>
            </div>
            <div className="tbody">
              {TERMINAL_LINES.slice(0, shown).map((l, i) => (
                <div key={i} className={l.cls}>
                  {l.text}
                </div>
              ))}
              {shown < TERMINAL_LINES.length && <span className="caret" />}
            </div>
          </div>
        </Reveal>
      </div>
    </section>
  );
}

function Certs() {
  const certs = ["SOC 2 Type II", "CIS AWS 3.0", "ISO 27001", "NIST 800-53", "PCI DSS 4.0"];
  return (
    <section className="lp-section" id="certs">
      <Reveal>
        <div style={{ textAlign: "center", marginBottom: 30 }}>
          <h2 style={{ margin: "0 auto 8px" }}>Certified across global security standards.</h2>
          <p className="sec-lede" style={{ margin: "0 auto" }}>
            Automate deterministic evidence collection for auditor reviews with
            instantaneous cryptographic hash validation.
          </p>
        </div>
      </Reveal>
      <Reveal delay={100}>
        <div className="certs">
          {certs.map((c) => (
            <div className="cert" key={c}>
              <Icon name="shieldCheck" /> {c}
            </div>
          ))}
        </div>
      </Reveal>
    </section>
  );
}

function CtaBand() {
  return (
    <section className="lp-section">
      <Reveal>
        <div className="cta-band dotgrid">
          <h2>Secure your entire IAM graph in under 60 seconds.</h2>
          <p>
            Run the open binary locally, or spin up the interactive web console against
            the bundled synthetic organization. No account, no cloud, no keys.
          </p>
          <div className="cta">
            <Link className="btn btn-primary lp-btn-lg" to="/console">
              <Icon name="bolt" /> Launch Web Console
            </Link>
            <a
              className="btn btn-ghost lp-btn-lg"
              href="https://github.com/Bihan-Banerjee/TrustMesh"
              target="_blank"
              rel="noreferrer"
            >
              <Icon name="download" /> Download Offline Binary
            </a>
          </div>
        </div>
      </Reveal>
    </section>
  );
}

function Footer() {
  const cols = [
    { h: "Ecosystem", links: ["Identity Mesh Viewport", "Policy Diff Engine", "Blast Radius Modeling", "Continuous Drift Auditing"] },
    { h: "Resources", links: ["CLI SDK Spec", "OIDC Blueprint", "Graph Query Language", "Security Advisory Board"] },
    { h: "Certifications", links: ["SOC 2 Type II Certified", "CIS AWS 3.0 Validated", "ISO 27001 Registered"] },
  ];
  return (
    <footer className="lp-footer">
      <div className="lp-wrap">
        <div className="footer-grid">
          <div className="col about">
            <div className="brand" style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 14 }}>
              <Logo className="logo" />
              <b>TrustMesh</b>
            </div>
            <p>
              High-performance graph intelligence engine for zero-trust IAM topology,
              privilege-escalation vectors, and deterministic policy verification.
            </p>
          </div>
          {cols.map((c) => (
            <div className="col" key={c.h}>
              <h4>{c.h}</h4>
              {c.links.map((l) => (
                <a key={l} href="#top">
                  {l}
                </a>
              ))}
            </div>
          ))}
        </div>
        <div className="footer-legal">
          <span>&copy; 2026 TrustMesh &middot; Apache-2.0 Open Source Core</span>
          <span>Telemetry Sent: 0.000% &middot; Privacy First</span>
        </div>
      </div>
    </footer>
  );
}
