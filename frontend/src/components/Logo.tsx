import { useId } from "react";

// The TrustMesh mark: a hexagonal identity mesh with a luminous central node.
interface Props {
  className?: string;
  animated?: boolean;
}

export function Logo({ className, animated }: Props) {
  const gid = useId().replace(/:/g, "");
  return (
    <svg
      className={className}
      viewBox="0 0 48 48"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-label="TrustMesh"
    >
      <defs>
        <linearGradient id={`g-${gid}`} x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stopColor="#38bdf8" />
          <stop offset="50%" stopColor="#6366f1" />
          <stop offset="100%" stopColor="#a855f7" />
        </linearGradient>
      </defs>
      <rect width="48" height="48" rx="10" fill="#0f172a" stroke="#1e293b" strokeWidth="1.5" />
      <path
        d="M24 10L36 17V31L24 38L12 31V17L24 10Z"
        stroke={`url(#g-${gid})`}
        strokeWidth="2"
        strokeLinejoin="round"
        fill="none"
        opacity="0.6"
      />
      <circle cx="24" cy="10" r="3.5" fill="#38bdf8">
        {animated && (
          <animate attributeName="opacity" values="1;0.4;1" dur="2.4s" repeatCount="indefinite" />
        )}
      </circle>
      <circle cx="36" cy="17" r="3" fill="#6366f1" />
      <circle cx="36" cy="31" r="3.5" fill="#a855f7" />
      <circle cx="24" cy="38" r="3" fill="#ec4899" />
      <circle cx="12" cy="31" r="3.5" fill="#6366f1" />
      <circle cx="12" cy="17" r="3" fill="#38bdf8" />
      <circle cx="24" cy="24" r="5" fill="#0f172a" stroke="#38bdf8" strokeWidth="2" />
      <circle cx="24" cy="24" r="2.5" fill="#38bdf8">
        {animated && (
          <animate attributeName="r" values="2.5;3.4;2.5" dur="2.4s" repeatCount="indefinite" />
        )}
      </circle>
      <line x1="24" y1="24" x2="24" y2="10" stroke="#38bdf8" strokeWidth="1.5" strokeDasharray="2 2" />
      <line x1="24" y1="24" x2="36" y2="17" stroke="#6366f1" strokeWidth="1.5" />
      <line x1="24" y1="24" x2="36" y2="31" stroke="#a855f7" strokeWidth="1.5" />
      <line x1="24" y1="24" x2="12" y2="31" stroke="#6366f1" strokeWidth="1.5" />
      <line x1="24" y1="24" x2="12" y2="17" stroke="#38bdf8" strokeWidth="1.5" />
    </svg>
  );
}
