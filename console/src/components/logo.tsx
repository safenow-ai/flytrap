import { useId } from "react";
import { cn } from "@/lib/utils";

const TEETH = [
  [70.7, 75.1, 12.5],
  [89.1, 94.3, 14.9],
  [107.6, 113.6, 17.2],
  [126.0, 132.9, 19.6],
  [144.4, 152.1, 22.0],
  [162.8, 171.4, 24.4],
  [181.3, 190.6, 26.7],
  [199.7, 209.9, 29.1],
] as const;

/** The Flytrap mark (docs/assets/logo.svg) */
export function LogoMark({ size = 24, className }: { size?: number; className?: string }) {
  const id = useId().replace(/:/g, "");
  const lobe = (flip: boolean) => (
    <g transform={`translate(-98.8 0) rotate(${flip ? 24 : -24})`}>
      <g transform={flip ? "scale(1 -1)" : undefined}>
        <g stroke="#7ee787" strokeWidth="3.6" strokeLinecap="round">
          {TEETH.map(([x1, x2, y2]) => (
            <line key={x1} x1={x1} y1="0" x2={x2} y2={y2} />
          ))}
        </g>
        <path d="M 0 0 C 37.4 -109.2, 166.4 -106.1, 208.0 0 Z" fill={`url(#${id})`} />
        <path d="M 12.5 0 C 52.0 -43.7, 162.2 -41.6, 201.8 0 Z" fill="#da3633" />
      </g>
    </g>
  );
  return (
    <svg width={size} height={size} viewBox="0 0 256 256" aria-hidden className={cn("shrink-0", className)}>
      <defs>
        <linearGradient id={id} x1="0" y1="1" x2="1" y2="0">
          <stop offset="0" stopColor="#1f7a34" />
          <stop offset="1" stopColor="#56d364" />
        </linearGradient>
      </defs>
      <g transform="translate(136 116)">
        <path d="M -93.6 10.4 C -124.8 57.2, -104.0 88.4, -67.6 106.1" fill="none" stroke="#2ea043" strokeWidth="9.4" strokeLinecap="round" />
        {lobe(false)}
        {lobe(true)}
        <g transform="translate(36.4 0)">
          <line x1="0" y1="-13.5" x2="0" y2="-25.0" stroke="#ffa657" strokeWidth="4.2" strokeLinecap="round" />
          <circle cx="0" cy="-28.1" r="5.2" fill="#ffa657" />
          <rect x="-19.8" y="-14.6" width="39.5" height="29.1" rx="8.3" fill="#ffa657" />
          <circle cx="-8.3" cy="0" r="4.7" fill="#0d1117" />
          <circle cx="8.3" cy="0" r="4.7" fill="#0d1117" />
        </g>
      </g>
    </svg>
  );
}

export function Logo({ className, size = 26 }: { className?: string; size?: number }) {
  return (
    <div className={cn("flex items-center gap-2", className)}>
      <LogoMark size={size} />
      <span className="wordmark text-[16px]">Flytrap</span>
    </div>
  );
}
