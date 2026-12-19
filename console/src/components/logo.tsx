import { cn } from "@/lib/utils";

// The Flytrap mark (docs/assets/logo.svg): a disc opened from a hinge on its left edge, cilia along both jaws
// and the bait in its mouth. Drawn in a 100 x 100 box. The jaws take the text colour; the bait is always orange.
const R = 40;
const THETA = (26 * Math.PI) / 180;
const CILIA = 5;
const HINGE_X = 50 - R;
const CHORD = 2 * R * Math.cos(THETA);
const r2 = (v: number) => Math.round(v * 100) / 100;

function jaw(sign: -1 | 1) {
  const ux = Math.cos(THETA);
  const uy = sign * Math.sin(THETA);
  // unit vector pointing from this jaw's edge into the mouth
  const nx = sign < 0 ? -uy : uy;
  const ny = sign < 0 ? ux : -ux;
  const lobe = `M${HINGE_X} 50L${r2(HINGE_X + CHORD * ux)} ${r2(50 + CHORD * uy)}A${R} ${R} 0 0 ${sign < 0 ? 0 : 1} ${HINGE_X} 50Z`;
  const cilia = Array.from({ length: CILIA }, (_, i) => {
    const t = 0.36 + (0.59 * (i + (sign < 0 ? 0 : 0.5))) / (CILIA - 0.5);
    const x = HINGE_X + CHORD * t * ux;
    const y = 50 + CHORD * t * uy;
    const len = 13 * (0.65 + 0.35 * t);
    return { x1: r2(x - nx), y1: r2(y - ny), x2: r2(x + nx * len), y2: r2(y + ny * len) };
  });
  return { lobe, cilia };
}
const JAWS = [jaw(-1), jaw(1)];

/** The Flytrap mark (docs/assets/logo.svg) */
export function LogoMark({ size = 24, className }: { size?: number; className?: string }) {
  return (
    <svg width={size} height={size} viewBox="0 0 100 100" aria-hidden className={cn("shrink-0", className)}>
      {JAWS.map(({ lobe, cilia }) => (
        <g key={lobe}>
          <path d={lobe} fill="currentColor" />
          {cilia.map((c) => (
            <line key={c.x1} {...c} stroke="currentColor" strokeWidth="3.2" strokeLinecap="round" />
          ))}
        </g>
      ))}
      <circle cx="50" cy="50" r="6.5" fill="#FF4B1F" />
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
