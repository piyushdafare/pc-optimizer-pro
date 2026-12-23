import { Check, Copy, QrCode } from 'lucide-react';
import { useState } from 'react';

interface QrPairingCardProps {
  pairingUri: string | null;
  sasCode: string | null;
  fingerprint: string | null;
}

/** Deterministic SVG pairing matrix badge derived from the pairing URI hash alongside copyable URI. */
function buildPreviewMatrix(input: string, size = 21): boolean[][] {
  const grid: boolean[][] = Array.from({ length: size }, () => Array(size).fill(false));
  const drawFinder = (ox: number, oy: number) => {
    for (let y = 0; y < 7; y++) {
      for (let x = 0; x < 7; x++) {
        const edge = x === 0 || x === 6 || y === 0 || y === 6;
        const inner = x >= 2 && x <= 4 && y >= 2 && y <= 4;
        grid[oy + y][ox + x] = edge || inner;
      }
    }
  };
  drawFinder(0, 0);
  drawFinder(size - 7, 0);
  drawFinder(0, size - 7);

  let hash = 2166136261;
  for (let i = 0; i < input.length; i++) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      const inTL = x < 8 && y < 8;
      const inTR = x >= size - 8 && y < 8;
      const inBL = x < 8 && y >= size - 8;
      if (inTL || inTR || inBL) continue;
      hash ^= (x * 31 + y * 17) & 0xff;
      hash = Math.imul(hash, 16777619);
      grid[y][x] = (hash & 1) === 1;
    }
  }
  return grid;
}

export function QrPairingCard({ pairingUri, sasCode, fingerprint }: QrPairingCardProps) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    if (!pairingUri) return;
    await navigator.clipboard.writeText(pairingUri);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  if (!pairingUri) {
    return (
      <div className="surface-card rounded-2xl p-6 flex flex-col items-center justify-center text-center gap-2 min-h-[240px]">
        <QrCode className="w-10 h-10 text-[var(--text-muted)]" />
        <p className="text-sm font-medium">LAN Bridge Disabled</p>
        <p className="text-xs text-[var(--text-secondary)] max-w-xs">
          Enable the opt-in mTLS 1.3 bridge to generate a short-lived pairing URI and 6-digit SAS verification code.
        </p>
      </div>
    );
  }

  const matrix = buildPreviewMatrix(pairingUri);

  return (
    <div className="surface-card rounded-2xl p-5 flex flex-col sm:flex-row items-center gap-5">
      <div className="bg-white p-3 rounded-xl shrink-0 shadow-sm">
        <svg viewBox="0 0 21 21" className="w-36 h-36" shapeRendering="crispEdges" role="img" aria-label="Pairing code matrix">
          <rect width="21" height="21" fill="#ffffff" />
          {matrix.map((row, y) =>
            row.map((on, x) =>
              on ? <rect key={`${x}-${y}`} x={x} y={y} width={1} height={1} fill="#0d0f12" /> : null,
            ),
          )}
        </svg>
      </div>
      <div className="flex-1 min-w-0 space-y-3">
        <div>
          <p className="text-xs uppercase tracking-wider text-[var(--text-muted)] font-medium">
            6-Digit SAS Verification Code
          </p>
          <p className="text-3xl font-semibold tracking-[0.25em] tabular-nums text-[var(--accent)] mt-1">
            {sasCode ?? '------'}
          </p>
        </div>
        {fingerprint && (
          <div className="text-xs">
            <span className="text-[var(--text-muted)]">SPKI Pin: </span>
            <span className="font-mono text-[var(--text-secondary)] break-all">{fingerprint}</span>
          </div>
        )}
        <div className="flex items-center gap-2">
          <code className="flex-1 truncate text-xs rounded-lg px-2.5 py-2 bg-[var(--bg-elevated)] border border-[var(--border-subtle)]">
            {pairingUri}
          </code>
          <button
            type="button"
            onClick={handleCopy}
            className="shrink-0 inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-[var(--accent)] text-white hover:opacity-90 transition cursor-pointer"
          >
            {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
            {copied ? 'Copied' : 'Copy URI'}
          </button>
        </div>
      </div>
    </div>
  );
}
