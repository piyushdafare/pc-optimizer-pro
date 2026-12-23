import { useEffect, useRef, useState } from 'react';
import type { TreemapNode } from '../types/ipc';
import { formatBytes } from './format';

interface RectNode {
  node: TreemapNode;
  x: number;
  y: number;
  w: number;
  h: number;
  color: string;
}

const PALETTE = [
  '#0a84ff',
  '#30d158',
  '#5e5ce6',
  '#ff9f0a',
  '#64d2ff',
  '#bf5af2',
  '#ff6482',
  '#32ade6',
];

function squarifyLayout(
  nodes: TreemapNode[],
  x: number,
  y: number,
  w: number,
  h: number,
): RectNode[] {
  const valid = nodes.filter((n) => n.size_bytes > 0).sort((a, b) => b.size_bytes - a.size_bytes);
  if (valid.length === 0 || w <= 2 || h <= 2) return [];

  const total = valid.reduce((acc, n) => acc + n.size_bytes, 0);
  if (total <= 0) return [];

  const result: RectNode[] = [];
  let rx = x;
  let ry = y;
  let rw = w;
  let rh = h;
  let remaining = total;
  let idx = 0;

  while (idx < valid.length && rw > 1 && rh > 1) {
    const horizontal = rw >= rh;
    const stripNodes: TreemapNode[] = [];
    let stripSum = 0;
    const side = horizontal ? rh : rw;
    const remainingArea = rw * rh;

    let bestAspect = Number.POSITIVE_INFINITY;
    while (idx < valid.length) {
      const candidate = valid[idx];
      const nextSum = stripSum + candidate.size_bytes;
      const stripThickness = ((nextSum / remaining) * remainingArea) / side;

      let worst = 0;
      for (const item of [...stripNodes, candidate]) {
        const len = (item.size_bytes / nextSum) * side;
        const aspect = Math.max(stripThickness / Math.max(len, 0.001), len / Math.max(stripThickness, 0.001));
        if (aspect > worst) worst = aspect;
      }

      if (stripNodes.length > 0 && worst > bestAspect) {
        break;
      }
      bestAspect = worst;
      stripNodes.push(candidate);
      stripSum = nextSum;
      idx += 1;
    }

    const thickness = Math.max((stripSum / remaining) * (horizontal ? rw : rh), 1);
    let cursor = horizontal ? ry : rx;

    for (const item of stripNodes) {
      const frac = item.size_bytes / Math.max(stripSum, 1);
      const seg = frac * side;
      const rect: RectNode = horizontal
        ? {
            node: item,
            x: rx,
            y: cursor,
            w: thickness,
            h: seg,
            color: PALETTE[result.length % PALETTE.length],
          }
        : {
            node: item,
            x: cursor,
            y: ry,
            w: seg,
            h: thickness,
            color: PALETTE[result.length % PALETTE.length],
          };
      result.push(rect);
      cursor += seg;
    }

    if (horizontal) {
      rx += thickness;
      rw = Math.max(rw - thickness, 0);
    } else {
      ry += thickness;
      rh = Math.max(rh - thickness, 0);
    }
    remaining = Math.max(remaining - stripSum, 1);
  }

  return result;
}

interface TreemapCanvasProps {
  entries: TreemapNode[];
  onSelectDir: (path: string) => void;
}

export function TreemapCanvas({ entries, onSelectDir }: TreemapCanvasProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const rectsRef = useRef<RectNode[]>([]);
  const [hovered, setHovered] = useState<RectNode | null>(null);
  const [size, setSize] = useState({ width: 760, height: 380 });

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    const observer = new ResizeObserver((obs) => {
      for (const entry of obs) {
        setSize({
          width: Math.max(300, Math.floor(entry.contentRect.width)),
          height: 380,
        });
      }
    });
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const dpr = window.devicePixelRatio || 1;
    canvas.width = Math.floor(size.width * dpr);
    canvas.height = Math.floor(size.height * dpr);
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, size.width, size.height);

    const rects = squarifyLayout(entries, 0, 0, size.width, size.height);
    rectsRef.current = rects;

    for (const r of rects) {
      const isHover = hovered?.node.path === r.node.path;
      const pad = 1.5;
      const x = r.x + pad;
      const y = r.y + pad;
      const w = Math.max(r.w - pad * 2, 0);
      const h = Math.max(r.h - pad * 2, 0);
      if (w < 1 || h < 1) continue;

      ctx.fillStyle = r.color;
      ctx.globalAlpha = isHover ? 0.96 : 0.78;
      ctx.beginPath();
      ctx.roundRect(x, y, w, h, 6);
      ctx.fill();

      ctx.globalAlpha = 1;
      if (isHover) {
        ctx.strokeStyle = '#ffffff';
        ctx.lineWidth = 2;
        ctx.stroke();
      }

      if (w > 64 && h > 34) {
        ctx.save();
        ctx.beginPath();
        ctx.rect(x + 6, y + 4, w - 12, h - 8);
        ctx.clip();
        ctx.fillStyle = '#ffffff';
        ctx.font = '600 12px "Segoe UI", system-ui, sans-serif';
        ctx.fillText(r.node.name, x + 8, y + 20);
        ctx.font = '400 11px "Segoe UI", system-ui, sans-serif';
        ctx.fillStyle = 'rgba(255,255,255,0.88)';
        ctx.fillText(formatBytes(r.node.size_bytes), x + 8, y + 36);
        ctx.restore();
      }
    }
  }, [entries, size, hovered]);

  const hitTest = (clientX: number, clientY: number): RectNode | null => {
    const canvas = canvasRef.current;
    if (!canvas) return null;
    const bounds = canvas.getBoundingClientRect();
    const x = clientX - bounds.left;
    const y = clientY - bounds.top;
    return rectsRef.current.find((r) => x >= r.x && x <= r.x + r.w && y >= r.y && y <= r.y + r.h) ?? null;
  };

  return (
    <div ref={containerRef} className="relative w-full">
      <canvas
        ref={canvasRef}
        style={{ width: size.width, height: size.height }}
        className="block rounded-xl cursor-pointer select-none"
        onMouseMove={(e) => setHovered(hitTest(e.clientX, e.clientY))}
        onMouseLeave={() => setHovered(null)}
        onClick={(e) => {
          const hit = hitTest(e.clientX, e.clientY);
          if (hit?.node.is_dir) onSelectDir(hit.node.path);
        }}
      />
      {hovered && (
        <div className="mt-2 flex items-center justify-between rounded-lg px-3 py-2 text-xs surface-card">
          <div className="truncate pr-4 font-medium" title={hovered.node.path}>
            {hovered.node.path}
          </div>
          <div className="shrink-0 tabular-nums text-[var(--text-secondary)]">
            {formatBytes(hovered.node.size_bytes)} · {hovered.node.file_count.toLocaleString()} files
          </div>
        </div>
      )}
    </div>
  );
}
