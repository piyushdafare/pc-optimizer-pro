interface SparklineProps {
  values: number[];
  max?: number;
  min?: number;
  color: string;
  height?: number;
  label: string;
}

export function Sparkline({
  values,
  max = 100,
  min = 0,
  color,
  height = 48,
  label,
}: SparklineProps) {
  const width = 220;
  const safeValues = values.length >= 2 ? values : [min, ...(values.length ? values : [min])];
  const span = Math.max(max - min, 1);

  const points = safeValues.map((v, idx) => {
    const x = (idx / Math.max(safeValues.length - 1, 1)) * width;
    const clamped = Math.max(min, Math.min(max, v));
    const y = height - ((clamped - min) / span) * (height - 6) - 3;
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });

  const linePath = `M ${points.join(' L ')}`;
  const areaPath = `${linePath} L ${width},${height} L 0,${height} Z`;

  return (
    <svg
      role="img"
      aria-label={label}
      viewBox={`0 0 ${width} ${height}`}
      className="w-full overflow-visible"
      style={{ height }}
      preserveAspectRatio="none"
    >
      <path d={areaPath} fill={color} fillOpacity={0.14} />
      <path
        d={linePath}
        fill="none"
        stroke={color}
        strokeWidth={2}
        strokeLinejoin="round"
        strokeLinecap="round"
      />
    </svg>
  );
}
