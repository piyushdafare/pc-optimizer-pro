import { Activity, Cpu, ExternalLink, HardDrive, ShieldCheck } from 'lucide-react';
import { Sparkline } from '../components/Sparkline';
import { formatBytes, formatPercent, formatTemp, healthBandColor } from '../components/format';
import type { LiveTelemetry } from '../types/ipc';

interface DashboardPageProps {
  telemetry: LiveTelemetry | null;
  cpuHistory: number[];
  memHistory: number[];
  tempHistory: number[];
  onOpenSecurity: () => void;
}

export function DashboardPage({
  telemetry,
  cpuHistory,
  memHistory,
  tempHistory,
  onOpenSecurity,
}: DashboardPageProps) {
  const score = telemetry?.health_score.overall ?? 0;
  const band = healthBandColor(score);
  const scoreColor =
    band === 'ok' ? 'var(--ok)' : band === 'warn' ? 'var(--warn)' : 'var(--danger)';

  return (
    <div className="space-y-5">
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        <div className="surface-card rounded-2xl p-5 xl:col-span-2 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
          <div className="space-y-2 max-w-xl">
            <p className="text-xs font-medium uppercase tracking-wider text-[var(--text-muted)]">
              Explainable System Health Score
            </p>
            <div className="flex items-baseline gap-3">
              <span className="text-5xl font-semibold tabular-nums" style={{ color: scoreColor }}>
                {telemetry ? score : '—'}
              </span>
              <span className="text-sm text-[var(--text-secondary)]">/ 100 · Real telemetry only</span>
            </div>
            <ul className="space-y-1 text-xs text-[var(--text-secondary)] pt-1">
              {(telemetry?.health_score.explanations ?? ['Waiting for ApexOptService telemetry stream…']).map(
                (line, idx) => (
                  <li key={idx}>• {line}</li>
                ),
              )}
            </ul>
          </div>
          <div className="grid grid-cols-2 gap-2.5 w-full sm:w-56 shrink-0">
            {[
              ['Memory', telemetry?.health_score.memory_score],
              ['Storage', telemetry?.health_score.storage_score],
              ['Thermals', telemetry?.health_score.thermal_score],
              ['Drives', telemetry?.health_score.drive_score],
            ].map(([label, val]) => (
              <div
                key={String(label)}
                className="rounded-xl p-3 bg-[var(--bg-elevated)] border border-[var(--border-subtle)]"
              >
                <div className="text-[11px] text-[var(--text-muted)]">{label}</div>
                <div className="text-lg font-semibold tabular-nums">
                  {typeof val === 'number' ? val : '—'}
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="surface-card rounded-2xl p-5 flex flex-col justify-between gap-4">
          <div className="space-y-2">
            <div className="flex items-center gap-2 text-sm font-semibold">
              <ShieldCheck className="w-4 h-4 text-[var(--ok)]" />
              Windows Security Posture
            </div>
            <span className="inline-flex text-[11px] font-medium px-2 py-0.5 rounded-full bg-[var(--ok-soft)] text-[var(--ok)]">
              Read-Only · Never Modified
            </span>
            <p className="text-xs text-[var(--text-secondary)] leading-relaxed">
              {telemetry?.security_posture.defender_note ??
                'Windows Defender, Firewall, SmartScreen, and Controlled Folder Access are never disabled by PC Optimizer Pro.'}
            </p>
          </div>
          <button
            type="button"
            onClick={onOpenSecurity}
            className="inline-flex items-center justify-center gap-2 rounded-xl px-3.5 py-2 text-xs font-medium bg-[var(--bg-elevated)] border border-[var(--border-subtle)] hover:border-[var(--accent)] transition cursor-pointer"
          >
            Open Windows Security
            <ExternalLink className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="surface-card rounded-2xl p-5 space-y-3">
          <div className="flex items-center justify-between">
            <span className="inline-flex items-center gap-2 text-xs font-medium text-[var(--text-secondary)]">
              <Cpu className="w-4 h-4 text-[var(--accent)]" /> CPU Utilization
            </span>
            <span className="text-xl font-semibold tabular-nums">
              {formatPercent(telemetry?.cpu_percent)}
            </span>
          </div>
          <Sparkline values={cpuHistory} color="#0a84ff" label="CPU usage sparkline" />
          <p className="text-[11px] text-[var(--text-muted)]">
            Active power scheme: {telemetry?.active_power_profile ?? 'Balanced'}
          </p>
        </div>

        <div className="surface-card rounded-2xl p-5 space-y-3">
          <div className="flex items-center justify-between">
            <span className="inline-flex items-center gap-2 text-xs font-medium text-[var(--text-secondary)]">
              <Activity className="w-4 h-4 text-[var(--ok)]" /> Physical RAM Load
            </span>
            <span className="text-xl font-semibold tabular-nums">
              {formatPercent(telemetry?.memory.memory_load_percent)}
            </span>
          </div>
          <Sparkline values={memHistory} color="#30d158" label="RAM load sparkline" />
          <p className="text-[11px] text-[var(--text-muted)] tabular-nums">
            {telemetry
              ? `${formatBytes(telemetry.memory.active_bytes)} active · ${formatBytes(telemetry.memory.standby_bytes)} standby`
              : 'No working-set trimming performed'}
          </p>
        </div>

        <div className="surface-card rounded-2xl p-5 space-y-3">
          <div className="flex items-center justify-between">
            <span className="inline-flex items-center gap-2 text-xs font-medium text-[var(--text-secondary)]">
              <HardDrive className="w-4 h-4 text-[var(--warn)]" /> Primary NVMe Temp
            </span>
            <span className="text-xl font-semibold tabular-nums">
              {formatTemp(telemetry?.primary_drive_temp_c)}
            </span>
          </div>
          <Sparkline
            values={tempHistory}
            min={20}
            max={90}
            color="#ff9f0a"
            label="Primary drive temperature sparkline"
          />
          <p className="text-[11px] text-[var(--text-muted)]">
            {telemetry?.on_battery
              ? `Running on battery (${telemetry.battery_percent ?? '?'}%)`
              : 'AC power connected'}
          </p>
        </div>
      </div>
    </div>
  );
}
