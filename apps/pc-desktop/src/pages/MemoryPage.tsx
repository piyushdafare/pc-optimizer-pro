import { AlertTriangle, RefreshCw } from 'lucide-react';
import { useEffect, useState } from 'react';
import { formatBytes } from '../components/format';
import { desktopClient } from '../ipc/client';
import type { DetailedMemoryResponse } from '../types/ipc';

export function MemoryPage() {
  const [diag, setDiag] = useState<DetailedMemoryResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      setDiag(await desktopClient.getMemoryDiagnostics(25));
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
    const timer = setInterval(() => void load(), 3000);
    return () => clearInterval(timer);
  }, []);

  const total = Math.max(diag?.total_bytes ?? 1, 1);
  const activePct = ((diag?.active_bytes ?? 0) / total) * 100;
  const standbyPct = ((diag?.standby_bytes ?? 0) / total) * 100;
  const modifiedPct = ((diag?.modified_bytes ?? 0) / total) * 100;
  const compressedPct = ((diag?.compressed_bytes ?? 0) / total) * 100;

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-base font-semibold">Honest Memory Diagnostics</h2>
          <p className="text-xs text-[var(--text-secondary)]">
            Windows manages Standby cache proactively. This view never trims external process working sets.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void load()}
          disabled={loading}
          className="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl text-xs font-medium bg-[var(--bg-elevated)] border border-[var(--border-subtle)] cursor-pointer"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} /> Refresh
        </button>
      </div>

      {error && (
        <div className="rounded-xl p-3 text-xs bg-[var(--danger-soft)] text-[var(--danger)]">{error}</div>
      )}

      <div className="surface-card rounded-2xl p-5 space-y-4">
        <div className="flex h-4 w-full rounded-full overflow-hidden bg-[var(--bg-elevated)]">
          <div style={{ width: `${activePct}%`, background: '#0a84ff' }} title="Active" />
          <div style={{ width: `${compressedPct}%`, background: '#bf5af2' }} title="Compressed" />
          <div style={{ width: `${modifiedPct}%`, background: '#ff9f0a' }} title="Modified" />
          <div style={{ width: `${standbyPct}%`, background: '#30d158' }} title="Standby" />
        </div>
        <div className="grid grid-cols-2 md:grid-cols-5 gap-3 text-xs">
          {[
            ['Active', diag?.active_bytes ?? 0, '#0a84ff'],
            ['Standby Cache', diag?.standby_bytes ?? 0, '#30d158'],
            ['Compressed', diag?.compressed_bytes ?? 0, '#bf5af2'],
            ['Modified', diag?.modified_bytes ?? 0, '#ff9f0a'],
            ['Commit Charge', diag?.commit_total_bytes ?? 0, '#768092'],
          ].map(([label, value, color]) => (
            <div key={String(label)} className="rounded-xl p-3 bg-[var(--bg-elevated)]">
              <div className="flex items-center gap-1.5 text-[var(--text-muted)]">
                <span className="w-2 h-2 rounded-full" style={{ background: String(color) }} />
                {label}
              </div>
              <div className="text-sm font-semibold tabular-nums mt-1">{formatBytes(Number(value))}</div>
            </div>
          ))}
        </div>
        <p className="text-[11px] text-[var(--text-muted)]">
          Counter source: {diag?.standby_counter_source ?? '—'} · Commit limit:{' '}
          {formatBytes(diag?.commit_limit_bytes ?? 0)}
        </p>
      </div>

      {diag && diag.leak_alerts.length > 0 && (
        <div className="surface-card rounded-2xl p-4 border border-[var(--warn)]/40 space-y-2">
          <div className="flex items-center gap-2 text-xs font-semibold text-[var(--warn)]">
            <AlertTriangle className="w-4 h-4" /> Sustained Private Bytes Growth Detected
          </div>
          <div className="space-y-1.5 text-xs">
            {diag.leak_alerts.map((alert) => (
              <div key={alert.pid} className="flex items-center justify-between">
                <span>
                  {alert.name} (PID {alert.pid})
                </span>
                <span className="tabular-nums text-[var(--warn)]">
                  +{alert.growth_mb_per_min.toFixed(1)} MB/min ({alert.sample_count} samples)
                </span>
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="surface-card rounded-2xl overflow-hidden">
        <div className="px-4 py-2.5 bg-[var(--bg-elevated)] text-xs font-semibold grid grid-cols-4 gap-2">
          <span className="col-span-2">Process (PID)</span>
          <span className="text-right">Private Bytes</span>
          <span className="text-right">Working Set</span>
        </div>
        <div className="divide-y divide-[var(--border-subtle)] max-h-96 overflow-auto text-xs">
          {(diag?.top_processes ?? []).map((p) => (
            <div key={p.pid} className="px-4 py-2 grid grid-cols-4 gap-2 items-center">
              <div className="col-span-2 truncate">
                <span className="font-medium">{p.name}</span>{' '}
                <span className="text-[var(--text-muted)] tabular-nums">({p.pid})</span>
              </div>
              <div className="text-right tabular-nums font-medium">{formatBytes(p.private_bytes)}</div>
              <div className="text-right tabular-nums text-[var(--text-secondary)]">
                {formatBytes(p.working_set_bytes)}
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
