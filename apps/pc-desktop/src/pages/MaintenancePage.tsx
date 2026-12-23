import { Eye, ShieldAlert, Sparkles, Wrench } from 'lucide-react';
import { useState } from 'react';
import { formatBytes, formatDurationSeconds } from '../components/format';
import { desktopClient } from '../ipc/client';
import type { CleanupExecutionReport, CleanupTargetId, RepairActionId, RepairExecutionReport } from '../types/ipc';

const TARGET_OPTIONS: Array<{ id: CleanupTargetId; label: string; group: string }> = [
  { id: 'user_temp', label: 'User Temp', group: 'System' },
  { id: 'windows_temp', label: 'Windows Temp (>1h)', group: 'System' },
  { id: 'inet_cache', label: 'INetCache', group: 'System' },
  { id: 'browser_chrome_cache', label: 'Chrome Cache', group: 'Browsers' },
  { id: 'browser_edge_cache', label: 'Edge Cache', group: 'Browsers' },
  { id: 'browser_brave_cache', label: 'Brave Cache', group: 'Browsers' },
  { id: 'browser_firefox_cache', label: 'Firefox Cache', group: 'Browsers' },
  { id: 'gpu_nvidia_dx_cache', label: 'NVIDIA DXCache', group: 'GPU Shaders' },
  { id: 'gpu_nvidia_gl_cache', label: 'NVIDIA GLCache', group: 'GPU Shaders' },
  { id: 'gpu_amd_dx_cache', label: 'AMD DxCache', group: 'GPU Shaders' },
  { id: 'gpu_intel_shader_cache', label: 'Intel ShaderCache', group: 'GPU Shaders' },
  { id: 'gpu_d3d_shader_cache', label: 'Direct3D Shader Cache', group: 'GPU Shaders' },
  { id: 'recycle_bin', label: 'Recycle Bin (optional)', group: 'Optional' },
];

export function MaintenancePage() {
  const [selected, setSelected] = useState<CleanupTargetId[]>([
    'user_temp',
    'windows_temp',
    'inet_cache',
    'browser_chrome_cache',
    'browser_edge_cache',
    'gpu_nvidia_dx_cache',
    'gpu_d3d_shader_cache',
  ]);
  const [preview, setPreview] = useState<CleanupExecutionReport | null>(null);
  const [repairReport, setRepairReport] = useState<RepairExecutionReport | null>(null);
  const [confirmHeavy, setConfirmHeavy] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const toggleTarget = (id: CleanupTargetId) => {
    setPreview(null); // Require fresh dry-run preview when selection changes.
    setSelected((prev) => (prev.includes(id) ? prev.filter((t) => t !== id) : [...prev, id]));
  };

  const runCleanup = async (dryRun: boolean) => {
    setBusy(true);
    setError(null);
    try {
      const result = await desktopClient.runMaintenanceCleanup(selected, dryRun);
      setPreview(result);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const runRepair = async (action: RepairActionId, needsConfirm: boolean) => {
    setBusy(true);
    setError(null);
    try {
      const result = await desktopClient.runSystemRepair(action, needsConfirm ? confirmHeavy : true);
      setRepairReport(result);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-5">
      <div className="surface-card rounded-2xl p-4 flex items-center gap-3 text-xs bg-[var(--accent-soft)] border border-[var(--accent)]/25">
        <ShieldAlert className="w-4 h-4 text-[var(--accent)] shrink-0" />
        <span>
          Before any OS-modifying cleanup or repair runs, ApexOptService attempts to create a real{' '}
          <strong>Windows System Restore Point</strong> (respecting Windows&apos; 24-hour policy) and writes a
          hash-chained audit log entry. Symlinks and junctions are strictly rejected.
        </span>
      </div>

      {error && (
        <div className="rounded-xl p-3 text-xs bg-[var(--danger-soft)] text-[var(--danger)]">{error}</div>
      )}

      <div className="surface-card rounded-2xl p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="text-sm font-semibold">Allow-Listed Cache Cleanup</h2>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={busy || selected.length === 0}
              onClick={() => void runCleanup(true)}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl text-xs font-medium bg-[var(--bg-elevated)] border border-[var(--border-subtle)] cursor-pointer disabled:opacity-40"
            >
              <Eye className="w-3.5 h-3.5" /> Dry-Run Preview
            </button>
            <button
              type="button"
              disabled={busy || !preview || !preview.dry_run || selected.length === 0}
              onClick={() => void runCleanup(false)}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl text-xs font-medium bg-[var(--accent)] text-white cursor-pointer disabled:opacity-40"
            >
              <Sparkles className="w-3.5 h-3.5" /> Clean Selected
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
          {TARGET_OPTIONS.map((opt) => (
            <label
              key={opt.id}
              className="flex items-center gap-2.5 rounded-xl px-3 py-2.5 bg-[var(--bg-elevated)] border border-[var(--border-subtle)] text-xs cursor-pointer"
            >
              <input
                type="checkbox"
                checked={selected.includes(opt.id)}
                onChange={() => toggleTarget(opt.id)}
                className="accent-[var(--accent)]"
              />
              <span className="font-medium flex-1">{opt.label}</span>
              <span className="text-[10px] text-[var(--text-muted)]">{opt.group}</span>
            </label>
          ))}
        </div>

        {preview && (
          <div className="rounded-xl border border-[var(--border-subtle)] overflow-hidden">
            <div className="px-3.5 py-2.5 bg-[var(--bg-elevated)] flex items-center justify-between text-xs font-medium">
              <span>{preview.dry_run ? 'Dry-Run Diff Preview' : 'Cleanup Completed'}</span>
              <span className="tabular-nums">
                {preview.dry_run
                  ? `${preview.total_files_matched.toLocaleString()} files · ${formatBytes(preview.total_bytes_matched)} reclaimable`
                  : `Deleted ${preview.deleted_files.toLocaleString()} files (${formatBytes(preview.deleted_bytes)})`}
              </span>
            </div>
            <div className="divide-y divide-[var(--border-subtle)] max-h-60 overflow-auto">
              {preview.targets.map((t) => (
                <div key={t.id} className="px-3.5 py-2 flex items-center justify-between text-xs">
                  <div>
                    <div className="font-medium">{t.label}</div>
                    <div className="text-[11px] text-[var(--text-muted)] truncate max-w-md">
                      {t.root_path} · {formatDurationSeconds(t.min_age_seconds)}
                    </div>
                  </div>
                  <div className="tabular-nums text-[var(--text-secondary)]">
                    {t.available ? `${t.file_count} files · ${formatBytes(t.reclaimable_bytes)}` : 'Not found'}
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>

      <div className="surface-card rounded-2xl p-5 space-y-4">
        <div className="flex items-center gap-2 text-sm font-semibold">
          <Wrench className="w-4 h-4 text-[var(--accent)]" />
          Windows Component Cleanup &amp; Repair (Fixed-Arg Execution)
        </div>
        <div className="flex flex-wrap gap-2.5">
          <button
            type="button"
            disabled={busy}
            onClick={() => void runRepair('dism_start_component_cleanup', false)}
            className="px-3.5 py-2 rounded-xl text-xs font-medium bg-[var(--bg-elevated)] border border-[var(--border-subtle)] cursor-pointer"
          >
            DISM StartComponentCleanup
          </button>
          <button
            type="button"
            disabled={busy || !confirmHeavy}
            onClick={() => void runRepair('dism_restore_health', true)}
            className="px-3.5 py-2 rounded-xl text-xs font-medium bg-[var(--warn-soft)] text-[var(--warn)] border border-[var(--warn)]/30 disabled:opacity-40 cursor-pointer"
          >
            DISM RestoreHealth
          </button>
          <button
            type="button"
            disabled={busy || !confirmHeavy}
            onClick={() => void runRepair('sfc_scannow', true)}
            className="px-3.5 py-2 rounded-xl text-xs font-medium bg-[var(--warn-soft)] text-[var(--warn)] border border-[var(--warn)]/30 disabled:opacity-40 cursor-pointer"
          >
            SFC /scannow
          </button>
        </div>
        <label className="inline-flex items-center gap-2 text-xs text-[var(--text-secondary)] cursor-pointer">
          <input
            type="checkbox"
            checked={confirmHeavy}
            onChange={(e) => setConfirmHeavy(e.target.checked)}
            className="accent-[var(--warn)]"
          />
          I understand RestoreHealth and SFC /scannow take several minutes and modify system servicing state.
        </label>

        {repairReport && (
          <pre className="text-[11px] rounded-xl p-3 bg-black/40 border border-[var(--border-subtle)] overflow-auto max-h-48 whitespace-pre-wrap">
            {`[${repairReport.action}] exit=${repairReport.exit_code}\nRestore Point: ${repairReport.restore_point.message}\n\n${repairReport.stdout_tail || repairReport.stderr_tail}`}
          </pre>
        )}
      </div>
    </div>
  );
}
