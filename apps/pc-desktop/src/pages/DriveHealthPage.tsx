import { AlertTriangle, CheckCircle2, HardDrive, RefreshCw } from 'lucide-react';
import { useEffect, useState } from 'react';
import { formatTemp } from '../components/format';
import { desktopClient } from '../ipc/client';
import type { PhysicalDriveHealth } from '../types/ipc';

export function DriveHealthPage() {
  const [drives, setDrives] = useState<PhysicalDriveHealth[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      setDrives(await desktopClient.getDriveHealth());
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, []);

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-base font-semibold">NVMe &amp; SATA SMART / Health Telemetry</h2>
          <p className="text-xs text-[var(--text-secondary)]">
            Direct Win32 IOCTL_STORAGE_QUERY_PROPERTY (Log Page 0x02 &amp; StorageDeviceTemperatureProperty).
          </p>
        </div>
        <button
          type="button"
          onClick={() => void load()}
          disabled={loading}
          className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl text-xs font-medium bg-[var(--bg-elevated)] border border-[var(--border-subtle)] cursor-pointer"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          Refresh
        </button>
      </div>

      {error && (
        <div className="rounded-xl p-3 text-xs bg-[var(--danger-soft)] text-[var(--danger)]">{error}</div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {drives.map((drive) => (
          <div key={drive.device_path} className="surface-card rounded-2xl p-5 space-y-4">
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-center gap-3 min-w-0">
                <div className="p-2.5 rounded-xl bg-[var(--accent-soft)] text-[var(--accent)]">
                  <HardDrive className="w-5 h-5" />
                </div>
                <div className="min-w-0">
                  <h3 className="text-sm font-semibold truncate">{drive.model}</h3>
                  <p className="text-xs text-[var(--text-muted)]">
                    {drive.device_path} · {drive.bus_type}
                  </p>
                </div>
              </div>
              <span
                className={`shrink-0 inline-flex items-center gap-1 text-[11px] font-medium px-2.5 py-1 rounded-full ${
                  drive.status === 'healthy'
                    ? 'bg-[var(--ok-soft)] text-[var(--ok)]'
                    : drive.status === 'controller_restricted' || drive.status === 'warning'
                      ? 'bg-[var(--warn-soft)] text-[var(--warn)]'
                      : 'bg-[var(--danger-soft)] text-[var(--danger)]'
                }`}
              >
                {drive.status === 'healthy' ? (
                  <CheckCircle2 className="w-3.5 h-3.5" />
                ) : (
                  <AlertTriangle className="w-3.5 h-3.5" />
                )}
                {drive.status.replace('_', ' ')}
              </span>
            </div>

            <div className="grid grid-cols-3 gap-2.5 text-xs">
              <div className="rounded-xl p-2.5 bg-[var(--bg-elevated)]">
                <div className="text-[var(--text-muted)]">Temp</div>
                <div className="font-semibold text-sm tabular-nums mt-0.5">
                  {formatTemp(drive.temperature_celsius)}
                </div>
              </div>
              <div className="rounded-xl p-2.5 bg-[var(--bg-elevated)]">
                <div className="text-[var(--text-muted)]">Wear Used</div>
                <div className="font-semibold text-sm tabular-nums mt-0.5">
                  {drive.percentage_used !== null ? `${drive.percentage_used}%` : '—'}
                </div>
              </div>
              <div className="rounded-xl p-2.5 bg-[var(--bg-elevated)]">
                <div className="text-[var(--text-muted)]">Spare</div>
                <div className="font-semibold text-sm tabular-nums mt-0.5">
                  {drive.available_spare_pct !== null ? `${drive.available_spare_pct}%` : '—'}
                </div>
              </div>
              <div className="rounded-xl p-2.5 bg-[var(--bg-elevated)]">
                <div className="text-[var(--text-muted)]">TBW</div>
                <div className="font-semibold text-sm tabular-nums mt-0.5">
                  {drive.tbw_terabytes !== null ? `${drive.tbw_terabytes.toFixed(2)} TB` : '—'}
                </div>
              </div>
              <div className="rounded-xl p-2.5 bg-[var(--bg-elevated)]">
                <div className="text-[var(--text-muted)]">Power-On</div>
                <div className="font-semibold text-sm tabular-nums mt-0.5">
                  {drive.power_on_hours !== null ? `${drive.power_on_hours.toLocaleString()}h` : '—'}
                </div>
              </div>
              <div className="rounded-xl p-2.5 bg-[var(--bg-elevated)]">
                <div className="text-[var(--text-muted)]">Media Errors</div>
                <div className="font-semibold text-sm tabular-nums mt-0.5">
                  {drive.media_errors !== null ? drive.media_errors : '—'}
                </div>
              </div>
            </div>

            {drive.status === 'controller_restricted' && (
              <div className="rounded-xl p-3.5 text-xs bg-[var(--warn-soft)] border border-[var(--warn)]/30 space-y-1">
                <div className="font-semibold text-[var(--warn)]">
                  Intel RST / VMD / RAID Controller Passthrough Restricted
                  {drive.controller_driver ? ` (${drive.controller_driver})` : ''}
                </div>
                <p className="text-[var(--text-secondary)] leading-relaxed">
                  {drive.remediation_message}
                </p>
              </div>
            )}
          </div>
        ))}
      </div>

      {!loading && drives.length === 0 && (
        <div className="surface-card rounded-2xl p-8 text-center text-sm text-[var(--text-secondary)]">
          No physical drive health data returned yet. Ensure ApexOptService is running on Windows.
        </div>
      )}
    </div>
  );
}
