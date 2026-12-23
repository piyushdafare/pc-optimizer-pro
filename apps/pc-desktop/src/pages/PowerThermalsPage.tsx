import { BatteryWarning, Flame, ShieldAlert, Zap } from 'lucide-react';
import { useEffect, useState } from 'react';
import { formatTemp } from '../components/format';
import { desktopClient } from '../ipc/client';
import type { PowerProfileKind, PowerStatusResponse, ThermalReport } from '../types/ipc';

export function PowerThermalsPage() {
  const [power, setPower] = useState<PowerStatusResponse | null>(null);
  const [thermals, setThermals] = useState<ThermalReport | null>(null);
  const [revertMinutes, setRevertMinutes] = useState<number>(60);
  const [pawnioModalOpen, setPawnioModalOpen] = useState(false);
  const [pawnioOptIn, setPawnioOptIn] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = async (optIn: boolean) => {
    try {
      const [p, t] = await Promise.all([
        desktopClient.getPowerStatus(),
        desktopClient.getThermals(optIn),
      ]);
      setPower(p);
      setThermals(t);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  useEffect(() => {
    void load(pawnioOptIn);
  }, [pawnioOptIn]);

  const applyProfile = async (profile: PowerProfileKind) => {
    setBusy(true);
    setError(null);
    try {
      const updated = await desktopClient.setPowerProfile(
        profile,
        profile === 'balanced' ? null : revertMinutes > 0 ? revertMinutes : null,
      );
      setPower(updated);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-5">
      {error && (
        <div className="rounded-xl p-3 text-xs bg-[var(--danger-soft)] text-[var(--danger)]">{error}</div>
      )}

      {power?.battery_warning && (
        <div className="rounded-xl p-3.5 text-xs bg-[var(--warn-soft)] border border-[var(--warn)]/35 flex items-center gap-2.5 text-[var(--warn)]">
          <BatteryWarning className="w-4 h-4 shrink-0" />
          <span>{power.battery_warning}</span>
        </div>
      )}

      <div className="surface-card rounded-2xl p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-sm font-semibold">
            <Zap className="w-4 h-4 text-[var(--accent)]" />
            Native Power Profiles (powrprof.dll)
          </div>
          <label className="text-xs flex items-center gap-2 text-[var(--text-secondary)]">
            Auto-revert timer:
            <select
              value={revertMinutes}
              onChange={(e) => setRevertMinutes(Number(e.target.value))}
              className="rounded-lg px-2 py-1 bg-[var(--bg-elevated)] border border-[var(--border-subtle)] text-[var(--text-primary)]"
            >
              <option value={0}>Off</option>
              <option value={30}>30 min</option>
              <option value={60}>60 min</option>
              <option value={120}>120 min</option>
            </select>
          </label>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          {(
            [
              ['balanced', 'Balanced', 'Recommended daily efficiency and battery life.'],
              ['high_performance', 'High Performance', 'Higher boost floor for sustained workloads.'],
              [
                'ultimate_performance',
                'Ultimate Performance (Dynamic)',
                'Duplicates the template via powercfg and activates the newly generated GUID.',
              ],
            ] as Array<[PowerProfileKind, string, string]>
          ).map(([id, title, desc]) => (
            <button
              key={id}
              type="button"
              disabled={busy}
              onClick={() => void applyProfile(id)}
              className="text-left rounded-2xl p-4 bg-[var(--bg-elevated)] border border-[var(--border-subtle)] hover:border-[var(--accent)] transition space-y-1.5 cursor-pointer"
            >
              <div className="text-sm font-semibold">{title}</div>
              <div className="text-xs text-[var(--text-secondary)] leading-relaxed">{desc}</div>
            </button>
          ))}
        </div>

        <div className="text-xs text-[var(--text-muted)]">
          Active scheme: <strong className="text-[var(--text-primary)]">{power?.active_name ?? '—'}</strong>{' '}
          ({power?.active_guid ?? '—'})
          {power?.revert_at_utc ? ` · Auto-revert scheduled at ${power.revert_at_utc}` : ''}
        </div>
      </div>

      <div className="surface-card rounded-2xl p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-sm font-semibold">
            <Flame className="w-4 h-4 text-[var(--warn)]" />
            User-Mode Thermal Telemetry
          </div>
          <button
            type="button"
            onClick={() => (pawnioOptIn ? setPawnioOptIn(false) : setPawnioModalOpen(true))}
            className="text-xs px-3 py-1.5 rounded-xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)] cursor-pointer"
          >
            {pawnioOptIn ? 'Disable Optional PawnIO Adapter' : 'Optional Signed PawnIO Adapter…'}
          </button>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
          {(thermals?.readings ?? []).map((reading) => (
            <div key={reading.id} className="rounded-xl p-3.5 bg-[var(--bg-elevated)] space-y-1">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium truncate pr-2">{reading.label}</span>
                <span className="text-base font-semibold tabular-nums">
                  {formatTemp(reading.celsius)}
                </span>
              </div>
              <div className="text-[11px] text-[var(--text-muted)] leading-snug">{reading.source_note}</div>
            </div>
          ))}
        </div>
      </div>

      {pawnioModalOpen && (
        <div className="fixed inset-0 bg-black/60 flex items-center justify-center p-4 z-50">
          <div className="surface-card bg-[var(--bg-surface-solid)] rounded-2xl max-w-lg w-full p-6 space-y-4 shadow-2xl">
            <div className="flex items-center gap-2 text-sm font-semibold text-[var(--warn)]">
              <ShieldAlert className="w-5 h-5" />
              Anti-Cheat &amp; Stability Disclosure (PawnIO)
            </div>
            <p className="text-xs text-[var(--text-secondary)] leading-relaxed">
              {thermals?.pawnio_status.disclosure}
            </p>
            <div className="flex items-center justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setPawnioModalOpen(false)}
                className="px-3.5 py-2 rounded-xl text-xs bg-[var(--bg-elevated)] border border-[var(--border-subtle)] cursor-pointer"
              >
                Keep Disabled
              </button>
              <button
                type="button"
                onClick={() => {
                  setPawnioOptIn(true);
                  setPawnioModalOpen(false);
                }}
                className="px-3.5 py-2 rounded-xl text-xs font-medium bg-[var(--warn)] text-black cursor-pointer"
              >
                Acknowledge &amp; Opt In
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
