import { check } from '@tauri-apps/plugin-updater';
import { CheckCircle2, Moon, RefreshCw, RotateCcw, ShieldAlert, Sun } from 'lucide-react';
import { useEffect, useState } from 'react';
import { formatShortHash } from '../components/format';
import { desktopClient, isTauriRuntime } from '../ipc/client';
import type { AuditRecord } from '../types/ipc';

interface AuditSettingsPageProps {
  theme: 'dark' | 'light';
  onToggleTheme: () => void;
}

export function AuditSettingsPage({ theme, onToggleTheme }: AuditSettingsPageProps) {
  const [entries, setEntries] = useState<AuditRecord[]>([]);
  const [chain, setChain] = useState<{ valid: boolean; entry_count: number; error: string | null } | null>(null);
  const [updateMsg, setUpdateMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const load = async () => {
    try {
      const [log, verified] = await Promise.all([
        desktopClient.getAuditLog(100),
        desktopClient.verifyAuditChain(),
      ]);
      setEntries(log);
      setChain(verified);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const handleRollback = async (entryId: string) => {
    setBusy(true);
    setError(null);
    try {
      await desktopClient.rollbackAuditEntry(entryId);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleCheckUpdate = async () => {
    setUpdateMsg('Checking GitHub Releases for signed updates…');
    if (!isTauriRuntime()) {
      setUpdateMsg('Updater is only available inside the packaged Tauri desktop app.');
      return;
    }
    try {
      const update = await check();
      if (update) {
        setUpdateMsg(`Update available: v${update.version}. Use the installer prompt or Relaunch after download.`);
      } else {
        setUpdateMsg('You are running the latest version.');
      }
    } catch (err) {
      setUpdateMsg(`Update check skipped/failed: ${err instanceof Error ? err.message : String(err)}`);
    }
  };

  return (
    <div className="space-y-5">
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="surface-card rounded-2xl p-5 flex items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold">Appearance</h3>
            <p className="text-xs text-[var(--text-secondary)]">Switch between Mica Dark and Light surfaces.</p>
          </div>
          <button
            type="button"
            onClick={onToggleTheme}
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-xl text-xs font-medium bg-[var(--bg-elevated)] border border-[var(--border-subtle)] cursor-pointer"
          >
            {theme === 'dark' ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
            {theme === 'dark' ? 'Light Mode' : 'Dark Mode'}
          </button>
        </div>

        <div className="surface-card rounded-2xl p-5 space-y-2">
          <div className="flex items-center justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold">Ed25519 Auto-Updater</h3>
              <p className="text-xs text-[var(--text-secondary)]">Verifies GitHub Releases latest.json signatures.</p>
            </div>
            <button
              type="button"
              onClick={() => void handleCheckUpdate()}
              className="px-3.5 py-2 rounded-xl text-xs font-medium bg-[var(--accent)] text-white cursor-pointer"
            >
              Check Updates
            </button>
          </div>
          {updateMsg && <p className="text-[11px] text-[var(--text-secondary)]">{updateMsg}</p>}
        </div>
      </div>

      {error && (
        <div className="rounded-xl p-3 text-xs bg-[var(--danger-soft)] text-[var(--danger)]">{error}</div>
      )}

      <div className="surface-card rounded-2xl overflow-hidden">
        <div className="px-4 py-3 bg-[var(--bg-elevated)] flex flex-wrap items-center justify-between gap-3 text-xs">
          <div className="flex items-center gap-2 font-semibold">
            {chain?.valid ? (
              <CheckCircle2 className="w-4 h-4 text-[var(--ok)]" />
            ) : (
              <ShieldAlert className="w-4 h-4 text-[var(--danger)]" />
            )}
            Hash-Chained Audit Log ({chain?.entry_count ?? entries.length} entries)
          </div>
          <button
            type="button"
            onClick={() => void load()}
            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-[var(--bg-surface-solid)] border border-[var(--border-subtle)] cursor-pointer"
          >
            <RefreshCw className="w-3 h-3" /> Verify Chain
          </button>
        </div>

        <div className="divide-y divide-[var(--border-subtle)] max-h-96 overflow-auto text-xs">
          {entries.map((entry) => (
            <div key={entry.id} className="px-4 py-3 flex items-center justify-between gap-4">
              <div className="min-w-0 space-y-0.5">
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="font-semibold">{entry.action}</span>
                  <span className="text-[10px] px-2 py-0.5 rounded-full bg-[var(--accent-soft)] text-[var(--accent)]">
                    {entry.category}
                  </span>
                  {entry.restore_point_seq !== null && (
                    <span className="text-[10px] text-[var(--text-muted)]">
                      RP #{entry.restore_point_seq}
                    </span>
                  )}
                </div>
                <div className="text-[11px] text-[var(--text-secondary)]">{entry.summary}</div>
                <div className="font-mono text-[10px] text-[var(--text-muted)]">
                  {entry.timestamp_utc} · sha256:{formatShortHash(entry.entry_hash)}
                </div>
              </div>
              {entry.has_rollback && !entry.rolled_back && (
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleRollback(entry.id)}
                  className="shrink-0 inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-[var(--bg-elevated)] border border-[var(--border-subtle)] hover:border-[var(--accent)] cursor-pointer"
                >
                  <RotateCcw className="w-3 h-3" /> Rollback
                </button>
              )}
            </div>
          ))}
          {entries.length === 0 && (
            <div className="p-8 text-center text-[var(--text-secondary)]">
              No audit entries recorded yet.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
