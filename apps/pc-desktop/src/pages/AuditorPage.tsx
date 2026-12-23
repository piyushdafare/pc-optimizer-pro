import { Download, Lock, RefreshCw, ShieldAlert } from 'lucide-react';
import { useEffect, useState } from 'react';
import { desktopClient } from '../ipc/client';
import type { AuditorEntry } from '../types/ipc';

type Tab = 'startup' | 'tasks' | 'services';

export function AuditorPage() {
  const [tab, setTab] = useState<Tab>('startup');
  const [items, setItems] = useState<AuditorEntry[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      setItems(await desktopClient.listAuditorItems());
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const filtered = items.filter((item) => {
    if (tab === 'startup') {
      return (
        item.kind === 'startup_run' ||
        item.kind === 'startup_folder' ||
        item.kind === 'startup_uwp_task'
      );
    }
    if (tab === 'tasks') return item.kind === 'scheduled_task';
    return item.kind === 'non_ms_service' || item.kind === 'legacy_ms_preset_service';
  });

  const exportOrphanedReport = () => {
    const orphans = items.filter((i) => i.orphaned);
    const blob = new Blob([JSON.stringify(orphans, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'apexopt-orphaned-entries.json';
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleToggle = async (entry: AuditorEntry) => {
    setError(null);
    setNotice(null);
    try {
      if (entry.kind === 'scheduled_task') {
        const auditId = await desktopClient.setScheduledTaskEnabled(entry.location, !entry.enabled);
        setNotice(`Scheduled task updated (audit ${auditId.slice(0, 8)}).`);
      } else if (entry.kind === 'startup_folder') {
        const auditId = await desktopClient.quarantineStartupFolder(entry.location);
        setNotice(`Moved to reversible quarantine (audit ${auditId.slice(0, 8)}).`);
      } else if (
        entry.kind === 'non_ms_service' ||
        entry.kind === 'legacy_ms_preset_service'
      ) {
        const auditId = await desktopClient.setServiceDisabled(entry.location, entry.enabled);
        setNotice(`Service updated (audit ${auditId.slice(0, 8)}).`);
      }
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="inline-flex rounded-xl p-1 bg-[var(--bg-elevated)] border border-[var(--border-subtle)] text-xs">
          {(
            [
              ['startup', 'Startup Apps'],
              ['tasks', 'Scheduled Tasks'],
              ['services', 'Services'],
            ] as Array<[Tab, string]>
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              onClick={() => setTab(id)}
              className={`px-3.5 py-1.5 rounded-lg font-medium transition cursor-pointer ${
                tab === id
                  ? 'bg-[var(--accent)] text-white'
                  : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={exportOrphanedReport}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl text-xs font-medium bg-[var(--bg-elevated)] border border-[var(--border-subtle)] cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" /> Export Orphaned JSON
          </button>
          <button
            type="button"
            onClick={() => void load()}
            disabled={loading}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl text-xs font-medium bg-[var(--bg-elevated)] border border-[var(--border-subtle)] cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} /> Refresh
          </button>
        </div>
      </div>

      <div className="rounded-xl px-3.5 py-2.5 text-xs bg-[var(--bg-elevated)] border border-[var(--border-subtle)] text-[var(--text-secondary)]">
        Reversible auditing only — no blind registry deletion. Orphaned entries are read-only flagged for export, and protected OS/security services are hard-blocked.
      </div>

      {error && (
        <div className="rounded-xl p-3 text-xs bg-[var(--danger-soft)] text-[var(--danger)]">{error}</div>
      )}
      {notice && (
        <div className="rounded-xl p-3 text-xs bg-[var(--ok-soft)] text-[var(--ok)]">{notice}</div>
      )}

      <div className="surface-card rounded-2xl divide-y divide-[var(--border-subtle)] overflow-hidden">
        {filtered.map((entry) => (
          <div key={entry.id} className="px-4 py-3 flex items-center justify-between gap-4 text-xs">
            <div className="min-w-0 space-y-0.5">
              <div className="flex items-center gap-2 flex-wrap">
                <span className="font-semibold">{entry.name}</span>
                {entry.protected && (
                  <span className="inline-flex items-center gap-1 text-[10px] px-2 py-0.5 rounded-full bg-[var(--ok-soft)] text-[var(--ok)]">
                    <Lock className="w-3 h-3" /> Protected
                  </span>
                )}
                {entry.orphaned && (
                  <span className="inline-flex items-center gap-1 text-[10px] px-2 py-0.5 rounded-full bg-[var(--warn-soft)] text-[var(--warn)]">
                    <ShieldAlert className="w-3 h-3" /> Orphaned (Read-Only)
                  </span>
                )}
                {entry.kind === 'legacy_ms_preset_service' && (
                  <span className="text-[10px] px-2 py-0.5 rounded-full bg-[var(--accent-soft)] text-[var(--accent)]">
                    Optional Legacy MS Preset
                  </span>
                )}
              </div>
              <div className="text-[11px] text-[var(--text-muted)] truncate max-w-2xl" title={entry.location}>
                {entry.publisher} · {entry.location}
              </div>
              {entry.notes && <div className="text-[11px] text-[var(--text-secondary)]">{entry.notes}</div>}
            </div>

            <button
              type="button"
              disabled={entry.protected || entry.orphaned || entry.kind === 'startup_run'}
              onClick={() => void handleToggle(entry)}
              className="shrink-0 px-3 py-1.5 rounded-lg font-medium bg-[var(--bg-elevated)] border border-[var(--border-subtle)] hover:border-[var(--accent)] disabled:opacity-35 cursor-pointer"
            >
              {entry.kind === 'startup_folder'
                ? 'Quarantine'
                : entry.enabled
                  ? 'Disable'
                  : 'Restore'}
            </button>
          </div>
        ))}
        {!loading && filtered.length === 0 && (
          <div className="p-8 text-center text-xs text-[var(--text-secondary)]">
            No items reported for this category.
          </div>
        )}
      </div>
    </div>
  );
}
