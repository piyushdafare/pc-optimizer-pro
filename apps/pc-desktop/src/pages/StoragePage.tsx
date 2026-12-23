import { ArrowLeft, FolderSearch, RefreshCw } from 'lucide-react';
import { useState } from 'react';
import { TreemapCanvas } from '../components/TreemapCanvas';
import { formatBytes } from '../components/format';
import { desktopClient } from '../ipc/client';
import type { StorageScanReport } from '../types/ipc';

export function StoragePage() {
  const [root, setRoot] = useState('C:\\');
  const [history, setHistory] = useState<string[]>([]);
  const [report, setReport] = useState<StorageScanReport | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const runScan = async (target: string, pushHistory = false) => {
    setLoading(true);
    setError(null);
    try {
      const result = await desktopClient.scanStorage(target, 80);
      if (pushHistory && report?.root) {
        setHistory((prev) => [...prev, report.root]);
      }
      setRoot(result.root);
      setReport(result);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  };

  const goBack = () => {
    if (history.length === 0) return;
    const prev = history[history.length - 1];
    setHistory((h) => h.slice(0, -1));
    void runScan(prev, false);
  };

  return (
    <div className="space-y-4">
      <div className="surface-card rounded-2xl p-4 flex flex-wrap items-center gap-3">
        <button
          type="button"
          onClick={goBack}
          disabled={history.length === 0 || loading}
          className="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl text-xs font-medium bg-[var(--bg-elevated)] border border-[var(--border-subtle)] disabled:opacity-40 cursor-pointer"
        >
          <ArrowLeft className="w-3.5 h-3.5" /> Up
        </button>
        <input
          value={root}
          onChange={(e) => setRoot(e.target.value)}
          className="flex-1 min-w-[200px] px-3 py-2 rounded-xl text-xs bg-[var(--bg-elevated)] border border-[var(--border-subtle)] focus:outline-none focus:border-[var(--accent)]"
          placeholder="C:\"
        />
        <button
          type="button"
          onClick={() => void runScan(root, false)}
          disabled={loading}
          className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl text-xs font-medium bg-[var(--accent)] text-white hover:opacity-90 disabled:opacity-50 cursor-pointer"
        >
          {loading ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <FolderSearch className="w-3.5 h-3.5" />}
          Scan Volume
        </button>
      </div>

      {error && (
        <div className="rounded-xl p-3 text-xs bg-[var(--danger-soft)] text-[var(--danger)] border border-[var(--danger)]/30">
          {error}
        </div>
      )}

      {report && (
        <>
          <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
            <div className="flex items-center gap-2">
              <span
                className={`px-2.5 py-1 rounded-full font-medium ${
                  report.method === 'ntfs_mft_usn'
                    ? 'bg-[var(--ok-soft)] text-[var(--ok)]'
                    : 'bg-[var(--warn-soft)] text-[var(--warn)]'
                }`}
              >
                {report.method === 'ntfs_mft_usn' ? 'NTFS MFT / USN Fast Scan' : 'Buffered I/O Fallback'}
              </span>
              {report.fallback_reason && (
                <span className="text-[var(--text-muted)]">{report.fallback_reason}</span>
              )}
            </div>
            <div className="tabular-nums text-[var(--text-secondary)]">
              {formatBytes(report.total_bytes)} · {report.total_files.toLocaleString()} files ·{' '}
              {report.skipped_reparse_points} reparse points skipped
            </div>
          </div>

          <div className="surface-card rounded-2xl p-4">
            <TreemapCanvas
              entries={report.entries}
              onSelectDir={(path) => void runScan(path, true)}
            />
          </div>
        </>
      )}

      {!report && !loading && (
        <div className="surface-card rounded-2xl p-10 text-center text-sm text-[var(--text-secondary)]">
          Run a scan to visualize space allocation. Symlinks and junctions (reparse points) are always skipped.
        </div>
      )}
    </div>
  );
}
