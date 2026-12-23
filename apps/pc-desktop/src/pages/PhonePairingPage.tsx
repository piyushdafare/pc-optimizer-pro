import { ShieldCheck, Smartphone, Trash2 } from 'lucide-react';
import { useEffect, useState } from 'react';
import { QrPairingCard } from '../components/QrPairingCard';
import { desktopClient } from '../ipc/client';
import type { LanBridgeStatus } from '../types/ipc';

export function PhonePairingPage() {
  const [status, setStatus] = useState<LanBridgeStatus | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    try {
      setStatus(await desktopClient.getLanBridgeStatus());
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const toggleBridge = async () => {
    if (!status) return;
    setBusy(true);
    setError(null);
    try {
      setStatus(await desktopClient.setLanBridgeEnabled(!status.enabled));
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const revoke = async (deviceId: string) => {
    setBusy(true);
    setError(null);
    try {
      setStatus(await desktopClient.revokePairedDevice(deviceId));
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-5">
      <div className="surface-card rounded-2xl p-5 flex flex-wrap items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-sm font-semibold">
            <Smartphone className="w-4 h-4 text-[var(--accent)]" />
            Zero-Cloud mTLS 1.3 Phone Bridge (Opt-In)
          </div>
          <p className="text-xs text-[var(--text-secondary)]">
            No device names or metadata are broadcast before mTLS 1.3 authentication completes (CWE-348 protection).
          </p>
        </div>
        <button
          type="button"
          disabled={busy || !status}
          onClick={() => void toggleBridge()}
          className={`px-4 py-2 rounded-xl text-xs font-medium cursor-pointer transition ${
            status?.enabled
              ? 'bg-[var(--danger-soft)] text-[var(--danger)] border border-[var(--danger)]/30'
              : 'bg-[var(--accent)] text-white'
          }`}
        >
          {status?.enabled ? 'Disable LAN Bridge' : 'Enable LAN Bridge'}
        </button>
      </div>

      {error && (
        <div className="rounded-xl p-3 text-xs bg-[var(--danger-soft)] text-[var(--danger)]">{error}</div>
      )}

      <QrPairingCard
        pairingUri={status?.pairing_uri ?? null}
        sasCode={status?.sas_code ?? null}
        fingerprint={status?.local_fingerprint ?? null}
      />

      <div className="surface-card rounded-2xl p-5 space-y-3">
        <div className="flex items-center gap-2 text-sm font-semibold">
          <ShieldCheck className="w-4 h-4 text-[var(--ok)]" />
          Paired Android Devices ({status?.paired_devices.length ?? 0})
        </div>
        <div className="divide-y divide-[var(--border-subtle)] text-xs">
          {(status?.paired_devices ?? []).map((dev) => (
            <div key={dev.device_id} className="py-3 flex items-center justify-between gap-3">
              <div className="min-w-0">
                <div className="font-semibold">{dev.label}</div>
                <div className="font-mono text-[11px] text-[var(--text-muted)] truncate">
                  {dev.spki_fingerprint}
                </div>
              </div>
              <button
                type="button"
                disabled={busy}
                onClick={() => void revoke(dev.device_id)}
                className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-[var(--danger-soft)] text-[var(--danger)] cursor-pointer"
              >
                <Trash2 className="w-3.5 h-3.5" /> Revoke
              </button>
            </div>
          ))}
          {(status?.paired_devices.length ?? 0) === 0 && (
            <div className="py-6 text-center text-[var(--text-secondary)]">
              No devices pinned yet. Pair using the QR / URI above on your local Wi-Fi network.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
