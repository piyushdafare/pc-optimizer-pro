import {
  Activity,
  Cpu,
  HardDrive,
  History,
  LayoutDashboard,
  ShieldCheck,
  Smartphone,
  Sparkles,
  WifiOff,
  Zap,
} from 'lucide-react';
import { useEffect, useState } from 'react';
import { desktopClient, isTauriRuntime } from './ipc/client';
import { AuditSettingsPage } from './pages/AuditSettingsPage';
import { AuditorPage } from './pages/AuditorPage';
import { DashboardPage } from './pages/DashboardPage';
import { DriveHealthPage } from './pages/DriveHealthPage';
import { MaintenancePage } from './pages/MaintenancePage';
import { MemoryPage } from './pages/MemoryPage';
import { PhonePairingPage } from './pages/PhonePairingPage';
import { PowerThermalsPage } from './pages/PowerThermalsPage';
import { StoragePage } from './pages/StoragePage';
import type { LiveTelemetry, ServiceConnectionStatus } from './types/ipc';

type NavKey =
  | 'dashboard'
  | 'storage'
  | 'drives'
  | 'maintenance'
  | 'auditor'
  | 'memory'
  | 'power'
  | 'pairing'
  | 'audit';

const NAV_ITEMS: Array<{ key: NavKey; label: string; icon: typeof LayoutDashboard }> = [
  { key: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { key: 'storage', label: 'Storage', icon: HardDrive },
  { key: 'drives', label: 'Drive Health', icon: Cpu },
  { key: 'maintenance', label: 'Maintenance', icon: Sparkles },
  { key: 'auditor', label: 'Auditor', icon: ShieldCheck },
  { key: 'memory', label: 'Memory', icon: Activity },
  { key: 'power', label: 'Power & Thermals', icon: Zap },
  { key: 'pairing', label: 'Phone Pairing', icon: Smartphone },
  { key: 'audit', label: 'Activity & Audit', icon: History },
];

export function App() {
  const [active, setActive] = useState<NavKey>('dashboard');
  const [theme, setTheme] = useState<'dark' | 'light'>('dark');
  const [serviceStatus, setServiceStatus] = useState<ServiceConnectionStatus | null>(null);
  const [telemetry, setTelemetry] = useState<LiveTelemetry | null>(null);
  const [cpuHistory, setCpuHistory] = useState<number[]>([]);
  const [memHistory, setMemHistory] = useState<number[]>([]);
  const [tempHistory, setTempHistory] = useState<number[]>([]);

  useEffect(() => {
    const root = document.documentElement;
    if (theme === 'dark') {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
  }, [theme]);

  useEffect(() => {
    let alive = true;
    const poll = async () => {
      if (!isTauriRuntime()) {
        if (alive) {
          setServiceStatus({
            connected: false,
            pipe_path: '\\\\.\\pipe\\ApexOptService',
            protocol_version: 1,
            service_version: null,
            error: 'Running outside Tauri desktop host (browser preview mode).',
          });
        }
        return;
      }
      try {
        const status = await desktopClient.getServiceStatus();
        if (!alive) return;
        setServiceStatus(status);
        if (status.connected) {
          const snap = await desktopClient.getLiveTelemetry();
          if (!alive) return;
          setTelemetry(snap);
          setCpuHistory((prev) => [...prev.slice(-29), snap.cpu_percent]);
          setMemHistory((prev) => [...prev.slice(-29), snap.memory.memory_load_percent]);
          if (snap.primary_drive_temp_c !== null) {
            setTempHistory((prev) => [...prev.slice(-29), snap.primary_drive_temp_c as number]);
          }
        }
      } catch (err) {
        if (!alive) return;
        setServiceStatus({
          connected: false,
          pipe_path: '\\\\.\\pipe\\ApexOptService',
          protocol_version: 1,
          service_version: null,
          error: err instanceof Error ? err.message : String(err),
        });
      }
    };

    void poll();
    const timer = setInterval(() => void poll(), 1000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, []);

  const currentNav = NAV_ITEMS.find((n) => n.key === active) ?? NAV_ITEMS[0];

  return (
    <div className="h-screen w-screen flex overflow-hidden text-[var(--text-primary)]">
      <aside className="w-56 shrink-0 border-r border-[var(--border-subtle)] bg-[var(--bg-surface)] backdrop-blur-xl flex flex-col p-3 gap-1">
        <div className="px-3 py-3 mb-1">
          <div className="text-sm font-semibold tracking-tight">PC Optimizer Pro</div>
          <div className="text-[11px] text-[var(--text-muted)]">asInvoker · Split-Privilege</div>
        </div>

        <nav className="flex-1 space-y-0.5 overflow-y-auto">
          {NAV_ITEMS.map(({ key, label, icon: Icon }) => {
            const isActive = key === active;
            return (
              <button
                key={key}
                type="button"
                onClick={() => setActive(key)}
                className={`w-full flex items-center gap-2.5 px-3 py-2 rounded-xl text-xs font-medium transition cursor-pointer ${
                  isActive
                    ? 'bg-[var(--accent-soft)] text-[var(--accent)]'
                    : 'text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                {label}
              </button>
            );
          })}
        </nav>

        <div className="mt-2 p-2.5 rounded-xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)] text-[11px] space-y-0.5">
          <div className="flex items-center gap-1.5 font-medium">
            <span
              className={`w-2 h-2 rounded-full ${
                serviceStatus?.connected ? 'bg-[var(--ok)]' : 'bg-[var(--warn)]'
              }`}
            />
            {serviceStatus?.connected ? 'Service Connected' : 'Service Offline'}
          </div>
          <div className="text-[var(--text-muted)] truncate">
            {serviceStatus?.connected
              ? `v${serviceStatus.service_version ?? '1.0.0'} · RPC v${serviceStatus.protocol_version}`
              : 'Read-only fallback'}
          </div>
        </div>
      </aside>

      <main className="flex-1 flex flex-col min-w-0 overflow-hidden">
        <header className="px-6 py-4 border-b border-[var(--border-subtle)] flex items-center justify-between gap-4 shrink-0">
          <div>
            <h1 className="text-lg font-semibold tracking-tight">{currentNav.label}</h1>
            <p className="text-xs text-[var(--text-muted)]">
              Transparent, audited Windows optimization — zero fake boosters or kernel hacks.
            </p>
          </div>
        </header>

        <div className="flex-1 overflow-y-auto p-6 space-y-4">
          {serviceStatus && !serviceStatus.connected && (
            <div className="rounded-xl px-4 py-3 text-xs bg-[var(--warn-soft)] border border-[var(--warn)]/30 flex items-center gap-2.5 text-[var(--warn)]">
              <WifiOff className="w-4 h-4 shrink-0" />
              <span>
                <strong>ApexOptService unreachable ({serviceStatus.pipe_path}):</strong>{' '}
                {serviceStatus.error ?? 'Start the Windows Service or reinstall per-machine to enable elevated operations.'}
              </span>
            </div>
          )}

          {active === 'dashboard' && (
            <DashboardPage
              telemetry={telemetry}
              cpuHistory={cpuHistory}
              memHistory={memHistory}
              tempHistory={tempHistory}
              onOpenSecurity={() => void desktopClient.openWindowsSecurity()}
            />
          )}
          {active === 'storage' && <StoragePage />}
          {active === 'drives' && <DriveHealthPage />}
          {active === 'maintenance' && <MaintenancePage />}
          {active === 'auditor' && <AuditorPage />}
          {active === 'memory' && <MemoryPage />}
          {active === 'power' && <PowerThermalsPage />}
          {active === 'pairing' && <PhonePairingPage />}
          {active === 'audit' && (
            <AuditSettingsPage
              theme={theme}
              onToggleTheme={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}
            />
          )}
        </div>
      </main>
    </div>
  );
}
