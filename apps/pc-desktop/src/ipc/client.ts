import { invoke } from '@tauri-apps/api/core';
import type {
  AuditRecord,
  AuditorEntry,
  CleanupExecutionReport,
  CleanupTargetId,
  DetailedMemoryResponse,
  LanBridgeStatus,
  LiveTelemetry,
  PhysicalDriveHealth,
  PowerProfileKind,
  PowerStatusResponse,
  RepairActionId,
  RepairExecutionReport,
  ServiceConnectionStatus,
  StorageScanReport,
  ThermalReport,
} from '../types/ipc';

export type InvokeFn = <T>(cmd: string, args?: Record<string, unknown>) => Promise<T>;

export function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

export class IpcError extends Error {
  constructor(
    public readonly command: string,
    public readonly causeMessage: string,
  ) {
    super(`IPC '${command}' failed: ${causeMessage}`);
    this.name = 'IpcError';
  }
}

export function createDesktopClient(invoker: InvokeFn = invoke) {
  async function call<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
    try {
      return await invoker<T>(cmd, args);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new IpcError(cmd, msg);
    }
  }

  return {
    getServiceStatus: () => call<ServiceConnectionStatus>('service_status'),
    getLiveTelemetry: () => call<LiveTelemetry>('get_live_telemetry'),
    scanStorage: (root: string, maxEntries = 80) =>
      call<StorageScanReport>('scan_storage', { root, maxEntries }),
    getDriveHealth: () => call<PhysicalDriveHealth[]>('get_drive_health'),
    runMaintenanceCleanup: (targets: CleanupTargetId[], dryRun: boolean) =>
      call<CleanupExecutionReport>('run_maintenance_cleanup', { targets, dryRun }),
    runSystemRepair: (action: RepairActionId, explicitConfirmation: boolean) =>
      call<RepairExecutionReport>('run_system_repair', { action, explicitConfirmation }),
    listAuditorItems: () => call<AuditorEntry[]>('list_auditor_items'),
    setScheduledTaskEnabled: (taskPath: string, enable: boolean) =>
      call<string>('set_scheduled_task_enabled', { taskPath, enable }),
    setServiceDisabled: (serviceName: string, disable: boolean) =>
      call<string>('set_service_disabled', { serviceName, disable }),
    quarantineStartupFolder: (itemPath: string) =>
      call<string>('quarantine_startup_folder', { itemPath }),
    getMemoryDiagnostics: (topN = 25) =>
      call<DetailedMemoryResponse>('get_memory_diagnostics', { topN }),
    getPowerStatus: () => call<PowerStatusResponse>('get_power_status'),
    setPowerProfile: (profile: PowerProfileKind, autoRevertMinutes: number | null) =>
      call<PowerStatusResponse>('set_power_profile', { profile, autoRevertMinutes }),
    getThermals: (pawnioOptIn: boolean) =>
      call<ThermalReport>('get_thermals', { pawnioOptIn }),
    flushDns: () => call<{ flushed: boolean; message: string }>('flush_dns'),
    getLanBridgeStatus: () => call<LanBridgeStatus>('get_lan_bridge_status'),
    setLanBridgeEnabled: (enabled: boolean) =>
      call<LanBridgeStatus>('set_lan_bridge_enabled', { enabled }),
    revokePairedDevice: (deviceId: string) =>
      call<LanBridgeStatus>('revoke_paired_device', { deviceId }),
    getAuditLog: (limit = 100) => call<AuditRecord[]>('get_audit_log', { limit }),
    verifyAuditChain: () => call<{ valid: boolean; entry_count: number; error: string | null }>('verify_audit_chain'),
    rollbackAuditEntry: (entryId: string) =>
      call<string>('rollback_audit_entry', { entryId }),
    openWindowsSecurity: () => call<void>('open_windows_security'),
  };
}

export const desktopClient = createDesktopClient();
