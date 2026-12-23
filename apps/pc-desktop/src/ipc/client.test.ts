import { describe, expect, it, vi } from 'vitest';
import { IpcError, createDesktopClient } from './client';

describe('createDesktopClient', () => {
  it('forwards scanStorage arguments cleanly', async () => {
    const invoker = vi.fn().mockResolvedValue({ root: 'C:\\', entries: [] });
    const client = createDesktopClient(invoker);

    await client.scanStorage('C:\\', 40);
    expect(invoker).toHaveBeenCalledWith('scan_storage', { root: 'C:\\', maxEntries: 40 });
  });

  it('forwards dryRun maintenance preview flag', async () => {
    const invoker = vi.fn().mockResolvedValue({ dry_run: true, targets: [] });
    const client = createDesktopClient(invoker);

    await client.runMaintenanceCleanup(['user_temp'], true);
    expect(invoker).toHaveBeenCalledWith('run_maintenance_cleanup', {
      targets: ['user_temp'],
      dryRun: true,
    });
  });

  it('wraps rejected IPC calls in IpcError with command context', async () => {
    const invoker = vi.fn().mockRejectedValue(new Error('pipe offline'));
    const client = createDesktopClient(invoker);

    await expect(client.getDriveHealth()).rejects.toBeInstanceOf(IpcError);
    await expect(client.getDriveHealth()).rejects.toThrow(/get_drive_health.*pipe offline/);
  });
});
