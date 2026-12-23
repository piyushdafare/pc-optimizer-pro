export type ServiceConnectionStatus = {
  connected: boolean;
  pipe_path: string;
  protocol_version: number;
  service_version: string | null;
  error: string | null;
};

export interface HealthScoreBreakdown {
  overall: number;
  storage_score: number;
  memory_score: number;
  thermal_score: number;
  startup_score: number;
  drive_score: number;
  explanations: string[];
}

export interface MemorySnapshot {
  total_bytes: number;
  available_bytes: number;
  active_bytes: number;
  standby_bytes: number;
  modified_bytes: number;
  compressed_bytes: number;
  commit_total_bytes: number;
  commit_limit_bytes: number;
  memory_load_percent: number;
  standby_counter_source: string;
}

export interface ProcessPrivateBytes {
  pid: number;
  name: string;
  private_bytes: number;
  working_set_bytes: number;
  pagefile_bytes: number;
}

export interface LeakTrendAlert {
  pid: number;
  name: string;
  growth_mb_per_min: number;
  sample_count: number;
  current_private_bytes: number;
}

export interface DetailedMemoryResponse extends MemorySnapshot {
  page_size_bytes: number;
  top_processes: ProcessPrivateBytes[];
  leak_alerts: LeakTrendAlert[];
}

export interface ThermalReading {
  id: string;
  label: string;
  kind: 'storage_nvme' | 'storage_sata' | 'gpu_vendor' | 'acpi_thermal_zone' | 'cpu_package_optional';
  celsius: number | null;
  available: boolean;
  source_note: string;
}

export interface PawnIoAdapterStatus {
  opted_in: boolean;
  driver_present: boolean;
  signature_valid: boolean;
  active: boolean;
  disclosure: string;
  message: string;
}

export interface ThermalReport {
  readings: ThermalReading[];
  pawnio_status: PawnIoAdapterStatus;
  cpu_package_honest_note: string;
}

export interface LiveTelemetry {
  timestamp_utc: string;
  cpu_percent: number;
  memory: MemorySnapshot;
  primary_drive_temp_c: number | null;
  active_power_profile: string;
  on_battery: boolean;
  battery_percent: number | null;
  health_score: HealthScoreBreakdown;
  security_posture: {
    read_only: boolean;
    defender_note: string;
    firewall_note: string;
    settings_uri: string;
  };
}

export interface TreemapNode {
  path: string;
  name: string;
  size_bytes: number;
  file_count: number;
  is_dir: boolean;
}

export interface StorageScanReport {
  root: string;
  method: 'ntfs_mft_usn' | 'buffered_fallback';
  fallback_reason: string | null;
  total_bytes: number;
  total_files: number;
  skipped_reparse_points: number;
  entries: TreemapNode[];
}

export interface PhysicalDriveHealth {
  index: number;
  device_path: string;
  model: string;
  bus_type: string;
  status: 'healthy' | 'warning' | 'critical' | 'controller_restricted' | 'unavailable';
  temperature_celsius: number | null;
  available_spare_pct: number | null;
  percentage_used: number | null;
  tbw_terabytes: number | null;
  power_on_hours: number | null;
  media_errors: number | null;
  critical_warning: number | null;
  controller_driver: string | null;
  remediation_message: string | null;
}

export type CleanupTargetId =
  | 'user_temp'
  | 'windows_temp'
  | 'inet_cache'
  | 'browser_chrome_cache'
  | 'browser_edge_cache'
  | 'browser_brave_cache'
  | 'browser_firefox_cache'
  | 'gpu_nvidia_dx_cache'
  | 'gpu_nvidia_gl_cache'
  | 'gpu_amd_dx_cache'
  | 'gpu_intel_shader_cache'
  | 'gpu_d3d_shader_cache'
  | 'recycle_bin';

export type RepairActionId =
  | 'dism_start_component_cleanup'
  | 'dism_restore_health'
  | 'sfc_scannow';

export interface RestorePointResult {
  status: 'created' | 'throttled24h' | 'disabled' | 'unavailable' | 'failed';
  sequence_number: number | null;
  win32_status: number | null;
  message: string;
}

export interface CleanupTargetSummary {
  id: CleanupTargetId;
  label: string;
  root_path: string;
  min_age_seconds: number;
  file_count: number;
  reclaimable_bytes: number;
  skipped_reparse_points: number;
  available: boolean;
}

export interface CleanupExecutionReport {
  dry_run: boolean;
  restore_point: RestorePointResult | null;
  audit_entry_id: string | null;
  total_files_matched: number;
  total_bytes_matched: number;
  deleted_files: number;
  deleted_bytes: number;
  skipped_in_use_or_denied: number;
  skipped_reparse_points: number;
  targets: CleanupTargetSummary[];
}

export interface RepairExecutionReport {
  action: RepairActionId;
  restore_point: RestorePointResult;
  audit_entry_id: string | null;
  exit_code: number | null;
  succeeded: boolean;
  stdout_tail: string;
  stderr_tail: string;
}

export interface AuditorEntry {
  id: string;
  name: string;
  publisher: string;
  location: string;
  kind:
    | 'startup_run'
    | 'startup_folder'
    | 'startup_uwp_task'
    | 'scheduled_task'
    | 'non_ms_service'
    | 'legacy_ms_preset_service';
  enabled: boolean;
  protected: boolean;
  orphaned: boolean;
  is_microsoft: boolean;
  notes: string | null;
}

export type PowerProfileKind = 'balanced' | 'high_performance' | 'ultimate_performance';

export interface PowerStatusResponse {
  active_guid: string;
  active_name: string;
  on_battery: boolean;
  battery_percent: number | null;
  battery_warning: string | null;
  revert_at_utc: string | null;
  schemes: Array<{ guid: string; name: string; active: boolean }>;
}

export interface PairedDevice {
  device_id: string;
  label: string;
  spki_fingerprint: string;
  paired_at_utc: string;
  last_seen_utc: string | null;
}

export interface LanBridgeStatus {
  enabled: boolean;
  tls_port: number;
  udp_port: number;
  pairing_uri: string | null;
  sas_code: string | null;
  local_fingerprint: string | null;
  paired_devices: PairedDevice[];
}

export interface AuditRecord {
  id: string;
  timestamp_utc: string;
  category: string;
  action: string;
  target: string;
  summary: string;
  actor: string;
  restore_point_seq: number | null;
  has_rollback: boolean;
  rolled_back: boolean;
  prev_hash: string;
  entry_hash: string;
}
