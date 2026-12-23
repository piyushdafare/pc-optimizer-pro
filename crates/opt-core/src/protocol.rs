//! Versioned JSON-RPC v1 schema, bounded length-prefixed framing, and session replay tracking.

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::OptError;

/// Current ApexOpt wire protocol version.
pub const PROTOCOL_VERSION: u32 = 1;

/// Maximum permitted serialized frame size in bytes (1 MiB).
pub const MAX_FRAME_BYTES: usize = 1_048_576;

/// Maximum allowed identifier or metadata string length in control messages.
pub const MAX_ID_BYTES: usize = 128;

/// Maximum number of maintenance actions permitted in one RPC request.
pub const MAX_MAINTENANCE_ACTIONS: usize = 16;

/// Maximum directory scan depth allowed over RPC.
pub const MAX_SCAN_DEPTH: u8 = 8;

/// Maximum number of audit log entries returned in one RPC request.
pub const MAX_AUDIT_LIMIT: u32 = 500;

/// Maximum auto-revert timer duration for power profiles (24 hours).
pub const MAX_AUTO_REVERT_MINUTES: u32 = 1_440;

/// JSON-RPC v1 request envelope bound to a TLS 1.3 session nonce and monotonic sequence number.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpcRequest {
    pub version: u32,
    pub id: String,
    pub seq: u64,
    pub session_nonce: String,
    pub command: RpcCommand,
}

impl RpcRequest {
    /// Validate envelope invariants before sending or dispatching.
    pub fn validate(&self) -> Result<(), OptError> {
        if self.version != PROTOCOL_VERSION {
            return Err(OptError::Protocol(format!(
                "Unsupported protocol version {}; expected {}",
                self.version, PROTOCOL_VERSION
            )));
        }
        validate_safe_token("request.id", &self.id, MAX_ID_BYTES)?;
        validate_safe_token("request.session_nonce", &self.session_nonce, MAX_ID_BYTES)?;
        if self.seq == 0 {
            return Err(OptError::Protocol(
                "Request sequence number must be >= 1".to_string(),
            ));
        }
        self.command.validate()
    }
}

/// JSON-RPC v1 response envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpcResponse {
    pub version: u32,
    pub id: String,
    pub seq: u64,
    pub ok: bool,
    pub payload: Option<serde_json::Value>,
    pub error: Option<RpcErrorBody>,
}

impl RpcResponse {
    /// Construct a successful response envelope.
    pub fn ok(id: String, seq: u64, payload: serde_json::Value) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            id,
            seq,
            ok: true,
            payload: Some(payload),
            error: None,
        }
    }

    /// Construct an error response envelope.
    pub fn err(id: String, seq: u64, code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            id,
            seq,
            ok: false,
            payload: None,
            error: Some(RpcErrorBody {
                code: code.into(),
                message: message.into(),
            }),
        }
    }

    /// Validate response envelope structure.
    pub fn validate(&self) -> Result<(), OptError> {
        if self.version != PROTOCOL_VERSION {
            return Err(OptError::Protocol(format!(
                "Unsupported response protocol version {}; expected {}",
                self.version, PROTOCOL_VERSION
            )));
        }
        validate_safe_token("response.id", &self.id, MAX_ID_BYTES)?;
        if self.seq == 0 {
            return Err(OptError::Protocol(
                "Response sequence number must be >= 1".to_string(),
            ));
        }
        if self.ok && self.error.is_some() {
            return Err(OptError::Protocol(
                "Successful response must not contain an error body".to_string(),
            ));
        }
        if !self.ok && self.error.is_none() {
            return Err(OptError::Protocol(
                "Failed response must contain an error body".to_string(),
            ));
        }
        Ok(())
    }
}

/// Structured error body returned inside `RpcResponse`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpcErrorBody {
    pub code: String,
    pub message: String,
}

/// Strict closed allow-list of RPC commands.
///
/// By design this enum exposes zero arbitrary shell execution, zero arbitrary
/// registry path access, and zero arbitrary filesystem path parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum RpcCommand {
    Ping,
    GetTelemetry,
    GetDriveHealth,
    GetMemoryDetails,
    ListPowerProfiles,
    SetPowerProfile {
        profile: PowerProfileKind,
        auto_revert_minutes: Option<u32>,
    },
    ListStorageRoots,
    ScanStorageRoot {
        root_id: String,
        max_depth: u8,
    },
    PreviewMaintenance {
        actions: Vec<MaintenanceAction>,
    },
    ExecuteMaintenance {
        actions: Vec<MaintenanceAction>,
        create_restore_point: bool,
        confirmation_token: String,
    },
    ListStartupItems,
    SetStartupItemEnabled {
        item_id: String,
        enabled: bool,
    },
    ListAuditLog {
        limit: u32,
    },
    GetHealthScore,
    GetDeviceInfo,
}

impl RpcCommand {
    /// Validate command arguments against strict bounds and character allow-lists.
    pub fn validate(&self) -> Result<(), OptError> {
        match self {
            Self::Ping
            | Self::GetTelemetry
            | Self::GetDriveHealth
            | Self::GetMemoryDetails
            | Self::ListPowerProfiles
            | Self::ListStorageRoots
            | Self::ListStartupItems
            | Self::GetHealthScore
            | Self::GetDeviceInfo => Ok(()),
            Self::SetPowerProfile {
                auto_revert_minutes,
                ..
            } => {
                if let Some(mins) = auto_revert_minutes {
                    if *mins == 0 || *mins > MAX_AUTO_REVERT_MINUTES {
                        return Err(OptError::Protocol(format!(
                            "auto_revert_minutes must be within 1..={MAX_AUTO_REVERT_MINUTES}"
                        )));
                    }
                }
                Ok(())
            }
            Self::ScanStorageRoot { root_id, max_depth } => {
                validate_identifier("root_id", root_id, 64)?;
                if *max_depth == 0 || *max_depth > MAX_SCAN_DEPTH {
                    return Err(OptError::Protocol(format!(
                        "max_depth must be within 1..={MAX_SCAN_DEPTH}"
                    )));
                }
                Ok(())
            }
            Self::PreviewMaintenance { actions } => validate_maintenance_actions(actions),
            Self::ExecuteMaintenance {
                actions,
                confirmation_token,
                ..
            } => {
                validate_maintenance_actions(actions)?;
                validate_safe_token("confirmation_token", confirmation_token, MAX_ID_BYTES)
            }
            Self::SetStartupItemEnabled { item_id, .. } => {
                validate_identifier("item_id", item_id, MAX_ID_BYTES)
            }
            Self::ListAuditLog { limit } => {
                if *limit == 0 || *limit > MAX_AUDIT_LIMIT {
                    return Err(OptError::Protocol(format!(
                        "limit must be within 1..={MAX_AUDIT_LIMIT}"
                    )));
                }
                Ok(())
            }
        }
    }
}

fn validate_maintenance_actions(actions: &[MaintenanceAction]) -> Result<(), OptError> {
    if actions.is_empty() {
        return Err(OptError::Protocol(
            "Maintenance action list cannot be empty".to_string(),
        ));
    }
    if actions.len() > MAX_MAINTENANCE_ACTIONS {
        return Err(OptError::Protocol(format!(
            "Maintenance action count {} exceeds maximum {MAX_MAINTENANCE_ACTIONS}",
            actions.len()
        )));
    }
    Ok(())
}

fn validate_identifier(field: &str, value: &str, max_len: usize) -> Result<(), OptError> {
    if value.is_empty() || value.len() > max_len {
        return Err(OptError::Protocol(format!(
            "{field} length must be within 1..={max_len}"
        )));
    }
    if value.contains("..") {
        return Err(OptError::Protocol(format!(
            "{field} must not contain path traversal segments"
        )));
    }
    let allowed = value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'));
    if !allowed {
        return Err(OptError::Protocol(format!(
            "{field} contains disallowed characters"
        )));
    }
    Ok(())
}

fn validate_safe_token(field: &str, value: &str, max_len: usize) -> Result<(), OptError> {
    if value.is_empty() || value.len() > max_len {
        return Err(OptError::Protocol(format!(
            "{field} length must be within 1..={max_len}"
        )));
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(OptError::Protocol(format!(
            "{field} must contain only ASCII alphanumeric, '-', or '_'"
        )));
    }
    Ok(())
}

/// Validate human-readable metadata strings exchanged strictly after mTLS 1.3 authentication.
pub fn validate_display_metadata(field: &str, value: &str, max_len: usize) -> Result<(), OptError> {
    if value.is_empty() || value.len() > max_len {
        return Err(OptError::Protocol(format!(
            "{field} length must be within 1..={max_len} bytes"
        )));
    }
    if value.chars().any(char::is_control) {
        return Err(OptError::Protocol(format!(
            "{field} must not contain control characters"
        )));
    }
    Ok(())
}

/// System telemetry snapshot returned by `RpcCommand::GetTelemetry`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TelemetrySnapshot {
    pub timestamp_unix: i64,
    pub cpu_usage_pct: f32,
    pub memory: MemorySnapshot,
    pub thermals: Vec<ThermalReading>,
    pub drives: Vec<DriveHealthReport>,
    pub active_power_profile: PowerProfileKind,
    pub on_battery: bool,
    pub battery_pct: Option<u8>,
    pub uptime_seconds: u64,
}

/// Honest kernel and process memory counters (no working-set trimming).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemorySnapshot {
    pub total_bytes: u64,
    pub in_use_bytes: u64,
    pub available_bytes: u64,
    pub active_bytes: u64,
    pub standby_bytes: u64,
    pub compressed_bytes: u64,
    pub committed_bytes: u64,
    pub commit_limit_bytes: u64,
    pub top_processes: Vec<ProcessSummary>,
}

/// Per-process memory and CPU summary.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessSummary {
    pub pid: u32,
    pub name: String,
    pub private_bytes: u64,
    pub working_set_bytes: u64,
    pub cpu_pct: f32,
}

/// Overall health status reported for a physical storage device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriveHealthStatus {
    Healthy,
    Warning,
    Critical,
    Unsupported,
    Unknown,
}

/// NVMe / SATA drive SMART and temperature telemetry report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DriveHealthReport {
    pub device_id: String,
    pub model: String,
    pub bus_type: String,
    pub capacity_bytes: u64,
    pub status: DriveHealthStatus,
    pub temperature_c: Option<f32>,
    pub wear_pct: Option<u8>,
    pub power_on_hours: Option<u64>,
    pub media_errors: Option<u64>,
    pub passthrough_supported: bool,
    pub diagnostic_note: Option<String>,
}

/// Origin of a thermal sensor reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThermalSource {
    Nvme,
    Sata,
    Gpu,
    Acpi,
    CpuPawnIo,
    Unknown,
}

/// Single temperature reading in degrees Celsius.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThermalReading {
    pub label: String,
    pub source: ThermalSource,
    pub celsius: f32,
    pub critical_celsius: Option<f32>,
}

/// Supported Windows power workload profile kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PowerProfileKind {
    Balanced,
    PowerSaver,
    HighPerformance,
    UltimatePerformance,
}

/// Power plan metadata exposed to desktop and Android dashboards.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PowerProfileInfo {
    pub kind: PowerProfileKind,
    pub guid: String,
    pub display_name: String,
    pub active: bool,
    pub battery_warning: Option<String>,
}

/// Hierarchical storage treemap entry scoped under an allow-listed root ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageEntry {
    pub id: String,
    pub display_name: String,
    pub size_bytes: u64,
    pub file_count: u64,
    pub is_dir: bool,
    pub children: Vec<StorageEntry>,
}

/// Allow-listed safe maintenance actions (no blind registry cleaners).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MaintenanceAction {
    UserTempFiles,
    SystemTempFiles,
    BrowserCaches,
    GpuShaderCaches,
    WindowsUpdateComponentCleanup,
    DismRestoreHealth,
    SfcScannow,
    RecycleBin,
}

/// Dry-run preview produced prior to executing maintenance actions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintenancePreview {
    pub items: Vec<MaintenancePreviewItem>,
    pub total_estimated_bytes: u64,
    pub confirmation_token: String,
    pub restore_point_recommended: bool,
}

/// Per-action dry-run estimate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintenancePreviewItem {
    pub action: MaintenanceAction,
    pub estimated_bytes: u64,
    pub file_count: u64,
    pub requires_elevation: bool,
    pub summary: String,
}

/// Outcome of an executed maintenance run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintenanceResult {
    pub restore_point_created: bool,
    pub restore_point_note: Option<String>,
    pub action_outcomes: Vec<MaintenanceActionOutcome>,
    pub audit_entry_id: String,
}

/// Per-action execution outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintenanceActionOutcome {
    pub action: MaintenanceAction,
    pub succeeded: bool,
    pub reclaimed_bytes: u64,
    pub message: String,
}

/// Reversible audit log entry written before OS-modifying operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub id: String,
    pub timestamp_unix: i64,
    pub actor: String,
    pub action: String,
    pub summary: String,
    pub reversible: bool,
    pub reverted: bool,
    pub details_json: String,
}

/// Classification of an audited startup entry or background item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartupItemKind {
    RegistryRun,
    StartupFolder,
    UwpTask,
    ScheduledTask,
    ThirdPartyService,
}

/// Startup item surfaced by the reversible auditor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupItem {
    pub id: String,
    pub name: String,
    pub publisher: Option<String>,
    pub kind: StartupItemKind,
    pub enabled: bool,
    pub impact: String,
    pub reversible: bool,
}

/// Authenticated device identity metadata returned by `RpcCommand::GetDeviceInfo`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceInfo {
    pub opaque_id: String,
    pub device_name: String,
    pub hostname: String,
    pub os_version: String,
    pub app_version: String,
    pub protocol_version: u32,
}

/// Post-handshake identity payload.
///
/// SECURITY (CWE-348 prevention): `HelloPayload` carries human-readable device
/// names, hostnames, and OS versions. It MUST ONLY be transmitted, parsed, or
/// displayed inside an already-authenticated mTLS 1.3 channel whose
/// `session_nonce` is bound to TLS 1.3 exporter keying material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelloPayload {
    pub device_name: String,
    pub os_version: String,
    pub hostname: String,
    pub app_version: String,
    pub protocol_version: u32,
    pub session_nonce: String,
}

impl HelloPayload {
    /// Validate protocol version, nonce format, and bounded control-free metadata.
    pub fn validate(&self) -> Result<(), OptError> {
        if self.protocol_version != PROTOCOL_VERSION {
            return Err(OptError::Protocol(format!(
                "Unsupported hello protocol version {}; expected {}",
                self.protocol_version, PROTOCOL_VERSION
            )));
        }
        validate_display_metadata("hello.device_name", &self.device_name, MAX_ID_BYTES)?;
        validate_display_metadata("hello.os_version", &self.os_version, MAX_ID_BYTES)?;
        validate_display_metadata("hello.hostname", &self.hostname, MAX_ID_BYTES)?;
        validate_display_metadata("hello.app_version", &self.app_version, 64)?;
        validate_safe_token("hello.session_nonce", &self.session_nonce, MAX_ID_BYTES)?;
        Ok(())
    }
}

/// Pairing confirmation message sent strictly inside the mTLS 1.3 pairing channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairRequest {
    pub version: u32,
    pub token_hex: String,
    pub client_opaque_id: String,
}

/// Server acknowledgement sent inside the mTLS 1.3 pairing channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairAck {
    pub version: u32,
    pub accepted: bool,
    pub server_spki_sha256: String,
    pub sas_6digit: String,
    pub message: String,
}

/// Monotonic sequence tracker bound to one TLS 1.3 session nonce.
#[derive(Debug, Clone)]
pub struct SessionTracker {
    session_nonce: String,
    next_send_seq: u64,
    last_recv_seq: u64,
}

impl SessionTracker {
    /// Create a new tracker bound to the given TLS-exporter-derived session nonce.
    pub fn new(session_nonce: String) -> Result<Self, OptError> {
        validate_safe_token("session_nonce", &session_nonce, MAX_ID_BYTES)?;
        Ok(Self {
            session_nonce,
            next_send_seq: 1,
            last_recv_seq: 0,
        })
    }

    /// Returns the bound session nonce.
    pub fn session_nonce(&self) -> &str {
        &self.session_nonce
    }

    /// Returns the last accepted incoming sequence number.
    pub fn last_recv_seq(&self) -> u64 {
        self.last_recv_seq
    }

    /// Allocate the next strictly increasing outgoing sequence number.
    pub fn next_seq(&mut self) -> Result<u64, OptError> {
        let current = self.next_send_seq;
        self.next_send_seq = current
            .checked_add(1)
            .ok_or_else(|| OptError::Protocol("Sequence number space exhausted".to_string()))?;
        Ok(current)
    }

    /// Validate that an incoming message carries the exact session nonce (constant-time)
    /// and a strictly greater sequence number, then advance `last_recv_seq`.
    pub fn verify_incoming(&mut self, nonce: &str, seq: u64) -> Result<(), OptError> {
        let expected = self.session_nonce.as_bytes();
        let actual = nonce.as_bytes();
        if expected.len() != actual.len() || !bool::from(expected.ct_eq(actual)) {
            return Err(OptError::SessionMismatch);
        }
        if seq <= self.last_recv_seq {
            return Err(OptError::ReplayDetected {
                seq,
                last_seq: self.last_recv_seq,
            });
        }
        self.last_recv_seq = seq;
        Ok(())
    }
}

/// Encode a payload into a 4-byte big-endian length-prefixed frame.
pub fn encode_frame(payload: &[u8]) -> Result<Vec<u8>, OptError> {
    if payload.is_empty() {
        return Err(OptError::Protocol("Empty frame rejected".to_string()));
    }
    if payload.len() > MAX_FRAME_BYTES {
        return Err(OptError::FrameTooLarge {
            len: payload.len() as u64,
            max: MAX_FRAME_BYTES as u64,
        });
    }
    let len_u32 = u32::try_from(payload.len()).map_err(|_| OptError::FrameTooLarge {
        len: payload.len() as u64,
        max: MAX_FRAME_BYTES as u64,
    })?;
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&len_u32.to_be_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

/// Decode a single 4-byte big-endian length-prefixed frame from `buf`.
///
/// Validates `MAX_FRAME_BYTES` strictly before allocating any output buffer.
/// Returns `(payload, bytes_consumed)` on success.
pub fn decode_frame(buf: &[u8]) -> Result<(Vec<u8>, usize), OptError> {
    if buf.len() < 4 {
        return Err(OptError::IncompleteFrame);
    }
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if len == 0 {
        return Err(OptError::Protocol("Empty frame rejected".to_string()));
    }
    if len > MAX_FRAME_BYTES {
        return Err(OptError::FrameTooLarge {
            len: len as u64,
            max: MAX_FRAME_BYTES as u64,
        });
    }
    let total = 4usize.checked_add(len).ok_or(OptError::FrameTooLarge {
        len: len as u64,
        max: MAX_FRAME_BYTES as u64,
    })?;
    if buf.len() < total {
        return Err(OptError::IncompleteFrame);
    }
    Ok((buf[4..total].to_vec(), total))
}

/// Write a single length-prefixed frame asynchronously.
pub async fn write_frame_async<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
) -> Result<(), OptError> {
    let frame = encode_frame(payload)?;
    writer
        .write_all(&frame)
        .await
        .map_err(|e| OptError::Io(e.to_string()))?;
    writer
        .flush()
        .await
        .map_err(|e| OptError::Io(e.to_string()))
}

/// Read a single length-prefixed frame asynchronously.
///
/// Rejects empty frames and frames larger than `MAX_FRAME_BYTES` strictly before
/// allocating the payload buffer.
pub async fn read_frame_async<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Vec<u8>, OptError> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| OptError::Io(e.to_string()))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 {
        return Err(OptError::Protocol("Empty frame rejected".to_string()));
    }
    if len > MAX_FRAME_BYTES {
        return Err(OptError::FrameTooLarge {
            len: len as u64,
            max: MAX_FRAME_BYTES as u64,
        });
    }
    let mut payload = vec![0u8; len];
    reader
        .read_exact(&mut payload)
        .await
        .map_err(|e| OptError::Io(e.to_string()))?;
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_round_trip() {
        let raw = br#"{"hello":"apexopt"}"#;
        let encoded = encode_frame(raw).expect("encode frame");
        let (decoded, consumed) = decode_frame(&encoded).expect("decode frame");
        assert_eq!(decoded, raw);
        assert_eq!(consumed, encoded.len());
    }

    #[test]
    fn frame_rejects_oversized_without_alloc() {
        let len_bytes = ((MAX_FRAME_BYTES as u32) + 1).to_be_bytes();
        let err = decode_frame(&len_bytes).expect_err("must reject oversized header");
        assert_eq!(
            err,
            OptError::FrameTooLarge {
                len: (MAX_FRAME_BYTES as u64) + 1,
                max: MAX_FRAME_BYTES as u64,
            }
        );
    }

    #[test]
    fn frame_rejects_truncated_and_empty() {
        assert_eq!(decode_frame(&[0, 0]), Err(OptError::IncompleteFrame));
        assert_eq!(
            decode_frame(&[0, 0, 0, 10, 1, 2, 3]),
            Err(OptError::IncompleteFrame)
        );
        assert!(matches!(
            decode_frame(&[0, 0, 0, 0]),
            Err(OptError::Protocol(_))
        ));
        assert!(matches!(encode_frame(&[]), Err(OptError::Protocol(_))));
    }

    #[test]
    fn session_tracker_rejects_replay_and_wrong_nonce() {
        let mut tracker = SessionTracker::new("abcdef012345".to_string()).expect("tracker");
        assert_eq!(tracker.next_seq().expect("seq1"), 1);
        assert_eq!(tracker.next_seq().expect("seq2"), 2);

        tracker
            .verify_incoming("abcdef012345", 1)
            .expect("first ok");
        tracker.verify_incoming("abcdef012345", 3).expect("jump ok");

        assert_eq!(
            tracker.verify_incoming("abcdef012345", 3),
            Err(OptError::ReplayDetected {
                seq: 3,
                last_seq: 3
            })
        );
        assert_eq!(
            tracker.verify_incoming("abcdef012345", 2),
            Err(OptError::ReplayDetected {
                seq: 2,
                last_seq: 3
            })
        );
        assert_eq!(
            tracker.verify_incoming("000000000000", 4),
            Err(OptError::SessionMismatch)
        );
    }

    #[test]
    fn command_validation_blocks_path_traversal_and_unknown_fields() {
        let bad = RpcCommand::ScanStorageRoot {
            root_id: "../Windows".to_string(),
            max_depth: 2,
        };
        assert!(bad.validate().is_err());

        let unknown_json = r#"{"type":"run_shell","cmd":"whoami"}"#;
        assert!(serde_json::from_str::<RpcCommand>(unknown_json).is_err());

        let valid = RpcCommand::SetPowerProfile {
            profile: PowerProfileKind::Balanced,
            auto_revert_minutes: Some(30),
        };
        assert!(valid.validate().is_ok());
    }
}
