//! ACL-hardened Windows Named Pipe IPC server (`\\.\pipe\ApexOptService`).
//!
//! Security properties:
//! - Explicit SDDL DACL allowing ONLY `SY` (LocalSystem), `BA` (Built-in Administrators),
//!   and the resolved active interactive user SID — never `WD` (Everyone) or `AN` (Anonymous).
//! - `FILE_FLAG_FIRST_PIPE_INSTANCE` blocks pipe squatting; `PIPE_REJECT_REMOTE_CLIENTS`
//!   blocks remote SMB connections.
//! - Post-connect token verification via `GetNamedPipeClientProcessId` + `OpenProcessToken`
//!   + `GetTokenInformation` validates client SID and Mandatory Integrity Level >= Medium.
//! - Strict bounded JSON-RPC v1 framing (`<= MAX_FRAME_BYTES`) and typed command dispatch.

use std::sync::Arc;

use opt_core::protocol::{
    decode_frame, encode_frame, RpcRequest, RpcResponse, MAX_FRAME_BYTES, PROTOCOL_VERSION,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Canonical Windows Named Pipe endpoint shared between `pc-service` and `pc-desktop`.
pub const PIPE_NAME: &str = r"\\.\pipe\ApexOptService";

/// Medium Mandatory Integrity Level RID (`SECURITY_MANDATORY_MEDIUM_RID`).
pub const MANDATORY_MEDIUM_RID: u32 = 0x0000_2000;

/// Maximum single desktop pipe request size (matches `opt_core::protocol::MAX_FRAME_BYTES`).
pub const MAX_PIPE_FRAME_BYTES: usize = MAX_FRAME_BYTES;

#[derive(Debug, Error)]
pub enum PipeError {
    #[error("pipe I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid SDDL or caller SID: {0}")]
    Security(String),
    #[error("caller rejected: {0}")]
    UnauthorizedCaller(String),
    #[error("protocol framing error: {0}")]
    Protocol(String),
}

/// Verified caller identity attached to every accepted Named Pipe connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallerIdentity {
    pub pid: u32,
    pub sid: String,
    pub integrity_rid: u32,
    pub is_elevated: bool,
}

/// Pipe-scoped typed request envelope bridging both `opt_core` RPC and Windows desktop-only
/// queries (drive health, auditor, thermal report, LAN bridge controls, audit rollback).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DesktopPipeRequest {
    Rpc(RpcRequest),
    ServiceStatus,
    GetLiveTelemetry,
    ScanStorage {
        root: String,
        max_entries: usize,
    },
    GetDriveHealth,
    RunMaintenanceCleanup {
        targets: Vec<crate::maintenance::CleanupTargetId>,
        dry_run: bool,
    },
    RunSystemRepair {
        action: crate::maintenance::RepairActionId,
        explicit_confirmation: bool,
    },
    ListAuditorItems,
    SetScheduledTaskEnabled {
        task_path: String,
        enable: bool,
    },
    SetServiceDisabled {
        service_name: String,
        disable: bool,
    },
    QuarantineStartupFolder {
        item_path: String,
    },
    GetMemoryDiagnostics {
        top_n: usize,
    },
    GetPowerStatus,
    SetPowerProfile {
        profile: opt_core::protocol::PowerProfileKind,
        auto_revert_minutes: Option<u32>,
    },
    GetThermals {
        pawnio_opt_in: bool,
    },
    FlushDns,
    GetLanBridgeStatus,
    SetLanBridgeEnabled {
        enabled: bool,
    },
    RevokePairedDevice {
        device_id: String,
    },
    GetAuditLog {
        limit: usize,
    },
    VerifyAuditChain,
    RollbackAuditEntry {
        entry_id: String,
    },
}

/// Envelope returned over the Named Pipe to `pc-desktop`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesktopPipeResponse {
    pub protocol_version: u32,
    pub ok: bool,
    pub payload: Option<serde_json::Value>,
    pub error: Option<String>,
}

impl DesktopPipeResponse {
    pub fn ok(payload: serde_json::Value) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            ok: true,
            payload: Some(payload),
            error: None,
        }
    }

    pub fn err(message: impl Into<String>) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            ok: false,
            payload: None,
            error: Some(message.into()),
        }
    }
}

/// Trait allowing unit testing of pipe dispatch & authorization without real Windows handles.
pub trait PipeRequestHandler: Send + Sync {
    fn handle(&self, caller: &CallerIdentity, req: DesktopPipeRequest) -> DesktopPipeResponse;
    fn handle_rpc(&self, caller: &CallerIdentity, req: RpcRequest) -> RpcResponse;
}

/// Build the strict SDDL DACL for `\\.\pipe\ApexOptService`.
///
/// Rejects empty or malformed SIDs and explicitly forbids Everyone (`WD`) or Anonymous (`AN`).
pub fn build_pipe_sddl(interactive_user_sid: Option<&str>) -> Result<String, PipeError> {
    let mut dacl = String::from("D:P(A;;GA;;;SY)(A;;GA;;;BA)");
    if let Some(sid) = interactive_user_sid {
        let trimmed = sid.trim();
        if !trimmed.starts_with("S-1-")
            || !trimmed
                .chars()
                .all(|c| c.is_ascii_digit() || c == '-' || c == 'S')
        {
            return Err(PipeError::Security(format!(
                "malformed user SID '{trimmed}'"
            )));
        }
        if trimmed == "S-1-1-0" || trimmed == "S-1-5-7" {
            return Err(PipeError::Security(
                "refusing to grant Everyone (S-1-1-0) or Anonymous (S-1-5-7) access to ApexOptService pipe"
                    .to_string(),
            ));
        }
        dacl.push_str(&format!("(A;;GRGW;;;{trimmed})"));
    }
    Ok(dacl)
}

/// Validate a connected client identity against the allowed interactive user SID and integrity floor.
pub fn validate_caller_identity(
    caller: &CallerIdentity,
    allowed_user_sid: Option<&str>,
) -> Result<(), PipeError> {
    if caller.integrity_rid < MANDATORY_MEDIUM_RID {
        return Err(PipeError::UnauthorizedCaller(format!(
            "caller integrity RID 0x{:X} is below Medium (0x{:X})",
            caller.integrity_rid, MANDATORY_MEDIUM_RID
        )));
    }
    let is_system_or_admin =
        caller.sid == "S-1-5-18" || caller.sid == "S-1-5-32-544" || caller.is_elevated;
    let matches_user = allowed_user_sid
        .map(|allowed| caller.sid.eq_ignore_ascii_case(allowed.trim()))
        .unwrap_or(false);

    if is_system_or_admin || matches_user {
        Ok(())
    } else {
        Err(PipeError::UnauthorizedCaller(format!(
            "caller SID '{}' is not authorized for ApexOptService",
            caller.sid
        )))
    }
}

/// Dispatch one length-prefixed JSON frame safely with strict size bounds.
pub fn dispatch_frame(
    raw_frame: &[u8],
    caller: &CallerIdentity,
    handler: &Arc<dyn PipeRequestHandler>,
) -> Result<Vec<u8>, PipeError> {
    if raw_frame.len() > MAX_PIPE_FRAME_BYTES.saturating_add(4) {
        return Err(PipeError::Protocol(
            "pipe frame exceeds 1 MiB limit".to_string(),
        ));
    }
    let (payload, consumed) =
        decode_frame(raw_frame).map_err(|e| PipeError::Protocol(e.to_string()))?;
    if consumed != raw_frame.len() {
        return Err(PipeError::Protocol(
            "trailing bytes after pipe frame".to_string(),
        ));
    }
    let req: DesktopPipeRequest = serde_json::from_slice(&payload)
        .map_err(|e| PipeError::Protocol(format!("invalid pipe request JSON: {e}")))?;

    let resp = match req {
        DesktopPipeRequest::Rpc(rpc) => {
            let rpc_resp = handler.handle_rpc(caller, rpc);
            match serde_json::to_value(&rpc_resp) {
                Ok(val) => DesktopPipeResponse {
                    protocol_version: PROTOCOL_VERSION,
                    ok: rpc_resp.ok,
                    payload: Some(val),
                    error: rpc_resp.error.map(|e| e.message),
                },
                Err(e) => DesktopPipeResponse::err(format!("serialize RPC response: {e}")),
            }
        }
        other => handler.handle(caller, other),
    };

    let resp_bytes = serde_json::to_vec(&resp)
        .map_err(|e| PipeError::Protocol(format!("serialize pipe response: {e}")))?;
    encode_frame(&resp_bytes).map_err(|e| PipeError::Protocol(e.to_string()))
}

#[cfg(windows)]
pub async fn run_pipe_server(
    handler: Arc<dyn PipeRequestHandler>,
    allowed_user_sid: Option<String>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<(), PipeError> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::windows::named_pipe::{PipeMode, ServerOptions};

    let sddl = build_pipe_sddl(allowed_user_sid.as_deref())?;
    let mut first_instance = true;

    loop {
        if *shutdown_rx.borrow() {
            tracing::info!("Named pipe server shutting down");
            break;
        }

        // Convert SDDL to security descriptor and attach to pipe instance.
        let mut opts = ServerOptions::new();
        opts.first_pipe_instance(first_instance)
            .reject_remote_clients(true)
            .pipe_mode(PipeMode::Byte)
            .in_buffer_size(64 * 1024)
            .out_buffer_size(64 * 1024);

        let server = match create_acl_pipe(&opts, &sddl) {
            Ok(s) => s,
            Err(e) => {
                tracing::error!(error = %e, "Failed to create ACL-hardened named pipe instance");
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                continue;
            }
        };
        first_instance = false;

        let connected = tokio::select! {
            res = server.connect() => res,
            _ = shutdown_rx.changed() => {
                tracing::info!("Named pipe server received shutdown during accept");
                break;
            }
        };

        if let Err(e) = connected {
            tracing::warn!(error = %e, "Named pipe connect error");
            continue;
        }

        let handler_clone = Arc::clone(&handler);
        let allowed_sid_clone = allowed_user_sid.clone();
        let _wide_check: Vec<u16> = OsStr::new(PIPE_NAME).encode_wide().chain(Some(0)).collect();

        tokio::spawn(async move {
            use std::os::windows::io::AsRawHandle;
            let raw_handle = server.as_raw_handle();
            let caller = match inspect_pipe_client(raw_handle as _) {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!(error = %e, "Rejecting pipe client: token inspection failed");
                    return;
                }
            };

            if let Err(e) = validate_caller_identity(&caller, allowed_sid_clone.as_deref()) {
                tracing::warn!(pid = caller.pid, sid = %caller.sid, error = %e, "Rejecting unauthorized pipe client");
                return;
            }

            let mut stream = server;
            loop {
                let mut len_buf = [0u8; 4];
                match stream.read_exact(&mut len_buf).await {
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                    Err(e) => {
                        tracing::debug!(error = %e, "Pipe read header ended");
                        break;
                    }
                }
                let frame_len = u32::from_be_bytes(len_buf) as usize;
                if frame_len == 0 || frame_len > MAX_PIPE_FRAME_BYTES {
                    tracing::warn!(
                        frame_len,
                        pid = caller.pid,
                        "Closing pipe: invalid frame size"
                    );
                    break;
                }
                let mut full_frame = Vec::with_capacity(4 + frame_len);
                full_frame.extend_from_slice(&len_buf);
                full_frame.resize(4 + frame_len, 0u8);
                if let Err(e) = stream.read_exact(&mut full_frame[4..]).await {
                    tracing::debug!(error = %e, "Pipe read body ended");
                    break;
                }
                match dispatch_frame(&full_frame, &caller, &handler_clone) {
                    Ok(reply) => {
                        if let Err(e) = stream.write_all(&reply).await {
                            tracing::debug!(error = %e, "Pipe write ended");
                            break;
                        }
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "Pipe dispatch failed");
                        let err_bytes =
                            serde_json::to_vec(&DesktopPipeResponse::err(e.to_string()))
                                .unwrap_or_default();
                        if let Ok(frame) = encode_frame(&err_bytes) {
                            let _ = stream.write_all(&frame).await;
                        }
                        break;
                    }
                }
            }
        });
    }

    Ok(())
}

#[cfg(windows)]
fn create_acl_pipe(
    opts: &tokio::net::windows::named_pipe::ServerOptions,
    sddl: &str,
) -> Result<tokio::net::windows::named_pipe::NamedPipeServer, PipeError> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;

    let sddl_w: Vec<u16> = OsStr::new(sddl).encode_wide().chain(Some(0)).collect();
    let mut sd: *mut core::ffi::c_void = ptr::null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            1, // SDDL_REVISION_1
            &mut sd,
            ptr::null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        return Err(PipeError::Security(
            "ConvertStringSecurityDescriptorToSecurityDescriptorW failed".to_string(),
        ));
    }

    let mut sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    let result = unsafe {
        opts.create_with_security_attributes_raw(
            PIPE_NAME,
            (&mut sa as *mut SECURITY_ATTRIBUTES).cast(),
        )
    };
    unsafe {
        LocalFree(sd);
    }
    result.map_err(PipeError::Io)
}

#[cfg(windows)]
fn inspect_pipe_client(pipe_handle: isize) -> Result<CallerIdentity, PipeError> {
    use std::ptr;
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{
        GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TokenElevation,
        TokenIntegrityLevel, TokenUser, TOKEN_ELEVATION, TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
        TOKEN_USER,
    };
    use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let mut pid: u32 = 0;
    let ok = unsafe { GetNamedPipeClientProcessId(pipe_handle as _, &mut pid) };
    if ok == 0 || pid == 0 {
        return Err(PipeError::Security(
            "GetNamedPipeClientProcessId failed".to_string(),
        ));
    }

    let proc_handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if proc_handle.is_null() {
        return Err(PipeError::Security(format!("OpenProcess({pid}) failed")));
    }

    let mut token: windows_sys::Win32::Foundation::HANDLE = ptr::null_mut();
    let tok_ok = unsafe { OpenProcessToken(proc_handle, TOKEN_QUERY, &mut token) };
    unsafe {
        CloseHandle(proc_handle);
    }
    if tok_ok == 0 || token.is_null() {
        return Err(PipeError::Security(format!(
            "OpenProcessToken({pid}) failed"
        )));
    }

    let res = (|| {
        // 1. Read TokenUser SID.
        let mut needed: u32 = 0;
        unsafe {
            GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut needed);
        }
        let mut user_buf = vec![0u8; needed as usize];
        let got_user = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                user_buf.as_mut_ptr().cast(),
                needed,
                &mut needed,
            )
        };
        if got_user == 0 {
            return Err(PipeError::Security(
                "GetTokenInformation(TokenUser) failed".to_string(),
            ));
        }
        let user_ptr = user_buf.as_ptr().cast::<TOKEN_USER>();
        let mut sid_w: *mut u16 = ptr::null_mut();
        let conv_ok = unsafe { ConvertSidToStringSidW((*user_ptr).User.Sid, &mut sid_w) };
        if conv_ok == 0 || sid_w.is_null() {
            return Err(PipeError::Security(
                "ConvertSidToStringSidW failed".to_string(),
            ));
        }
        let sid_string = unsafe {
            let mut len = 0usize;
            while *sid_w.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(sid_w, len);
            let s = String::from_utf16_lossy(slice);
            LocalFree(sid_w.cast());
            s
        };

        // 2. Read Mandatory Integrity Level RID.
        let mut il_needed: u32 = 0;
        unsafe {
            GetTokenInformation(
                token,
                TokenIntegrityLevel,
                ptr::null_mut(),
                0,
                &mut il_needed,
            );
        }
        let mut il_buf = vec![0u8; il_needed as usize];
        let got_il = unsafe {
            GetTokenInformation(
                token,
                TokenIntegrityLevel,
                il_buf.as_mut_ptr().cast(),
                il_needed,
                &mut il_needed,
            )
        };
        let integrity_rid = if got_il != 0 {
            unsafe {
                let label = il_buf.as_ptr().cast::<TOKEN_MANDATORY_LABEL>();
                let sub_count = *GetSidSubAuthorityCount((*label).Label.Sid);
                if sub_count > 0 {
                    *GetSidSubAuthority((*label).Label.Sid, (sub_count - 1) as u32)
                } else {
                    0
                }
            }
        } else {
            0
        };

        // 3. Read elevation bit.
        let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut elev_needed: u32 = 0;
        let got_elev = unsafe {
            GetTokenInformation(
                token,
                TokenElevation,
                (&mut elev as *mut TOKEN_ELEVATION).cast(),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut elev_needed,
            )
        };
        let is_elevated = got_elev != 0 && elev.TokenIsElevated != 0;

        Ok(CallerIdentity {
            pid,
            sid: sid_string,
            integrity_rid,
            is_elevated,
        })
    })();

    unsafe {
        CloseHandle(token);
    }
    res
}

#[cfg(not(windows))]
pub async fn run_pipe_server(
    _handler: Arc<dyn PipeRequestHandler>,
    _allowed_user_sid: Option<String>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<(), PipeError> {
    tracing::info!(
        "Named pipe server is a Windows-only listener; waiting for shutdown on this platform"
    );
    let _ = shutdown_rx.changed().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockHandler;
    impl PipeRequestHandler for MockHandler {
        fn handle(&self, _caller: &CallerIdentity, req: DesktopPipeRequest) -> DesktopPipeResponse {
            match req {
                DesktopPipeRequest::ServiceStatus => {
                    DesktopPipeResponse::ok(serde_json::json!({"connected": true}))
                }
                _ => DesktopPipeResponse::err("unsupported in mock"),
            }
        }

        fn handle_rpc(&self, _caller: &CallerIdentity, req: RpcRequest) -> RpcResponse {
            RpcResponse::ok(req.id, req.seq, serde_json::json!({"pong": true}))
        }
    }

    #[test]
    fn sddl_allows_only_sy_ba_and_user_sid() {
        let sddl = build_pipe_sddl(Some("S-1-5-21-1234-5678-9012-1001")).expect("sddl");
        assert!(sddl.starts_with("D:P(A;;GA;;;SY)(A;;GA;;;BA)"));
        assert!(sddl.contains("(A;;GRGW;;;S-1-5-21-1234-5678-9012-1001)"));
        assert!(!sddl.contains("WD"));
        assert!(!sddl.contains("AN"));
    }

    #[test]
    fn sddl_rejects_everyone_and_anonymous() {
        assert!(build_pipe_sddl(Some("S-1-1-0")).is_err());
        assert!(build_pipe_sddl(Some("S-1-5-7")).is_err());
        assert!(build_pipe_sddl(Some("BAD_SID")).is_err());
    }

    #[test]
    fn caller_validation_blocks_low_integrity_and_wrong_sid() {
        let low = CallerIdentity {
            pid: 42,
            sid: "S-1-5-21-1-2-3-1001".to_string(),
            integrity_rid: 0x1000,
            is_elevated: false,
        };
        assert!(validate_caller_identity(&low, Some("S-1-5-21-1-2-3-1001")).is_err());

        let wrong_user = CallerIdentity {
            pid: 43,
            sid: "S-1-5-21-9-9-9-1002".to_string(),
            integrity_rid: MANDATORY_MEDIUM_RID,
            is_elevated: false,
        };
        assert!(validate_caller_identity(&wrong_user, Some("S-1-5-21-1-2-3-1001")).is_err());

        let ok_user = CallerIdentity {
            pid: 44,
            sid: "S-1-5-21-1-2-3-1001".to_string(),
            integrity_rid: MANDATORY_MEDIUM_RID,
            is_elevated: false,
        };
        assert!(validate_caller_identity(&ok_user, Some("S-1-5-21-1-2-3-1001")).is_ok());
    }

    #[test]
    fn dispatch_frame_round_trips_service_status() {
        let handler: Arc<dyn PipeRequestHandler> = Arc::new(MockHandler);
        let caller = CallerIdentity {
            pid: 100,
            sid: "S-1-5-18".to_string(),
            integrity_rid: 0x4000,
            is_elevated: true,
        };
        let payload = serde_json::to_vec(&DesktopPipeRequest::ServiceStatus).expect("json");
        let frame = encode_frame(&payload).expect("encode");
        let reply = dispatch_frame(&frame, &caller, &handler).expect("dispatch");
        let (decoded, _) = decode_frame(&reply).expect("decode");
        let resp: DesktopPipeResponse = serde_json::from_slice(&decoded).expect("resp");
        assert!(resp.ok);
    }

    #[test]
    fn dispatch_frame_rejects_oversized_frame() {
        let handler: Arc<dyn PipeRequestHandler> = Arc::new(MockHandler);
        let caller = CallerIdentity {
            pid: 100,
            sid: "S-1-5-18".to_string(),
            integrity_rid: 0x4000,
            is_elevated: true,
        };
        let oversized = vec![0u8; MAX_PIPE_FRAME_BYTES + 16];
        assert!(dispatch_frame(&oversized, &caller, &handler).is_err());
    }
}
