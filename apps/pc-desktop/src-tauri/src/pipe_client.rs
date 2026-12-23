//! Unprivileged async client connecting to `\\.\pipe\ApexOptService`.
//!
//! Never elevates, enforces bounded 1 MiB frames, and surfaces clear offline
//! diagnostics when `ApexOptService` is not running (e.g., dev preview mode).

use opt_core::protocol::{decode_frame, encode_frame, MAX_FRAME_BYTES, PROTOCOL_VERSION};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::Duration;

pub const PIPE_NAME: &str = r"\\.\pipe\ApexOptService";
const PIPE_IO_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceStatusPayload {
    pub connected: bool,
    pub pipe_path: String,
    pub protocol_version: u32,
    pub service_version: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesktopPipeResponse {
    pub protocol_version: u32,
    pub ok: bool,
    pub payload: Option<Value>,
    pub error: Option<String>,
}

/// Send a single typed request JSON object to `\\.\pipe\ApexOptService` and return its payload.
#[cfg(windows)]
pub async fn send_pipe_request(request: Value) -> Result<Value, String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::windows::named_pipe::ClientOptions;

    let raw_body =
        serde_json::to_vec(&request).map_err(|e| format!("Failed to serialize request: {e}"))?;
    let framed =
        encode_frame(&raw_body).map_err(|e| format!("Failed to frame pipe request: {e}"))?;

    let mut client = ClientOptions::new()
        .open(PIPE_NAME)
        .map_err(|e| format!("ApexOptService offline ({PIPE_NAME}): {e}"))?;

    tokio::time::timeout(PIPE_IO_TIMEOUT, async {
        client
            .write_all(&framed)
            .await
            .map_err(|e| format!("Named pipe write failed: {e}"))?;

        let mut len_buf = [0u8; 4];
        client
            .read_exact(&mut len_buf)
            .await
            .map_err(|e| format!("Named pipe read header failed: {e}"))?;
        let frame_len = u32::from_be_bytes(len_buf) as usize;
        if frame_len == 0 || frame_len > MAX_FRAME_BYTES {
            return Err(format!("Invalid pipe response frame length: {frame_len}"));
        }

        let mut full = Vec::with_capacity(4 + frame_len);
        full.extend_from_slice(&len_buf);
        full.resize(4 + frame_len, 0u8);
        client
            .read_exact(&mut full[4..])
            .await
            .map_err(|e| format!("Named pipe read body failed: {e}"))?;

        let (payload_bytes, _) =
            decode_frame(&full).map_err(|e| format!("Pipe frame decode failed: {e}"))?;
        let resp: DesktopPipeResponse = serde_json::from_slice(&payload_bytes)
            .map_err(|e| format!("Invalid pipe response JSON: {e}"))?;
        if resp.ok {
            Ok(resp.payload.unwrap_or(Value::Null))
        } else {
            Err(resp
                .error
                .unwrap_or_else(|| "Service rejected command".to_string()))
        }
    })
    .await
    .map_err(|_| format!("Timed out waiting for ApexOptService on {PIPE_NAME}"))?
}

#[cfg(not(windows))]
pub async fn send_pipe_request(_request: Value) -> Result<Value, String> {
    Err("ApexOptService Named Pipe is available only on Windows 10/11.".to_string())
}

pub async fn query_service_status() -> ServiceStatusPayload {
    match send_pipe_request(serde_json::json!({ "op": "service_status" })).await {
        Ok(val) => serde_json::from_value(val).unwrap_or(ServiceStatusPayload {
            connected: true,
            pipe_path: PIPE_NAME.to_string(),
            protocol_version: PROTOCOL_VERSION,
            service_version: None,
            error: None,
        }),
        Err(err) => ServiceStatusPayload {
            connected: false,
            pipe_path: PIPE_NAME.to_string(),
            protocol_version: PROTOCOL_VERSION,
            service_version: None,
            error: Some(err),
        },
    }
}
