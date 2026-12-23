//! Shared ApexOpt Rust core library for Windows and Android.
//!
//! Provides the versioned JSON-RPC v1 protocol, bounded length-prefixed framing,
//! Ed25519 self-signed X.509 identity generation, real SubjectPublicKeyInfo SHA-256
//! TOFU pinning, TLS 1.3-only mTLS transport with exporter-bound session nonces,
//! metadata-free mDNS / UDP discovery, explainable health scoring, and UniFFI bindings.

pub mod crypto;
pub mod discovery;
pub mod entitlements;
pub mod error;
pub mod health;
pub mod pairing;
pub mod protocol;
pub mod transport;

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::runtime::{Builder as RuntimeBuilder, Runtime};
use tokio::sync::Mutex as AsyncMutex;
use tokio_rustls::client::TlsStream as ClientTlsStream;

use crate::crypto::{
    build_mtls_client_config, compute_sas_6digit, generate_identity, DeviceIdentity,
};
use crate::discovery::{
    decode_udp_beacon, encode_udp_beacon, parse_manual_endpoint, DiscoveryBeacon,
};
pub use crate::error::OptError;
use crate::health::{compute_health_score, HealthInput};
use crate::pairing::{decode_pairing_uri, encode_pairing_uri, PairingPayload};
use crate::protocol::{
    decode_frame, encode_frame, HelloPayload, RpcCommand, RpcRequest, RpcResponse, PROTOCOL_VERSION,
};
use crate::transport::{
    mtls_connect, perform_hello_client, recv_rpc_response, send_rpc_request, AuthenticatedSession,
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_IO_TIMEOUT,
};

uniffi::setup_scaffolding!();

/// Return the semantic version of `opt-core`.
#[uniffi::export]
pub fn core_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

/// Generate a fresh Ed25519 self-signed identity for `opaque_id` and return its JSON export.
#[uniffi::export]
pub fn generate_device_identity_json(opaque_id: String) -> Result<String, OptError> {
    let identity = generate_identity(&opaque_id)?;
    identity.to_export_json()
}

/// Compute the order-independent 6-digit SAS verification code from two SPKI SHA-256 hex pins.
#[uniffi::export]
pub fn compute_pairing_sas(
    local_pin_hex: String,
    peer_pin_hex: String,
) -> Result<String, OptError> {
    compute_sas_6digit(&local_pin_hex, &peer_pin_hex)
}

/// Build a validated, metadata-free `apexopt://pair?...` QR pairing URI.
#[uniffi::export]
pub fn build_pairing_qr_uri(
    ip: String,
    port: u16,
    spki_sha256: String,
    token_hex: String,
    expires_at_unix: i64,
) -> Result<String, OptError> {
    let parsed_ip: IpAddr = ip
        .parse()
        .map_err(|_| OptError::Pairing("Invalid IP address literal".to_string()))?;
    let payload = PairingPayload {
        version: PROTOCOL_VERSION,
        ip: parsed_ip,
        port,
        spki_sha256,
        token_hex,
        expires_at_unix,
    };
    encode_pairing_uri(&payload)
}

/// Parse and strictly validate an `apexopt://pair?...` URI, returning `PairingPayload` JSON.
#[uniffi::export]
pub fn parse_pairing_qr_uri(uri: String, now_unix: i64) -> Result<String, OptError> {
    let payload = decode_pairing_uri(&uri, now_unix)?;
    serde_json::to_string(&payload).map_err(|e| OptError::Serialization(e.to_string()))
}

/// Validate a JSON-encoded [`RpcRequest`] and wrap it in a length-prefixed frame.
#[uniffi::export]
pub fn encode_rpc_request_frame(request_json: String) -> Result<Vec<u8>, OptError> {
    let req: RpcRequest =
        serde_json::from_str(&request_json).map_err(|e| OptError::Serialization(e.to_string()))?;
    req.validate()?;
    let bytes = serde_json::to_vec(&req).map_err(|e| OptError::Serialization(e.to_string()))?;
    encode_frame(&bytes)
}

/// Decode a single length-prefixed frame containing a [`RpcResponse`] and return its JSON.
#[uniffi::export]
pub fn decode_rpc_response_json(frame_bytes: Vec<u8>) -> Result<String, OptError> {
    let (payload, consumed) = decode_frame(&frame_bytes)?;
    if consumed != frame_bytes.len() {
        return Err(OptError::Protocol(
            "Trailing bytes after length-prefixed RPC response frame".to_string(),
        ));
    }
    let resp: RpcResponse =
        serde_json::from_slice(&payload).map_err(|e| OptError::Serialization(e.to_string()))?;
    resp.validate()?;
    serde_json::to_string(&resp).map_err(|e| OptError::Serialization(e.to_string()))
}

/// Decode and validate a UDP discovery beacon into JSON (rejecting spoofed metadata fields).
#[uniffi::export]
pub fn decode_udp_beacon_json(beacon_bytes: Vec<u8>) -> Result<String, OptError> {
    let beacon = decode_udp_beacon(&beacon_bytes)?;
    serde_json::to_string(&beacon).map_err(|e| OptError::Serialization(e.to_string()))
}

/// Encode a minimal, metadata-free UDP discovery beacon.
#[uniffi::export]
pub fn encode_udp_beacon_json(port: u16, nonce_hint: String) -> Result<Vec<u8>, OptError> {
    let beacon = DiscoveryBeacon::new(port, nonce_hint)?;
    encode_udp_beacon(&beacon)
}

/// Validate a manually entered host/IP endpoint and return `ManualEndpoint` JSON.
#[uniffi::export]
pub fn validate_manual_host(
    input: String,
    default_port: u16,
    allow_non_private: bool,
) -> Result<String, OptError> {
    let endpoint = parse_manual_endpoint(&input, default_port, allow_non_private)?;
    serde_json::to_string(&endpoint).map_err(|e| OptError::Serialization(e.to_string()))
}

/// Compute an explainable 0–100 health score from JSON-encoded [`HealthInput`].
#[uniffi::export]
pub fn compute_health_score_uniffi(input_json: String) -> Result<String, OptError> {
    let input: HealthInput =
        serde_json::from_str(&input_json).map_err(|e| OptError::Serialization(e.to_string()))?;
    let report = compute_health_score(&input);
    serde_json::to_string(&report).map_err(|e| OptError::Serialization(e.to_string()))
}

/// Verify an offline Ed25519 license token (`AXLIC1.<payload>.<sig>`) and return
/// [`entitlements::EntitlementState`] JSON. Empty tokens return the Community Free tier.
#[uniffi::export]
pub fn verify_license_token_json(
    token: String,
    issuer_pubkey_bytes: Vec<u8>,
    now_unix: i64,
) -> Result<String, OptError> {
    let state = entitlements::verify_license_token(&token, &issuer_pubkey_bytes, now_unix)?;
    serde_json::to_string(&state).map_err(|e| OptError::Serialization(e.to_string()))
}

/// Stateful pinned mTLS 1.3 LAN client exposed to Kotlin via UniFFI.
#[derive(uniffi::Object)]
pub struct LanDeckClient {
    runtime: Runtime,
    session: AsyncMutex<Option<AuthenticatedSession<ClientTlsStream<TcpStream>>>>,
    peer_hello: Mutex<Option<HelloPayload>>,
}

#[uniffi::export]
impl LanDeckClient {
    /// Create a new client owning a lightweight current-thread Tokio runtime.
    #[uniffi::constructor]
    pub fn new() -> Result<Arc<Self>, OptError> {
        let runtime = RuntimeBuilder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| OptError::Internal(format!("Failed to initialize Tokio runtime: {e}")))?;
        Ok(Arc::new(Self {
            runtime,
            session: AsyncMutex::new(None),
            peer_hello: Mutex::new(None),
        }))
    }

    /// Connect to a pinned peer over mTLS 1.3 and exchange `HelloPayload` strictly post-auth.
    ///
    /// Returns the authenticated peer's `HelloPayload` as JSON.
    pub fn connect_and_hello(
        &self,
        host: String,
        port: u16,
        expected_server_spki_sha256: String,
        client_identity_json: String,
        local_hello_json: String,
        allow_non_private: bool,
    ) -> Result<String, OptError> {
        let endpoint = parse_manual_endpoint(&host, port, allow_non_private)?;
        let identity = DeviceIdentity::from_export_json(&client_identity_json)?;
        let local_hello: HelloPayload = serde_json::from_str(&local_hello_json)
            .map_err(|e| OptError::Serialization(e.to_string()))?;
        let tls_config = build_mtls_client_config(&identity, &expected_server_spki_sha256)?;
        let addr = SocketAddr::new(endpoint.ip, endpoint.port);

        let peer_hello = self.runtime.block_on(async {
            let mut active_session =
                mtls_connect(addr, tls_config, DEFAULT_CONNECT_TIMEOUT).await?;
            let remote =
                perform_hello_client(&mut active_session, &local_hello, DEFAULT_IO_TIMEOUT).await?;

            let mut guard = self.session.lock().await;
            if let Some(mut previous) = guard.take() {
                let _ = previous.stream.shutdown().await;
            }
            *guard = Some(active_session);
            Ok::<HelloPayload, OptError>(remote)
        })?;

        let peer_json = serde_json::to_string(&peer_hello)
            .map_err(|e| OptError::Serialization(e.to_string()))?;
        if let Ok(mut cached) = self.peer_hello.lock() {
            *cached = Some(peer_hello);
        }
        Ok(peer_json)
    }

    /// Send a strictly typed [`RpcCommand`] JSON payload and return the verified [`RpcResponse`] JSON.
    pub fn send_command_json(&self, command_json: String) -> Result<String, OptError> {
        let command: RpcCommand = serde_json::from_str(&command_json)
            .map_err(|e| OptError::Serialization(e.to_string()))?;
        command.validate()?;
        let req_id = uuid::Uuid::new_v4().to_string();

        let (resp, should_drop) = self.runtime.block_on(async {
            let mut guard = self.session.lock().await;
            let Some(active) = guard.as_mut() else {
                return (Err(OptError::NotConnected), false);
            };
            let result = async {
                let seq =
                    send_rpc_request(active, req_id.clone(), command, DEFAULT_IO_TIMEOUT).await?;
                recv_rpc_response(active, &req_id, seq, DEFAULT_IO_TIMEOUT).await
            }
            .await;

            let drop_conn = matches!(
                result,
                Err(OptError::Io(_)
                    | OptError::Tls(_)
                    | OptError::Timeout(_)
                    | OptError::SessionMismatch)
            );
            if drop_conn {
                if let Some(mut dead) = guard.take() {
                    let _ = dead.stream.shutdown().await;
                }
            }
            (result, drop_conn)
        });

        if should_drop {
            if let Ok(mut cached) = self.peer_hello.lock() {
                *cached = None;
            }
        }
        let response = resp?;
        serde_json::to_string(&response).map_err(|e| OptError::Serialization(e.to_string()))
    }

    /// Close any active mTLS 1.3 session and wipe cached peer metadata.
    pub fn disconnect(&self) {
        self.runtime.block_on(async {
            let mut guard = self.session.lock().await;
            if let Some(mut active) = guard.take() {
                let _ = active.stream.shutdown().await;
            }
        });
        if let Ok(mut cached) = self.peer_hello.lock() {
            *cached = None;
        }
    }

    /// Return the authenticated peer's cached `HelloPayload` JSON, or `NotConnected`.
    pub fn peer_device_info_json(&self) -> Result<String, OptError> {
        let guard = self
            .peer_hello
            .lock()
            .map_err(|_| OptError::Internal("Peer info lock poisoned".to_string()))?;
        let Some(ref info) = *guard else {
            return Err(OptError::NotConnected);
        };
        serde_json::to_string(info).map_err(|e| OptError::Serialization(e.to_string()))
    }

    /// Returns `true` when an authenticated peer session is currently open.
    pub fn is_connected(&self) -> bool {
        self.peer_hello
            .lock()
            .map(|guard| guard.is_some())
            .unwrap_or(false)
    }
}
