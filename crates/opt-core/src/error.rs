//! Typed error hierarchy shared across Rust callers and UniFFI foreign bindings.

use thiserror::Error;

/// Unified error type for `opt-core`.
#[derive(Debug, Clone, PartialEq, Eq, Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum OptError {
    #[error("Protocol error: {0}")]
    Protocol(String),

    #[error("Frame length {len} bytes exceeds maximum allowed {max} bytes")]
    FrameTooLarge { len: u64, max: u64 },

    #[error("Incomplete frame received")]
    IncompleteFrame,

    #[error("Serialization error: {0}")]
    Serialization(String),

    #[error("Cryptography error: {0}")]
    Crypto(String),

    #[error("SPKI pin mismatch: expected {expected}, got {actual}")]
    PinMismatch { expected: String, actual: String },

    #[error("Untrusted peer certificate: {0}")]
    UntrustedPeer(String),

    #[error("Invalid certificate: {0}")]
    CertificateInvalid(String),

    #[error("TLS error: {0}")]
    Tls(String),

    #[error("Pairing error: {0}")]
    Pairing(String),

    #[error("Pairing token or URI has expired")]
    PairingExpired,

    #[error("Pairing token is invalid or already consumed")]
    PairingTokenInvalid,

    #[error("Discovery error: {0}")]
    Discovery(String),

    #[error("Invalid endpoint: {0}")]
    InvalidEndpoint(String),

    #[error("Replay or out-of-order message detected: seq {seq} <= last {last_seq}")]
    ReplayDetected { seq: u64, last_seq: u64 },

    #[error("Session nonce mismatch")]
    SessionMismatch,

    #[error("I/O error: {0}")]
    Io(String),

    #[error("Operation timed out: {0}")]
    Timeout(String),

    #[error("Not connected to a peer")]
    NotConnected,

    #[error("Internal error: {0}")]
    Internal(String),
}
