//! Async mTLS 1.3 transport helpers, TLS exporter nonce binding, and strictly
//! post-handshake `HelloPayload` exchange (CWE-348 prevention).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ProtocolVersion, ServerConfig};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream as ClientTlsStream;
use tokio_rustls::server::TlsStream as ServerTlsStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::crypto::cert_spki_sha256;
use crate::error::OptError;
use crate::protocol::{
    read_frame_async, write_frame_async, HelloPayload, RpcCommand, RpcRequest, RpcResponse,
    SessionTracker, PROTOCOL_VERSION,
};

/// RFC 8446 TLS exporter label binding application session nonces to the mTLS 1.3 session.
pub const TLS_EXPORTER_LABEL: &[u8] = b"EXPORTER-apexopt-session-v1";

/// Context passed alongside [`TLS_EXPORTER_LABEL`].
const TLS_EXPORTER_CONTEXT: &[u8] = b"rpc-v1";

/// Default TCP + TLS 1.3 handshake timeout.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Default per-frame RPC I/O timeout.
pub const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(15);

/// Established, mutually authenticated TLS 1.3 session.
///
/// Post-auth metadata exchange (`HelloPayload`) and JSON-RPC helpers are only
/// callable on values of this type, making pre-auth metadata leakage impossible
/// through the transport API.
pub struct AuthenticatedSession<S> {
    pub stream: S,
    pub peer_spki_sha256: String,
    pub session_nonce: String,
    pub tracker: SessionTracker,
}

fn finalize_tls13_exporter(
    protocol_version: Option<ProtocolVersion>,
    exporter_result: Result<[u8; 32], rustls::Error>,
) -> Result<String, OptError> {
    if protocol_version != Some(ProtocolVersion::TLSv1_3) {
        return Err(OptError::Tls(format!(
            "Expected TLS 1.3 session, negotiated {protocol_version:?}"
        )));
    }
    let material = exporter_result
        .map_err(|e| OptError::Tls(format!("TLS 1.3 exporter keying material failed: {e}")))?;
    Ok(hex::encode(material))
}

/// Establish an outbound pinned mTLS 1.3 connection to `addr`.
pub async fn mtls_connect(
    addr: SocketAddr,
    tls_config: Arc<ClientConfig>,
    connect_timeout: Duration,
) -> Result<AuthenticatedSession<ClientTlsStream<TcpStream>>, OptError> {
    let tcp = tokio::time::timeout(connect_timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| OptError::Timeout(format!("TCP connect to {addr} timed out")))?
        .map_err(|e| OptError::Io(e.to_string()))?;
    tcp.set_nodelay(true)
        .map_err(|e| OptError::Io(e.to_string()))?;

    let server_name = ServerName::IpAddress(addr.ip().into());
    let connector = TlsConnector::from(tls_config);
    let stream = tokio::time::timeout(connect_timeout, connector.connect(server_name, tcp))
        .await
        .map_err(|_| OptError::Timeout(format!("mTLS 1.3 handshake with {addr} timed out")))?
        .map_err(|e| OptError::Tls(format!("mTLS 1.3 client handshake failed: {e}")))?;

    let (peer_spki_sha256, session_nonce) = {
        let (_, conn) = stream.get_ref();
        let certs = conn.peer_certificates().ok_or_else(|| {
            OptError::UntrustedPeer("Server presented no certificate".to_string())
        })?;
        let leaf = certs.first().ok_or_else(|| {
            OptError::UntrustedPeer("Server certificate chain is empty".to_string())
        })?;
        let spki = cert_spki_sha256(leaf.as_ref())?;
        let nonce = finalize_tls13_exporter(
            conn.protocol_version(),
            conn.export_keying_material([0u8; 32], TLS_EXPORTER_LABEL, Some(TLS_EXPORTER_CONTEXT)),
        )?;
        (spki, nonce)
    };

    let tracker = SessionTracker::new(session_nonce.clone())?;
    Ok(AuthenticatedSession {
        stream,
        peer_spki_sha256,
        session_nonce,
        tracker,
    })
}

/// Accept an inbound TCP socket and complete a mandatory mTLS 1.3 server handshake.
pub async fn mtls_accept(
    tcp: TcpStream,
    tls_config: Arc<ServerConfig>,
    handshake_timeout: Duration,
) -> Result<AuthenticatedSession<ServerTlsStream<TcpStream>>, OptError> {
    tcp.set_nodelay(true)
        .map_err(|e| OptError::Io(e.to_string()))?;

    let acceptor = TlsAcceptor::from(tls_config);
    let stream = tokio::time::timeout(handshake_timeout, acceptor.accept(tcp))
        .await
        .map_err(|_| OptError::Timeout("mTLS 1.3 server handshake timed out".to_string()))?
        .map_err(|e| OptError::Tls(format!("mTLS 1.3 server handshake failed: {e}")))?;

    let (peer_spki_sha256, session_nonce) = {
        let (_, conn) = stream.get_ref();
        let certs = conn.peer_certificates().ok_or_else(|| {
            OptError::UntrustedPeer("Client presented no certificate".to_string())
        })?;
        let leaf = certs.first().ok_or_else(|| {
            OptError::UntrustedPeer("Client certificate chain is empty".to_string())
        })?;
        let spki = cert_spki_sha256(leaf.as_ref())?;
        let nonce = finalize_tls13_exporter(
            conn.protocol_version(),
            conn.export_keying_material([0u8; 32], TLS_EXPORTER_LABEL, Some(TLS_EXPORTER_CONTEXT)),
        )?;
        (spki, nonce)
    };

    let tracker = SessionTracker::new(session_nonce.clone())?;
    Ok(AuthenticatedSession {
        stream,
        peer_spki_sha256,
        session_nonce,
        tracker,
    })
}

fn bind_and_validate_local_hello(
    session_nonce: &str,
    local_hello: &HelloPayload,
) -> Result<HelloPayload, OptError> {
    let mut bound = local_hello.clone();
    bound.protocol_version = PROTOCOL_VERSION;
    bound.session_nonce = session_nonce.to_string();
    bound.validate()?;
    Ok(bound)
}

fn verify_peer_hello(session_nonce: &str, raw: &[u8]) -> Result<HelloPayload, OptError> {
    let peer: HelloPayload =
        serde_json::from_slice(raw).map_err(|e| OptError::Serialization(e.to_string()))?;
    peer.validate()?;
    let expected = session_nonce.as_bytes();
    let actual = peer.session_nonce.as_bytes();
    if expected.len() != actual.len() || !bool::from(expected.ct_eq(actual)) {
        return Err(OptError::SessionMismatch);
    }
    Ok(peer)
}

/// Exchange `HelloPayload` from client to server strictly after mTLS 1.3 authentication.
pub async fn perform_hello_client<S: AsyncRead + AsyncWrite + Unpin>(
    session: &mut AuthenticatedSession<S>,
    local_hello: &HelloPayload,
    io_timeout: Duration,
) -> Result<HelloPayload, OptError> {
    let bound = bind_and_validate_local_hello(&session.session_nonce, local_hello)?;
    let bytes = serde_json::to_vec(&bound).map_err(|e| OptError::Serialization(e.to_string()))?;
    tokio::time::timeout(io_timeout, write_frame_async(&mut session.stream, &bytes))
        .await
        .map_err(|_| OptError::Timeout("Timed out sending client hello".to_string()))??;
    let raw = tokio::time::timeout(io_timeout, read_frame_async(&mut session.stream))
        .await
        .map_err(|_| OptError::Timeout("Timed out reading server hello".to_string()))??;
    verify_peer_hello(&session.session_nonce, &raw)
}

/// Exchange `HelloPayload` from server side strictly after mTLS 1.3 authentication.
pub async fn perform_hello_server<S: AsyncRead + AsyncWrite + Unpin>(
    session: &mut AuthenticatedSession<S>,
    local_hello: &HelloPayload,
    io_timeout: Duration,
) -> Result<HelloPayload, OptError> {
    let raw = tokio::time::timeout(io_timeout, read_frame_async(&mut session.stream))
        .await
        .map_err(|_| OptError::Timeout("Timed out reading client hello".to_string()))??;
    let peer = verify_peer_hello(&session.session_nonce, &raw)?;
    let bound = bind_and_validate_local_hello(&session.session_nonce, local_hello)?;
    let bytes = serde_json::to_vec(&bound).map_err(|e| OptError::Serialization(e.to_string()))?;
    tokio::time::timeout(io_timeout, write_frame_async(&mut session.stream, &bytes))
        .await
        .map_err(|_| OptError::Timeout("Timed out sending server hello".to_string()))??;
    Ok(peer)
}

/// Send a validated, sequence-numbered JSON-RPC v1 request over an authenticated session.
pub async fn send_rpc_request<S: AsyncRead + AsyncWrite + Unpin>(
    session: &mut AuthenticatedSession<S>,
    id: String,
    command: RpcCommand,
    io_timeout: Duration,
) -> Result<u64, OptError> {
    command.validate()?;
    let seq = session.tracker.next_seq()?;
    let req = RpcRequest {
        version: PROTOCOL_VERSION,
        id,
        seq,
        session_nonce: session.session_nonce.clone(),
        command,
    };
    req.validate()?;
    let bytes = serde_json::to_vec(&req).map_err(|e| OptError::Serialization(e.to_string()))?;
    tokio::time::timeout(io_timeout, write_frame_async(&mut session.stream, &bytes))
        .await
        .map_err(|_| OptError::Timeout("Timed out sending RPC request".to_string()))??;
    Ok(seq)
}

/// Receive and validate a JSON-RPC v1 response matching `expected_id` and `expected_seq`.
pub async fn recv_rpc_response<S: AsyncRead + AsyncWrite + Unpin>(
    session: &mut AuthenticatedSession<S>,
    expected_id: &str,
    expected_seq: u64,
    io_timeout: Duration,
) -> Result<RpcResponse, OptError> {
    let raw = tokio::time::timeout(io_timeout, read_frame_async(&mut session.stream))
        .await
        .map_err(|_| OptError::Timeout("Timed out reading RPC response".to_string()))??;
    let resp: RpcResponse =
        serde_json::from_slice(&raw).map_err(|e| OptError::Serialization(e.to_string()))?;
    resp.validate()?;
    if resp.id != expected_id || resp.seq != expected_seq {
        return Err(OptError::Protocol(format!(
            "Response correlation mismatch: expected id={expected_id} seq={expected_seq}, got id={} seq={}",
            resp.id, resp.seq
        )));
    }
    Ok(resp)
}

/// Receive, validate, and replay-check a JSON-RPC v1 request on the server side.
pub async fn recv_rpc_request<S: AsyncRead + AsyncWrite + Unpin>(
    session: &mut AuthenticatedSession<S>,
    io_timeout: Duration,
) -> Result<RpcRequest, OptError> {
    let raw = tokio::time::timeout(io_timeout, read_frame_async(&mut session.stream))
        .await
        .map_err(|_| OptError::Timeout("Timed out reading RPC request".to_string()))??;
    let req: RpcRequest =
        serde_json::from_slice(&raw).map_err(|e| OptError::Serialization(e.to_string()))?;
    req.validate()?;
    session
        .tracker
        .verify_incoming(&req.session_nonce, req.seq)?;
    Ok(req)
}

/// Send a validated JSON-RPC v1 response over an authenticated session.
pub async fn send_rpc_response<S: AsyncRead + AsyncWrite + Unpin>(
    session: &mut AuthenticatedSession<S>,
    response: &RpcResponse,
    io_timeout: Duration,
) -> Result<(), OptError> {
    response.validate()?;
    let bytes = serde_json::to_vec(response).map_err(|e| OptError::Serialization(e.to_string()))?;
    tokio::time::timeout(io_timeout, write_frame_async(&mut session.stream, &bytes))
        .await
        .map_err(|_| OptError::Timeout("Timed out sending RPC response".to_string()))?
}
