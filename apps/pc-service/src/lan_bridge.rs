//! Opt-in zero-cloud mTLS 1.3 LAN companion bridge (`_apexopt._tcp.local.`).
//!
//! Security properties:
//! - Disabled by default until explicitly enabled by the desktop user.
//! - Uses mutually authenticated TLS 1.3 with Ed25519 self-signed X.509 certificates
//!   and constant-time SPKI SHA-256 TOFU pinning from `opt_core::crypto`.
//! - Discovery beacons (mDNS + UDP port 49492) and QR URIs contain ZERO device names,
//!   hostnames, or OS versions — `HelloPayload` is exchanged strictly inside TLS 1.3
//!   to prevent pre-auth spoofing (CWE-348).

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use chrono::Utc;
use opt_core::crypto::{
    build_mtls_server_config, compute_sas_6digit, generate_identity, DeviceIdentity, PinStore,
    PinnedClientCertVerifier,
};
use opt_core::discovery::{
    encode_udp_beacon, is_lan_routable_ip, DiscoveryBeacon, MdnsAdvertiser, DEFAULT_TLS_PORT,
    DEFAULT_UDP_PORT,
};
use opt_core::pairing::{
    encode_pairing_uri, PairingPayload, PairingToken, DEFAULT_PAIRING_TTL_SECS,
};
use opt_core::protocol::{HelloPayload, RpcRequest, RpcResponse, PROTOCOL_VERSION};
use opt_core::transport::{
    mtls_accept, perform_hello_server, recv_rpc_request, send_rpc_response, DEFAULT_IO_TIMEOUT,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::watch;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum LanBridgeError {
    #[error("core protocol/crypto error: {0}")]
    Core(#[from] opt_core::OptError),
    #[error("LAN bridge I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("LAN bridge state error: {0}")]
    State(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairedDeviceView {
    pub device_id: String,
    pub label: String,
    pub spki_fingerprint: String,
    pub paired_at_utc: String,
    pub last_seen_utc: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanBridgeStatus {
    pub enabled: bool,
    pub tls_port: u16,
    pub udp_port: u16,
    pub pairing_uri: Option<String>,
    pub sas_code: Option<String>,
    pub local_fingerprint: Option<String>,
    pub paired_devices: Vec<PairedDeviceView>,
}

/// Callback implemented by `ServiceState` to serve strictly typed `RpcRequest` commands over mTLS 1.3.
pub type RpcDispatchFn = Arc<dyn Fn(&str, RpcRequest) -> RpcResponse + Send + Sync>;

struct BridgeRuntime {
    shutdown_tx: watch::Sender<bool>,
    mdns: Option<MdnsAdvertiser>,
    pairing_uri: String,
    sas_hint: Option<String>,
}

/// Stateful controller for the opt-in encrypted LAN companion server.
pub struct LanBridgeController {
    data_dir: PathBuf,
    opaque_id: String,
    identity: Mutex<Option<Arc<DeviceIdentity>>>,
    pin_store: Arc<RwLock<PinStore>>,
    runtime: Mutex<Option<BridgeRuntime>>,
}

impl LanBridgeController {
    pub fn default_program_data() -> Self {
        let base = std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        Self::new(base.join("ApexOpt").join("lan"))
    }

    pub fn new(data_dir: PathBuf) -> Self {
        let opaque_id = format!("pc-{}", Uuid::new_v4().simple());
        let pins = load_pin_store(&data_dir.join("pins.json")).unwrap_or_default();
        Self {
            data_dir,
            opaque_id,
            identity: Mutex::new(None),
            pin_store: Arc::new(RwLock::new(pins)),
            runtime: Mutex::new(None),
        }
    }

    fn ensure_identity(&self) -> Result<Arc<DeviceIdentity>, LanBridgeError> {
        let mut guard = self
            .identity
            .lock()
            .map_err(|_| LanBridgeError::State("identity lock poisoned".into()))?;
        if let Some(ref existing) = *guard {
            return Ok(Arc::clone(existing));
        }
        let id_path = self.data_dir.join("identity.json");
        let loaded = if id_path.exists() {
            std::fs::read_to_string(&id_path)
                .ok()
                .and_then(|s| DeviceIdentity::from_export_json(&s).ok())
        } else {
            None
        };
        let identity = Arc::new(match loaded {
            Some(id) => id,
            None => {
                let fresh = generate_identity(&self.opaque_id)?;
                if let Err(e) = std::fs::create_dir_all(&self.data_dir) {
                    tracing::warn!(error = %e, "Failed to create LAN identity dir");
                } else if let Ok(json) = fresh.to_export_json() {
                    let _ = std::fs::write(&id_path, json);
                }
                fresh
            }
        });
        *guard = Some(Arc::clone(&identity));
        Ok(identity)
    }

    pub fn status(&self) -> LanBridgeStatus {
        let local_fp = self
            .identity
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|i| i.spki_sha256.clone()));
        let (enabled, pairing_uri, sas_code) = self
            .runtime
            .lock()
            .ok()
            .map(|g| match g.as_ref() {
                Some(rt) => (true, Some(rt.pairing_uri.clone()), rt.sas_hint.clone()),
                None => (false, None, None),
            })
            .unwrap_or((false, None, None));
        let paired_devices = self
            .pin_store
            .read()
            .map(|store| {
                store
                    .list_active()
                    .into_iter()
                    .map(|p| PairedDeviceView {
                        device_id: p.opaque_id.clone(),
                        label: p
                            .display_name
                            .clone()
                            .unwrap_or_else(|| "Paired Android Device".to_string()),
                        spki_fingerprint: p.spki_sha256.clone(),
                        paired_at_utc: p.pinned_at_unix.to_string(),
                        last_seen_utc: None,
                    })
                    .collect()
            })
            .unwrap_or_default();

        LanBridgeStatus {
            enabled,
            tls_port: DEFAULT_TLS_PORT,
            udp_port: DEFAULT_UDP_PORT,
            pairing_uri,
            sas_code,
            local_fingerprint: local_fp,
            paired_devices,
        }
    }

    pub fn set_enabled(
        &self,
        enabled: bool,
        dispatch: RpcDispatchFn,
    ) -> Result<LanBridgeStatus, LanBridgeError> {
        if !enabled {
            self.stop()?;
            return Ok(self.status());
        }
        if self
            .runtime
            .lock()
            .map_err(|_| LanBridgeError::State("runtime lock poisoned".into()))?
            .is_some()
        {
            return Ok(self.status());
        }

        let identity = self.ensure_identity()?;
        let now_unix = Utc::now().timestamp();
        let token = PairingToken::generate(now_unix, DEFAULT_PAIRING_TTL_SECS)?;
        let lan_ip = detect_lan_ipv4().unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));

        let payload = PairingPayload {
            version: PROTOCOL_VERSION,
            ip: lan_ip,
            port: DEFAULT_TLS_PORT,
            spki_sha256: identity.spki_sha256.clone(),
            token_hex: token.token_hex(),
            expires_at_unix: token.expires_at_unix(),
        };
        let pairing_uri = encode_pairing_uri(&payload)?;
        let sas_hint = compute_sas_6digit(&identity.spki_sha256, &identity.spki_sha256).ok();

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mdns = MdnsAdvertiser::start(&self.opaque_id, DEFAULT_TLS_PORT).ok();
        let pin_store = Arc::clone(&self.pin_store);
        let local_id_for_server = Arc::clone(&identity);
        let opaque_id = self.opaque_id.clone();

        tokio::spawn(async move {
            let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), DEFAULT_TLS_PORT);
            let listener = match TcpListener::bind(bind_addr).await {
                Ok(l) => l,
                Err(e) => {
                    tracing::error!(error = %e, "Failed to bind mTLS LAN listener");
                    return;
                }
            };
            tracing::info!(
                port = DEFAULT_TLS_PORT,
                "mTLS 1.3 LAN companion listener active"
            );

            #[allow(deprecated)]
            let provider = rustls::crypto::ring::default_provider();
            let verifier = Arc::new(PinnedClientCertVerifier::new_pinned(
                Arc::clone(&pin_store),
                provider.signature_verification_algorithms,
            ));
            let tls_cfg = match build_mtls_server_config(&local_id_for_server, verifier) {
                Ok(c) => c,
                Err(e) => {
                    tracing::error!(error = %e, "Failed to build mTLS 1.3 server config");
                    return;
                }
            };

            let mut rx = shutdown_rx.clone();
            // Spawn periodic metadata-free UDP broadcast fallback beacon.
            let mut udp_rx = shutdown_rx;
            let beacon_nonce = Uuid::new_v4().simple().to_string()[..12].to_string();
            tokio::spawn(async move {
                run_udp_beacon_loop(DEFAULT_TLS_PORT, beacon_nonce, &mut udp_rx).await;
            });

            loop {
                let accepted = tokio::select! {
                    res = listener.accept() => res,
                    _ = rx.changed() => break,
                };
                let Ok((tcp, peer_addr)) = accepted else {
                    continue;
                };
                let cfg = Arc::clone(&tls_cfg);
                let disp = Arc::clone(&dispatch);
                let server_opaque = opaque_id.clone();
                let mut conn_rx = rx.clone();

                tokio::spawn(async move {
                    let mut session = match mtls_accept(tcp, cfg, DEFAULT_IO_TIMEOUT).await {
                        Ok(s) => s,
                        Err(e) => {
                            tracing::debug!(%peer_addr, error = %e, "Rejected unpinned or invalid mTLS peer");
                            return;
                        }
                    };
                    let local_hello = HelloPayload {
                        device_name: host_display_name(),
                        os_version: format!("Windows ({})", std::env::consts::ARCH),
                        hostname: server_opaque,
                        app_version: env!("CARGO_PKG_VERSION").to_string(),
                        protocol_version: PROTOCOL_VERSION,
                        session_nonce: session.session_nonce.clone(),
                    };
                    let Ok(peer_hello) =
                        perform_hello_server(&mut session, &local_hello, DEFAULT_IO_TIMEOUT).await
                    else {
                        return;
                    };
                    let actor = format!("lan:{}", peer_hello.hostname);
                    loop {
                        let req = tokio::select! {
                            r = recv_rpc_request(&mut session, DEFAULT_IO_TIMEOUT) => r,
                            _ = conn_rx.changed() => break,
                        };
                        let Ok(rpc_req) = req else {
                            break;
                        };
                        let resp = disp(&actor, rpc_req);
                        if send_rpc_response(&mut session, &resp, DEFAULT_IO_TIMEOUT)
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                });
            }
        });

        let mut rt_guard = self
            .runtime
            .lock()
            .map_err(|_| LanBridgeError::State("runtime lock poisoned".into()))?;
        *rt_guard = Some(BridgeRuntime {
            shutdown_tx,
            mdns,
            pairing_uri,
            sas_hint,
        });
        drop(rt_guard);

        Ok(self.status())
    }

    pub fn stop(&self) -> Result<(), LanBridgeError> {
        let mut rt_guard = self
            .runtime
            .lock()
            .map_err(|_| LanBridgeError::State("runtime lock poisoned".into()))?;
        if let Some(rt) = rt_guard.take() {
            let _ = rt.shutdown_tx.send(true);
            if let Some(mdns) = rt.mdns {
                let _ = mdns.shutdown();
            }
        }
        Ok(())
    }

    pub fn revoke_peer(&self, device_id: &str) -> Result<LanBridgeStatus, LanBridgeError> {
        if let Ok(mut store) = self.pin_store.write() {
            store.revoke(device_id);
            let _ = save_pin_store(&self.data_dir.join("pins.json"), &store);
        }
        Ok(self.status())
    }
}

async fn run_udp_beacon_loop(
    tls_port: u16,
    nonce_hint: String,
    shutdown_rx: &mut watch::Receiver<bool>,
) {
    let Ok(socket) = UdpSocket::bind("0.0.0.0:0") else {
        return;
    };
    let _ = socket.set_broadcast(true);
    let Ok(beacon) = DiscoveryBeacon::new(tls_port, nonce_hint) else {
        return;
    };
    let Ok(bytes) = encode_udp_beacon(&beacon) else {
        return;
    };
    let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), DEFAULT_UDP_PORT);
    let mut interval = tokio::time::interval(Duration::from_secs(5));
    loop {
        tokio::select! {
            _ = interval.tick() => {
                let _ = socket.send_to(&bytes, target);
            }
            _ = shutdown_rx.changed() => break,
        }
    }
}

fn detect_lan_ipv4() -> Option<IpAddr> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("192.0.2.1:80").ok()?;
    let ip = socket.local_addr().ok()?.ip();
    if is_lan_routable_ip(ip) {
        Some(ip)
    } else {
        None
    }
}

fn host_display_name() -> String {
    std::env::var("COMPUTERNAME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "Windows PC".to_string())
}

fn load_pin_store(path: &std::path::Path) -> Option<PinStore> {
    let raw = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

fn save_pin_store(path: &std::path::Path, store: &PinStore) -> Result<(), LanBridgeError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let json = store.to_json()?;
    std::fs::write(path, json)?;
    Ok(())
}
