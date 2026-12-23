//! Ed25519 self-signed identity generation, real SPKI SHA-256 pinning, SAS derivation,
//! atomic pin persistence, and TLS 1.3-only mutual TLS (`rustls` 0.23) verifiers.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::{Arc, RwLock};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use rcgen::{
    date_time_ymd, CertificateParams, DistinguishedName as RcgenDistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls13_signature, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error as RustlsError,
    ServerConfig, SignatureScheme,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use x509_parser::prelude::parse_x509_certificate;
use zeroize::Zeroizing;

use crate::error::OptError;
use crate::protocol::validate_display_metadata;

/// ALPN protocol identifier negotiated over ApexOpt mTLS 1.3 connections.
pub const ALPN_APEXOPT_V1: &[u8] = b"apexopt-v1";

/// Domain separator for 6-digit Short Authentication String (SAS) derivation.
const SAS_DOMAIN_SEPARATOR: &[u8] = b"apexopt-sas-v1\0";

/// Ed25519 public key OID (`1.3.101.112`).
const OID_ED25519: &str = "1.3.101.112";

/// Local device identity backed by an Ed25519 self-signed X.509 certificate.
///
/// The private key is kept inside `Zeroizing<Vec<u8>>` and redacted from `Debug`.
pub struct DeviceIdentity {
    pub opaque_id: String,
    pub cert_der: Vec<u8>,
    pub cert_pem: String,
    private_key_pkcs8_der: Zeroizing<Vec<u8>>,
    pub spki_sha256: String,
}

impl fmt::Debug for DeviceIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceIdentity")
            .field("opaque_id", &self.opaque_id)
            .field("cert_der_len", &self.cert_der.len())
            .field("private_key_pkcs8_der", &"[REDACTED]")
            .field("spki_sha256", &self.spki_sha256)
            .finish()
    }
}

#[derive(Serialize)]
struct IdentityExportBorrow<'a> {
    opaque_id: &'a str,
    cert_pem: &'a str,
    cert_der_b64: &'a str,
    private_key_pkcs8_der_b64: &'a str,
    spki_sha256: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentityExportOwned {
    opaque_id: String,
    cert_pem: String,
    cert_der_b64: String,
    private_key_pkcs8_der_b64: String,
    spki_sha256: String,
}

impl DeviceIdentity {
    /// Borrow the raw PKCS#8 DER private key bytes.
    pub fn private_key_pkcs8_der(&self) -> &[u8] {
        &self.private_key_pkcs8_der
    }

    /// Serialize this identity into JSON suitable for secure platform keystore storage.
    pub fn to_export_json(&self) -> Result<String, OptError> {
        let cert_der_b64 = BASE64_STANDARD.encode(&self.cert_der);
        let key_der_b64 =
            Zeroizing::new(BASE64_STANDARD.encode(self.private_key_pkcs8_der.as_slice()));
        let export = IdentityExportBorrow {
            opaque_id: &self.opaque_id,
            cert_pem: &self.cert_pem,
            cert_der_b64: &cert_der_b64,
            private_key_pkcs8_der_b64: key_der_b64.as_str(),
            spki_sha256: &self.spki_sha256,
        };
        serde_json::to_string(&export).map_err(|e| OptError::Serialization(e.to_string()))
    }

    /// Restore and validate an identity from JSON produced by [`Self::to_export_json`].
    pub fn from_export_json(json: &str) -> Result<Self, OptError> {
        let parsed: IdentityExportOwned =
            serde_json::from_str(json).map_err(|e| OptError::Serialization(e.to_string()))?;
        validate_opaque_id(&parsed.opaque_id)?;
        let cert_der = BASE64_STANDARD
            .decode(parsed.cert_der_b64.as_bytes())
            .map_err(|e| OptError::Crypto(format!("Invalid cert_der_b64: {e}")))?;
        let key_b64 = Zeroizing::new(parsed.private_key_pkcs8_der_b64);
        let key_der =
            Zeroizing::new(BASE64_STANDARD.decode(key_b64.as_bytes()).map_err(|e| {
                OptError::Crypto(format!("Invalid private_key_pkcs8_der_b64: {e}"))
            })?);
        if key_der.is_empty() {
            return Err(OptError::Crypto(
                "Private key PKCS#8 DER must not be empty".to_string(),
            ));
        }
        let actual_spki = cert_spki_sha256(&cert_der)?;
        if !verify_spki_pin(&parsed.spki_sha256, &actual_spki) {
            return Err(OptError::PinMismatch {
                expected: parsed.spki_sha256,
                actual: actual_spki,
            });
        }
        Ok(Self {
            opaque_id: parsed.opaque_id,
            cert_der,
            cert_pem: parsed.cert_pem,
            private_key_pkcs8_der: key_der,
            spki_sha256: actual_spki,
        })
    }

    fn cert_chain(&self) -> Vec<CertificateDer<'static>> {
        vec![CertificateDer::from(self.cert_der.clone())]
    }

    fn private_key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            self.private_key_pkcs8_der.to_vec(),
        ))
    }
}

/// Validate that a certificate Common Name identifier is strictly opaque (CWE-348 prevention).
pub fn validate_opaque_id(opaque_id: &str) -> Result<(), OptError> {
    if opaque_id.is_empty() || opaque_id.len() > 64 {
        return Err(OptError::Crypto(
            "opaque_id length must be within 1..=64 ASCII characters".to_string(),
        ));
    }
    if !opaque_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(OptError::Crypto(
            "opaque_id must contain only ASCII alphanumeric, '-', or '_' (no device names)"
                .to_string(),
        ));
    }
    Ok(())
}

/// Generate a fresh Ed25519 self-signed X.509 certificate for `common_name_opaque_id`.
///
/// SECURITY (CWE-348): Pass an opaque UUID/device identifier, never a human-readable
/// device name or OS hostname, so zero identifying metadata leaks during the TLS handshake.
pub fn generate_identity(common_name_opaque_id: &str) -> Result<DeviceIdentity, OptError> {
    validate_opaque_id(common_name_opaque_id)?;

    let key_pair = KeyPair::generate_for(&rcgen::PKCS_ED25519)
        .map_err(|e| OptError::Crypto(format!("Ed25519 key generation failed: {e}")))?;

    let san = format!("{common_name_opaque_id}.apexopt.invalid");
    let mut params = CertificateParams::new(vec![san])
        .map_err(|e| OptError::Crypto(format!("Certificate parameter error: {e}")))?;
    params.not_before = date_time_ymd(2024, 1, 1);
    params.not_after = date_time_ymd(2040, 1, 1);
    let mut dn = RcgenDistinguishedName::new();
    dn.push(DnType::CommonName, common_name_opaque_id);
    params.distinguished_name = dn;
    params.is_ca = IsCa::NoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];

    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| OptError::Crypto(format!("Certificate self-signing failed: {e}")))?;

    let cert_der = cert.der().to_vec();
    let cert_pem = cert.pem();
    let private_key_pkcs8_der = Zeroizing::new(key_pair.serialize_der());
    let spki_sha256 = cert_spki_sha256(&cert_der)?;

    Ok(DeviceIdentity {
        opaque_id: common_name_opaque_id.to_string(),
        cert_der,
        cert_pem,
        private_key_pkcs8_der,
        spki_sha256,
    })
}

/// Extract the DER-encoded `SubjectPublicKeyInfo` from an X.509 certificate and compute
/// its lowercase SHA-256 hex fingerprint.
pub fn cert_spki_sha256(cert_der: &[u8]) -> Result<String, OptError> {
    let (rem, cert) = parse_x509_certificate(cert_der)
        .map_err(|e| OptError::CertificateInvalid(format!("X.509 DER parse failed: {e}")))?;
    if !rem.is_empty() {
        return Err(OptError::CertificateInvalid(
            "Unexpected trailing bytes after X.509 certificate DER".to_string(),
        ));
    }
    let spki_raw = cert.tbs_certificate.subject_pki.raw;
    let digest = Sha256::digest(spki_raw);
    Ok(hex::encode(digest))
}

/// Decode a strict 64-character hex SHA-256 SPKI pin into raw bytes.
pub fn decode_spki_pin(pin_hex: &str) -> Result<[u8; 32], OptError> {
    if pin_hex.len() != 64 {
        return Err(OptError::Crypto(
            "SPKI SHA-256 pin must be exactly 64 hex characters".to_string(),
        ));
    }
    let decoded = hex::decode(pin_hex)
        .map_err(|e| OptError::Crypto(format!("Invalid hex in SPKI pin: {e}")))?;
    let bytes: [u8; 32] = decoded
        .try_into()
        .map_err(|_| OptError::Crypto("SPKI SHA-256 pin must decode to 32 bytes".to_string()))?;
    Ok(bytes)
}

/// Verify two SHA-256 SPKI hex fingerprints using constant-time byte comparison.
pub fn verify_spki_pin(expected_hex: &str, actual_hex: &str) -> bool {
    let (Ok(expected), Ok(actual)) = (decode_spki_pin(expected_hex), decode_spki_pin(actual_hex))
    else {
        return false;
    };
    bool::from(expected.ct_eq(&actual))
}

/// Derive an order-independent, zero-padded 6-digit Short Authentication String (SAS).
pub fn compute_sas_6digit(local_pin_hex: &str, peer_pin_hex: &str) -> Result<String, OptError> {
    let local = decode_spki_pin(local_pin_hex)?;
    let peer = decode_spki_pin(peer_pin_hex)?;
    let (first, second) = if local <= peer {
        (local, peer)
    } else {
        (peer, local)
    };
    let mut hasher = Sha256::new();
    hasher.update(SAS_DOMAIN_SEPARATOR);
    hasher.update(first);
    hasher.update(second);
    let digest = hasher.finalize();
    let num = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % 1_000_000;
    Ok(format!("{num:06}"))
}

/// Record of a TOFU-pinned peer stored in [`PinStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedPeer {
    pub opaque_id: String,
    pub spki_sha256: String,
    /// Populated ONLY after mTLS 1.3 authentication (CWE-348 prevention).
    pub display_name: Option<String>,
    pub pinned_at_unix: i64,
    pub last_seen_unix: i64,
    pub revoked: bool,
}

/// Persistent TOFU peer certificate pin store keyed by opaque peer ID.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinStore {
    peers: BTreeMap<String, PinnedPeer>,
}

impl PinStore {
    /// Create an empty pin store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert or update a pinned peer after validating its opaque ID and SPKI pin.
    pub fn pin_peer(&mut self, mut peer: PinnedPeer) -> Result<(), OptError> {
        validate_opaque_id(&peer.opaque_id)?;
        let normalized_pin = hex::encode(decode_spki_pin(&peer.spki_sha256)?);
        if let Some(ref name) = peer.display_name {
            validate_display_metadata("pinned_peer.display_name", name, 128)?;
        }
        peer.spki_sha256 = normalized_pin;
        self.peers.insert(peer.opaque_id.clone(), peer);
        Ok(())
    }

    /// Returns `true` if `spki_sha256` matches an active (non-revoked) pinned peer
    /// using constant-time comparison across all entries.
    pub fn is_spki_trusted(&self, spki_sha256: &str) -> bool {
        let Ok(candidate) = decode_spki_pin(spki_sha256) else {
            return false;
        };
        let mut matched = false;
        for peer in self.peers.values() {
            if peer.revoked {
                continue;
            }
            if let Ok(pinned) = decode_spki_pin(&peer.spki_sha256) {
                matched |= bool::from(pinned.ct_eq(&candidate));
            }
        }
        matched
    }

    /// Look up a peer by opaque ID.
    pub fn get_by_id(&self, opaque_id: &str) -> Option<&PinnedPeer> {
        self.peers.get(opaque_id)
    }

    /// Look up an active peer by SPKI SHA-256 fingerprint using constant-time matching.
    pub fn get_by_spki(&self, spki_sha256: &str) -> Option<&PinnedPeer> {
        let candidate = decode_spki_pin(spki_sha256).ok()?;
        let mut found = None;
        for peer in self.peers.values() {
            if let Ok(pinned) = decode_spki_pin(&peer.spki_sha256) {
                if bool::from(pinned.ct_eq(&candidate)) {
                    found = Some(peer);
                }
            }
        }
        found
    }

    /// Mark a peer as revoked. Returns `true` if the peer existed.
    pub fn revoke(&mut self, opaque_id: &str) -> bool {
        if let Some(peer) = self.peers.get_mut(opaque_id) {
            peer.revoked = true;
            true
        } else {
            false
        }
    }

    /// List all active (non-revoked) pinned peers.
    pub fn list_active(&self) -> Vec<&PinnedPeer> {
        self.peers.values().filter(|p| !p.revoked).collect()
    }

    /// Serialize the store to pretty JSON.
    pub fn to_json(&self) -> Result<String, OptError> {
        serde_json::to_string_pretty(self).map_err(|e| OptError::Serialization(e.to_string()))
    }

    /// Deserialize and validate a pin store from JSON.
    pub fn from_json(json: &str) -> Result<Self, OptError> {
        let raw: Self =
            serde_json::from_str(json).map_err(|e| OptError::Serialization(e.to_string()))?;
        let mut validated = Self::new();
        for (key, peer) in raw.peers {
            if key != peer.opaque_id {
                return Err(OptError::Protocol(
                    "PinStore key does not match peer.opaque_id".to_string(),
                ));
            }
            validated.pin_peer(peer)?;
        }
        Ok(validated)
    }

    /// Atomically persist the pin store to `path` using a sibling temporary file,
    /// restrictive `0600` permissions on Unix, `sync_all`, and rename.
    pub fn save_atomic(&self, path: &Path) -> Result<(), OptError> {
        let content = self.to_json()?;
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| OptError::Io(e.to_string()))?;
        }
        let tmp_name = format!(
            ".{}.tmp-{}",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("pinstore"),
            uuid::Uuid::new_v4()
        );
        let tmp_path = parent.join(tmp_name);

        let write_result = (|| -> Result<(), OptError> {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts
                .open(&tmp_path)
                .map_err(|e| OptError::Io(e.to_string()))?;
            file.write_all(content.as_bytes())
                .map_err(|e| OptError::Io(e.to_string()))?;
            file.sync_all().map_err(|e| OptError::Io(e.to_string()))?;
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }

        if let Err(e) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(OptError::Io(e.to_string()));
        }
        Ok(())
    }

    /// Load and validate a pin store from `path`.
    pub fn load_from_file(path: &Path) -> Result<Self, OptError> {
        let content = fs::read_to_string(path).map_err(|e| OptError::Io(e.to_string()))?;
        Self::from_json(&content)
    }
}

/// Validate that a peer leaf certificate is a single, valid, non-expired Ed25519 X.509 cert
/// and return its real SPKI SHA-256 hex fingerprint.
fn validate_leaf_cert(
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    now: UnixTime,
) -> Result<String, RustlsError> {
    if !intermediates.is_empty() {
        return Err(RustlsError::InvalidCertificate(
            CertificateError::BadEncoding,
        ));
    }
    let (rem, cert) = parse_x509_certificate(end_entity.as_ref())
        .map_err(|_| RustlsError::InvalidCertificate(CertificateError::BadEncoding))?;
    if !rem.is_empty() {
        return Err(RustlsError::InvalidCertificate(
            CertificateError::BadEncoding,
        ));
    }
    let now_ts = i64::try_from(now.as_secs())
        .map_err(|_| RustlsError::InvalidCertificate(CertificateError::Expired))?;
    let validity = cert.validity();
    if now_ts < validity.not_before.timestamp() {
        return Err(RustlsError::InvalidCertificate(
            CertificateError::NotValidYet,
        ));
    }
    if now_ts > validity.not_after.timestamp() {
        return Err(RustlsError::InvalidCertificate(CertificateError::Expired));
    }
    let alg_oid = cert
        .tbs_certificate
        .subject_pki
        .algorithm
        .algorithm
        .to_id_string();
    if alg_oid != OID_ED25519 {
        return Err(RustlsError::InvalidCertificate(
            CertificateError::BadEncoding,
        ));
    }
    let digest = Sha256::digest(cert.tbs_certificate.subject_pki.raw);
    Ok(hex::encode(digest))
}

/// `rustls` 0.23 server certificate verifier enforcing strict constant-time SPKI SHA-256 pinning.
#[derive(Debug)]
pub struct PinnedServerCertVerifier {
    expected_spki: [u8; 32],
    supported_algos: WebPkiSupportedAlgorithms,
}

impl PinnedServerCertVerifier {
    /// Construct a verifier that accepts only the server presenting `expected_spki_sha256`.
    pub fn new(
        expected_spki_sha256: &str,
        supported_algos: WebPkiSupportedAlgorithms,
    ) -> Result<Self, OptError> {
        let expected_spki = decode_spki_pin(expected_spki_sha256)?;
        Ok(Self {
            expected_spki,
            supported_algos,
        })
    }
}

impl ServerCertVerifier for PinnedServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let actual_hex = validate_leaf_cert(end_entity, intermediates, now)?;
        let actual = decode_spki_pin(&actual_hex)
            .map_err(|_| RustlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        if bool::from(self.expected_spki.ct_eq(&actual)) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(RustlsError::InvalidCertificate(
                CertificateError::UnknownIssuer,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Err(RustlsError::General(
            "TLS 1.2 is forbidden; mTLS 1.3 is required".to_string(),
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(message, cert, dss, &self.supported_algos)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported_algos.supported_schemes()
    }
}

/// Client authentication policy enforced by [`PinnedClientCertVerifier`].
#[derive(Debug)]
pub enum ClientAuthMode {
    /// Reject every client whose SPKI SHA-256 is not actively pinned in the store.
    Pinned(Arc<RwLock<PinStore>>),
    /// Allow a valid self-signed Ed25519 client certificate during a short-lived pairing
    /// window so the server can validate the single-use `PairingToken` inside TLS 1.3.
    PairingWindow { active_until_unix: i64 },
}

/// `rustls` 0.23 client certificate verifier enforcing mandatory mTLS 1.3 client certificates.
#[derive(Debug)]
pub struct PinnedClientCertVerifier {
    mode: ClientAuthMode,
    supported_algos: WebPkiSupportedAlgorithms,
}

impl PinnedClientCertVerifier {
    /// Create a verifier requiring clients to be actively pinned in `pin_store`.
    pub fn new_pinned(
        pin_store: Arc<RwLock<PinStore>>,
        supported_algos: WebPkiSupportedAlgorithms,
    ) -> Self {
        Self {
            mode: ClientAuthMode::Pinned(pin_store),
            supported_algos,
        }
    }

    /// Create a verifier permitting unpinned clients strictly until `active_until_unix`.
    ///
    /// Callers MUST verify a single-use CSPRNG pairing token inside the established
    /// TLS 1.3 session before pinning the client or accepting any RPC command.
    pub fn new_pairing(active_until_unix: i64, supported_algos: WebPkiSupportedAlgorithms) -> Self {
        Self {
            mode: ClientAuthMode::PairingWindow { active_until_unix },
            supported_algos,
        }
    }
}

impl ClientCertVerifier for PinnedClientCertVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, RustlsError> {
        let actual_hex = validate_leaf_cert(end_entity, intermediates, now)?;
        match &self.mode {
            ClientAuthMode::Pinned(store) => {
                let guard = store
                    .read()
                    .map_err(|_| RustlsError::General("PinStore lock poisoned".to_string()))?;
                if guard.is_spki_trusted(&actual_hex) {
                    Ok(ClientCertVerified::assertion())
                } else {
                    Err(RustlsError::InvalidCertificate(
                        CertificateError::UnknownIssuer,
                    ))
                }
            }
            ClientAuthMode::PairingWindow { active_until_unix } => {
                let now_ts = i64::try_from(now.as_secs())
                    .map_err(|_| RustlsError::InvalidCertificate(CertificateError::Expired))?;
                if now_ts <= *active_until_unix {
                    Ok(ClientCertVerified::assertion())
                } else {
                    Err(RustlsError::InvalidCertificate(
                        CertificateError::UnknownIssuer,
                    ))
                }
            }
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Err(RustlsError::General(
            "TLS 1.2 is forbidden; mTLS 1.3 is required".to_string(),
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(message, cert, dss, &self.supported_algos)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported_algos.supported_schemes()
    }
}

/// Build a `rustls::ServerConfig` strictly locked to TLS 1.3 with mandatory mTLS.
pub fn build_mtls_server_config(
    identity: &DeviceIdentity,
    verifier: Arc<PinnedClientCertVerifier>,
) -> Result<Arc<ServerConfig>, OptError> {
    // `ring` is kept intentionally for compact Android NDK cross-compilation (16 KB aligned).
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| OptError::Tls(format!("TLS 1.3 configuration error: {e}")))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(identity.cert_chain(), identity.private_key())
        .map_err(|e| OptError::Tls(format!("Server certificate configuration error: {e}")))?;
    config.alpn_protocols = vec![ALPN_APEXOPT_V1.to_vec()];
    Ok(Arc::new(config))
}

/// Build a `rustls::ClientConfig` strictly locked to TLS 1.3 with mandatory mTLS
/// and constant-time server SPKI SHA-256 pinning.
pub fn build_mtls_client_config(
    identity: &DeviceIdentity,
    expected_server_spki_sha256: &str,
) -> Result<Arc<ClientConfig>, OptError> {
    // `ring` is kept intentionally for compact Android NDK cross-compilation (16 KB aligned).
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(PinnedServerCertVerifier::new(
        expected_server_spki_sha256,
        provider.signature_verification_algorithms,
    )?);
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| OptError::Tls(format!("TLS 1.3 configuration error: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(identity.cert_chain(), identity.private_key())
        .map_err(|e| OptError::Tls(format!("Client certificate configuration error: {e}")))?;
    config.alpn_protocols = vec![ALPN_APEXOPT_V1.to_vec()];
    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_generation_and_real_spki_pinning() {
        let id = generate_identity("peer-00112233").expect("generate identity");
        assert_eq!(id.spki_sha256.len(), 64);
        assert_eq!(
            cert_spki_sha256(&id.cert_der).expect("recompute spki"),
            id.spki_sha256
        );
        assert!(verify_spki_pin(
            &id.spki_sha256,
            &id.spki_sha256.to_uppercase()
        ));
        let wrong = "0".repeat(64);
        assert!(!verify_spki_pin(&id.spki_sha256, &wrong));
        assert!(!verify_spki_pin("not-hex", &id.spki_sha256));

        // Reject human-readable device names with spaces in opaque CN.
        assert!(generate_identity("Piyush's Gaming PC").is_err());

        // Export/import round-trip preserves SPKI and key material.
        let exported = id.to_export_json().expect("export json");
        let restored = DeviceIdentity::from_export_json(&exported).expect("restore json");
        assert_eq!(restored.spki_sha256, id.spki_sha256);
        assert_eq!(restored.opaque_id, id.opaque_id);
        assert_eq!(restored.private_key_pkcs8_der(), id.private_key_pkcs8_der());
    }

    #[test]
    fn sas_code_is_order_independent_and_six_digits() {
        let a = generate_identity("node-a").expect("id a");
        let b = generate_identity("node-b").expect("id b");
        let sas_ab = compute_sas_6digit(&a.spki_sha256, &b.spki_sha256).expect("sas ab");
        let sas_ba = compute_sas_6digit(&b.spki_sha256, &a.spki_sha256).expect("sas ba");
        assert_eq!(sas_ab, sas_ba);
        assert_eq!(sas_ab.len(), 6);
        assert!(sas_ab.bytes().all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn pin_store_trust_and_revoke() {
        let id = generate_identity("phone-1").expect("id");
        let mut store = PinStore::new();
        assert!(!store.is_spki_trusted(&id.spki_sha256));
        store
            .pin_peer(PinnedPeer {
                opaque_id: id.opaque_id.clone(),
                spki_sha256: id.spki_sha256.clone(),
                display_name: None,
                pinned_at_unix: 1000,
                last_seen_unix: 1000,
                revoked: false,
            })
            .expect("pin peer");
        assert!(store.is_spki_trusted(&id.spki_sha256));
        assert!(store.revoke(&id.opaque_id));
        assert!(!store.is_spki_trusted(&id.spki_sha256));
        let json = store.to_json().expect("serialize");
        let loaded = PinStore::from_json(&json).expect("deserialize");
        assert!(!loaded.is_spki_trusted(&id.spki_sha256));
    }
}
