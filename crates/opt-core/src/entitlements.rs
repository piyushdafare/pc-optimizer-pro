//! Offline, zero-telemetry Ed25519 license & entitlement verifier.
//!
//! Designed for ethical Open-Core monetization:
//! - Defaults to [`LicenseTier::Free`] with all core safety, backup/restore,
//!   diagnostics, and standalone functionality unlocked.
//! - Verifies signed Pro/Team license tokens completely offline using Ed25519
//!   (`ring::signature::ED25519`) — zero background phone-home, zero DRM rootkits,
//!   zero fake expiry nags.
//! - Optional `features` allow unlocking automation, multi-PC fleet pairing,
//!   custom workload profiles, and audit/telemetry exports cleanly.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ring::signature::{UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::error::OptError;

/// Current entitlement token format version.
pub const LICENSE_FORMAT_VERSION: u32 = 1;

/// Maximum permitted raw license token length in bytes (8 KiB).
pub const MAX_LICENSE_TOKEN_BYTES: usize = 8_192;

/// Well-known feature slugs used by the ethical Open-Core tier matrix.
pub mod features {
    pub const SCHEDULED_MAINTENANCE: &str = "scheduled_maintenance";
    pub const FLEET_MULTI_PC: &str = "fleet_multi_pc";
    pub const CUSTOM_WORKLOAD_PROFILES: &str = "custom_workload_profiles";
    pub const HISTORICAL_EXPORT: &str = "historical_export";
    pub const ENCRYPTED_CONFIG_SYNC: &str = "encrypted_config_sync";
    pub const COMMERCIAL_USE: &str = "commercial_use";
}

/// Product entitlement tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LicenseTier {
    #[default]
    Free,
    ProPersonal,
    ProSuite,
    TeamMsp,
}

/// Signed claims embedded inside an offline license token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LicenseClaims {
    pub version: u32,
    pub license_id: String,
    pub tier: LicenseTier,
    pub max_pcs: u32,
    pub issued_at_unix: i64,
    /// `None` represents a perpetual / lifetime license.
    pub expires_at_unix: Option<i64>,
    pub features: Vec<String>,
    /// Optional SHA-256 hex of the buyer email (never plaintext PII required offline).
    pub holder_hash: Option<String>,
}

/// Verified runtime entitlement state returned to Windows & Android callers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntitlementState {
    pub tier: LicenseTier,
    pub active: bool,
    pub expired: bool,
    pub max_pcs: u32,
    pub license_id: Option<String>,
    pub expires_at_unix: Option<i64>,
    pub features: Vec<String>,
    pub reason: String,
}

impl EntitlementState {
    /// Default unlocked Free / Community tier (core safety + 1 paired PC included).
    pub fn free_default() -> Self {
        Self {
            tier: LicenseTier::Free,
            active: true,
            expired: false,
            max_pcs: 1,
            license_id: None,
            expires_at_unix: None,
            features: Vec::new(),
            reason: "Community Free tier (all core diagnostics, cleanup, and rollback unlocked)"
                .to_string(),
        }
    }

    /// Check whether a named Pro/Team convenience feature is active.
    pub fn has_feature(&self, feature: &str) -> bool {
        if !self.active || self.expired {
            return false;
        }
        self.features
            .iter()
            .any(|f| bool::from(f.as_bytes().ct_eq(feature.as_bytes())))
    }
}

/// Verify an offline compact license token formatted as:
/// `AXLIC1.<base64url-claims-json>.<base64url-ed25519-signature>`
///
/// Always fails closed to [`EntitlementState::free_default`] or returns an explicit
/// [`OptError`] on malformed / invalid signatures so callers never accidentally grant
/// unverified entitlements.
pub fn verify_license_token(
    token: &str,
    issuer_pubkey_bytes: &[u8],
    now_unix: i64,
) -> Result<EntitlementState, OptError> {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return Ok(EntitlementState::free_default());
    }
    if trimmed.len() > MAX_LICENSE_TOKEN_BYTES {
        return Err(OptError::Protocol(
            "License token exceeds maximum permitted size".to_string(),
        ));
    }
    if issuer_pubkey_bytes.len() != 32 {
        return Err(OptError::Crypto(
            "Issuer Ed25519 public key must be exactly 32 bytes".to_string(),
        ));
    }

    let mut parts = trimmed.split('.');
    let prefix = parts.next().unwrap_or("");
    let claims_b64 = parts.next().unwrap_or("");
    let sig_b64 = parts.next().unwrap_or("");
    if prefix != "AXLIC1" || claims_b64.is_empty() || sig_b64.is_empty() || parts.next().is_some() {
        return Err(OptError::Protocol(
            "Invalid license token format; expected AXLIC1.<payload>.<signature>".to_string(),
        ));
    }

    let signed_message = format!("{prefix}.{claims_b64}");
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64.as_bytes())
        .map_err(|e| OptError::Crypto(format!("Invalid license signature base64url: {e}")))?;
    if sig_bytes.len() != 64 {
        return Err(OptError::Crypto(
            "Ed25519 license signature must be exactly 64 bytes".to_string(),
        ));
    }

    let verifier = UnparsedPublicKey::new(&ED25519, issuer_pubkey_bytes);
    verifier
        .verify(signed_message.as_bytes(), &sig_bytes)
        .map_err(|_| OptError::Crypto("License signature verification failed".to_string()))?;

    let claims_bytes = URL_SAFE_NO_PAD
        .decode(claims_b64.as_bytes())
        .map_err(|e| OptError::Serialization(format!("Invalid license payload base64url: {e}")))?;
    let claims: LicenseClaims = serde_json::from_slice(&claims_bytes)
        .map_err(|e| OptError::Serialization(format!("Invalid license claims JSON: {e}")))?;

    if claims.version != LICENSE_FORMAT_VERSION {
        return Err(OptError::Protocol(format!(
            "Unsupported license token version {}; expected {}",
            claims.version, LICENSE_FORMAT_VERSION
        )));
    }
    if claims.license_id.trim().is_empty() || claims.license_id.len() > 128 {
        return Err(OptError::Protocol(
            "License ID must be between 1 and 128 bytes".to_string(),
        ));
    }
    if claims.issued_at_unix > now_unix.saturating_add(86_400) {
        return Err(OptError::Protocol(
            "License issue timestamp is unexpectedly in the future".to_string(),
        ));
    }

    let expired = claims
        .expires_at_unix
        .map(|exp| now_unix > exp)
        .unwrap_or(false);

    if expired {
        return Ok(EntitlementState {
            tier: LicenseTier::Free,
            active: true,
            expired: true,
            max_pcs: 1,
            license_id: Some(claims.license_id),
            expires_at_unix: claims.expires_at_unix,
            features: Vec::new(),
            reason: "Pro license expired; reverted gracefully to Community Free tier".to_string(),
        });
    }

    Ok(EntitlementState {
        tier: claims.tier,
        active: true,
        expired: false,
        max_pcs: claims.max_pcs.max(1),
        license_id: Some(claims.license_id),
        expires_at_unix: claims.expires_at_unix,
        features: claims.features,
        reason: "Offline Ed25519 license verified".to_string(),
    })
}

/// Sign `claims` with an Ed25519 PKCS#8 keypair (used strictly by backend fulfillment / tests).
pub fn sign_license_token_pkcs8(
    claims: &LicenseClaims,
    pkcs8_bytes: &[u8],
) -> Result<String, OptError> {
    let key_pair = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8_bytes)
        .map_err(|_| OptError::Crypto("Invalid Ed25519 PKCS#8 private key".to_string()))?;
    let claims_bytes =
        serde_json::to_vec(claims).map_err(|e| OptError::Serialization(e.to_string()))?;
    let claims_b64 = URL_SAFE_NO_PAD.encode(&claims_bytes);
    let signed_message = format!("AXLIC1.{claims_b64}");
    let sig = key_pair.sign(signed_message.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());
    Ok(format!("{signed_message}.{sig_b64}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    fn test_keypair() -> (Vec<u8>, Vec<u8>) {
        let rng = SystemRandom::new();
        let doc = Ed25519KeyPair::generate_pkcs8(&rng).expect("keygen");
        let kp = Ed25519KeyPair::from_pkcs8(doc.as_ref()).expect("parse");
        (doc.as_ref().to_vec(), kp.public_key().as_ref().to_vec())
    }

    #[test]
    fn empty_token_returns_free_default() {
        let (_, pubkey) = test_keypair();
        let state = verify_license_token("   ", &pubkey, 1_760_000_000).expect("free");
        assert_eq!(state.tier, LicenseTier::Free);
        assert!(state.active);
        assert!(!state.expired);
        assert_eq!(state.max_pcs, 1);
        assert!(!state.has_feature(features::FLEET_MULTI_PC));
    }

    #[test]
    fn valid_pro_suite_token_verifies_offline() {
        let (pkcs8, pubkey) = test_keypair();
        let claims = LicenseClaims {
            version: LICENSE_FORMAT_VERSION,
            license_id: "lic-test-001".to_string(),
            tier: LicenseTier::ProSuite,
            max_pcs: 5,
            issued_at_unix: 1_760_000_000,
            expires_at_unix: None,
            features: vec![
                features::FLEET_MULTI_PC.to_string(),
                features::SCHEDULED_MAINTENANCE.to_string(),
            ],
            holder_hash: None,
        };
        let token = sign_license_token_pkcs8(&claims, &pkcs8).expect("sign");
        let state = verify_license_token(&token, &pubkey, 1_760_001_000).expect("verify");
        assert_eq!(state.tier, LicenseTier::ProSuite);
        assert_eq!(state.max_pcs, 5);
        assert!(state.has_feature(features::FLEET_MULTI_PC));
        assert!(!state.has_feature(features::COMMERCIAL_USE));
    }

    #[test]
    fn tampered_payload_or_wrong_key_is_rejected() {
        let (pkcs8, pubkey) = test_keypair();
        let (_, other_pubkey) = test_keypair();
        let claims = LicenseClaims {
            version: LICENSE_FORMAT_VERSION,
            license_id: "lic-tamper".to_string(),
            tier: LicenseTier::ProPersonal,
            max_pcs: 3,
            issued_at_unix: 1_760_000_000,
            expires_at_unix: None,
            features: vec![features::HISTORICAL_EXPORT.to_string()],
            holder_hash: None,
        };
        let token = sign_license_token_pkcs8(&claims, &pkcs8).expect("sign");
        assert!(verify_license_token(&token, &other_pubkey, 1_760_001_000).is_err());

        let mut parts: Vec<&str> = token.split('.').collect();
        let forged = LicenseClaims {
            tier: LicenseTier::TeamMsp,
            max_pcs: 999,
            ..claims
        };
        let forged_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&forged).expect("json"));
        parts[1] = &forged_b64;
        let tampered = parts.join(".");
        assert!(verify_license_token(&tampered, &pubkey, 1_760_001_000).is_err());
    }

    #[test]
    fn expired_license_gracefully_reverts_to_free() {
        let (pkcs8, pubkey) = test_keypair();
        let claims = LicenseClaims {
            version: LICENSE_FORMAT_VERSION,
            license_id: "lic-exp".to_string(),
            tier: LicenseTier::ProSuite,
            max_pcs: 5,
            issued_at_unix: 1_700_000_000,
            expires_at_unix: Some(1_710_000_000),
            features: vec![features::SCHEDULED_MAINTENANCE.to_string()],
            holder_hash: None,
        };
        let token = sign_license_token_pkcs8(&claims, &pkcs8).expect("sign");
        let state = verify_license_token(&token, &pubkey, 1_720_000_000).expect("expired ok");
        assert_eq!(state.tier, LicenseTier::Free);
        assert!(state.expired);
        assert!(state.active);
        assert_eq!(state.max_pcs, 1);
        assert!(!state.has_feature(features::SCHEDULED_MAINTENANCE));
    }
}
