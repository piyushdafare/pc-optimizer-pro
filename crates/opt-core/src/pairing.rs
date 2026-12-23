//! Out-of-band pairing URI encoding/decoding and single-use CSPRNG pairing tokens.
//!
//! SECURITY (CWE-348 prevention): Pairing payloads contain strictly addressing,
//! SPKI pin, token, and expiry fields — never human-readable device names,
//! hostnames, or OS versions.

use std::collections::BTreeSet;
use std::fmt;
use std::net::IpAddr;

use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use url::Url;
use zeroize::Zeroizing;

use crate::crypto::decode_spki_pin;
use crate::error::OptError;
use crate::protocol::PROTOCOL_VERSION;

/// URI scheme reserved for ApexOpt QR pairing payloads.
pub const PAIRING_SCHEME: &str = "apexopt";

/// URI authority reserved for ApexOpt QR pairing payloads.
pub const PAIRING_HOST: &str = "pair";

/// Default pairing token lifetime (3 minutes).
pub const DEFAULT_PAIRING_TTL_SECS: i64 = 180;

/// Maximum permitted pairing token lifetime (10 minutes).
pub const MAX_PAIRING_TTL_SECS: i64 = 600;

/// Maximum failed verification attempts before a pairing token is locked out.
const MAX_PAIRING_ATTEMPTS: u8 = 5;

/// Maximum allowed pairing URI string length.
const MAX_PAIRING_URI_LEN: usize = 512;

/// Structured pairing QR payload strictly free of unauthenticated peer metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairingPayload {
    pub version: u32,
    pub ip: IpAddr,
    pub port: u16,
    pub spki_sha256: String,
    pub token_hex: String,
    pub expires_at_unix: i64,
}

/// Single-use, expiring 256-bit CSPRNG pairing token validated in constant time.
pub struct PairingToken {
    bytes: Zeroizing<[u8; 32]>,
    expires_at_unix: i64,
    used: bool,
    failed_attempts: u8,
}

impl fmt::Debug for PairingToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairingToken")
            .field("bytes", &"[REDACTED]")
            .field("expires_at_unix", &self.expires_at_unix)
            .field("used", &self.used)
            .field("failed_attempts", &self.failed_attempts)
            .finish()
    }
}

impl PairingToken {
    /// Generate a fresh 32-byte token from `OsRng` valid for `ttl_secs`.
    pub fn generate(now_unix: i64, ttl_secs: i64) -> Result<Self, OptError> {
        if !(1..=MAX_PAIRING_TTL_SECS).contains(&ttl_secs) {
            return Err(OptError::Pairing(format!(
                "Pairing TTL must be within 1..={MAX_PAIRING_TTL_SECS} seconds"
            )));
        }
        let expires_at_unix = now_unix
            .checked_add(ttl_secs)
            .ok_or_else(|| OptError::Pairing("Pairing expiry timestamp overflow".to_string()))?;
        let mut raw = [0u8; 32];
        OsRng.fill_bytes(&mut raw);
        Ok(Self {
            bytes: Zeroizing::new(raw),
            expires_at_unix,
            used: false,
            failed_attempts: 0,
        })
    }

    /// Hex-encode the token for inclusion in the out-of-band pairing QR URI.
    pub fn token_hex(&self) -> String {
        hex::encode(self.bytes.as_ref())
    }

    /// Unix expiration timestamp (inclusive).
    pub fn expires_at_unix(&self) -> i64 {
        self.expires_at_unix
    }

    /// Returns `true` if `now_unix` is strictly past the token expiration.
    pub fn is_expired(&self, now_unix: i64) -> bool {
        now_unix > self.expires_at_unix
    }

    /// Returns `true` if the token has already been consumed or locked out.
    pub fn is_used(&self) -> bool {
        self.used || self.failed_attempts >= MAX_PAIRING_ATTEMPTS
    }

    /// Verify a candidate hex token in constant time, enforcing expiry and single use.
    pub fn verify_and_consume(
        &mut self,
        candidate_hex: &str,
        now_unix: i64,
    ) -> Result<(), OptError> {
        if self.is_used() {
            return Err(OptError::PairingTokenInvalid);
        }
        if self.is_expired(now_unix) {
            return Err(OptError::PairingExpired);
        }
        let candidate = decode_token_hex(candidate_hex)?;
        if bool::from(self.bytes.as_ref().ct_eq(&candidate)) {
            self.used = true;
            Ok(())
        } else {
            self.failed_attempts = self.failed_attempts.saturating_add(1);
            Err(OptError::PairingTokenInvalid)
        }
    }
}

/// Strictly decode a 64-character hex pairing token into 32 bytes.
pub fn decode_token_hex(token_hex: &str) -> Result<[u8; 32], OptError> {
    if token_hex.len() != 64 {
        return Err(OptError::PairingTokenInvalid);
    }
    let decoded = hex::decode(token_hex).map_err(|_| OptError::PairingTokenInvalid)?;
    let bytes: [u8; 32] = decoded
        .try_into()
        .map_err(|_| OptError::PairingTokenInvalid)?;
    Ok(bytes)
}

fn is_disallowed_pairing_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast(),
        IpAddr::V6(v6) => v6.is_unspecified() || v6.is_multicast(),
    }
}

/// Encode a validated [`PairingPayload`] into an `apexopt://pair?...` URI.
pub fn encode_pairing_uri(payload: &PairingPayload) -> Result<String, OptError> {
    if payload.version != PROTOCOL_VERSION {
        return Err(OptError::Pairing(format!(
            "Unsupported pairing version {}; expected {}",
            payload.version, PROTOCOL_VERSION
        )));
    }
    if is_disallowed_pairing_ip(payload.ip) {
        return Err(OptError::Pairing(
            "Pairing IP must be a valid unicast address".to_string(),
        ));
    }
    if payload.port == 0 {
        return Err(OptError::Pairing(
            "Pairing port must be within 1..=65535".to_string(),
        ));
    }
    if payload.expires_at_unix <= 0 {
        return Err(OptError::Pairing(
            "Pairing expiration timestamp must be positive".to_string(),
        ));
    }
    let normalized_pin = hex::encode(decode_spki_pin(&payload.spki_sha256)?);
    let normalized_tok = hex::encode(decode_token_hex(&payload.token_hex)?);

    let mut url = Url::parse(&format!("{PAIRING_SCHEME}://{PAIRING_HOST}"))
        .map_err(|e| OptError::Pairing(e.to_string()))?;
    url.query_pairs_mut()
        .append_pair("v", &payload.version.to_string())
        .append_pair("ip", &payload.ip.to_string())
        .append_pair("port", &payload.port.to_string())
        .append_pair("pin", &normalized_pin)
        .append_pair("tok", &normalized_tok)
        .append_pair("exp", &payload.expires_at_unix.to_string());
    Ok(url.into())
}

/// Strictly parse and validate an `apexopt://pair?...` URI.
///
/// Rejects cleartext schemes, unexpected query parameters (such as `name=`, `host=`,
/// or `os=`), duplicate keys, malformed IP/port/hex fields, and expired payloads.
pub fn decode_pairing_uri(uri: &str, now_unix: i64) -> Result<PairingPayload, OptError> {
    if uri.is_empty() || uri.len() > MAX_PAIRING_URI_LEN {
        return Err(OptError::Pairing(
            "Pairing URI length is invalid".to_string(),
        ));
    }
    if uri.chars().any(char::is_control) {
        return Err(OptError::Pairing(
            "Pairing URI must not contain control characters".to_string(),
        ));
    }
    let url = Url::parse(uri).map_err(|e| OptError::Pairing(format!("Invalid URI syntax: {e}")))?;
    if url.scheme() != PAIRING_SCHEME {
        return Err(OptError::Pairing(format!(
            "Unsupported scheme '{}'; expected '{PAIRING_SCHEME}'",
            url.scheme()
        )));
    }
    if url.host_str() != Some(PAIRING_HOST) {
        return Err(OptError::Pairing(
            "Pairing URI host must be 'pair'".to_string(),
        ));
    }
    if !url.username().is_empty()
        || url.password().is_some()
        || url.port().is_some()
        || url.fragment().is_some()
        || (!url.path().is_empty() && url.path() != "/")
    {
        return Err(OptError::Pairing(
            "Pairing URI must not include userinfo, authority port, path, or fragment".to_string(),
        ));
    }

    let mut seen_keys = BTreeSet::new();
    let mut version_raw = None;
    let mut ip_raw = None;
    let mut port_raw = None;
    let mut pin_raw = None;
    let mut tok_raw = None;
    let mut exp_raw = None;

    for (key, value) in url.query_pairs() {
        let key_str = key.into_owned();
        if !seen_keys.insert(key_str.clone()) {
            return Err(OptError::Pairing(format!(
                "Duplicate pairing query parameter '{key_str}'"
            )));
        }
        match key_str.as_str() {
            "v" => version_raw = Some(value.into_owned()),
            "ip" => ip_raw = Some(value.into_owned()),
            "port" => port_raw = Some(value.into_owned()),
            "pin" => pin_raw = Some(value.into_owned()),
            "tok" => tok_raw = Some(value.into_owned()),
            "exp" => exp_raw = Some(value.into_owned()),
            other => {
                return Err(OptError::Pairing(format!(
                    "Unexpected pairing query parameter '{other}' rejected"
                )));
            }
        }
    }

    let version: u32 = version_raw
        .ok_or_else(|| OptError::Pairing("Missing 'v' parameter".to_string()))?
        .parse()
        .map_err(|_| OptError::Pairing("Invalid 'v' parameter".to_string()))?;
    if version != PROTOCOL_VERSION {
        return Err(OptError::Pairing(format!(
            "Unsupported pairing version {version}; expected {PROTOCOL_VERSION}"
        )));
    }

    let ip: IpAddr = ip_raw
        .ok_or_else(|| OptError::Pairing("Missing 'ip' parameter".to_string()))?
        .parse()
        .map_err(|_| OptError::Pairing("Invalid IP literal in 'ip' parameter".to_string()))?;
    if is_disallowed_pairing_ip(ip) {
        return Err(OptError::Pairing(
            "Pairing IP must be a valid unicast address".to_string(),
        ));
    }

    let port: u16 = port_raw
        .ok_or_else(|| OptError::Pairing("Missing 'port' parameter".to_string()))?
        .parse()
        .map_err(|_| OptError::Pairing("Invalid 'port' parameter".to_string()))?;
    if port == 0 {
        return Err(OptError::Pairing(
            "Pairing port must be within 1..=65535".to_string(),
        ));
    }

    let spki_raw =
        pin_raw.ok_or_else(|| OptError::Pairing("Missing 'pin' parameter".to_string()))?;
    let spki_sha256 = hex::encode(decode_spki_pin(&spki_raw)?);

    let tok_raw =
        tok_raw.ok_or_else(|| OptError::Pairing("Missing 'tok' parameter".to_string()))?;
    let token_hex = hex::encode(decode_token_hex(&tok_raw)?);

    let expires_at_unix: i64 = exp_raw
        .ok_or_else(|| OptError::Pairing("Missing 'exp' parameter".to_string()))?
        .parse()
        .map_err(|_| OptError::Pairing("Invalid 'exp' parameter".to_string()))?;
    if expires_at_unix <= 0 {
        return Err(OptError::Pairing(
            "Pairing expiration timestamp must be positive".to_string(),
        ));
    }
    if now_unix > expires_at_unix {
        return Err(OptError::PairingExpired);
    }

    Ok(PairingPayload {
        version,
        ip,
        port,
        spki_sha256,
        token_hex,
        expires_at_unix,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairing_uri_round_trip_and_ipv6() {
        let now = 1_750_000_000;
        let tok = PairingToken::generate(now, DEFAULT_PAIRING_TTL_SECS).expect("token");
        let pin = "ab".repeat(32);
        let payload = PairingPayload {
            version: PROTOCOL_VERSION,
            ip: "192.168.1.42".parse().expect("ip"),
            port: 49491,
            spki_sha256: pin.clone(),
            token_hex: tok.token_hex(),
            expires_at_unix: tok.expires_at_unix(),
        };
        let uri = encode_pairing_uri(&payload).expect("encode");
        assert!(uri.starts_with("apexopt://pair?"));
        let decoded = decode_pairing_uri(&uri, now).expect("decode");
        assert_eq!(decoded, payload);

        let v6_payload = PairingPayload {
            ip: "fe80::1".parse().expect("ipv6"),
            ..payload
        };
        let v6_uri = encode_pairing_uri(&v6_payload).expect("encode v6");
        assert_eq!(
            decode_pairing_uri(&v6_uri, now).expect("decode v6"),
            v6_payload
        );
    }

    #[test]
    fn pairing_uri_rejects_name_param_and_cleartext_scheme() {
        let now = 1_750_000_000;
        let pin = "cd".repeat(32);
        let tok = "ef".repeat(32);
        let exp = now + 60;
        let injected = format!(
            "apexopt://pair?v=1&ip=192.168.1.5&port=49491&pin={pin}&tok={tok}&exp={exp}&name=EvilPC"
        );
        assert!(decode_pairing_uri(&injected, now).is_err());

        let http_uri =
            format!("http://pair?v=1&ip=192.168.1.5&port=49491&pin={pin}&tok={tok}&exp={exp}");
        assert!(decode_pairing_uri(&http_uri, now).is_err());

        assert_eq!(
            decode_pairing_uri(
                &format!(
                    "apexopt://pair?v=1&ip=192.168.1.5&port=49491&pin={pin}&tok={tok}&exp={exp}"
                ),
                exp + 1
            ),
            Err(OptError::PairingExpired)
        );
    }

    #[test]
    fn pairing_token_is_single_use_and_expiring() {
        let now = 1_750_000_000;
        let mut tok = PairingToken::generate(now, 60).expect("token");
        let hex_val = tok.token_hex();
        assert_eq!(
            tok.verify_and_consume(&"00".repeat(32), now),
            Err(OptError::PairingTokenInvalid)
        );
        tok.verify_and_consume(&hex_val, now + 10)
            .expect("first consume");
        assert_eq!(
            tok.verify_and_consume(&hex_val, now + 11),
            Err(OptError::PairingTokenInvalid)
        );

        let mut expired = PairingToken::generate(now, 5).expect("expired token");
        let exp_hex = expired.token_hex();
        assert_eq!(
            expired.verify_and_consume(&exp_hex, now + 6),
            Err(OptError::PairingExpired)
        );
    }
}
