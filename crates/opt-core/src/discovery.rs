//! Metadata-free LAN discovery via mDNS (`mdns-sd`) and UDP broadcast fallback.
//!
//! SECURITY (CWE-348 prevention): Unauthenticated discovery beacons and mDNS records
//! carry ONLY opaque identifiers, protocol version, and listening port — NEVER human-
//! readable device names, hostnames, or OS versions.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use serde::{Deserialize, Serialize};

use crate::crypto::validate_opaque_id;
use crate::error::OptError;
use crate::protocol::PROTOCOL_VERSION;

/// mDNS service type advertised by ApexOpt desktop hosts.
pub const MDNS_SERVICE_TYPE: &str = "_apexopt._tcp.local.";

/// Default mTLS 1.3 JSON-RPC TCP port.
pub const DEFAULT_TLS_PORT: u16 = 49491;

/// Default UDP broadcast discovery fallback port.
pub const DEFAULT_UDP_PORT: u16 = 49492;

/// Fixed wire magic header for UDP discovery beacons.
pub const BEACON_MAGIC: &str = "AXOPT1";

/// Maximum accepted UDP discovery beacon payload size in bytes.
pub const MAX_BEACON_BYTES: usize = 256;

/// Minimal unauthenticated UDP discovery beacon.
///
/// Strictly contains zero device name, hostname, or OS metadata (CWE-348).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryBeacon {
    pub magic: String,
    pub version: u32,
    pub port: u16,
    pub nonce_hint: String,
}

impl DiscoveryBeacon {
    /// Construct and validate a new UDP discovery beacon.
    pub fn new(port: u16, nonce_hint: String) -> Result<Self, OptError> {
        let beacon = Self {
            magic: BEACON_MAGIC.to_string(),
            version: PROTOCOL_VERSION,
            port,
            nonce_hint,
        };
        validate_discovery_beacon(&beacon)?;
        Ok(beacon)
    }
}

/// Validate a [`DiscoveryBeacon`]'s magic tag, version, port, and opaque hex hint.
pub fn validate_discovery_beacon(beacon: &DiscoveryBeacon) -> Result<(), OptError> {
    if beacon.magic != BEACON_MAGIC {
        return Err(OptError::Discovery(format!(
            "Invalid beacon magic '{}'",
            beacon.magic
        )));
    }
    if beacon.version != PROTOCOL_VERSION {
        return Err(OptError::Discovery(format!(
            "Unsupported beacon version {}; expected {}",
            beacon.version, PROTOCOL_VERSION
        )));
    }
    if beacon.port == 0 {
        return Err(OptError::Discovery(
            "Beacon port must be within 1..=65535".to_string(),
        ));
    }
    let hint_len = beacon.nonce_hint.len();
    if !(8..=32).contains(&hint_len) || !beacon.nonce_hint.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(OptError::Discovery(
            "Beacon nonce_hint must be 8..=32 ASCII hex characters".to_string(),
        ));
    }
    Ok(())
}

/// Serialize and size-check a UDP discovery beacon.
pub fn encode_udp_beacon(beacon: &DiscoveryBeacon) -> Result<Vec<u8>, OptError> {
    validate_discovery_beacon(beacon)?;
    let bytes = serde_json::to_vec(beacon).map_err(|e| OptError::Serialization(e.to_string()))?;
    if bytes.len() > MAX_BEACON_BYTES {
        return Err(OptError::Discovery(format!(
            "Encoded beacon size {} exceeds max {MAX_BEACON_BYTES}",
            bytes.len()
        )));
    }
    Ok(bytes)
}

/// Decode and strictly validate a UDP discovery beacon, rejecting unknown fields.
pub fn decode_udp_beacon(bytes: &[u8]) -> Result<DiscoveryBeacon, OptError> {
    if bytes.is_empty() || bytes.len() > MAX_BEACON_BYTES {
        return Err(OptError::Discovery(format!(
            "Beacon payload length {} must be within 1..={MAX_BEACON_BYTES}",
            bytes.len()
        )));
    }
    let beacon: DiscoveryBeacon = serde_json::from_slice(bytes)
        .map_err(|e| OptError::Discovery(format!("Invalid beacon JSON: {e}")))?;
    validate_discovery_beacon(&beacon)?;
    Ok(beacon)
}

/// Validated manual peer endpoint parsed from user input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManualEndpoint {
    pub ip: IpAddr,
    pub port: u16,
}

/// Check whether `ip` is a loopback, link-local, or private LAN address.
pub fn is_lan_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return mapped.is_private() || mapped.is_loopback() || mapped.is_link_local();
            }
            if v6.is_loopback() {
                return true;
            }
            let first = v6.segments()[0];
            let is_ula = (first & 0xfe00) == 0xfc00;
            let is_link_local = (first & 0xffc0) == 0xfe80;
            is_ula || is_link_local
        }
    }
}

/// Parse and validate a user-entered IPv4/IPv6 endpoint with optional port.
///
/// Rejects schemes (`http://`, `ws://`), CR/LF/whitespace, paths, queries, userinfo,
/// unspecified/multicast/broadcast addresses, and non-private addresses unless
/// `allow_non_private` is explicitly `true`.
pub fn parse_manual_endpoint(
    input: &str,
    default_port: u16,
    allow_non_private: bool,
) -> Result<ManualEndpoint, OptError> {
    if default_port == 0 {
        return Err(OptError::InvalidEndpoint(
            "Default port must be within 1..=65535".to_string(),
        ));
    }
    if input.chars().any(|c| c.is_control()) {
        return Err(OptError::InvalidEndpoint(
            "Endpoint must not contain control characters".to_string(),
        ));
    }
    let trimmed = input.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(OptError::InvalidEndpoint(
            "Endpoint length must be within 1..=128 characters".to_string(),
        ));
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(OptError::InvalidEndpoint(
            "Endpoint must not contain whitespace or control characters".to_string(),
        ));
    }
    if trimmed.contains("://")
        || trimmed.contains('/')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains('@')
    {
        return Err(OptError::InvalidEndpoint(
            "Endpoint must be a bare IP literal with optional port (no scheme, path, or userinfo)"
                .to_string(),
        ));
    }

    let (ip, port): (IpAddr, u16) = if let Some(rest) = trimmed.strip_prefix('[') {
        let close = rest.find(']').ok_or_else(|| {
            OptError::InvalidEndpoint("Unclosed '[' in IPv6 endpoint".to_string())
        })?;
        let host_part = &rest[..close];
        let after = &rest[close + 1..];
        let v6: std::net::Ipv6Addr = host_part
            .parse()
            .map_err(|_| OptError::InvalidEndpoint("Invalid IPv6 literal".to_string()))?;
        let port = if after.is_empty() {
            default_port
        } else if let Some(port_str) = after.strip_prefix(':') {
            parse_port(port_str)?
        } else {
            return Err(OptError::InvalidEndpoint(
                "Unexpected trailing characters after IPv6 address".to_string(),
            ));
        };
        (IpAddr::V6(v6), port)
    } else if let Ok(direct_ip) = trimmed.parse::<IpAddr>() {
        (direct_ip, default_port)
    } else {
        let (host_part, port_str) = trimmed.rsplit_once(':').ok_or_else(|| {
            OptError::InvalidEndpoint("Invalid IP address or host:port format".to_string())
        })?;
        let v4: std::net::Ipv4Addr = host_part
            .parse()
            .map_err(|_| OptError::InvalidEndpoint("Invalid IPv4 literal".to_string()))?;
        (IpAddr::V4(v4), parse_port(port_str)?)
    };

    let disallowed_special = match ip {
        IpAddr::V4(v4) => v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast(),
        IpAddr::V6(v6) => v6.is_unspecified() || v6.is_multicast(),
    };
    if disallowed_special {
        return Err(OptError::InvalidEndpoint(
            "Unspecified, multicast, or broadcast IP addresses are not allowed".to_string(),
        ));
    }
    if !allow_non_private && !is_lan_routable_ip(ip) {
        return Err(OptError::InvalidEndpoint(format!(
            "Address {ip} is not a private/LAN IP; explicit opt-in is required"
        )));
    }

    Ok(ManualEndpoint { ip, port })
}

fn parse_port(port_str: &str) -> Result<u16, OptError> {
    let port: u16 = port_str
        .parse()
        .map_err(|_| OptError::InvalidEndpoint("Port must be a valid integer".to_string()))?;
    if port == 0 {
        return Err(OptError::InvalidEndpoint(
            "Port must be within 1..=65535".to_string(),
        ));
    }
    Ok(port)
}

/// Unauthenticated mDNS discovery result containing zero human-readable metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredEndpoint {
    pub ip: IpAddr,
    pub port: u16,
    pub instance_id: String,
    pub protocol_version: u32,
}

/// RAII wrapper around `mdns-sd` for advertising `_apexopt._tcp.local.` with opaque ID only.
pub struct MdnsAdvertiser {
    daemon: ServiceDaemon,
    fullname: String,
}

impl MdnsAdvertiser {
    /// Start advertising the mTLS 1.3 endpoint using an opaque instance identifier.
    pub fn start(opaque_instance_id: &str, port: u16) -> Result<Self, OptError> {
        validate_opaque_id(opaque_instance_id)?;
        if port == 0 {
            return Err(OptError::Discovery(
                "mDNS port must be within 1..=65535".to_string(),
            ));
        }
        let daemon = ServiceDaemon::new()
            .map_err(|e| OptError::Discovery(format!("Failed to start mDNS daemon: {e}")))?;
        let host_name = format!("{opaque_instance_id}.local.");
        let version_str = PROTOCOL_VERSION.to_string();
        let properties: &[(&str, &str)] = &[("v", version_str.as_str())];
        let service_info = ServiceInfo::new(
            MDNS_SERVICE_TYPE,
            opaque_instance_id,
            &host_name,
            "",
            port,
            properties,
        )
        .map_err(|e| OptError::Discovery(format!("Invalid mDNS service info: {e}")))?
        .enable_addr_auto();
        let fullname = service_info.get_fullname().to_string();
        daemon
            .register(service_info)
            .map_err(|e| OptError::Discovery(format!("Failed to register mDNS service: {e}")))?;
        Ok(Self { daemon, fullname })
    }

    /// Fully qualified mDNS service instance name.
    pub fn fullname(&self) -> &str {
        &self.fullname
    }

    /// Unregister the service and shut down the mDNS daemon cleanly.
    pub fn shutdown(self) -> Result<(), OptError> {
        let _ = self.daemon.unregister(&self.fullname);
        self.daemon
            .shutdown()
            .map_err(|e| OptError::Discovery(format!("Failed to shut down mDNS daemon: {e}")))?;
        Ok(())
    }
}

/// Wrapper around `mdns-sd` browsing for `_apexopt._tcp.local.` endpoints.
pub struct MdnsBrowser {
    daemon: ServiceDaemon,
    receiver: mdns_sd::Receiver<ServiceEvent>,
}

impl MdnsBrowser {
    /// Start browsing for ApexOpt peers on the local network.
    pub fn start() -> Result<Self, OptError> {
        let daemon = ServiceDaemon::new()
            .map_err(|e| OptError::Discovery(format!("Failed to start mDNS daemon: {e}")))?;
        let receiver = daemon
            .browse(MDNS_SERVICE_TYPE)
            .map_err(|e| OptError::Discovery(format!("Failed to start mDNS browse: {e}")))?;
        Ok(Self { daemon, receiver })
    }

    /// Poll for the next resolved compatible endpoint up to `timeout`.
    pub fn poll_next(&self, timeout: Duration) -> Result<Option<DiscoveredEndpoint>, OptError> {
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(None);
            }
            match self.receiver.recv_timeout(remaining) {
                Ok(ServiceEvent::ServiceResolved(info)) => {
                    let version_ok = info
                        .get_property_val_str("v")
                        .and_then(|v| v.parse::<u32>().ok())
                        == Some(PROTOCOL_VERSION);
                    let port = info.get_port();
                    if !version_ok || port == 0 {
                        continue;
                    }
                    let chosen_ip = info
                        .get_addresses()
                        .iter()
                        .copied()
                        .find(|ip| is_lan_routable_ip(*ip) && ip.is_ipv4())
                        .or_else(|| {
                            info.get_addresses()
                                .iter()
                                .copied()
                                .find(|ip| is_lan_routable_ip(*ip))
                        });
                    let Some(ip) = chosen_ip else {
                        continue;
                    };
                    let instance_id = info
                        .get_fullname()
                        .strip_suffix(&format!(".{MDNS_SERVICE_TYPE}"))
                        .unwrap_or_else(|| info.get_fullname())
                        .to_string();
                    if validate_opaque_id(&instance_id).is_err() {
                        continue;
                    }
                    return Ok(Some(DiscoveredEndpoint {
                        ip,
                        port,
                        instance_id,
                        protocol_version: PROTOCOL_VERSION,
                    }));
                }
                Ok(_) => continue,
                Err(err) => {
                    let msg = err.to_string();
                    if msg.to_ascii_lowercase().contains("disconnect") {
                        return Err(OptError::Discovery(format!(
                            "mDNS browser channel disconnected: {msg}"
                        )));
                    }
                    return Ok(None);
                }
            }
        }
    }

    /// Stop browsing and shut down the mDNS daemon cleanly.
    pub fn stop(self) -> Result<(), OptError> {
        let _ = self.daemon.stop_browse(MDNS_SERVICE_TYPE);
        self.daemon
            .shutdown()
            .map_err(|e| OptError::Discovery(format!("Failed to shut down mDNS daemon: {e}")))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn beacon_round_trip_and_cwe348_rejection() {
        let beacon = DiscoveryBeacon::new(DEFAULT_TLS_PORT, "a1b2c3d4e5f6".to_string())
            .expect("valid beacon");
        let encoded = encode_udp_beacon(&beacon).expect("encode");
        assert!(encoded.len() <= MAX_BEACON_BYTES);
        let decoded = decode_udp_beacon(&encoded).expect("decode");
        assert_eq!(decoded, beacon);

        let raw_json = std::str::from_utf8(&encoded).expect("utf8");
        assert!(!raw_json.contains("device_name"));
        assert!(!raw_json.contains("hostname"));
        assert!(!raw_json.contains("os_version"));

        let spoofed =
            br#"{"magic":"AXOPT1","version":1,"port":49491,"nonce_hint":"a1b2c3d4","device_name":"Admin-PC"}"#;
        assert!(decode_udp_beacon(spoofed).is_err());
    }

    #[test]
    fn manual_endpoint_validation() {
        let v4 = parse_manual_endpoint("192.168.1.25", DEFAULT_TLS_PORT, false).expect("v4");
        assert_eq!(v4.port, DEFAULT_TLS_PORT);

        let v4_port =
            parse_manual_endpoint("10.0.0.5:50000", DEFAULT_TLS_PORT, false).expect("v4p");
        assert_eq!(v4_port.port, 50000);

        let v6 = parse_manual_endpoint("[fe80::1]:49491", DEFAULT_TLS_PORT, false).expect("v6");
        assert_eq!(v6.port, 49491);

        assert!(
            parse_manual_endpoint("http://192.168.1.25:49491", DEFAULT_TLS_PORT, false).is_err()
        );
        assert!(parse_manual_endpoint("8.8.8.8:49491", DEFAULT_TLS_PORT, false).is_err());
        assert!(parse_manual_endpoint("8.8.8.8:49491", DEFAULT_TLS_PORT, true).is_ok());
        assert!(parse_manual_endpoint("0.0.0.0:49491", DEFAULT_TLS_PORT, true).is_err());
        assert!(parse_manual_endpoint("192.168.1.25\r\n", DEFAULT_TLS_PORT, false).is_err());
    }
}
