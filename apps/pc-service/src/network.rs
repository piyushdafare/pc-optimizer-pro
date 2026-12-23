use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum NetworkError {
    #[error("DNS resolver flush failed: {0}")]
    DnsFlushFailed(String),
    #[allow(dead_code)]
    #[error("invalid IPv4 ping target '{0}'")]
    InvalidTarget(String),
    #[allow(dead_code)]
    #[error("ICMP ping failed: {0}")]
    PingFailed(String),
}

#[allow(dead_code)]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PingResult {
    pub target: String,
    pub reachable: bool,
    pub round_trip_ms: Option<u32>,
    pub ttl: Option<u8>,
    pub status_code: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DnsFlushResult {
    pub flushed: bool,
    pub message: String,
}

/// Flushes the Windows DNS resolver cache via `dnsapi.dll::DnsFlushResolverCache`.
pub fn flush_dns_cache() -> Result<DnsFlushResult, NetworkError> {
    flush_dns_cache_impl()
}

/// Sends a single IPv4 ICMP Echo Request via `iphlpapi.dll::IcmpSendEcho`.
#[allow(dead_code)]
pub fn ping_ipv4(target: &str, timeout_ms: u32) -> Result<PingResult, NetworkError> {
    let addr: Ipv4Addr = target
        .trim()
        .parse()
        .map_err(|_| NetworkError::InvalidTarget(target.to_string()))?;
    let bounded_timeout = timeout_ms.clamp(250, 5_000);
    ping_ipv4_impl(addr, bounded_timeout)
}

#[cfg(windows)]
fn flush_dns_cache_impl() -> Result<DnsFlushResult, NetworkError> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::FreeLibrary;
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    type DnsFlushResolverCacheFn = unsafe extern "system" fn() -> i32;

    let dll: Vec<u16> = OsStr::new("dnsapi.dll")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let module = unsafe { LoadLibraryW(dll.as_ptr()) };
    if module.is_null() {
        return Err(NetworkError::DnsFlushFailed(
            "failed to load dnsapi.dll".into(),
        ));
    }

    let proc_addr = unsafe { GetProcAddress(module, c"DnsFlushResolverCache".as_ptr().cast()) };
    let Some(ptr) = proc_addr else {
        unsafe { FreeLibrary(module) };
        return Err(NetworkError::DnsFlushFailed(
            "DnsFlushResolverCache export not found".into(),
        ));
    };

    // SAFETY: Export matches `BOOL DnsFlushResolverCache(void)`.
    let flush_fn: DnsFlushResolverCacheFn = unsafe { std::mem::transmute(ptr) };
    let ok = unsafe { flush_fn() };
    unsafe { FreeLibrary(module) };

    if ok != 0 {
        Ok(DnsFlushResult {
            flushed: true,
            message: "Windows DNS resolver cache flushed via dnsapi.dll.".into(),
        })
    } else {
        Err(NetworkError::DnsFlushFailed(
            "DnsFlushResolverCache returned FALSE".into(),
        ))
    }
}

#[cfg(not(windows))]
fn flush_dns_cache_impl() -> Result<DnsFlushResult, NetworkError> {
    Err(NetworkError::DnsFlushFailed(
        "native DNS cache flush is only supported on Windows".into(),
    ))
}

#[allow(dead_code)]
#[cfg(windows)]
fn ping_ipv4_impl(addr: Ipv4Addr, timeout_ms: u32) -> Result<PingResult, NetworkError> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho, ICMP_ECHO_REPLY,
    };

    let icmp = unsafe { IcmpCreateFile() };
    if icmp == INVALID_HANDLE_VALUE || icmp.is_null() {
        return Err(NetworkError::PingFailed("IcmpCreateFile failed".into()));
    }

    let dest_ip = u32::from_ne_bytes(addr.octets());
    let payload: &[u8] = b"ApexOptProbe";
    let reply_size = std::mem::size_of::<ICMP_ECHO_REPLY>() + payload.len() + 8;
    let mut reply_buf = vec![0u8; reply_size];

    let count = unsafe {
        IcmpSendEcho(
            icmp,
            dest_ip,
            payload.as_ptr() as *const core::ffi::c_void,
            payload.len() as u16,
            std::ptr::null(),
            reply_buf.as_mut_ptr() as *mut core::ffi::c_void,
            reply_buf.len() as u32,
            timeout_ms,
        )
    };
    unsafe { IcmpCloseHandle(icmp) };

    if count == 0 {
        return Ok(PingResult {
            target: addr.to_string(),
            reachable: false,
            round_trip_ms: None,
            ttl: None,
            status_code: 11010, // IP_REQ_TIMED_OUT
        });
    }

    // SAFETY: Buffer is allocated larger than ICMP_ECHO_REPLY and initialized by IcmpSendEcho.
    let reply = unsafe { std::ptr::read_unaligned(reply_buf.as_ptr() as *const ICMP_ECHO_REPLY) };
    let reachable = reply.Status == 0;
    Ok(PingResult {
        target: addr.to_string(),
        reachable,
        round_trip_ms: reachable.then_some(reply.RoundTripTime),
        ttl: reachable.then_some(reply.Options.Ttl),
        status_code: reply.Status,
    })
}

#[cfg(not(windows))]
fn ping_ipv4_impl(addr: Ipv4Addr, _timeout_ms: u32) -> Result<PingResult, NetworkError> {
    Err(NetworkError::PingFailed(format!(
        "native ICMP ping to {addr} is only supported on Windows"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_or_hostname_ping_target() {
        let err = ping_ipv4("127.0.0.1 && whoami", 500).expect_err("must reject");
        assert!(matches!(err, NetworkError::InvalidTarget(_)));
    }
}
