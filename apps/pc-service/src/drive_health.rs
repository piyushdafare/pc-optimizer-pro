use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DriveHealthState {
    Healthy,
    Warning,
    Critical,
    ControllerRestricted,
    Unavailable,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PhysicalDriveHealth {
    pub index: u32,
    pub device_path: String,
    pub model: String,
    pub bus_type: String,
    pub status: DriveHealthState,
    pub temperature_celsius: Option<i32>,
    pub available_spare_pct: Option<u8>,
    pub percentage_used: Option<u8>,
    pub tbw_terabytes: Option<f64>,
    pub power_on_hours: Option<u64>,
    pub media_errors: Option<u64>,
    pub critical_warning: Option<u8>,
    pub controller_driver: Option<String>,
    pub remediation_message: Option<String>,
}

/// Parses an NVMe SMART / Health Information Log Page (ID `0x02`, 512 bytes)
/// according to NVM Express Base Specification Section 5.14.1.2.
pub fn parse_nvme_smart_log(bytes: &[u8]) -> Option<NvmeSmartParsed> {
    if bytes.len() < 192 {
        return None;
    }
    let critical_warning = bytes[0];
    let temp_kelvin = u16::from_le_bytes([bytes[1], bytes[2]]);
    let temperature_celsius = if temp_kelvin > 0 {
        Some(temp_kelvin as i32 - 273)
    } else {
        None
    };
    let available_spare_pct = bytes[3];
    let spare_threshold_pct = bytes[4];
    let percentage_used = bytes[5];

    let data_units_written = u128::from_le_bytes(bytes[48..64].try_into().ok()?);
    // Each NVMe data unit represents 1,000 × 512-byte sectors (512,000 bytes).
    let bytes_written = (data_units_written as f64) * 512_000.0;
    let tbw_terabytes = ((bytes_written / 1_000_000_000_000.0) * 100.0).round() / 100.0;

    let power_on_hours_actual = u128::from_le_bytes(bytes[144..160].try_into().ok()?) as u64;
    let media_errors = u128::from_le_bytes(bytes[176..192].try_into().ok()?) as u64;

    let status = if critical_warning != 0 || available_spare_pct < spare_threshold_pct {
        DriveHealthState::Critical
    } else if percentage_used >= 90 || media_errors > 0 {
        DriveHealthState::Warning
    } else {
        DriveHealthState::Healthy
    };

    Some(NvmeSmartParsed {
        status,
        critical_warning,
        temperature_celsius,
        available_spare_pct,
        percentage_used,
        tbw_terabytes,
        power_on_hours: power_on_hours_actual,
        media_errors,
    })
}

#[derive(Debug, Clone, PartialEq)]
pub struct NvmeSmartParsed {
    pub status: DriveHealthState,
    pub critical_warning: u8,
    pub temperature_celsius: Option<i32>,
    pub available_spare_pct: u8,
    pub percentage_used: u8,
    pub tbw_terabytes: f64,
    pub power_on_hours: u64,
    pub media_errors: u64,
}

/// Detects Intel RST / VMD RAID storage drivers that block direct NVMe SMART passthrough.
pub fn is_restricted_raid_controller(driver_name: &str) -> bool {
    let lower = driver_name.to_ascii_lowercase();
    lower.contains("iastorvd") || lower.contains("iastorac") || lower.contains("iastorv")
}

pub fn query_all_drives() -> Vec<PhysicalDriveHealth> {
    query_all_drives_impl()
}

#[cfg(windows)]
fn query_all_drives_impl() -> Vec<PhysicalDriveHealth> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Ioctl::IOCTL_STORAGE_QUERY_PROPERTY;
    use windows_sys::Win32::System::IO::DeviceIoControl;

    const ERROR_INVALID_FUNCTION: u32 = 1;
    const ERROR_NOT_SUPPORTED: u32 = 50;
    const STORAGE_DEVICE_PROPERTY: u32 = 0;
    const STORAGE_DEVICE_TEMPERATURE_PROPERTY: u32 = 50;
    const STORAGE_DEVICE_PROTOCOL_SPECIFIC_PROPERTY: u32 = 49;
    const PROPERTY_STANDARD_QUERY: u32 = 0;
    const PROTOCOL_TYPE_NVME: u32 = 3;
    const NVME_DATA_TYPE_LOG_PAGE: u32 = 2;
    const NVME_LOG_PAGE_SMART_HEALTH: u32 = 0x02;

    #[repr(C)]
    struct StoragePropertyQueryHeader {
        property_id: u32,
        query_type: u32,
    }

    #[repr(C)]
    struct StorageProtocolSpecificData {
        protocol_type: u32,
        data_type: u32,
        protocol_data_request_value: u32,
        protocol_data_request_sub_value: u32,
        protocol_data_offset: u32,
        protocol_data_length: u32,
        fixed_protocol_return_data: u32,
        protocol_data_request_sub_value2: u32,
        protocol_data_request_sub_value3: u32,
        protocol_data_request_sub_value4: u32,
    }

    #[repr(C)]
    struct StorageTemperatureInfo {
        index: u16,
        temperature: i16,
        over_threshold: i16,
        under_threshold: i16,
        over_threshold_changeable: u8,
        under_threshold_changeable: u8,
        event_generated: u8,
        reserved0: u8,
        reserved1: u32,
    }

    let restricted_driver = detect_intel_rst_service();
    let mut results = Vec::new();

    for index in 0..8u32 {
        let device_path = format!(r"\\.\PhysicalDrive{index}");
        let wide: Vec<u16> = OsStr::new(&device_path)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        // DesiredAccess = 0 allows metadata queries without write access on many Windows builds.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            continue;
        }

        // 1. Basic StorageDeviceProperty for model name and bus type.
        let mut model = format!("PhysicalDrive{index}");
        let mut bus_type = "Unknown".to_string();
        let desc_query = StoragePropertyQueryHeader {
            property_id: STORAGE_DEVICE_PROPERTY,
            query_type: PROPERTY_STANDARD_QUERY,
        };
        let mut desc_buf = vec![0u8; 1024];
        let mut returned: u32 = 0;
        let desc_ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_STORAGE_QUERY_PROPERTY,
                &desc_query as *const _ as *const core::ffi::c_void,
                (std::mem::size_of::<StoragePropertyQueryHeader>() + 4) as u32,
                desc_buf.as_mut_ptr() as *mut core::ffi::c_void,
                desc_buf.len() as u32,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        if desc_ok != 0 && returned as usize >= 36 {
            let product_offset = u32::from_le_bytes(desc_buf[16..20].try_into().unwrap()) as usize;
            let bus_raw = u32::from_le_bytes(desc_buf[28..32].try_into().unwrap());
            bus_type = match bus_raw {
                17 => "NVMe".into(),
                11 => "SATA".into(),
                7 => "USB".into(),
                8 => "RAID".into(),
                10 => "SAS".into(),
                _ => format!("Bus({bus_raw})"),
            };
            if product_offset > 0 && product_offset < returned as usize {
                let slice = &desc_buf[product_offset..returned as usize];
                let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
                let parsed = String::from_utf8_lossy(&slice[..end]).trim().to_string();
                if !parsed.is_empty() {
                    model = parsed;
                }
            }
        }

        // 2. Attempt NVMe Log Page 0x02 SMART/Health query.
        let header_size = std::mem::size_of::<StoragePropertyQueryHeader>();
        let proto_size = std::mem::size_of::<StorageProtocolSpecificData>();
        let log_len: usize = 512;
        let total_buf_len = header_size + proto_size + log_len;
        let mut nvme_buf = vec![0u8; total_buf_len];

        let q_hdr = StoragePropertyQueryHeader {
            property_id: STORAGE_DEVICE_PROTOCOL_SPECIFIC_PROPERTY,
            query_type: PROPERTY_STANDARD_QUERY,
        };
        let p_hdr = StorageProtocolSpecificData {
            protocol_type: PROTOCOL_TYPE_NVME,
            data_type: NVME_DATA_TYPE_LOG_PAGE,
            protocol_data_request_value: NVME_LOG_PAGE_SMART_HEALTH,
            protocol_data_request_sub_value: 0,
            protocol_data_offset: proto_size as u32,
            protocol_data_length: log_len as u32,
            fixed_protocol_return_data: 0,
            protocol_data_request_sub_value2: 0,
            protocol_data_request_sub_value3: 0,
            protocol_data_request_sub_value4: 0,
        };
        unsafe {
            std::ptr::copy_nonoverlapping(
                &q_hdr as *const _ as *const u8,
                nvme_buf.as_mut_ptr(),
                header_size,
            );
            std::ptr::copy_nonoverlapping(
                &p_hdr as *const _ as *const u8,
                nvme_buf.as_mut_ptr().add(header_size),
                proto_size,
            );
        }

        let mut nvme_returned: u32 = 0;
        let nvme_ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_STORAGE_QUERY_PROPERTY,
                nvme_buf.as_ptr() as *const core::ffi::c_void,
                nvme_buf.len() as u32,
                nvme_buf.as_mut_ptr() as *mut core::ffi::c_void,
                nvme_buf.len() as u32,
                &mut nvme_returned,
                std::ptr::null_mut(),
            )
        };
        let last_err = if nvme_ok == 0 {
            unsafe { GetLastError() }
        } else {
            0
        };

        if nvme_ok != 0 && nvme_returned as usize >= header_size + proto_size + 192 {
            // Output starts with STORAGE_PROTOCOL_DATA_DESCRIPTOR (Version u32, Size u32) == 8 bytes.
            let payload_start = 8 + proto_size;
            if let Some(parsed) =
                parse_nvme_smart_log(&nvme_buf[payload_start..nvme_returned as usize])
            {
                unsafe { CloseHandle(handle) };
                results.push(PhysicalDriveHealth {
                    index,
                    device_path,
                    model,
                    bus_type,
                    status: parsed.status,
                    temperature_celsius: parsed.temperature_celsius,
                    available_spare_pct: Some(parsed.available_spare_pct),
                    percentage_used: Some(parsed.percentage_used),
                    tbw_terabytes: Some(parsed.tbw_terabytes),
                    power_on_hours: Some(parsed.power_on_hours),
                    media_errors: Some(parsed.media_errors),
                    critical_warning: Some(parsed.critical_warning),
                    controller_driver: None,
                    remediation_message: None,
                });
                continue;
            }
        }

        // 3. Fallback: SATA/Generic StorageDeviceTemperatureProperty.
        let temp_query = StoragePropertyQueryHeader {
            property_id: STORAGE_DEVICE_TEMPERATURE_PROPERTY,
            query_type: PROPERTY_STANDARD_QUERY,
        };
        let mut temp_buf = vec![0u8; 256];
        let mut temp_ret: u32 = 0;
        let temp_ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_STORAGE_QUERY_PROPERTY,
                &temp_query as *const _ as *const core::ffi::c_void,
                (std::mem::size_of::<StoragePropertyQueryHeader>() + 4) as u32,
                temp_buf.as_mut_ptr() as *mut core::ffi::c_void,
                temp_buf.len() as u32,
                &mut temp_ret,
                std::ptr::null_mut(),
            )
        };
        unsafe { CloseHandle(handle) };

        let temp_celsius = if temp_ok != 0
            && temp_ret as usize >= 24 + std::mem::size_of::<StorageTemperatureInfo>()
        {
            let info = unsafe {
                std::ptr::read_unaligned(temp_buf.as_ptr().add(24) as *const StorageTemperatureInfo)
            };
            Some(info.temperature as i32)
        } else {
            None
        };

        let is_raid_restricted = restricted_driver.is_some()
            || bus_type == "RAID"
            || (bus_type == "NVMe"
                && (last_err == ERROR_NOT_SUPPORTED || last_err == ERROR_INVALID_FUNCTION));

        if is_raid_restricted {
            results.push(PhysicalDriveHealth {
                index,
                device_path,
                model,
                bus_type,
                status: DriveHealthState::ControllerRestricted,
                temperature_celsius: temp_celsius,
                available_spare_pct: None,
                percentage_used: None,
                tbw_terabytes: None,
                power_on_hours: None,
                media_errors: None,
                critical_warning: None,
                controller_driver: restricted_driver.clone(),
                remediation_message: Some(
                    "Storage controller (Intel RST/VMD or RAID mode) blocks direct NVMe SMART passthrough. Switch SATA/NVMe controller mode to AHCI/NVMe in UEFI (after backing up and enabling safe boot) or use the vendor SSD utility for full SMART metrics.".into(),
                ),
            });
        } else {
            results.push(PhysicalDriveHealth {
                index,
                device_path,
                model,
                bus_type,
                status: if temp_celsius.is_some() {
                    DriveHealthState::Healthy
                } else {
                    DriveHealthState::Unavailable
                },
                temperature_celsius: temp_celsius,
                available_spare_pct: None,
                percentage_used: None,
                tbw_terabytes: None,
                power_on_hours: None,
                media_errors: None,
                critical_warning: None,
                controller_driver: None,
                remediation_message: temp_celsius.is_none().then(|| {
                    format!(
                        "Drive did not expose NVMe SMART log page or generic temperature property (Win32 error {last_err})."
                    )
                }),
            });
        }
    }

    results
}

#[cfg(windows)]
fn detect_intel_rst_service() -> Option<String> {
    for candidate in ["iaStorVD", "iaStorAC", "iaStorV"] {
        let key_path = format!(r"SYSTEM\CurrentControlSet\Services\{candidate}");
        if registry_key_exists_hklm(&key_path) && is_restricted_raid_controller(candidate) {
            return Some(candidate.to_string());
        }
    }
    None
}

#[cfg(windows)]
fn registry_key_exists_hklm(subkey: &str) -> bool {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
    };

    let wide: Vec<u16> = OsStr::new(subkey)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut hkey: HKEY = std::ptr::null_mut();
    let rc = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide.as_ptr(), 0, KEY_READ, &mut hkey) };
    if rc == ERROR_SUCCESS && !hkey.is_null() {
        unsafe { RegCloseKey(hkey) };
        true
    } else {
        false
    }
}

#[cfg(not(windows))]
fn query_all_drives_impl() -> Vec<PhysicalDriveHealth> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nvme_smart_log_fields_accurately() {
        let mut raw = [0u8; 512];
        raw[0] = 0; // critical warning
        raw[1..3].copy_from_slice(&315u16.to_le_bytes()); // 315 K = 42 C
        raw[3] = 98; // spare %
        raw[4] = 10; // threshold %
        raw[5] = 4; // percentage used
        raw[48..64].copy_from_slice(&10_000_000u128.to_le_bytes()); // 5.12 TBW
        raw[144..160].copy_from_slice(&1234u128.to_le_bytes()); // power-on hours
        raw[176..192].copy_from_slice(&0u128.to_le_bytes()); // media errors

        let parsed = parse_nvme_smart_log(&raw).expect("must parse");
        assert_eq!(parsed.status, DriveHealthState::Healthy);
        assert_eq!(parsed.temperature_celsius, Some(42));
        assert_eq!(parsed.available_spare_pct, 98);
        assert_eq!(parsed.percentage_used, 4);
        assert_eq!(parsed.tbw_terabytes, 5.12);
        assert_eq!(parsed.power_on_hours, 1234);
    }

    #[test]
    fn flags_intel_rst_vmd_drivers() {
        assert!(is_restricted_raid_controller("iaStorVD"));
        assert!(is_restricted_raid_controller("iaStorAC"));
        assert!(!is_restricted_raid_controller("stornvme"));
    }
}
