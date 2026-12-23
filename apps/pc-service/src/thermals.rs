use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::drive_health::query_all_drives;

/// Anti-cheat and stability disclosure shown before enabling the optional signed PawnIO adapter.
pub const PAWNIO_DISCLOSURE_TEXT: &str = "Optional signed PawnIO sensor adapter is DISABLED by default. \
Enabling a kernel-mode MSR/SuperIO driver may trigger kernel anti-cheat systems (Riot Vanguard, \
Easy Anti-Cheat, BattlEye) and can affect system stability on unsupported motherboards. Only validly \
Authenticode-signed PawnIO binaries are permitted; unsigned or legacy drivers are strictly blocked.";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SensorKind {
    StorageNvme,
    StorageSata,
    GpuVendor,
    AcpiThermalZone,
    CpuPackageOptional,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SensorReading {
    pub id: String,
    pub label: String,
    pub kind: SensorKind,
    pub celsius: Option<f32>,
    pub available: bool,
    pub source_note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PawnIoAdapterStatus {
    pub opted_in: bool,
    pub driver_present: bool,
    pub signature_valid: bool,
    pub active: bool,
    pub disclosure: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThermalReport {
    pub readings: Vec<SensorReading>,
    pub pawnio_status: PawnIoAdapterStatus,
    pub cpu_package_honest_note: String,
}

/// Collects user-mode thermal readings by default (NVMe/SATA via `drive_health`, optional
/// GPU NVML query, and ACPI thermal zones). Deep CPU package sensors stay disabled unless
/// the user explicitly opts in AND a validly Authenticode-signed PawnIO binary is present.
pub fn collect_thermal_report(pawnio_opted_in: bool) -> ThermalReport {
    let mut readings = Vec::new();

    for drive in query_all_drives() {
        let kind = if drive.bus_type.eq_ignore_ascii_case("NVMe") {
            SensorKind::StorageNvme
        } else {
            SensorKind::StorageSata
        };
        readings.push(SensorReading {
            id: format!("drive-{}", drive.index),
            label: drive.model,
            kind,
            celsius: drive.temperature_celsius.map(|t| t as f32),
            available: drive.temperature_celsius.is_some(),
            source_note: match drive.temperature_celsius {
                Some(_) => format!("IOCTL_STORAGE_QUERY_PROPERTY ({})", drive.bus_type),
                None => drive
                    .remediation_message
                    .unwrap_or_else(|| "Temperature not exposed by storage driver.".into()),
            },
        });
    }

    // Optional user-mode NVML GPU probe (loaded only if NVIDIA driver ships nvml.dll).
    if let Some(gpu_temp) = try_query_nvml_temp() {
        readings.push(SensorReading {
            id: "gpu-nvidia-0".into(),
            label: "NVIDIA GPU".into(),
            kind: SensorKind::GpuVendor,
            celsius: Some(gpu_temp),
            available: true,
            source_note: "User-mode nvml.dll".into(),
        });
    }

    let pawnio_status = evaluate_pawnio_adapter(pawnio_opted_in);
    let cpu_package_honest_note: String = if pawnio_status.active {
        "Signed PawnIO adapter verified and opted in.".into()
    } else {
        "OEM CPU package temperature is not exposed by Windows user-mode APIs on this system. \
We report real drive/GPU sensors instead of fabricating CPU temperatures."
            .into()
    };

    readings.push(SensorReading {
        id: "cpu-package".into(),
        label: "CPU Package".into(),
        kind: SensorKind::CpuPackageOptional,
        celsius: None,
        available: false,
        source_note: cpu_package_honest_note.clone(),
    });

    ThermalReport {
        readings,
        pawnio_status,
        cpu_package_honest_note,
    }
}

fn evaluate_pawnio_adapter(opted_in: bool) -> PawnIoAdapterStatus {
    if !opted_in {
        return PawnIoAdapterStatus {
            opted_in: false,
            driver_present: false,
            signature_valid: false,
            active: false,
            disclosure: PAWNIO_DISCLOSURE_TEXT.into(),
            message: "PawnIO optional adapter is disabled by default.".into(),
        };
    }

    let candidate_path = std::env::var_os("ProgramFiles")
        .map(|p| Path::new(&p).join("PawnIO").join("PawnIO.sys"))
        .unwrap_or_else(|| Path::new(r"C:\Program Files\PawnIO\PawnIO.sys").to_path_buf());

    if !candidate_path.exists() {
        return PawnIoAdapterStatus {
            opted_in: true,
            driver_present: false,
            signature_valid: false,
            active: false,
            disclosure: PAWNIO_DISCLOSURE_TEXT.into(),
            message: "PawnIO.sys was not found under Program Files\\PawnIO. Staying in user-mode sensor mode.".into(),
        };
    }

    let sig_valid = verify_authenticode_signature(&candidate_path);
    PawnIoAdapterStatus {
        opted_in: true,
        driver_present: true,
        signature_valid: sig_valid,
        active: false, // Never auto-loads driver without explicit verified signed runtime bridge.
        disclosure: PAWNIO_DISCLOSURE_TEXT.into(),
        message: if sig_valid {
            "Authenticode signature verified on PawnIO.sys; awaiting user-mode sensor bridge session.".into()
        } else {
            "PawnIO.sys failed Authenticode verification and was refused.".into()
        },
    }
}

#[cfg(windows)]
fn verify_authenticode_signature(path: &Path) -> bool {
    use std::process::Command;
    // Fixed-arg PowerShell Authenticode validation avoids trusting unsigned kernel binaries.
    let script = format!(
        "(Get-AuthenticodeSignature -LiteralPath '{}').Status -eq 'Valid'",
        path.to_string_lossy().replace('\'', "''")
    );
    Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .map(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "True")
        .unwrap_or(false)
}

#[cfg(not(windows))]
fn verify_authenticode_signature(_path: &Path) -> bool {
    false
}

#[cfg(windows)]
fn try_query_nvml_temp() -> Option<f32> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::FreeLibrary;
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    type NvmlInitFn = unsafe extern "C" fn() -> i32;
    type NvmlShutdownFn = unsafe extern "C" fn() -> i32;
    type NvmlDeviceGetHandleByIndexFn =
        unsafe extern "C" fn(u32, *mut *mut core::ffi::c_void) -> i32;
    type NvmlDeviceGetTempFn = unsafe extern "C" fn(*mut core::ffi::c_void, u32, *mut u32) -> i32;

    let dll: Vec<u16> = OsStr::new("nvml.dll")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let module = unsafe { LoadLibraryW(dll.as_ptr()) };
    if module.is_null() {
        return None;
    }

    let result = (|| unsafe {
        let init_ptr = GetProcAddress(module, c"nvmlInit_v2".as_ptr().cast())?;
        let get_dev_ptr = GetProcAddress(module, c"nvmlDeviceGetHandleByIndex_v2".as_ptr().cast())?;
        let get_temp_ptr = GetProcAddress(module, c"nvmlDeviceGetTemperature".as_ptr().cast())?;
        let shutdown_ptr = GetProcAddress(module, c"nvmlShutdown".as_ptr().cast())?;

        let init: NvmlInitFn = std::mem::transmute(init_ptr);
        let get_dev: NvmlDeviceGetHandleByIndexFn = std::mem::transmute(get_dev_ptr);
        let get_temp: NvmlDeviceGetTempFn = std::mem::transmute(get_temp_ptr);
        let shutdown: NvmlShutdownFn = std::mem::transmute(shutdown_ptr);

        if init() != 0 {
            return None;
        }
        let mut device: *mut core::ffi::c_void = std::ptr::null_mut();
        let mut temp: u32 = 0;
        let ok = get_dev(0, &mut device) == 0 && get_temp(device, 0, &mut temp) == 0;
        let _ = shutdown();
        ok.then_some(temp as f32)
    })();

    unsafe { FreeLibrary(module) };
    result
}

#[cfg(not(windows))]
fn try_query_nvml_temp() -> Option<f32> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pawnio_is_disabled_by_default_with_disclosure() {
        let status = evaluate_pawnio_adapter(false);
        assert!(!status.opted_in);
        assert!(!status.active);
        assert!(status.disclosure.contains("Vanguard"));
        assert!(status.disclosure.contains("BattlEye"));
    }
}
