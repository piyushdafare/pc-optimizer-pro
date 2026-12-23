use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RestorePointStatus {
    Created,
    Throttled24h,
    Disabled,
    Unavailable,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RestorePointResult {
    pub status: RestorePointStatus,
    pub sequence_number: Option<i64>,
    pub win32_status: Option<u32>,
    pub message: String,
}

/// Creates a real Windows System Restore Point via `srclient.dll::SRSetRestorePointW`.
/// Gracefully handles Windows' default 24-hour frequency throttle, disabled System Restore,
/// and non-Windows environments.
pub fn create_restore_point(description: &str) -> RestorePointResult {
    let trimmed = description.trim();
    let label = if trimmed.is_empty() {
        "PC Optimizer Pro Maintenance"
    } else {
        trimmed
    };
    create_restore_point_impl(label)
}

#[cfg(windows)]
fn create_restore_point_impl(description: &str) -> RestorePointResult {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{FreeLibrary, ERROR_SERVICE_DISABLED, ERROR_SUCCESS};
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
    use windows_sys::Win32::System::Restore::{
        BEGIN_SYSTEM_CHANGE, END_SYSTEM_CHANGE, MODIFY_SETTINGS, RESTOREPOINTINFOW, STATEMGRSTATUS,
    };

    const ERROR_ALREADY_EXISTS_CODE: u32 = 183;
    const ERROR_TIMEOUT_CODE: u32 = 1460;
    const MAX_DESC_CHARS: usize = 255;

    type SrSetRestorePointWFn =
        unsafe extern "system" fn(*const RESTOREPOINTINFOW, *mut STATEMGRSTATUS) -> i32;

    let dll_name: Vec<u16> = OsStr::new("srclient.dll")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let module = unsafe { LoadLibraryW(dll_name.as_ptr()) };
    if module.is_null() {
        return RestorePointResult {
            status: RestorePointStatus::Unavailable,
            sequence_number: None,
            win32_status: None,
            message: "System Restore library (srclient.dll) is unavailable on this Windows build."
                .into(),
        };
    }

    let proc_addr = unsafe { GetProcAddress(module, c"SRSetRestorePointW".as_ptr().cast()) };
    let Some(sr_fn_ptr) = proc_addr else {
        unsafe { FreeLibrary(module) };
        return RestorePointResult {
            status: RestorePointStatus::Unavailable,
            sequence_number: None,
            win32_status: None,
            message: "SRSetRestorePointW export was not found in srclient.dll.".into(),
        };
    };

    // SAFETY: Export signature matches Win32 `BOOL SRSetRestorePointW(PRESTOREPOINTINFOW, PSTATEMGRSTATUS)`.
    let sr_set_restore_point: SrSetRestorePointWFn = unsafe { std::mem::transmute(sr_fn_ptr) };

    let mut desc_buf = [0u16; 256];
    let wide_desc: Vec<u16> = OsStr::new(description)
        .encode_wide()
        .take(MAX_DESC_CHARS)
        .collect();
    for (i, ch) in wide_desc.iter().enumerate() {
        desc_buf[i] = *ch;
    }

    let begin_info = RESTOREPOINTINFOW {
        dwEventType: BEGIN_SYSTEM_CHANGE,
        dwRestorePtType: MODIFY_SETTINGS,
        llSequenceNumber: 0,
        szDescription: desc_buf,
    };
    let mut status = STATEMGRSTATUS {
        nStatus: 0,
        llSequenceNumber: 0,
    };

    let ok = unsafe { sr_set_restore_point(&begin_info, &mut status) };
    if ok == 0 {
        let code = status.nStatus;
        unsafe { FreeLibrary(module) };
        return classify_sr_failure(
            code,
            ERROR_SERVICE_DISABLED,
            ERROR_ALREADY_EXISTS_CODE,
            ERROR_TIMEOUT_CODE,
        );
    }

    let seq = status.llSequenceNumber;
    // Windows 8+ may return TRUE with sequence 0 when throttled by 24h creation frequency.
    if seq == 0 && status.nStatus == ERROR_SUCCESS {
        unsafe { FreeLibrary(module) };
        return RestorePointResult {
            status: RestorePointStatus::Throttled24h,
            sequence_number: None,
            win32_status: Some(status.nStatus),
            message: "Windows skipped creating a new restore point because one was already created within the last 24 hours.".into(),
        };
    }

    let end_info = RESTOREPOINTINFOW {
        dwEventType: END_SYSTEM_CHANGE,
        dwRestorePtType: MODIFY_SETTINGS,
        llSequenceNumber: seq,
        szDescription: desc_buf,
    };
    let mut end_status = STATEMGRSTATUS {
        nStatus: 0,
        llSequenceNumber: seq,
    };
    let end_ok = unsafe { sr_set_restore_point(&end_info, &mut end_status) };
    unsafe { FreeLibrary(module) };

    if end_ok == 0 {
        let end_nstatus = end_status.nStatus;
        return RestorePointResult {
            status: RestorePointStatus::Failed,
            sequence_number: Some(seq),
            win32_status: Some(end_nstatus),
            message: format!(
                "Restore point began (seq {seq}) but failed to finalize (status {end_nstatus})."
            ),
        };
    }

    RestorePointResult {
        status: RestorePointStatus::Created,
        sequence_number: Some(seq),
        win32_status: Some(ERROR_SUCCESS),
        message: format!("Created Windows System Restore Point (sequence #{seq})."),
    }
}

#[cfg(not(windows))]
fn create_restore_point_impl(description: &str) -> RestorePointResult {
    RestorePointResult {
        status: RestorePointStatus::Unavailable,
        sequence_number: None,
        win32_status: None,
        message: format!(
            "System Restore Point creation ('{description}') is only available on Windows."
        ),
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn classify_sr_failure(
    code: u32,
    service_disabled: u32,
    already_exists: u32,
    timeout: u32,
) -> RestorePointResult {
    if code == service_disabled || code == 1062 {
        RestorePointResult {
            status: RestorePointStatus::Disabled,
            sequence_number: None,
            win32_status: Some(code),
            message: "System Protection / System Restore is disabled on this system. Enable it in System Properties if you want automatic restore points.".into(),
        }
    } else if code == already_exists || code == timeout {
        RestorePointResult {
            status: RestorePointStatus::Throttled24h,
            sequence_number: None,
            win32_status: Some(code),
            message: "Restore point creation was throttled by Windows' 24-hour frequency policy."
                .into(),
        }
    } else {
        RestorePointResult {
            status: RestorePointStatus::Failed,
            sequence_number: None,
            win32_status: Some(code),
            message: format!("SRSetRestorePointW failed with Win32 status {code}."),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_disabled_and_throttled_codes() {
        let disabled = classify_sr_failure(1058, 1058, 183, 1460);
        assert_eq!(disabled.status, RestorePointStatus::Disabled);

        let throttled = classify_sr_failure(183, 1058, 183, 1460);
        assert_eq!(throttled.status, RestorePointStatus::Throttled24h);

        let failed = classify_sr_failure(5, 1058, 183, 1460);
        assert_eq!(failed.status, RestorePointStatus::Failed);
        assert_eq!(failed.win32_status, Some(5));
    }
}
