use std::path::PathBuf;
use std::process::Command;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

pub const BALANCED_GUID: &str = "381b4222-f694-41f0-9685-ff5bb260df2e";
pub const HIGH_PERFORMANCE_GUID: &str = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c";
pub const POWER_SAVER_GUID: &str = "a1841308-3541-4fab-bc81-f71556f20b4a";
/// Template GUID ONLY — NEVER activate directly; always duplicate via `powercfg -duplicatescheme`.
pub const ULTIMATE_TEMPLATE_GUID: &str = "e9a42b02-d5df-448d-aa00-03f14749eb61";

#[derive(Debug, Error)]
pub enum PowerError {
    #[error("power API failed: {0}")]
    Api(String),
    #[error("failed to parse generated Ultimate Performance GUID from powercfg output: {0}")]
    GuidParse(String),
    #[error("power state persistence failed: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PowerSchemeEntry {
    pub guid: String,
    pub name: String,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BatteryStatus {
    pub on_battery: bool,
    pub ac_online: Option<bool>,
    pub percent: Option<u8>,
    pub warning: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct PowerStateFile {
    ultimate_guid: Option<String>,
    previous_guid: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PowerManager {
    state_path: PathBuf,
}

impl PowerManager {
    pub fn default_program_data() -> Self {
        let base = std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        Self {
            state_path: base.join("ApexOpt").join("power-state.json"),
        }
    }

    #[allow(dead_code)]
    pub fn new(state_path: impl Into<PathBuf>) -> Self {
        Self {
            state_path: state_path.into(),
        }
    }

    fn load_state(&self) -> PowerStateFile {
        std::fs::read_to_string(&self.state_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    fn save_state(&self, state: &PowerStateFile) -> Result<(), PowerError> {
        if let Some(parent) = self.state_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let raw = serde_json::to_string_pretty(state)
            .map_err(|e| PowerError::Api(format!("serialize power state: {e}")))?;
        std::fs::write(&self.state_path, raw)?;
        Ok(())
    }

    pub fn battery_status(&self) -> BatteryStatus {
        query_battery_status()
    }

    pub fn list_schemes(&self) -> Result<Vec<PowerSchemeEntry>, PowerError> {
        list_power_schemes_impl()
    }

    pub fn active_scheme_guid(&self) -> Result<String, PowerError> {
        get_active_scheme_impl()
    }

    pub fn set_scheme_guid(
        &self,
        target_guid: &str,
    ) -> Result<(String, Option<String>), PowerError> {
        let parsed = Uuid::parse_str(target_guid.trim())
            .map_err(|_| PowerError::Api(format!("invalid power scheme GUID '{target_guid}'")))?;
        let normalized = parsed.to_string();

        // Never activate the Ultimate Performance template GUID directly.
        if normalized.eq_ignore_ascii_case(ULTIMATE_TEMPLATE_GUID) {
            return Err(PowerError::Api(
                "refusing to activate the Ultimate Performance template GUID directly; duplicate it first"
                    .into(),
            ));
        }

        let previous = self.active_scheme_guid().ok();
        let mut state = self.load_state();
        if let Some(prev) = &previous {
            state.previous_guid = Some(prev.clone());
            let _ = self.save_state(&state);
        }

        set_active_scheme_impl(&parsed)?;
        Ok((normalized, previous))
    }

    /// Ensures a dynamically duplicated Ultimate Performance scheme exists (never activating
    /// the raw template GUID directly), persists its generated GUID, and activates it.
    pub fn activate_ultimate_performance(
        &self,
    ) -> Result<(String, Option<String>, BatteryStatus), PowerError> {
        let mut state = self.load_state();
        let existing = state
            .ultimate_guid
            .clone()
            .filter(|g| !g.eq_ignore_ascii_case(ULTIMATE_TEMPLATE_GUID));

        let scheme_guid = if let Some(saved) = existing {
            let schemes = self.list_schemes().unwrap_or_default();
            if schemes.iter().any(|s| s.guid.eq_ignore_ascii_case(&saved)) {
                saved
            } else {
                let duplicated = duplicate_ultimate_scheme()?;
                state.ultimate_guid = Some(duplicated.clone());
                self.save_state(&state)?;
                duplicated
            }
        } else {
            let duplicated = duplicate_ultimate_scheme()?;
            state.ultimate_guid = Some(duplicated.clone());
            self.save_state(&state)?;
            duplicated
        };

        let (active, prev) = self.set_scheme_guid(&scheme_guid)?;
        Ok((active, prev, self.battery_status()))
    }

    pub fn restore_previous(&self) -> Result<String, PowerError> {
        let state = self.load_state();
        let prev = state
            .previous_guid
            .ok_or_else(|| PowerError::Api("no previous power scheme recorded".into()))?;
        let (active, _) = self.set_scheme_guid(&prev)?;
        Ok(active)
    }
}

/// Strictly parses the newly duplicated GUID emitted by `powercfg.exe -duplicatescheme <template>`.
/// Rejects outputs that only echo the template GUID.
pub fn parse_duplicated_scheme_guid(stdout: &str) -> Result<String, PowerError> {
    for token in
        stdout.split(|c: char| c.is_whitespace() || c == '(' || c == ')' || c == ':' || c == ',')
    {
        let candidate = token.trim();
        if candidate.len() != 36 {
            continue;
        }
        if let Ok(parsed) = Uuid::parse_str(candidate) {
            let lower = parsed.to_string();
            if lower != ULTIMATE_TEMPLATE_GUID {
                return Ok(lower);
            }
        }
    }
    Err(PowerError::GuidParse(stdout.trim().to_string()))
}

#[cfg(windows)]
fn duplicate_ultimate_scheme() -> Result<String, PowerError> {
    let output = Command::new("powercfg.exe")
        .args(["-duplicatescheme", ULTIMATE_TEMPLATE_GUID])
        .output()
        .map_err(|e| PowerError::Api(format!("failed to invoke powercfg.exe: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(PowerError::Api(format!(
            "powercfg.exe -duplicatescheme failed ({}): {}",
            output.status,
            stderr.trim()
        )));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_duplicated_scheme_guid(&stdout)
}

#[cfg(not(windows))]
fn duplicate_ultimate_scheme() -> Result<String, PowerError> {
    Err(PowerError::Api(
        "Ultimate Performance duplication is only supported on Windows".into(),
    ))
}

#[cfg(windows)]
fn query_battery_status() -> BatteryStatus {
    use windows_sys::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};

    let mut status = unsafe { std::mem::zeroed::<SYSTEM_POWER_STATUS>() };
    if unsafe { GetSystemPowerStatus(&mut status) } == 0 {
        return BatteryStatus {
            on_battery: false,
            ac_online: None,
            percent: None,
            warning: None,
        };
    }

    let ac_online = match status.ACLineStatus {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    };
    let percent = (status.BatteryLifePercent <= 100).then_some(status.BatteryLifePercent);
    let on_battery = ac_online == Some(false);
    let warning = on_battery.then(|| {
        match percent {
            Some(p) => format!(
                "System is running on DC battery ({p}%). High/Ultimate Performance increases discharge rate and heat."
            ),
            None => "System is running on DC battery. High/Ultimate Performance increases discharge rate and heat."
                .into(),
        }
    });

    BatteryStatus {
        on_battery,
        ac_online,
        percent,
        warning,
    }
}

#[cfg(not(windows))]
fn query_battery_status() -> BatteryStatus {
    BatteryStatus {
        on_battery: false,
        ac_online: Some(true),
        percent: None,
        warning: None,
    }
}

#[cfg(windows)]
fn guid_to_win(uuid: &Uuid) -> windows_sys::core::GUID {
    let (d1, d2, d3, d4) = uuid.as_fields();
    windows_sys::core::GUID {
        data1: d1,
        data2: d2,
        data3: d3,
        data4: *d4,
    }
}

#[cfg(windows)]
fn win_to_uuid(g: &windows_sys::core::GUID) -> Uuid {
    Uuid::from_fields(g.data1, g.data2, g.data3, &g.data4)
}

#[cfg(windows)]
fn get_active_scheme_impl() -> Result<String, PowerError> {
    use windows_sys::Win32::Foundation::{LocalFree, ERROR_SUCCESS};
    use windows_sys::Win32::System::Power::PowerGetActiveScheme;

    let mut ptr: *mut windows_sys::core::GUID = std::ptr::null_mut();
    let rc = unsafe { PowerGetActiveScheme(std::ptr::null_mut(), &mut ptr) };
    if rc != ERROR_SUCCESS || ptr.is_null() {
        return Err(PowerError::Api(format!(
            "PowerGetActiveScheme returned {rc}"
        )));
    }
    let uuid = unsafe { win_to_uuid(&*ptr) };
    unsafe { LocalFree(ptr as *mut core::ffi::c_void) };
    Ok(uuid.to_string())
}

#[cfg(not(windows))]
fn get_active_scheme_impl() -> Result<String, PowerError> {
    Ok(BALANCED_GUID.to_string())
}

#[cfg(windows)]
fn set_active_scheme_impl(uuid: &Uuid) -> Result<(), PowerError> {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Power::PowerSetActiveScheme;

    let g = guid_to_win(uuid);
    let rc = unsafe { PowerSetActiveScheme(std::ptr::null_mut(), &g) };
    if rc != ERROR_SUCCESS {
        return Err(PowerError::Api(format!(
            "PowerSetActiveScheme({uuid}) returned {rc}"
        )));
    }
    Ok(())
}

#[cfg(not(windows))]
fn set_active_scheme_impl(_uuid: &Uuid) -> Result<(), PowerError> {
    Err(PowerError::Api(
        "PowerSetActiveScheme is only supported on Windows".into(),
    ))
}

#[cfg(windows)]
fn list_power_schemes_impl() -> Result<Vec<PowerSchemeEntry>, PowerError> {
    use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
    use windows_sys::Win32::System::Power::{PowerEnumerate, PowerReadFriendlyName, ACCESS_SCHEME};

    let active_guid = get_active_scheme_impl().unwrap_or_default();
    let mut entries = Vec::new();
    let mut index: u32 = 0;

    loop {
        let mut g = windows_sys::core::GUID {
            data1: 0,
            data2: 0,
            data3: 0,
            data4: [0; 8],
        };
        let mut buf_size = std::mem::size_of::<windows_sys::core::GUID>() as u32;
        let rc = unsafe {
            PowerEnumerate(
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                ACCESS_SCHEME,
                index,
                &mut g as *mut _ as *mut u8,
                &mut buf_size,
            )
        };
        if rc == ERROR_NO_MORE_ITEMS {
            break;
        }
        if rc != ERROR_SUCCESS {
            break;
        }
        index += 1;

        let guid_str = win_to_uuid(&g).to_string();
        let mut name_size: u32 = 0;
        let rc_size = unsafe {
            PowerReadFriendlyName(
                std::ptr::null_mut(),
                &g,
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null_mut(),
                &mut name_size,
            )
        };
        let name = if (rc_size == ERROR_SUCCESS || rc_size == ERROR_MORE_DATA) && name_size > 0 {
            let mut raw = vec![0u8; name_size as usize];
            let rc_name = unsafe {
                PowerReadFriendlyName(
                    std::ptr::null_mut(),
                    &g,
                    std::ptr::null(),
                    std::ptr::null(),
                    raw.as_mut_ptr(),
                    &mut name_size,
                )
            };
            if rc_name == ERROR_SUCCESS {
                let u16s: Vec<u16> = raw[..name_size as usize]
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .take_while(|&ch| ch != 0)
                    .collect();
                String::from_utf16_lossy(&u16s)
            } else {
                guid_str.clone()
            }
        } else {
            guid_str.clone()
        };

        entries.push(PowerSchemeEntry {
            active: guid_str.eq_ignore_ascii_case(&active_guid),
            guid: guid_str,
            name,
        });
    }

    Ok(entries)
}

#[cfg(not(windows))]
fn list_power_schemes_impl() -> Result<Vec<PowerSchemeEntry>, PowerError> {
    Ok(vec![PowerSchemeEntry {
        guid: BALANCED_GUID.into(),
        name: "Balanced".into(),
        active: true,
    }])
}

/// Locks the current interactive workstation session via `LockWorkStation`.
#[allow(dead_code)]
#[cfg(windows)]
pub fn lock_workstation() -> Result<(), PowerError> {
    use windows_sys::Win32::System::Shutdown::LockWorkStation;
    if unsafe { LockWorkStation() } == 0 {
        return Err(PowerError::Api("LockWorkStation failed".into()));
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn lock_workstation() -> Result<(), PowerError> {
    Err(PowerError::Api("lock_workstation is Windows-only".into()))
}

/// Suspends the PC via `powrprof.dll::SetSuspendState(FALSE, FALSE, FALSE)`.
#[allow(dead_code)]
#[cfg(windows)]
pub fn sleep_system() -> Result<(), PowerError> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::FreeLibrary;
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    type SetSuspendStateFn = unsafe extern "system" fn(u8, u8, u8) -> u8;

    let dll: Vec<u16> = OsStr::new("powrprof.dll")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let module = unsafe { LoadLibraryW(dll.as_ptr()) };
    if module.is_null() {
        return Err(PowerError::Api("failed to load powrprof.dll".into()));
    }
    let Some(ptr) = (unsafe { GetProcAddress(module, c"SetSuspendState".as_ptr().cast()) }) else {
        unsafe { FreeLibrary(module) };
        return Err(PowerError::Api("SetSuspendState export missing".into()));
    };
    let suspend_fn: SetSuspendStateFn = unsafe { std::mem::transmute(ptr) };
    let ok = unsafe { suspend_fn(0, 0, 0) };
    unsafe { FreeLibrary(module) };
    if ok == 0 {
        return Err(PowerError::Api("SetSuspendState returned FALSE".into()));
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn sleep_system() -> Result<(), PowerError> {
    Err(PowerError::Api("sleep_system is Windows-only".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_newly_generated_ultimate_performance_guid() {
        let sample =
            "Power Scheme GUID: 12345678-9abc-def0-1234-56789abcdef0  (Ultimate Performance)\r\n";
        let guid = parse_duplicated_scheme_guid(sample).expect("must parse");
        assert_eq!(guid, "12345678-9abc-def0-1234-56789abcdef0");
    }

    #[test]
    fn rejects_template_guid_only_output() {
        let sample = format!("Power Scheme GUID: {ULTIMATE_TEMPLATE_GUID} (Template)");
        assert!(parse_duplicated_scheme_guid(&sample).is_err());
    }

    #[test]
    fn rejects_direct_activation_of_template_guid() {
        let mgr = PowerManager::new(
            std::env::temp_dir().join(format!("apexopt-pwr-{}.json", Uuid::new_v4())),
        );
        let err = mgr
            .set_scheme_guid(ULTIMATE_TEMPLATE_GUID)
            .expect_err("must refuse template guid");
        assert!(err.to_string().contains("template GUID"));
    }
}
