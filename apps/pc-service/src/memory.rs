use std::collections::{HashMap, VecDeque};

use serde::{Deserialize, Serialize};

/// Honest read-only memory telemetry. Never trims external process working sets.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DetailedMemoryDiagnostics {
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub active_bytes: u64,
    pub standby_bytes: u64,
    pub modified_bytes: u64,
    pub compressed_bytes: u64,
    pub commit_total_bytes: u64,
    pub commit_limit_bytes: u64,
    pub page_size_bytes: u64,
    pub memory_load_percent: u32,
    pub standby_counter_source: String,
    pub top_processes: Vec<ProcessPrivateBytes>,
    pub leak_alerts: Vec<LeakTrendAlert>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProcessPrivateBytes {
    pub pid: u32,
    pub name: String,
    pub private_bytes: u64,
    pub working_set_bytes: u64,
    pub pagefile_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LeakTrendAlert {
    pub pid: u32,
    pub name: String,
    pub growth_mb_per_min: f64,
    pub sample_count: usize,
    pub current_private_bytes: u64,
}

#[derive(Debug, Clone, Copy)]
struct MemorySample {
    ts_secs: f64,
    private_bytes: u64,
}

/// Rolling OLS linear-regression slope detector on per-process Private Bytes.
#[derive(Debug, Default)]
pub struct LeakTrendTracker {
    history: HashMap<u32, (String, VecDeque<MemorySample>)>,
    max_samples: usize,
    min_samples: usize,
    threshold_mb_per_min: f64,
}

impl LeakTrendTracker {
    pub fn new(max_samples: usize, min_samples: usize, threshold_mb_per_min: f64) -> Self {
        Self {
            history: HashMap::new(),
            max_samples: max_samples.max(min_samples),
            min_samples: min_samples.max(3),
            threshold_mb_per_min,
        }
    }

    #[allow(dead_code)]
    pub fn default_monitor() -> Self {
        // Track up to 30 samples; require >= 6 samples and > 5.0 MB/min sustained growth.
        Self::new(30, 6, 5.0)
    }

    pub fn record(&mut self, ts_secs: f64, procs: &[ProcessPrivateBytes]) -> Vec<LeakTrendAlert> {
        let mut live_pids = Vec::with_capacity(procs.len());
        for p in procs {
            live_pids.push(p.pid);
            let entry = self
                .history
                .entry(p.pid)
                .or_insert_with(|| (p.name.clone(), VecDeque::with_capacity(self.max_samples)));
            if entry.0 != p.name {
                entry.0 = p.name.clone();
                entry.1.clear();
            }
            if entry.1.len() >= self.max_samples {
                entry.1.pop_front();
            }
            entry.1.push_back(MemorySample {
                ts_secs,
                private_bytes: p.private_bytes,
            });
        }

        // Drop exited processes so memory usage of the tracker stays bounded.
        self.history.retain(|pid, _| live_pids.contains(pid));

        let mut alerts = Vec::new();
        for (&pid, (name, samples)) in &self.history {
            if samples.len() < self.min_samples {
                continue;
            }
            if let Some(slope_mb_min) = compute_slope_mb_per_min(samples) {
                if slope_mb_min >= self.threshold_mb_per_min {
                    let current = samples.back().map(|s| s.private_bytes).unwrap_or(0);
                    alerts.push(LeakTrendAlert {
                        pid,
                        name: name.clone(),
                        growth_mb_per_min: (slope_mb_min * 100.0).round() / 100.0,
                        sample_count: samples.len(),
                        current_private_bytes: current,
                    });
                }
            }
        }
        alerts.sort_by(|a, b| {
            b.growth_mb_per_min
                .partial_cmp(&a.growth_mb_per_min)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        alerts
    }
}

fn compute_slope_mb_per_min(samples: &VecDeque<MemorySample>) -> Option<f64> {
    let n = samples.len() as f64;
    if samples.len() < 2 {
        return None;
    }
    let t0 = samples.front()?.ts_secs;
    let mut sum_x = 0.0;
    let mut sum_y = 0.0;
    let mut sum_xy = 0.0;
    let mut sum_xx = 0.0;

    for s in samples {
        let x = s.ts_secs - t0;
        let y = s.private_bytes as f64 / (1024.0 * 1024.0);
        sum_x += x;
        sum_y += y;
        sum_xy += x * y;
        sum_xx += x * x;
    }

    let denom = n * sum_xx - sum_x * sum_x;
    if denom.abs() < 1e-9 {
        return None;
    }
    let slope_mb_per_sec = (n * sum_xy - sum_x * sum_y) / denom;
    Some(slope_mb_per_sec * 60.0)
}

pub fn collect_memory_diagnostics(
    tracker: &mut LeakTrendTracker,
    top_n: usize,
) -> DetailedMemoryDiagnostics {
    let mut diag = collect_platform_memory(top_n);
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0);
    diag.leak_alerts = tracker.record(now_secs, &diag.top_processes);
    diag
}

#[cfg(windows)]
fn collect_platform_memory(top_n: usize) -> DetailedMemoryDiagnostics {
    use windows_sys::Win32::System::ProcessStatus::{GetPerformanceInfo, PERFORMANCE_INFORMATION};
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};

    let mut mem = unsafe { std::mem::zeroed::<MEMORYSTATUSEX>() };
    mem.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
    let mem_ok = unsafe { GlobalMemoryStatusEx(&mut mem) };

    let mut perf = unsafe { std::mem::zeroed::<PERFORMANCE_INFORMATION>() };
    perf.cb = std::mem::size_of::<PERFORMANCE_INFORMATION>() as u32;
    let perf_ok = unsafe { GetPerformanceInfo(&mut perf, perf.cb) };

    let page_size = if perf_ok != 0 && perf.PageSize > 0 {
        perf.PageSize as u64
    } else {
        4096
    };

    let total_bytes = if mem_ok != 0 { mem.ullTotalPhys } else { 0 };
    let available_bytes = if mem_ok != 0 { mem.ullAvailPhys } else { 0 };
    let memory_load_percent = if mem_ok != 0 { mem.dwMemoryLoad } else { 0 };
    let commit_total_bytes = if perf_ok != 0 {
        perf.CommitTotal as u64 * page_size
    } else {
        0
    };
    let commit_limit_bytes = if perf_ok != 0 {
        perf.CommitLimit as u64 * page_size
    } else {
        0
    };

    let (standby_bytes, modified_bytes, active_bytes, compressed_bytes, source) =
        query_nt_memory_lists(page_size).unwrap_or_else(|| {
            let system_cache = if perf_ok != 0 {
                perf.SystemCache as u64 * page_size
            } else {
                0
            };
            let approx_active = total_bytes.saturating_sub(available_bytes);
            (
                system_cache,
                0,
                approx_active,
                0,
                "GetPerformanceInfo fallback (NtQuerySystemInformation unavailable)".into(),
            )
        });

    let top_processes = enumerate_process_private_bytes(top_n.clamp(5, 50));

    DetailedMemoryDiagnostics {
        total_bytes,
        available_bytes,
        active_bytes,
        standby_bytes,
        modified_bytes,
        compressed_bytes,
        commit_total_bytes,
        commit_limit_bytes,
        page_size_bytes: page_size,
        memory_load_percent,
        standby_counter_source: source,
        top_processes,
        leak_alerts: Vec::new(),
    }
}

#[cfg(windows)]
fn query_nt_memory_lists(page_size: u64) -> Option<(u64, u64, u64, u64, String)> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};

    const SYSTEM_MEMORY_LIST_INFORMATION: u32 = 80;

    #[repr(C)]
    #[derive(Default)]
    struct SystemMemoryListInformation {
        zero_page_count: usize,
        free_page_count: usize,
        modified_page_count: usize,
        modified_no_write_page_count: usize,
        bad_page_count: usize,
        page_count_by_priority: [usize; 8],
        repurposed_pages_by_priority: [usize; 8],
        modified_page_count_page_file: usize,
    }

    type NtQuerySystemInformationFn =
        unsafe extern "system" fn(u32, *mut core::ffi::c_void, u32, *mut u32) -> i32;

    let ntdll: Vec<u16> = OsStr::new("ntdll.dll")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let module = unsafe { GetModuleHandleW(ntdll.as_ptr()) };
    if module.is_null() {
        return None;
    }
    let addr = unsafe { GetProcAddress(module, c"NtQuerySystemInformation".as_ptr().cast()) }?;
    // SAFETY: Matches Windows NT `NTSTATUS NtQuerySystemInformation(ULONG, PVOID, ULONG, PULONG)`.
    let nt_query: NtQuerySystemInformationFn = unsafe { std::mem::transmute(addr) };

    let mut info = SystemMemoryListInformation::default();
    let mut returned: u32 = 0;
    let status = unsafe {
        nt_query(
            SYSTEM_MEMORY_LIST_INFORMATION,
            &mut info as *mut _ as *mut core::ffi::c_void,
            std::mem::size_of::<SystemMemoryListInformation>() as u32,
            &mut returned,
        )
    };
    if status < 0 {
        return None;
    }

    let standby_pages: u64 = info.page_count_by_priority.iter().map(|&p| p as u64).sum();
    let modified_pages = info.modified_page_count as u64 + info.modified_no_write_page_count as u64;
    let standby_bytes = standby_pages.saturating_mul(page_size);
    let modified_bytes = modified_pages.saturating_mul(page_size);

    // Query MemCompression process Private Bytes honestly if running.
    let compressed_bytes = find_mem_compression_private_bytes();

    // Active physical bytes estimated honestly via GlobalMemoryStatusEx minus standby/modified.
    let mut mem = unsafe {
        std::mem::zeroed::<windows_sys::Win32::System::SystemInformation::MEMORYSTATUSEX>()
    };
    mem.dwLength =
        std::mem::size_of::<windows_sys::Win32::System::SystemInformation::MEMORYSTATUSEX>() as u32;
    let active_bytes =
        if unsafe { windows_sys::Win32::System::SystemInformation::GlobalMemoryStatusEx(&mut mem) }
            != 0
        {
            mem.ullTotalPhys
                .saturating_sub(mem.ullAvailPhys)
                .saturating_sub(modified_bytes)
                .saturating_sub(compressed_bytes)
        } else {
            0
        };

    Some((
        standby_bytes,
        modified_bytes,
        active_bytes,
        compressed_bytes,
        "NtQuerySystemInformation(SystemMemoryListInformation)".into(),
    ))
}

#[cfg(windows)]
fn find_mem_compression_private_bytes() -> u64 {
    enumerate_process_private_bytes(64)
        .into_iter()
        .find(|p| p.name.eq_ignore_ascii_case("Memory Compression"))
        .map(|p| p.private_bytes)
        .unwrap_or(0)
}

#[cfg(windows)]
fn enumerate_process_private_bytes(top_n: usize) -> Vec<ProcessPrivateBytes> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::ProcessStatus::{
        EnumProcesses, K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let mut pids = vec![0u32; 2048];
    let mut bytes_returned: u32 = 0;
    if unsafe {
        EnumProcesses(
            pids.as_mut_ptr(),
            (pids.len() * std::mem::size_of::<u32>()) as u32,
            &mut bytes_returned,
        )
    } == 0
    {
        return Vec::new();
    }
    let count = (bytes_returned as usize) / std::mem::size_of::<u32>();
    let mut out = Vec::new();

    for &pid in &pids[..count] {
        if pid == 0 {
            continue;
        }
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            continue;
        }
        let mut pmc = unsafe { std::mem::zeroed::<PROCESS_MEMORY_COUNTERS_EX>() };
        pmc.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
        let ok = unsafe {
            K32GetProcessMemoryInfo(
                handle,
                &mut pmc as *mut PROCESS_MEMORY_COUNTERS_EX as *mut PROCESS_MEMORY_COUNTERS,
                pmc.cb,
            )
        };
        let mut name_buf = [0u16; 512];
        let mut name_len = name_buf.len() as u32;
        let name = if unsafe {
            QueryFullProcessImageNameW(handle, 0, name_buf.as_mut_ptr(), &mut name_len)
        } != 0
        {
            let full = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            full.rsplit('\\').next().unwrap_or(&full).to_string()
        } else {
            format!("pid-{pid}")
        };
        unsafe { CloseHandle(handle) };

        if ok != 0 {
            out.push(ProcessPrivateBytes {
                pid,
                name,
                private_bytes: pmc.PrivateUsage as u64,
                working_set_bytes: pmc.WorkingSetSize as u64,
                pagefile_bytes: pmc.PagefileUsage as u64,
            });
        }
    }

    out.sort_by_key(|a| std::cmp::Reverse(a.private_bytes));
    out.truncate(top_n);
    out
}

#[cfg(not(windows))]
fn collect_platform_memory(_top_n: usize) -> DetailedMemoryDiagnostics {
    DetailedMemoryDiagnostics {
        total_bytes: 0,
        available_bytes: 0,
        active_bytes: 0,
        standby_bytes: 0,
        modified_bytes: 0,
        compressed_bytes: 0,
        commit_total_bytes: 0,
        commit_limit_bytes: 0,
        page_size_bytes: 4096,
        memory_load_percent: 0,
        standby_counter_source: "unsupported_non_windows".into(),
        top_processes: Vec::new(),
        leak_alerts: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leak_tracker_flags_sustained_private_bytes_growth() {
        let mut tracker = LeakTrendTracker::new(20, 6, 5.0);
        let mut alerts = Vec::new();
        for i in 0..6 {
            let procs = vec![
                ProcessPrivateBytes {
                    pid: 1001,
                    name: "leaker.exe".into(),
                    private_bytes: (200 + i * 2) * 1024 * 1024, // +12 MB/min at 10s intervals
                    working_set_bytes: 0,
                    pagefile_bytes: 0,
                },
                ProcessPrivateBytes {
                    pid: 2002,
                    name: "steady.exe".into(),
                    private_bytes: 150 * 1024 * 1024,
                    working_set_bytes: 0,
                    pagefile_bytes: 0,
                },
            ];
            alerts = tracker.record((i * 10) as f64, &procs);
        }
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].pid, 1001);
        assert!(alerts[0].growth_mb_per_min > 10.0);
    }

    #[test]
    fn leak_tracker_drops_exited_processes() {
        let mut tracker = LeakTrendTracker::new(10, 3, 2.0);
        let sample = vec![ProcessPrivateBytes {
            pid: 99,
            name: "temp.exe".into(),
            private_bytes: 50 * 1024 * 1024,
            working_set_bytes: 0,
            pagefile_bytes: 0,
        }];
        tracker.record(0.0, &sample);
        assert_eq!(tracker.history.len(), 1);
        tracker.record(10.0, &[]);
        assert!(tracker.history.is_empty());
    }
}
