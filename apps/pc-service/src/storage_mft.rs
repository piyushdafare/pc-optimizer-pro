use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum StorageScanError {
    #[error("invalid scan root '{0}': {1}")]
    InvalidRoot(String, String),
    #[error("I/O error scanning storage: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScanMethod {
    NtfsMftUsn,
    BufferedFallback,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TreemapNode {
    pub path: String,
    pub name: String,
    pub size_bytes: u64,
    pub file_count: u64,
    pub is_dir: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StorageScanReport {
    pub root: String,
    pub method: ScanMethod,
    pub fallback_reason: Option<String>,
    pub total_bytes: u64,
    pub total_files: u64,
    pub skipped_reparse_points: u64,
    pub entries: Vec<TreemapNode>,
}

/// Scans a drive or directory root, preferring NTFS raw MFT USN journal enumeration
/// (`FSCTL_QUERY_USN_JOURNAL` + `FSCTL_ENUM_USN_DATA`) when available and elevated,
/// and falling back automatically to buffered directory traversal. Always skips
/// reparse points (symlinks/junctions) to avoid cycles and root escapes.
pub fn scan_storage(root: &str, max_entries: usize) -> Result<StorageScanReport, StorageScanError> {
    let root_path = PathBuf::from(root.trim());
    if !root_path.exists() {
        return Err(StorageScanError::InvalidRoot(
            root.to_string(),
            "path does not exist".into(),
        ));
    }
    if !root_path.is_dir() {
        return Err(StorageScanError::InvalidRoot(
            root.to_string(),
            "path is not a directory".into(),
        ));
    }
    // Resolve 8.3 short paths (e.g. RUNNER~1) before NTFS MFT matching.
    let root_path = fs::canonicalize(&root_path).unwrap_or(root_path);

    let limit = max_entries.clamp(10, 500);

    #[cfg(windows)]
    {
        match try_scan_ntfs_mft(&root_path, limit) {
            Ok(report) => Ok(report),
            Err(reason) => {
                let mut report = scan_buffered_fallback(&root_path, limit)?;
                report.fallback_reason = Some(reason);
                Ok(report)
            }
        }
    }

    #[cfg(not(windows))]
    {
        let mut report = scan_buffered_fallback(&root_path, limit)?;
        report.fallback_reason = Some("NTFS MFT enumeration is Windows-only.".into());
        Ok(report)
    }
}

/// Returns true if directory entry metadata represents a symlink/junction/reparse point.
pub fn is_reparse_point(metadata: &fs::Metadata) -> bool {
    if metadata.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        (metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

fn scan_buffered_fallback(
    root: &Path,
    max_entries: usize,
) -> Result<StorageScanReport, StorageScanError> {
    let mut children: Vec<TreemapNode> = Vec::new();
    let mut total_bytes: u64 = 0;
    let mut total_files: u64 = 0;
    let mut skipped_reparse: u64 = 0;

    let read_dir = fs::read_dir(root)?;
    for entry_res in read_dir {
        let Ok(entry) = entry_res else { continue };
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if is_reparse_point(&meta) {
            skipped_reparse += 1;
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if meta.is_file() {
            let sz = meta.len();
            total_bytes = total_bytes.saturating_add(sz);
            total_files = total_files.saturating_add(1);
            children.push(TreemapNode {
                path: path.to_string_lossy().to_string(),
                name,
                size_bytes: sz,
                file_count: 1,
                is_dir: false,
            });
        } else if meta.is_dir() {
            let (sz, cnt, skipped) = walk_dir_size(&path, 0, 12);
            skipped_reparse += skipped;
            total_bytes = total_bytes.saturating_add(sz);
            total_files = total_files.saturating_add(cnt);
            children.push(TreemapNode {
                path: path.to_string_lossy().to_string(),
                name,
                size_bytes: sz,
                file_count: cnt,
                is_dir: true,
            });
        }
    }

    children.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
    children.truncate(max_entries);

    Ok(StorageScanReport {
        root: root.to_string_lossy().to_string(),
        method: ScanMethod::BufferedFallback,
        fallback_reason: None,
        total_bytes,
        total_files,
        skipped_reparse_points: skipped_reparse,
        entries: children,
    })
}

fn walk_dir_size(dir: &Path, depth: usize, max_depth: usize) -> (u64, u64, u64) {
    if depth > max_depth {
        return (0, 0, 0);
    }
    let mut bytes = 0u64;
    let mut files = 0u64;
    let mut skipped = 0u64;
    let mut stack = vec![(dir.to_path_buf(), depth)];

    while let Some((current, d)) = stack.pop() {
        if d > max_depth {
            continue;
        }
        let Ok(iter) = fs::read_dir(&current) else {
            continue;
        };
        for entry_res in iter {
            let Ok(entry) = entry_res else { continue };
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if is_reparse_point(&meta) {
                skipped += 1;
                continue;
            }
            if meta.is_file() {
                bytes = bytes.saturating_add(meta.len());
                files = files.saturating_add(1);
            } else if meta.is_dir() && d < max_depth {
                stack.push((path, d + 1));
            }
        }
    }
    (bytes, files, skipped)
}

#[cfg(windows)]
fn try_scan_ntfs_mft(root: &Path, max_entries: usize) -> Result<StorageScanReport, String> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_SHARE_READ,
        FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Ioctl::{FSCTL_ENUM_USN_DATA, FSCTL_QUERY_USN_JOURNAL};
    use windows_sys::Win32::System::IO::DeviceIoControl;

    const GENERIC_READ_FLAG: u32 = 0x8000_0000;

    #[repr(C)]
    #[derive(Default)]
    struct UsnJournalDataV0 {
        usn_journal_id: u64,
        first_usn: i64,
        next_usn: i64,
        lowest_valid_usn: i64,
        max_usn: i64,
        maximum_size: u64,
        allocation_delta: u64,
    }

    #[repr(C)]
    struct MftEnumDataV0 {
        start_frn: u64,
        low_usn: i64,
        high_usn: i64,
    }

    let root_str = root.to_string_lossy();
    let drive_letter = root_str
        .chars()
        .next()
        .filter(|c| c.is_ascii_alphabetic())
        .ok_or_else(|| "root path does not start with a drive letter".to_string())?;
    let volume_path = format!(r"\\.\{}:", drive_letter.to_ascii_uppercase());
    let wide_vol: Vec<u16> = OsStr::new(&volume_path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let vol_handle = unsafe {
        CreateFileW(
            wide_vol.as_ptr(),
            GENERIC_READ_FLAG,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if vol_handle == INVALID_HANDLE_VALUE || vol_handle.is_null() {
        return Err("volume handle denied (requires elevated service or NTFS volume)".into());
    }

    let mut journal = UsnJournalDataV0::default();
    let mut returned: u32 = 0;
    let q_ok = unsafe {
        DeviceIoControl(
            vol_handle,
            FSCTL_QUERY_USN_JOURNAL,
            std::ptr::null(),
            0,
            &mut journal as *mut _ as *mut core::ffi::c_void,
            std::mem::size_of::<UsnJournalDataV0>() as u32,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    if q_ok == 0 {
        unsafe { CloseHandle(vol_handle) };
        return Err(
            "FSCTL_QUERY_USN_JOURNAL unavailable (non-NTFS volume or USN journal inactive)".into(),
        );
    }

    // Enumerate FRN parent map (bounded to prevent unbounded RAM use on huge volumes).
    const MAX_MFT_RECORDS: usize = 750_000;
    let mut enum_data = MftEnumDataV0 {
        start_frn: 0,
        low_usn: 0,
        high_usn: journal.next_usn,
    };
    let mut buffer = vec![0u8; 256 * 1024];
    let mut records: HashMap<u64, FrnEntry> = HashMap::with_capacity(65_536);
    let mut skipped_reparse: u64 = 0;

    while records.len() < MAX_MFT_RECORDS {
        let mut bytes_out: u32 = 0;
        let ok = unsafe {
            DeviceIoControl(
                vol_handle,
                FSCTL_ENUM_USN_DATA,
                &enum_data as *const _ as *const core::ffi::c_void,
                std::mem::size_of::<MftEnumDataV0>() as u32,
                buffer.as_mut_ptr() as *mut core::ffi::c_void,
                buffer.len() as u32,
                &mut bytes_out,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || bytes_out <= 8 {
            break;
        }
        let next_frn = u64::from_le_bytes(buffer[0..8].try_into().unwrap());
        let mut offset: usize = 8;
        let end = bytes_out as usize;
        while offset + 60 <= end {
            let rec_len =
                u32::from_le_bytes(buffer[offset..offset + 4].try_into().unwrap()) as usize;
            if rec_len < 60 || offset + rec_len > end {
                break;
            }
            let major = u16::from_le_bytes(buffer[offset + 4..offset + 6].try_into().unwrap());
            if major == 2 {
                let frn = u64::from_le_bytes(buffer[offset + 8..offset + 16].try_into().unwrap());
                let parent_frn =
                    u64::from_le_bytes(buffer[offset + 16..offset + 24].try_into().unwrap());
                let attrs =
                    u32::from_le_bytes(buffer[offset + 52..offset + 56].try_into().unwrap());
                let name_len =
                    u16::from_le_bytes(buffer[offset + 56..offset + 58].try_into().unwrap())
                        as usize;
                let name_off =
                    u16::from_le_bytes(buffer[offset + 58..offset + 60].try_into().unwrap())
                        as usize;
                if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                    skipped_reparse += 1;
                } else if offset + name_off + name_len <= offset + rec_len && name_len % 2 == 0 {
                    let u16s: Vec<u16> = buffer[offset + name_off..offset + name_off + name_len]
                        .chunks_exact(2)
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .collect();
                    records.insert(
                        frn,
                        FrnEntry {
                            parent_frn,
                            name: String::from_utf16_lossy(&u16s),
                            is_dir: (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0,
                        },
                    );
                }
            }
            offset += rec_len;
        }
        if next_frn == enum_data.start_frn {
            break;
        }
        enum_data.start_frn = next_frn;
    }

    unsafe { CloseHandle(vol_handle) };

    // Aggregate top-level child buckets under the requested root using FRN reconstruction.
    let drive_prefix = format!("{}:\\", drive_letter.to_ascii_uppercase());
    let mut bucket_bytes: HashMap<String, (u64, u64, bool)> = HashMap::new();
    let mut total_bytes: u64 = 0;
    let mut total_files: u64 = 0;
    let root_norm = root
        .to_string_lossy()
        .trim_end_matches('\\')
        .to_ascii_lowercase();

    for (&frn, entry) in &records {
        if entry.is_dir {
            continue;
        }
        let Some(rel_parts) = resolve_frn_path(frn, &records, 32) else {
            continue;
        };
        let full_path_str = format!("{drive_prefix}{}", rel_parts.join("\\"));
        let full_lower = full_path_str.to_ascii_lowercase();
        let prefix_match = full_lower.starts_with(&format!("{root_norm}\\"));
        if !prefix_match {
            continue;
        }
        let remainder = &full_path_str[root_norm.len().min(full_path_str.len())..];
        let trimmed = remainder.trim_start_matches('\\');
        if trimmed.is_empty() {
            continue;
        }
        let (bucket_name, is_dir) = match trimmed.split_once('\\') {
            Some((first, _)) => (first.to_string(), true),
            None => (trimmed.to_string(), false),
        };
        let file_size = fs::symlink_metadata(&full_path_str)
            .ok()
            .filter(|m| !is_reparse_point(m))
            .map(|m| m.len())
            .unwrap_or(0);
        let slot = bucket_bytes.entry(bucket_name).or_insert((0, 0, is_dir));
        slot.0 = slot.0.saturating_add(file_size);
        slot.1 = slot.1.saturating_add(1);
        total_bytes = total_bytes.saturating_add(file_size);
        total_files = total_files.saturating_add(1);
    }

    let mut entries: Vec<TreemapNode> = bucket_bytes
        .into_iter()
        .map(|(name, (size_bytes, file_count, is_dir))| {
            let child_path = Path::new(root).join(&name).to_string_lossy().to_string();
            TreemapNode {
                path: child_path,
                name,
                size_bytes,
                file_count,
                is_dir,
            }
        })
        .collect();
    entries.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
    entries.truncate(max_entries);

    Ok(StorageScanReport {
        root: root.to_string_lossy().to_string(),
        method: ScanMethod::NtfsMftUsn,
        fallback_reason: None,
        total_bytes,
        total_files,
        skipped_reparse_points: skipped_reparse,
        entries,
    })
}

#[cfg(windows)]
struct FrnEntry {
    parent_frn: u64,
    name: String,
    is_dir: bool,
}

#[cfg(windows)]
fn resolve_frn_path(
    start_frn: u64,
    records: &HashMap<u64, FrnEntry>,
    max_depth: usize,
) -> Option<Vec<String>> {
    // NTFS root directory FRN is conventionally 5 (masked to 48-bit record index).
    const NTFS_ROOT_FRN_MASK: u64 = 0x0000_FFFF_FFFF_FFFF;
    const NTFS_ROOT_FRN: u64 = 5;

    let mut parts = Vec::new();
    let mut current = start_frn;
    for _ in 0..max_depth {
        if (current & NTFS_ROOT_FRN_MASK) == NTFS_ROOT_FRN {
            parts.reverse();
            return Some(parts);
        }
        let entry = records.get(&current)?;
        parts.push(entry.name.clone());
        if entry.parent_frn == current {
            break;
        }
        current = entry.parent_frn;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn buffered_fallback_computes_sizes_and_orders_desc() {
        let dir = std::env::temp_dir().join(format!("apexopt-storage-{}", Uuid::new_v4()));
        let sub = dir.join("bigdir");
        fs::create_dir_all(&sub).expect("mkdir");
        fs::write(sub.join("a.bin"), vec![0u8; 4096]).expect("write big");
        fs::write(dir.join("small.txt"), b"hello").expect("write small");

        let report = scan_buffered_fallback(&dir, 50).expect("buffered fallback scan");
        assert_eq!(report.total_files, 2);
        assert!(report.total_bytes >= 4101);
        assert_eq!(report.entries[0].name, "bigdir");

        let _ = fs::remove_dir_all(&dir);
    }
}
