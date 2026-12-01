//! Shared allocation and worker-scheduling hints. These are not hard
//! process limits; concurrent processes can consume headroom at any time.
use anyhow::{Context, Result};

#[cfg(any(windows, test))]
pub(crate) fn memory_headroom(physical: u64, commit: u64) -> usize {
    usize::try_from(physical.min(commit)).unwrap_or(usize::MAX)
}

/// Windows reports both physical availability and remaining commit.
pub(crate) fn available_memory_bytes() -> usize {
    let available = detected_available_memory_bytes();
    // Test binary only: simulate a reduced scheduling budget without
    // exhausting the host's RAM or ever overstating actual availability.
    #[cfg(test)]
    if let Some(mib) = std::env::var("NSRP_TEST_MEMORY_HEADROOM_MIB")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
    {
        return available.min(mib.saturating_mul(1024 * 1024));
    }
    available
}

fn detected_available_memory_bytes() -> usize {
    #[cfg(windows)]
    {
        use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
        let mut status = MEMORYSTATUSEX {
            dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
            ..Default::default()
        };
        // SAFETY: initialized structure, correct length and live pointer.
        if unsafe { GlobalMemoryStatusEx(&mut status) }.is_ok() {
            return memory_headroom(status.ullAvailPhys, status.ullAvailPageFile);
        }
    }
    2 * 1024 * 1024 * 1024
}

pub(crate) fn try_zeroed<T: Default + Clone>(len: usize) -> Result<Vec<T>> {
    let mut buffer = Vec::new();
    buffer
        .try_reserve_exact(len)
        .context("Native buffer allocation failed")?;
    buffer.resize(len, T::default());
    Ok(buffer)
}
