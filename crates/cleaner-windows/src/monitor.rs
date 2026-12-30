//! Windows system telemetry samplers via Win32 APIs:
//! * CPU ticks (`GetSystemTimes`)
//! * RAM / Pagefile / Memory Pressure (`GlobalMemoryStatusEx`)
//! * Battery & AC status (`GetSystemPowerStatus`)
//! * Boot disk capacity (`GetDiskFreeSpaceExW`)
//!
//! Disk/Network I/O rates and Thermal sensors remain cleanly stubbed until PDH/WMI integration.

use std::io;
use std::mem::{MaybeUninit, size_of};

use cleaner_core::maintenance::MemoryPressure;
use cleaner_core::platform_types::{
    BatteryInfo, CoreTicks, RawCpuSample, RawIoCounters, RawVmSample, ThermalState,
};
use windows_sys::Win32::Foundation::FILETIME;
use windows_sys::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
use windows_sys::Win32::System::Threading::GetSystemTimes;

fn filetime_to_u64(ft: FILETIME) -> u64 {
    (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)
}

/// Samples aggregate system CPU ticks via `GetSystemTimes`.
///
/// Note: Win32 `lpKernelTime` includes `lpIdleTime`, so `idle` is subtracted to report
/// pure kernel busy ticks alongside `user` and `idle`.
pub fn sample_cpu_ticks() -> io::Result<RawCpuSample> {
    let mut idle = MaybeUninit::<FILETIME>::zeroed();
    let mut kernel = MaybeUninit::<FILETIME>::zeroed();
    let mut user = MaybeUninit::<FILETIME>::zeroed();

    // SAFETY: All three pointers reference valid writable `FILETIME` stack slots.
    let ok = unsafe { GetSystemTimes(idle.as_mut_ptr(), kernel.as_mut_ptr(), user.as_mut_ptr()) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: `GetSystemTimes` succeeded and initialized `idle`.
    let idle_ticks = filetime_to_u64(unsafe { idle.assume_init() });
    // SAFETY: `GetSystemTimes` succeeded and initialized `kernel`.
    let kernel_total = filetime_to_u64(unsafe { kernel.assume_init() });
    // SAFETY: `GetSystemTimes` succeeded and initialized `user`.
    let user_ticks = filetime_to_u64(unsafe { user.assume_init() });

    let system_ticks = kernel_total.saturating_sub(idle_ticks);

    Ok(RawCpuSample {
        cores: vec![CoreTicks {
            user: user_ticks,
            system: system_ticks,
            idle: idle_ticks,
            nice: 0,
        }],
        perf_cores: None,
        eff_cores: None,
    })
}

fn query_memory_status() -> io::Result<MEMORYSTATUSEX> {
    let mut status = MEMORYSTATUSEX {
        dwLength: size_of::<MEMORYSTATUSEX>() as u32,
        dwMemoryLoad: 0,
        ullTotalPhys: 0,
        ullAvailPhys: 0,
        ullTotalPageFile: 0,
        ullAvailPageFile: 0,
        ullTotalVirtual: 0,
        ullAvailVirtual: 0,
        ullAvailExtendedVirtual: 0,
    };

    // SAFETY: `status.dwLength` is initialized to `size_of::<MEMORYSTATUSEX>()` and pointer is valid.
    let ok = unsafe { GlobalMemoryStatusEx(&mut status) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(status)
}

fn classify_memory_pressure(memory_load_pct: u32) -> MemoryPressure {
    match memory_load_pct {
        0..=74 => MemoryPressure::Normal,
        75..=89 => MemoryPressure::Warn,
        _ => MemoryPressure::Critical,
    }
}

/// Classifies current Windows memory pressure from `GlobalMemoryStatusEx::dwMemoryLoad`.
pub fn memory_pressure() -> MemoryPressure {
    query_memory_status()
        .map(|s| classify_memory_pressure(s.dwMemoryLoad))
        .unwrap_or(MemoryPressure::Unknown)
}

/// Samples physical RAM and pagefile usage via `GlobalMemoryStatusEx`.
pub fn sample_vm_stats() -> io::Result<RawVmSample> {
    let status = query_memory_status()?;
    let page_size = crate::host::detect_host_arch()
        .map(|a| a.page_size)
        .unwrap_or(4096)
        .max(1);

    let total_ram = status.ullTotalPhys;
    let avail_ram = status.ullAvailPhys;
    let used_ram = total_ram.saturating_sub(avail_ram);

    let swap_total = status.ullTotalPageFile.saturating_sub(total_ram);
    let commit_used = status
        .ullTotalPageFile
        .saturating_sub(status.ullAvailPageFile);
    let swap_used = commit_used.saturating_sub(used_ram).min(swap_total);

    Ok(RawVmSample {
        page_size,
        total_ram,
        free_pages: avail_ram / page_size,
        active_pages: used_ram / page_size,
        inactive_pages: 0,
        wired_pages: 0,
        compressed_pages: 0,
        speculative_pages: 0,
        swap_total,
        swap_used,
        pressure: classify_memory_pressure(status.dwMemoryLoad),
    })
}

/// Samples disk and network I/O counters (deferred; requires PDH/WMI).
pub fn sample_io_counters() -> RawIoCounters {
    RawIoCounters::default()
}

/// Queries battery state via `GetSystemPowerStatus`, returning `None` on desktops with no battery.
pub fn sample_battery_opt() -> Option<BatteryInfo> {
    let mut status = MaybeUninit::<SYSTEM_POWER_STATUS>::zeroed();
    // SAFETY: `status.as_mut_ptr()` points to valid writable `SYSTEM_POWER_STATUS` storage.
    let ok = unsafe { GetSystemPowerStatus(status.as_mut_ptr()) };
    if ok == 0 {
        return None;
    }
    // SAFETY: `GetSystemPowerStatus` succeeded and initialized `status`.
    let status = unsafe { status.assume_init() };

    // BatteryFlag == 128 means no system battery; 255 means unknown status.
    if status.BatteryFlag == 128 || status.BatteryFlag == 255 {
        return None;
    }

    let charge_percent = if status.BatteryLifePercent <= 100 {
        f32::from(status.BatteryLifePercent)
    } else {
        0.0
    };
    let is_charging = (status.BatteryFlag & 8) != 0;
    let external_connected = status.ACLineStatus == 1;

    Some(BatteryInfo {
        present: true,
        charge_percent,
        health_percent: 0.0,
        cycle_count: 0,
        design_capacity: 0,
        max_capacity: 0,
        temperature_c: None,
        is_charging,
        external_connected,
    })
}

/// Samples battery state via `GetSystemPowerStatus` (returns `present: false` on desktops).
pub fn sample_battery() -> BatteryInfo {
    sample_battery_opt().unwrap_or_default()
}

/// Samples thermal state (deferred; requires WMI/ACPI thermal zones).
pub fn sample_thermal_state() -> ThermalState {
    ThermalState::Nominal
}

/// Samples CPU temperature in Celsius (deferred; requires WMI/ACPI or kernel driver).
pub fn sample_cpu_temperature_c() -> Option<f32> {
    None
}

/// Samples boot disk `(total_bytes, available_bytes)` using `GetDiskFreeSpaceExW`.
pub fn sample_boot_disk_capacity() -> Option<(u64, u64)> {
    let sys_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    let root = format!(r"{sys_drive}\");
    crate::volume::volume_capacity_for_path(std::path::Path::new(&root))
        .ok()
        .map(|cap| (cap.total_bytes, cap.available_bytes))
}
