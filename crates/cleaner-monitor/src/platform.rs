//! Platform telemetry sampling facade (`cleaner-macos` on macOS; `cleaner-windows` on Windows).

#[cfg(target_os = "macos")]
pub use cleaner_macos::monitor::{
    sample_battery, sample_boot_disk_capacity, sample_cpu_temperature_c, sample_cpu_ticks,
    sample_io_counters, sample_thermal_state, sample_vm_stats,
};

#[cfg(target_os = "windows")]
pub use cleaner_windows::monitor::{
    sample_battery, sample_boot_disk_capacity, sample_cpu_temperature_c, sample_cpu_ticks,
    sample_io_counters, sample_thermal_state, sample_vm_stats,
};

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
mod stub {
    use std::io;

    use cleaner_core::platform_types::{
        BatteryInfo, RawCpuSample, RawIoCounters, RawVmSample, ThermalState,
    };

    fn unsupported(feature: &str) -> io::Error {
        io::Error::new(
            io::ErrorKind::Unsupported,
            format!("{feature} telemetry is not yet implemented on this OS"),
        )
    }

    pub fn sample_cpu_ticks() -> io::Result<RawCpuSample> {
        Err(unsupported("CPU"))
    }

    pub fn sample_vm_stats() -> io::Result<RawVmSample> {
        Err(unsupported("RAM/VM"))
    }

    pub fn sample_io_counters() -> RawIoCounters {
        RawIoCounters::default()
    }

    pub fn sample_battery() -> BatteryInfo {
        BatteryInfo::default()
    }

    pub fn sample_thermal_state() -> ThermalState {
        ThermalState::Nominal
    }

    pub fn sample_cpu_temperature_c() -> Option<f32> {
        None
    }

    pub fn sample_boot_disk_capacity() -> Option<(u64, u64)> {
        None
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub use stub::{
    sample_battery, sample_boot_disk_capacity, sample_cpu_temperature_c, sample_cpu_ticks,
    sample_io_counters, sample_thermal_state, sample_vm_stats,
};
