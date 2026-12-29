//! Native macOS system telemetry samplers (Mach, sysctl, IOKit, getifaddrs, NSProcessInfo)
//! and `SMAppService` login-item registration helpers.

use std::ffi::{CStr, CString, c_void};
use std::io;
use std::mem::{MaybeUninit, size_of};

use cleaner_core::maintenance::MemoryPressure;
use objc2_app_kit::{NSApplication, NSApplicationActivationPolicy};
use objc2_foundation::{
    MainThreadMarker, NSDictionary, NSNumber, NSProcessInfo, NSProcessInfoThermalState, NSString,
};
use objc2_service_management::{SMAppService, SMAppServiceStatus};
use serde::{Deserialize, Serialize};

use crate::maintenance::memory_pressure;
use crate::sysctl;

const PROCESSOR_CPU_LOAD_INFO: i32 = 2;
const CPU_STATE_MAX: usize = 4;
const CPU_STATE_USER: usize = 0;
const CPU_STATE_SYSTEM: usize = 1;
const CPU_STATE_IDLE: usize = 2;
const CPU_STATE_NICE: usize = 3;

const HOST_VM_INFO64: i32 = 4;
const KERN_SUCCESS: i32 = 0;

/// Matches `<mach/vm_statistics.h>` `vm_statistics64` (rev1/rev2 fields, 38 `u32` words = 152 bytes).
#[repr(C)]
#[derive(Default)]
struct VmStatistics64 {
    free_count: u32,
    active_count: u32,
    inactive_count: u32,
    wire_count: u32,
    zero_fill_count: u64,
    reactivations: u64,
    pageins: u64,
    pageouts: u64,
    faults: u64,
    cow_faults: u64,
    lookups: u64,
    hits: u64,
    purges: u64,
    purgeable_count: u32,
    speculative_count: u32,
    decompressions: u64,
    compressions: u64,
    swapins: u64,
    swapouts: u64,
    compressor_page_count: u32,
    throttled_count: u32,
    external_page_count: u32,
    internal_page_count: u32,
    total_uncompressed_pages_in_compressor: u64,
}

#[repr(C)]
#[derive(Default)]
struct XswUsage {
    xsu_total: u64,
    xsu_avail: u64,
    xsu_used: u64,
    xsu_pagesize: u32,
    xsu_encrypted: u8,
}

unsafe extern "C" {
    fn mach_host_self() -> u32;
    fn mach_task_self() -> u32;
    fn host_processor_info(
        host: u32,
        flavor: i32,
        out_processor_count: *mut u32,
        out_processor_info: *mut *mut i32,
        out_processor_info_cnt: *mut u32,
    ) -> i32;
    fn host_statistics64(
        host: u32,
        flavor: i32,
        host_info_out: *mut i32,
        host_info_out_cnt: *mut u32,
    ) -> i32;
    fn vm_deallocate(target_task: u32, address: usize, size: usize) -> i32;
}

#[link(name = "IOKit", kind = "framework")]
unsafe extern "C" {
    fn IOServiceMatching(name: *const libc::c_char) -> *mut c_void;
    fn IOServiceGetMatchingServices(
        main_port: u32,
        matching: *mut c_void,
        existing: *mut u32,
    ) -> i32;
    fn IOIteratorNext(iterator: u32) -> u32;
    fn IORegistryEntryCreateCFProperties(
        entry: u32,
        properties: *mut *const c_void,
        allocator: *const c_void,
        options: u32,
    ) -> i32;
    fn IOServiceOpen(service: u32, owning_task: u32, conn_type: u32, connect: *mut u32) -> i32;
    fn IOServiceClose(connect: u32) -> i32;
    fn IOConnectCallStructMethod(
        connection: u32,
        selector: u32,
        input_struct: *const c_void,
        input_struct_cnt: usize,
        output_struct: *mut c_void,
        output_struct_cnt: *mut usize,
    ) -> i32;
    fn IOObjectRelease(object: u32) -> i32;
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFRelease(cf: *const c_void);
    static kCFRunLoopCommonModes: *const c_void;
    fn CFRunLoopGetMain() -> *const c_void;
    fn CFRunLoopStop(rl: *const c_void);
    fn CFAbsoluteTimeGetCurrent() -> f64;
    fn CFRunLoopTimerCreate(
        allocator: *const c_void,
        fire_date: f64,
        interval: f64,
        flags: u64,
        order: isize,
        callout: extern "C" fn(*const c_void, *mut c_void),
        context: *mut CfRunLoopTimerContext,
    ) -> *const c_void;
    fn CFRunLoopAddTimer(rl: *const c_void, timer: *const c_void, mode: *const c_void);
    fn CFRunLoopTimerInvalidate(timer: *const c_void);
}

#[repr(C)]
struct CfRunLoopTimerContext {
    version: isize,
    info: *mut c_void,
    retain: Option<extern "C" fn(*const c_void) -> *const c_void>,
    release: Option<extern "C" fn(*const c_void)>,
    copy_description: Option<extern "C" fn(*const c_void) -> *const c_void>,
}

struct CfGuard(*const c_void);
impl Drop for CfGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is an owned CoreFoundation object.
            unsafe { CFRelease(self.0) };
        }
    }
}

struct IoGuard(u32);
impl Drop for IoGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: `self.0` is an owned `io_object_t`.
            let _ = unsafe { IOObjectRelease(self.0) };
        }
    }
}

/// Raw per-core CPU tick counters from `host_processor_info`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CoreTicks {
    pub user: u64,
    pub system: u64,
    pub idle: u64,
    pub nice: u64,
}

/// Raw CPU tick snapshot plus P/E core counts on Apple Silicon.
#[derive(Debug, Clone, Default)]
pub struct RawCpuSample {
    pub cores: Vec<CoreTicks>,
    pub perf_cores: Option<u32>,
    pub eff_cores: Option<u32>,
}

/// Raw VM page counters + runtime page size (`hw.pagesize`, never hardcoded 4096).
#[derive(Debug, Clone, Copy, Default)]
pub struct RawVmSample {
    pub page_size: u64,
    pub total_ram: u64,
    pub free_pages: u64,
    pub active_pages: u64,
    pub inactive_pages: u64,
    pub wired_pages: u64,
    pub compressed_pages: u64,
    pub speculative_pages: u64,
    pub swap_total: u64,
    pub swap_used: u64,
    pub pressure: MemoryPressure,
}

/// Cumulative disk and network byte counters.
#[derive(Debug, Clone, Copy, Default)]
pub struct RawIoCounters {
    pub disk_read_bytes: u64,
    pub disk_write_bytes: u64,
    pub net_rx_bytes: u64,
    pub net_tx_bytes: u64,
}

/// Battery telemetry from IOKit `AppleSmartBattery` (cross-arch ARM + Intel keys).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BatteryInfo {
    /// `true` if a battery is present (laptops).
    pub present: bool,
    /// Current charge percentage (`0.0..=100.0`).
    pub charge_percent: f32,
    /// Battery health percentage (`max_capacity / design_capacity * 100`).
    pub health_percent: f32,
    /// Charge cycle count.
    pub cycle_count: u32,
    /// Design capacity (mAh).
    pub design_capacity: u64,
    /// Current maximum capacity (mAh; probes `AppleRawMaxCapacity` then `MaxCapacity`).
    pub max_capacity: u64,
    /// Temperature in Celsius, if reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temperature_c: Option<f32>,
    /// `true` if currently charging.
    pub is_charging: bool,
    /// `true` if plugged into AC power.
    pub external_connected: bool,
}

/// Thermal state from `NSProcessInfo.thermalState`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThermalState {
    #[default]
    Nominal,
    Fair,
    Serious,
    Critical,
}

impl ThermalState {
    /// Display label.
    pub fn label(self) -> &'static str {
        match self {
            ThermalState::Nominal => "Nominal",
            ThermalState::Fair => "Fair",
            ThermalState::Serious => "Serious",
            ThermalState::Critical => "Critical",
        }
    }
}

/// Samples per-core CPU ticks via Mach `host_processor_info(PROCESSOR_CPU_LOAD_INFO)`.
pub fn sample_cpu_ticks() -> io::Result<RawCpuSample> {
    let mut num_cpus: u32 = 0;
    let mut info_array: *mut i32 = std::ptr::null_mut();
    let mut info_cnt: u32 = 0;

    // SAFETY: `mach_host_self()` returns a send right to the host port.
    let host = unsafe { mach_host_self() };
    // SAFETY: output pointers are valid writable stack locations.
    let kr = unsafe {
        host_processor_info(
            host,
            PROCESSOR_CPU_LOAD_INFO,
            &mut num_cpus,
            &mut info_array,
            &mut info_cnt,
        )
    };
    if kr != KERN_SUCCESS || info_array.is_null() {
        return Err(io::Error::other(format!(
            "host_processor_info failed: {kr}"
        )));
    }

    let len = info_cnt as usize;
    // SAFETY: `host_processor_info` returned `len` initialized `i32`s in `info_array`.
    let slice = unsafe { std::slice::from_raw_parts(info_array, len) };
    let mut cores = Vec::with_capacity(num_cpus as usize);
    for c in 0..(num_cpus as usize) {
        let base = c * CPU_STATE_MAX;
        if base + CPU_STATE_MAX <= slice.len() {
            cores.push(CoreTicks {
                user: u64::from(slice[base + CPU_STATE_USER] as u32),
                system: u64::from(slice[base + CPU_STATE_SYSTEM] as u32),
                idle: u64::from(slice[base + CPU_STATE_IDLE] as u32),
                nice: u64::from(slice[base + CPU_STATE_NICE] as u32),
            });
        }
    }

    // SAFETY: `mach_task_self()` returns our task port.
    let task = unsafe { mach_task_self() };
    // SAFETY: `info_array` was vm-allocated by `host_processor_info` with `len * size_of::<i32>()` bytes.
    let _ = unsafe { vm_deallocate(task, info_array as usize, len * size_of::<i32>()) };

    let perf_cores = sysctl::int_opt("hw.perflevel0.logicalcpu")
        .ok()
        .flatten()
        .and_then(|v| u32::try_from(v).ok());
    let eff_cores = sysctl::int_opt("hw.perflevel1.logicalcpu")
        .ok()
        .flatten()
        .and_then(|v| u32::try_from(v).ok());

    Ok(RawCpuSample {
        cores,
        perf_cores,
        eff_cores,
    })
}

/// Samples VM page counts via Mach `host_statistics64(HOST_VM_INFO64)`, runtime
/// `hw.pagesize`, `hw.memsize`, `vm.swapusage`, and memory pressure.
pub fn sample_vm_stats() -> io::Result<RawVmSample> {
    let page_size = u64::try_from(sysctl::int("hw.pagesize")?)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let total_ram = u64::try_from(sysctl::int("hw.memsize")?)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

    let mut vm = VmStatistics64::default();
    let mut count = (size_of::<VmStatistics64>() / size_of::<u32>()) as u32;
    // SAFETY: `mach_host_self()` returns the host port.
    let host = unsafe { mach_host_self() };
    // SAFETY: `vm` is a valid `#[repr(C)]` struct matching `HOST_VM_INFO64` and `count` is its u32 word length.
    let kr = unsafe {
        host_statistics64(
            host,
            HOST_VM_INFO64,
            (&mut vm as *mut VmStatistics64).cast(),
            &mut count,
        )
    };
    if kr != KERN_SUCCESS {
        return Err(io::Error::other(format!("host_statistics64 failed: {kr}")));
    }

    let (swap_total, swap_used) = sample_swap_usage().unwrap_or((0, 0));

    Ok(RawVmSample {
        page_size,
        total_ram,
        free_pages: u64::from(vm.free_count),
        active_pages: u64::from(vm.active_count),
        inactive_pages: u64::from(vm.inactive_count),
        wired_pages: u64::from(vm.wire_count),
        compressed_pages: u64::from(vm.compressor_page_count),
        speculative_pages: u64::from(vm.speculative_count),
        swap_total,
        swap_used,
        pressure: memory_pressure(),
    })
}

fn sample_swap_usage() -> io::Result<(u64, u64)> {
    let cname = CString::new("vm.swapusage").map_err(io::Error::other)?;
    let mut xsw = XswUsage::default();
    let mut len = size_of::<XswUsage>();
    // SAFETY: `cname` is NUL-terminated and `xsw` is a writable `#[repr(C)]` buffer matching `xsw_usage`.
    let rc = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            (&mut xsw as *mut XswUsage).cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((xsw.xsu_total, xsw.xsu_used))
}

/// Samples cumulative Disk I/O (`IOBlockStorageDriver`) and Network I/O (`getifaddrs`,
/// excluding `lo0`).
pub fn sample_io_counters() -> RawIoCounters {
    let (disk_read_bytes, disk_write_bytes) = sample_disk_io_iokit();
    let (net_rx_bytes, net_tx_bytes) = sample_net_io_getifaddrs();
    RawIoCounters {
        disk_read_bytes,
        disk_write_bytes,
        net_rx_bytes,
        net_tx_bytes,
    }
}

fn sample_disk_io_iokit() -> (u64, u64) {
    let Ok(cls) = CString::new("IOBlockStorageDriver") else {
        return (0, 0);
    };
    // SAFETY: `cls` is NUL-terminated; `IOServiceMatching` returns a matching dict consumed by `IOServiceGetMatchingServices`.
    let matching = unsafe { IOServiceMatching(cls.as_ptr()) };
    if matching.is_null() {
        return (0, 0);
    }
    let mut iter: u32 = 0;
    // SAFETY: `matching` is owned and consumed by `IOServiceGetMatchingServices`; `iter` receives the iterator.
    let kr = unsafe { IOServiceGetMatchingServices(0, matching, &mut iter) };
    if kr != KERN_SUCCESS || iter == 0 {
        return (0, 0);
    }
    let _iter_guard = IoGuard(iter);

    let mut total_read = 0u64;
    let mut total_write = 0u64;
    let k_stats = NSString::from_str("Statistics");
    let k_read = NSString::from_str("Bytes (Read)");
    let k_write = NSString::from_str("Bytes (Written)");

    loop {
        // SAFETY: `iter` is a valid IOKit iterator.
        let svc = unsafe { IOIteratorNext(iter) };
        if svc == 0 {
            break;
        }
        let _svc_guard = IoGuard(svc);
        let mut props: *const c_void = std::ptr::null();
        // SAFETY: `svc` is a valid `io_registry_entry_t`; `props` receives a retained CFDictionaryRef.
        let rc = unsafe { IORegistryEntryCreateCFProperties(svc, &mut props, std::ptr::null(), 0) };
        if rc != KERN_SUCCESS || props.is_null() {
            continue;
        }
        let _props_guard = CfGuard(props);
        // SAFETY: `props` is a valid non-null CFDictionaryRef toll-free-bridged to NSDictionary.
        let dict: &NSDictionary = unsafe { &*props.cast::<NSDictionary>() };
        if let Some(stats_obj) = dict.objectForKey(&k_stats)
            && let Ok(stats) = stats_obj.downcast::<NSDictionary>()
        {
            if let Some(n) = stats
                .objectForKey(&k_read)
                .and_then(|o| o.downcast::<NSNumber>().ok())
            {
                total_read = total_read.saturating_add(n.unsignedLongLongValue());
            }
            if let Some(n) = stats
                .objectForKey(&k_write)
                .and_then(|o| o.downcast::<NSNumber>().ok())
            {
                total_write = total_write.saturating_add(n.unsignedLongLongValue());
            }
        }
    }

    (total_read, total_write)
}

fn sample_net_io_getifaddrs() -> (u64, u64) {
    let mut head = MaybeUninit::<*mut libc::ifaddrs>::uninit();
    // SAFETY: `head` is a valid writable pointer to `*mut ifaddrs`.
    if unsafe { libc::getifaddrs(head.as_mut_ptr()) } != 0 {
        return (0, 0);
    }
    // SAFETY: `getifaddrs` succeeded, so `head` is initialized.
    let head_ptr = unsafe { head.assume_init() };
    let mut cur = head_ptr;
    let mut rx = 0u64;
    let mut tx = 0u64;

    while !cur.is_null() {
        // SAFETY: `cur` is a non-null node in the linked list returned by `getifaddrs`.
        let ifa = unsafe { &*cur };
        if !ifa.ifa_name.is_null() && !ifa.ifa_addr.is_null() && !ifa.ifa_data.is_null() {
            // SAFETY: `ifa_name` is a NUL-terminated interface name string.
            let name = unsafe { CStr::from_ptr(ifa.ifa_name) };
            // SAFETY: `ifa_addr` is a valid `sockaddr` pointer.
            let family = unsafe { (*ifa.ifa_addr).sa_family };
            if i32::from(family) == libc::AF_LINK && name.to_bytes() != b"lo0" {
                // SAFETY: for `AF_LINK` on macOS, `ifa_data` points to `libc::if_data`.
                let data = unsafe { &*(ifa.ifa_data as *const libc::if_data) };
                rx = rx.saturating_add(u64::from(data.ifi_ibytes));
                tx = tx.saturating_add(u64::from(data.ifi_obytes));
            }
        }
        cur = ifa.ifa_next;
    }

    // SAFETY: `head_ptr` was allocated by `getifaddrs` and is freed once.
    unsafe { libc::freeifaddrs(head_ptr) };
    (rx, tx)
}

/// Samples battery health & status from IOKit `AppleSmartBattery` (handles both Apple
/// Silicon `AppleRawMaxCapacity` and Intel `MaxCapacity`).
pub fn sample_battery() -> BatteryInfo {
    let Ok(cls) = CString::new("AppleSmartBattery") else {
        return BatteryInfo::default();
    };
    // SAFETY: `cls` is NUL-terminated.
    let matching = unsafe { IOServiceMatching(cls.as_ptr()) };
    if matching.is_null() {
        return BatteryInfo::default();
    }
    let mut iter: u32 = 0;
    // SAFETY: `matching` is consumed by `IOServiceGetMatchingServices`.
    let kr = unsafe { IOServiceGetMatchingServices(0, matching, &mut iter) };
    if kr != KERN_SUCCESS || iter == 0 {
        return BatteryInfo::default();
    }
    let _iter_guard = IoGuard(iter);

    // SAFETY: `iter` is a valid IOKit iterator.
    let svc = unsafe { IOIteratorNext(iter) };
    if svc == 0 {
        return BatteryInfo::default();
    }
    let _svc_guard = IoGuard(svc);

    let mut props: *const c_void = std::ptr::null();
    // SAFETY: `svc` is a valid `io_registry_entry_t`.
    let rc = unsafe { IORegistryEntryCreateCFProperties(svc, &mut props, std::ptr::null(), 0) };
    if rc != KERN_SUCCESS || props.is_null() {
        return BatteryInfo::default();
    }
    let _props_guard = CfGuard(props);
    // SAFETY: `props` is a valid non-null CFDictionaryRef toll-free-bridged to NSDictionary.
    let dict: &NSDictionary = unsafe { &*props.cast::<NSDictionary>() };

    let read_u64 = |k: &str| -> Option<u64> {
        let key = NSString::from_str(k);
        dict.objectForKey(&key)
            .and_then(|o| o.downcast::<NSNumber>().ok())
            .map(|n| n.unsignedLongLongValue())
    };
    let read_bool = |k: &str| -> bool {
        let key = NSString::from_str(k);
        dict.objectForKey(&key)
            .and_then(|o| o.downcast::<NSNumber>().ok())
            .is_some_and(|n| n.boolValue())
    };

    let design = read_u64("DesignCapacity").unwrap_or(0);
    // Probe ARM key (`AppleRawMaxCapacity`) first, then Intel (`MaxCapacity`).
    let max_cap = read_u64("AppleRawMaxCapacity")
        .or_else(|| read_u64("MaxCapacity"))
        .unwrap_or(0);
    let cur_cap = read_u64("AppleRawCurrentCapacity")
        .or_else(|| read_u64("CurrentCapacity"))
        .unwrap_or(0);
    let cycle_count = read_u64("CycleCount").unwrap_or(0) as u32;
    let charge_percent = if max_cap > 0 {
        ((cur_cap as f64 / max_cap as f64) * 100.0).clamp(0.0, 100.0) as f32
    } else {
        0.0
    };
    let health_percent = if design > 0 && max_cap > 0 {
        ((max_cap as f64 / design as f64) * 100.0).clamp(0.0, 100.0) as f32
    } else {
        0.0
    };
    // IOKit `Temperature` is in centi-Celsius (e.g. 3120 = 31.2 °C) or deci-Kelvin on some models.
    let temperature_c = read_u64("Temperature").map(|t| {
        if t > 2000 && t < 4000 {
            // Centi-Celsius (20.00 °C – 40.00 °C) or deci-Kelvin (~2950–3150 K/10 ≈ 22–42 °C).
            // AppleSmartBattery reports deci-Kelvin (e.g. 3050 = 305.0 K = 31.85 °C) on macOS.
            let k = (t as f32) / 10.0;
            if k > 250.0 {
                k - 273.15
            } else {
                (t as f32) / 100.0
            }
        } else {
            (t as f32) / 100.0
        }
    });

    BatteryInfo {
        present: true,
        charge_percent,
        health_percent,
        cycle_count,
        design_capacity: design,
        max_capacity: max_cap,
        temperature_c,
        is_charging: read_bool("IsCharging"),
        external_connected: read_bool("ExternalConnected"),
    }
}

/// Reads live thermal state from `NSProcessInfo.thermalState`.
pub fn sample_thermal_state() -> ThermalState {
    match NSProcessInfo::processInfo().thermalState() {
        NSProcessInfoThermalState::Nominal => ThermalState::Nominal,
        NSProcessInfoThermalState::Fair => ThermalState::Fair,
        NSProcessInfoThermalState::Serious => ThermalState::Serious,
        NSProcessInfoThermalState::Critical => ThermalState::Critical,
        _ => ThermalState::Nominal,
    }
}

/// Lightweight boot volume capacity snapshot (`total_bytes`, `available_bytes`) without
/// spawning `tmutil` (safe to call from the menu bar polling loop).
pub fn sample_boot_disk_capacity() -> Option<(u64, u64)> {
    use objc2_foundation::{
        NSURL, NSURLVolumeAvailableCapacityForImportantUsageKey, NSURLVolumeAvailableCapacityKey,
        NSURLVolumeTotalCapacityKey,
    };

    let path_str = NSString::from_str("/");
    let url = NSURL::fileURLWithPath(&path_str);
    // SAFETY: Standard Foundation NSURL volume capacity keys.
    let keys = unsafe {
        objc2_foundation::NSArray::from_slice(&[
            NSURLVolumeTotalCapacityKey,
            NSURLVolumeAvailableCapacityForImportantUsageKey,
            NSURLVolumeAvailableCapacityKey,
        ])
    };
    let dict = url.resourceValuesForKeys_error(&keys).ok()?;
    let read_u64 = |key: &NSString| -> Option<u64> {
        dict.objectForKey(key)
            .and_then(|o| o.downcast::<NSNumber>().ok())
            .map(|n| n.unsignedLongLongValue())
    };
    // SAFETY: `NSURLVolumeTotalCapacityKey` is an immutable Foundation extern static.
    let total_key = unsafe { NSURLVolumeTotalCapacityKey };
    // SAFETY: `NSURLVolumeAvailableCapacityForImportantUsageKey` is an immutable Foundation extern static.
    let imp_key = unsafe { NSURLVolumeAvailableCapacityForImportantUsageKey };
    // SAFETY: `NSURLVolumeAvailableCapacityKey` is an immutable Foundation extern static.
    let avail_key = unsafe { NSURLVolumeAvailableCapacityKey };

    let total = read_u64(total_key)?;
    let avail = read_u64(imp_key).or_else(|| read_u64(avail_key))?;
    Some((total, avail.min(total)))
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SmcKeyDataVers {
    major: u8,
    minor: u8,
    build: u8,
    reserved: u8,
    release: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SmcKeyDataPLimit {
    version: u16,
    length: u16,
    cpu_p_limit: u32,
    gpu_p_limit: u32,
    mem_p_limit: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SmcKeyDataKeyInfo {
    data_size: u32,
    data_type: u32,
    data_attributes: u8,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SmcKeyData {
    key: u32,
    vers: SmcKeyDataVers,
    p_limit_data: SmcKeyDataPLimit,
    key_info: SmcKeyDataKeyInfo,
    result: u8,
    status: u8,
    data8: u8,
    _pad: u8,
    data32: u32,
    bytes: [u8; 32],
}

const _: () = assert!(size_of::<SmcKeyData>() == 80);

struct SmcConnGuard(u32);
impl Drop for SmcConnGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: `self.0` is an open IOKit `io_connect_t` from `IOServiceOpen`.
            let _ = unsafe { IOServiceClose(self.0) };
        }
    }
}

fn read_smc_temp_key(conn: u32, key_bytes: &[u8; 4]) -> Option<f32> {
    const KERNEL_INDEX_SMC: u32 = 2;
    const SMC_CMD_READ_BYTES: u8 = 5;
    const SMC_CMD_READ_KEYINFO: u8 = 9;

    let key = u32::from_be_bytes(*key_bytes);
    let mut input = SmcKeyData {
        key,
        data8: SMC_CMD_READ_KEYINFO,
        ..SmcKeyData::default()
    };
    let mut output = SmcKeyData::default();
    let mut out_size = size_of::<SmcKeyData>();
    // SAFETY: `conn` is a valid AppleSMC user-client connection; `input` and `output` are 80-byte `SmcKeyData` structs.
    let kr = unsafe {
        IOConnectCallStructMethod(
            conn,
            KERNEL_INDEX_SMC,
            (&input as *const SmcKeyData).cast(),
            size_of::<SmcKeyData>(),
            (&mut output as *mut SmcKeyData).cast(),
            &mut out_size,
        )
    };
    if kr != KERN_SUCCESS || output.key_info.data_size == 0 {
        return None;
    }

    let data_type = output.key_info.data_type.to_be_bytes();
    input.key_info.data_size = output.key_info.data_size;
    input.data8 = SMC_CMD_READ_BYTES;
    output = SmcKeyData::default();
    out_size = size_of::<SmcKeyData>();
    // SAFETY: `conn` is a valid AppleSMC user-client connection; `input` and `output` are 80-byte `SmcKeyData` structs.
    let kr = unsafe {
        IOConnectCallStructMethod(
            conn,
            KERNEL_INDEX_SMC,
            (&input as *const SmcKeyData).cast(),
            size_of::<SmcKeyData>(),
            (&mut output as *mut SmcKeyData).cast(),
            &mut out_size,
        )
    };
    if kr != KERN_SUCCESS {
        return None;
    }

    let temp_c = match &data_type {
        b"sp78" => f32::from(i16::from_be_bytes([output.bytes[0], output.bytes[1]])) / 256.0,
        b"flt " => f32::from_le_bytes([
            output.bytes[0],
            output.bytes[1],
            output.bytes[2],
            output.bytes[3],
        ]),
        _ => return None,
    };

    if (15.0..=115.0).contains(&temp_c) {
        Some(temp_c)
    } else {
        None
    }
}

/// Reads live CPU / SoC temperature in `°C` via IOKit `AppleSMC` without requiring admin
/// privileges. Returns `None` if no supported sensor key is accessible on this host.
pub fn sample_cpu_temperature_c() -> Option<f32> {
    let cls = CString::new("AppleSMC").ok()?;
    // SAFETY: `cls` is NUL-terminated.
    let matching = unsafe { IOServiceMatching(cls.as_ptr()) };
    if matching.is_null() {
        return None;
    }
    let mut iter: u32 = 0;
    // SAFETY: `matching` is consumed by `IOServiceGetMatchingServices`.
    let kr = unsafe { IOServiceGetMatchingServices(0, matching, &mut iter) };
    if kr != KERN_SUCCESS || iter == 0 {
        return None;
    }
    let _iter_guard = IoGuard(iter);

    // SAFETY: `iter` is a valid IOKit iterator.
    let svc = unsafe { IOIteratorNext(iter) };
    if svc == 0 {
        return None;
    }
    let _svc_guard = IoGuard(svc);

    // SAFETY: `mach_task_self()` returns our task port.
    let task = unsafe { mach_task_self() };
    let mut conn: u32 = 0;
    // SAFETY: `svc` is a valid AppleSMC service entry; `conn` receives the user-client handle.
    let open_kr = unsafe { IOServiceOpen(svc, task, 0, &mut conn) };
    if open_kr != KERN_SUCCESS || conn == 0 {
        return None;
    }
    let _conn_guard = SmcConnGuard(conn);

    // Standard Intel (TC0P/TC0D/TC0E/TC0F/TCXC) and Apple Silicon (Tp09/Tp0T/Tp01) CPU die keys.
    const CANDIDATE_KEYS: &[[u8; 4]] = &[
        *b"TC0P", *b"TC0D", *b"TC0E", *b"TC0F", *b"TCXC", *b"Tp09", *b"Tp0T", *b"Tp01",
    ];
    for key in CANDIDATE_KEYS {
        if let Some(t) = read_smc_temp_key(conn, key) {
            return Some(t);
        }
    }
    None
}

/// Status of an `SMAppService` login item (macOS 13+).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoginItemStatus {
    NotRegistered,
    Enabled,
    RequiresApproval,
    NotFound,
}

/// Queries `SMAppService.loginItem(identifier:)` status (e.g. `com.rustyclean.menubar`).
pub fn login_item_status(identifier: &str) -> LoginItemStatus {
    let id = NSString::from_str(identifier);
    // SAFETY: `id` is a valid non-null NSString; `loginItemServiceWithIdentifier` is available on macOS 13+.
    let svc = unsafe { SMAppService::loginItemServiceWithIdentifier(&id) };
    // SAFETY: `svc` is a valid retained `SMAppService`.
    let status = unsafe { svc.status() };
    match status {
        SMAppServiceStatus::Enabled => LoginItemStatus::Enabled,
        SMAppServiceStatus::RequiresApproval => LoginItemStatus::RequiresApproval,
        SMAppServiceStatus::NotFound => LoginItemStatus::NotFound,
        _ => LoginItemStatus::NotRegistered,
    }
}

/// Registers the menu bar login item (`Contents/Library/LoginItems/RustyClean Menu.app`)
/// with `SMAppService`.
pub fn register_login_item(identifier: &str) -> io::Result<()> {
    let id = NSString::from_str(identifier);
    // SAFETY: `id` is a valid non-null NSString on macOS 13+.
    let svc = unsafe { SMAppService::loginItemServiceWithIdentifier(&id) };
    // SAFETY: `svc` is a valid retained `SMAppService`.
    let res = unsafe { svc.registerAndReturnError() };
    res.map_err(|e| io::Error::other(e.localizedDescription().to_string()))
}

/// Unregisters the menu bar login item from `SMAppService`.
pub fn unregister_login_item(identifier: &str) -> io::Result<()> {
    let id = NSString::from_str(identifier);
    // SAFETY: `id` is a valid non-null NSString on macOS 13+.
    let svc = unsafe { SMAppService::loginItemServiceWithIdentifier(&id) };
    // SAFETY: `svc` is a valid retained `SMAppService`.
    let res = unsafe { svc.unregisterAndReturnError() };
    res.map_err(|e| io::Error::other(e.localizedDescription().to_string()))
}

/// Launches the bundled `Contents/Library/LoginItems/RustyClean Menu.app` if
/// `com.rustyclean.menubar` is not already running.
///
/// Returns `Ok(true)` if launched, `Ok(false)` if already running, or `Err(reason)` if
/// running outside a packaged `RustyClean.app` bundle (e.g. raw `cargo run` dev sessions).
pub fn launch_bundled_menubar() -> Result<bool, String> {
    if crate::process::MacProcessInspector::running_bundles()
        .contains(cleaner_core::bundle_ids::MENUBAR)
    {
        return Ok(false);
    }

    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let Some(macos_dir) = exe.parent() else {
        return Err("cannot determine executable directory".into());
    };
    let Some(contents_dir) = macos_dir.parent() else {
        return Err("not running inside RustyClean.app bundle".into());
    };
    let menu_app = contents_dir.join("Library/LoginItems/RustyClean Menu.app");
    if !menu_app.is_dir() {
        return Err(format!(
            "bundled menu bar app not found at {} (dev build outside .app)",
            menu_app.display()
        ));
    }

    let status = std::process::Command::new("open")
        .arg("-g")
        .arg(&menu_app)
        .status()
        .map_err(|e| format!("launch menu bar app: {e}"))?;
    if status.success() {
        Ok(true)
    } else {
        Err(format!("open exited with status {status}"))
    }
}

struct TimerPayload<T, F> {
    state: T,
    on_tick: F,
}

extern "C" fn accessory_timer_callout<T, F>(timer: *const c_void, info: *mut c_void)
where
    F: FnMut(&mut T) -> bool,
{
    if info.is_null() {
        return;
    }
    // SAFETY: `info` was created via `Box::into_raw` in `run_accessory_app` and remains alive
    // until after `app.run()` exits; `CFRunLoopTimer` callbacks run sequentially on the main thread.
    let payload = unsafe { &mut *(info as *mut TimerPayload<T, F>) };
    if !(payload.on_tick)(&mut payload.state) {
        // SAFETY: `timer` is the valid `CFRunLoopTimerRef` passed by CoreFoundation.
        unsafe { CFRunLoopTimerInvalidate(timer) };
        if let Some(mtm) = MainThreadMarker::new() {
            let app = NSApplication::sharedApplication(mtm);
            app.stop(None);
        }
        // SAFETY: `CFRunLoopGetMain` is always valid on macOS.
        let main_rl = unsafe { CFRunLoopGetMain() };
        // SAFETY: `main_rl` is the main thread's `CFRunLoopRef`.
        unsafe { CFRunLoopStop(main_rl) };
    }
}

/// Initializes an `LSUIElement`-style macOS Accessory `NSApplication` (no Dock icon),
/// calls `setup` on the main thread, schedules a repeating `CFRunLoopTimer` in
/// `kCFRunLoopCommonModes` (so it fires even while the native menu is open), and runs
/// `NSApplication::run()` so AppKit dispatches `NSEvent` clicks to the status bar item.
pub fn run_accessory_app<T, F>(
    tick_secs: f64,
    setup: impl FnOnce() -> T,
    on_tick: F,
) -> io::Result<()>
where
    F: FnMut(&mut T) -> bool,
{
    let mtm = MainThreadMarker::new()
        .ok_or_else(|| io::Error::other("run_accessory_app must be called on the main thread"))?;
    let app = NSApplication::sharedApplication(mtm);
    let _ = app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);
    let state = setup();

    let payload_ptr = Box::into_raw(Box::new(TimerPayload { state, on_tick }));
    let mut ctx = CfRunLoopTimerContext {
        version: 0,
        info: payload_ptr.cast::<c_void>(),
        retain: None,
        release: None,
        copy_description: None,
    };

    // SAFETY: `CFAbsoluteTimeGetCurrent` has no preconditions.
    let now = unsafe { CFAbsoluteTimeGetCurrent() };
    let interval = tick_secs.max(0.05);
    // SAFETY: `ctx` is a valid `CFRunLoopTimerContext` whose `info` outlives the timer.
    let timer = unsafe {
        CFRunLoopTimerCreate(
            std::ptr::null(),
            now + 0.05,
            interval,
            0,
            0,
            accessory_timer_callout::<T, F>,
            &mut ctx,
        )
    };
    if timer.is_null() {
        // SAFETY: `payload_ptr` was allocated via `Box::into_raw` above and never shared.
        drop(unsafe { Box::from_raw(payload_ptr) });
        return Err(io::Error::other("CFRunLoopTimerCreate failed"));
    }

    // SAFETY: `CFRunLoopGetMain` is always valid on macOS.
    let main_rl = unsafe { CFRunLoopGetMain() };
    // SAFETY: `kCFRunLoopCommonModes` is an immutable CoreFoundation global constant.
    let common_modes = unsafe { kCFRunLoopCommonModes };
    // SAFETY: `main_rl`, `timer`, and `common_modes` are valid CoreFoundation references.
    unsafe { CFRunLoopAddTimer(main_rl, timer, common_modes) };

    app.run();

    // SAFETY: `timer` is a valid `CFRunLoopTimerRef` owned by this function.
    unsafe { CFRunLoopTimerInvalidate(timer) };
    // SAFETY: `timer` is owned and invalidated above.
    unsafe { CFRelease(timer) };
    // SAFETY: `app.run()` has returned and `timer` is invalidated, so no callback can access `payload_ptr`.
    drop(unsafe { Box::from_raw(payload_ptr) });
    Ok(())
}
