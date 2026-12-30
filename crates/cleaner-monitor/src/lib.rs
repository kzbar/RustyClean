//! # cleaner-monitor
//!
//! Pure-Rust system telemetry sampling engine (no UI, `#![forbid(unsafe_code)]`).
//! Maintains 120-sample ring buffers, computes CPU / Disk I/O / Network deltas, and
//! scales Mach VM page counts by the runtime `vm_page_size` (4 KiB Intel, 16 KiB ARM).
#![forbid(unsafe_code)]

mod platform;

use std::collections::VecDeque;
use std::io;
use std::time::{Duration, Instant};

use cleaner_core::maintenance::MemoryPressure;
use cleaner_core::platform_types::{
    BatteryInfo, CoreTicks, RawCpuSample, RawIoCounters, RawVmSample, ThermalState,
};
use serde::{Deserialize, Serialize};

use crate::platform::{
    sample_battery, sample_boot_disk_capacity, sample_cpu_temperature_c, sample_cpu_ticks,
    sample_io_counters, sample_thermal_state, sample_vm_stats,
};

/// Ring buffer capacity (120 samples = 4 minutes at 2 s idle polling).
pub const HISTORY_CAPACITY: usize = 120;

/// Default background polling interval (2 s).
pub const POLL_INTERVAL_IDLE: Duration = Duration::from_secs(2);

/// Active polling interval when menu / popover is open (1 s).
pub const POLL_INTERVAL_ACTIVE: Duration = Duration::from_secs(1);

/// Fixed-capacity ring buffer keeping the most recent `capacity` samples.
#[derive(Debug, Clone)]
pub struct RingBuffer<T> {
    buf: VecDeque<T>,
    capacity: usize,
}

impl<T> RingBuffer<T> {
    /// Creates a ring buffer retaining at most `capacity` items.
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            buf: VecDeque::with_capacity(cap),
            capacity: cap,
        }
    }

    /// Pushes `val`, evicting the oldest element when full.
    pub fn push(&mut self, val: T) {
        if self.buf.len() == self.capacity {
            self.buf.pop_front();
        }
        self.buf.push_back(val);
    }

    /// Number of stored samples.
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// `true` if empty.
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Most recent sample, if any.
    pub fn latest(&self) -> Option<&T> {
        self.buf.back()
    }

    /// Iterates oldest → newest.
    pub fn iter(&self) -> impl Iterator<Item = &T> {
        self.buf.iter()
    }
}

/// Computed CPU utilization snapshot.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CpuSnapshot {
    /// Total CPU utilization (`0.0..=100.0`).
    pub total_percent: f32,
    /// Per-logical-core utilization (`0.0..=100.0`).
    pub per_core_percent: Vec<f32>,
    /// Performance cores (Apple Silicon `hw.perflevel0.logicalcpu`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub perf_cores: Option<u32>,
    /// Efficiency cores (Apple Silicon `hw.perflevel1.logicalcpu`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eff_cores: Option<u32>,
    /// Live CPU / SoC temperature in `°C` from Apple SMC, if accessible.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temp_c: Option<f32>,
}

/// Boot volume disk capacity snapshot (`/`).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct DiskCapacitySnapshot {
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub available_bytes: u64,
}

/// Computed RAM breakdown scaled by runtime `vm_page_size`.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct RamSnapshot {
    /// Runtime VM page size (`4096` on Intel, `16384` on Apple Silicon).
    pub page_size: u64,
    /// Total physical RAM (`hw.memsize`).
    pub total_bytes: u64,
    /// Used RAM (`active + wired + compressed`).
    pub used_bytes: u64,
    /// Wired memory bytes.
    pub wired_bytes: u64,
    /// Active memory bytes.
    pub active_bytes: u64,
    /// Inactive memory bytes.
    pub inactive_bytes: u64,
    /// Compressed memory bytes.
    pub compressed_bytes: u64,
    /// Free memory bytes (`free - speculative`).
    pub free_bytes: u64,
    /// Total swap space bytes.
    pub swap_total_bytes: u64,
    /// Used swap space bytes.
    pub swap_used_bytes: u64,
    /// macOS memory pressure level.
    pub pressure: MemoryPressure,
}

/// Computed Disk I/O and Network throughput rates in bytes/sec.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct IoRateSnapshot {
    pub disk_read_bps: u64,
    pub disk_write_bps: u64,
    pub net_rx_bps: u64,
    pub net_tx_bps: u64,
}

/// Complete live telemetry snapshot.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TelemetrySnapshot {
    pub cpu: CpuSnapshot,
    pub ram: RamSnapshot,
    pub io: IoRateSnapshot,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk: Option<DiskCapacitySnapshot>,
    pub battery: BatteryInfo,
    pub thermal: ThermalState,
}

/// Pure function computing CPU percentages from two [`RawCpuSample`]s.
pub fn compute_cpu_delta(prev: &RawCpuSample, curr: &RawCpuSample) -> CpuSnapshot {
    let n = prev.cores.len().min(curr.cores.len());
    let mut per_core = Vec::with_capacity(n);
    let mut sum_busy = 0u64;
    let mut sum_total = 0u64;

    for i in 0..n {
        let (busy, total) = core_delta(prev.cores[i], curr.cores[i]);
        sum_busy = sum_busy.saturating_add(busy);
        sum_total = sum_total.saturating_add(total);
        let pct = if total > 0 {
            ((busy as f64 / total as f64) * 100.0).clamp(0.0, 100.0) as f32
        } else {
            0.0
        };
        per_core.push(pct);
    }

    let total_percent = if sum_total > 0 {
        ((sum_busy as f64 / sum_total as f64) * 100.0).clamp(0.0, 100.0) as f32
    } else {
        0.0
    };

    CpuSnapshot {
        total_percent,
        per_core_percent: per_core,
        perf_cores: curr.perf_cores,
        eff_cores: curr.eff_cores,
        temp_c: None,
    }
}

fn core_delta(a: CoreTicks, b: CoreTicks) -> (u64, u64) {
    let du = b.user.saturating_sub(a.user);
    let ds = b.system.saturating_sub(a.system);
    let dn = b.nice.saturating_sub(a.nice);
    let di = b.idle.saturating_sub(a.idle);
    let busy = du.saturating_add(ds).saturating_add(dn);
    let total = busy.saturating_add(di);
    (busy, total)
}

/// Pure function scaling Mach VM page counts by the runtime `page_size`.
pub fn scale_vm_sample(raw: &RawVmSample) -> RamSnapshot {
    let ps = raw.page_size;
    let wired = raw.wired_pages.saturating_mul(ps);
    let active = raw.active_pages.saturating_mul(ps);
    let inactive = raw.inactive_pages.saturating_mul(ps);
    let compressed = raw.compressed_pages.saturating_mul(ps);
    let free = raw
        .free_pages
        .saturating_sub(raw.speculative_pages)
        .saturating_mul(ps);
    let used = wired.saturating_add(active).saturating_add(compressed);

    RamSnapshot {
        page_size: ps,
        total_bytes: raw.total_ram,
        used_bytes: used,
        wired_bytes: wired,
        active_bytes: active,
        inactive_bytes: inactive,
        compressed_bytes: compressed,
        free_bytes: free,
        swap_total_bytes: raw.swap_total,
        swap_used_bytes: raw.swap_used,
        pressure: raw.pressure,
    }
}

/// Pure function computing bytes/sec rates from two [`RawIoCounters`] separated by `dt`.
pub fn compute_io_rates(
    prev: &RawIoCounters,
    curr: &RawIoCounters,
    dt: Duration,
) -> IoRateSnapshot {
    let secs = dt.as_secs_f64();
    if secs <= 0.0 {
        return IoRateSnapshot::default();
    }
    let rate = |a: u64, b: u64| -> u64 { ((b.saturating_sub(a) as f64) / secs).round() as u64 };
    IoRateSnapshot {
        disk_read_bps: rate(prev.disk_read_bytes, curr.disk_read_bytes),
        disk_write_bps: rate(prev.disk_write_bytes, curr.disk_write_bytes),
        net_rx_bps: rate(prev.net_rx_bytes, curr.net_rx_bytes),
        net_tx_bps: rate(prev.net_tx_bytes, curr.net_tx_bytes),
    }
}

/// Stateful sampling engine with 120-sample ring buffers.
#[derive(Debug)]
pub struct MonitorEngine {
    prev_cpu: Option<RawCpuSample>,
    prev_io: Option<RawIoCounters>,
    prev_ts: Option<Instant>,
    /// Last 120 CPU total utilization percentages (for sparkline rendering).
    pub cpu_history: RingBuffer<f32>,
    /// Last 120 RAM used percentages.
    pub ram_history: RingBuffer<f32>,
}

impl Default for MonitorEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl MonitorEngine {
    /// Creates a new sampling engine with empty 120-sample ring buffers.
    pub fn new() -> Self {
        Self {
            prev_cpu: None,
            prev_io: None,
            prev_ts: None,
            cpu_history: RingBuffer::new(HISTORY_CAPACITY),
            ram_history: RingBuffer::new(HISTORY_CAPACITY),
        }
    }

    /// Takes one telemetry sample, computing deltas against the previous sample.
    pub fn poll(&mut self) -> io::Result<TelemetrySnapshot> {
        let now = Instant::now();
        let cpu_raw = sample_cpu_ticks()?;
        let vm_raw = sample_vm_stats()?;
        let io_raw = sample_io_counters();
        let battery = sample_battery();
        let thermal = sample_thermal_state();

        let mut cpu = match &self.prev_cpu {
            Some(prev) => compute_cpu_delta(prev, &cpu_raw),
            None => CpuSnapshot {
                total_percent: 0.0,
                per_core_percent: vec![0.0; cpu_raw.cores.len()],
                perf_cores: cpu_raw.perf_cores,
                eff_cores: cpu_raw.eff_cores,
                temp_c: None,
            },
        };
        cpu.temp_c = sample_cpu_temperature_c();
        let disk = sample_boot_disk_capacity().map(|(total_bytes, available_bytes)| {
            DiskCapacitySnapshot {
                total_bytes,
                used_bytes: total_bytes.saturating_sub(available_bytes),
                available_bytes,
            }
        });
        let io = match (&self.prev_io, self.prev_ts) {
            (Some(prev), Some(ts)) => {
                compute_io_rates(prev, &io_raw, now.saturating_duration_since(ts))
            }
            _ => IoRateSnapshot::default(),
        };
        let ram = scale_vm_sample(&vm_raw);

        self.prev_cpu = Some(cpu_raw);
        self.prev_io = Some(io_raw);
        self.prev_ts = Some(now);

        self.cpu_history.push(cpu.total_percent);
        let ram_pct = if ram.total_bytes > 0 {
            ((ram.used_bytes as f64 / ram.total_bytes as f64) * 100.0).clamp(0.0, 100.0) as f32
        } else {
            0.0
        };
        self.ram_history.push(ram_pct);

        Ok(TelemetrySnapshot {
            cpu,
            ram,
            io,
            disk,
            battery,
            thermal,
        })
    }

    /// Captures a single live delta snapshot by priming, sleeping `window`, and polling once.
    pub fn sample_once(window: Duration) -> io::Result<TelemetrySnapshot> {
        let mut engine = Self::new();
        let _ = engine.poll()?;
        std::thread::sleep(window);
        engine.poll()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_buffer_evicts_oldest_at_capacity() {
        let mut rb = RingBuffer::new(HISTORY_CAPACITY);
        for i in 0..150u32 {
            rb.push(i);
        }
        assert_eq!(rb.len(), HISTORY_CAPACITY);
        assert_eq!(rb.latest(), Some(&149));
        let vals: Vec<u32> = rb.iter().copied().collect();
        assert_eq!(vals[0], 30);
        assert_eq!(vals[HISTORY_CAPACITY - 1], 149);
    }

    #[test]
    fn cpu_and_io_deltas_compute_accurately() {
        let a = RawCpuSample {
            cores: vec![
                CoreTicks {
                    user: 100,
                    system: 50,
                    idle: 850,
                    nice: 0,
                },
                CoreTicks {
                    user: 200,
                    system: 100,
                    idle: 700,
                    nice: 0,
                },
            ],
            perf_cores: Some(8),
            eff_cores: Some(4),
        };
        let b = RawCpuSample {
            cores: vec![
                CoreTicks {
                    user: 150,
                    system: 75,
                    idle: 875,
                    nice: 0,
                },
                CoreTicks {
                    user: 225,
                    system: 100,
                    idle: 775,
                    nice: 0,
                },
            ],
            perf_cores: Some(8),
            eff_cores: Some(4),
        };
        let snap = compute_cpu_delta(&a, &b);
        assert_eq!(snap.per_core_percent.len(), 2);
        // Core 0: busy=75, idle=25 -> 75%; Core 1: busy=25, idle=75 -> 25%; total -> 50%
        assert!((snap.per_core_percent[0] - 75.0).abs() < 0.01);
        assert!((snap.per_core_percent[1] - 25.0).abs() < 0.01);
        assert!((snap.total_percent - 50.0).abs() < 0.01);

        let io_a = RawIoCounters {
            disk_read_bytes: 1_000,
            disk_write_bytes: 2_000,
            net_rx_bytes: 500,
            net_tx_bytes: 100,
        };
        let io_b = RawIoCounters {
            disk_read_bytes: 5_000,
            disk_write_bytes: 10_000,
            net_rx_bytes: 2_500,
            net_tx_bytes: 1_100,
        };
        let rates = compute_io_rates(&io_a, &io_b, Duration::from_secs(2));
        assert_eq!(rates.disk_read_bps, 2_000);
        assert_eq!(rates.disk_write_bps, 4_000);
        assert_eq!(rates.net_rx_bps, 1_000);
        assert_eq!(rates.net_tx_bps, 500);
    }

    #[test]
    fn vm_scaling_honours_runtime_page_size_for_intel_and_arm() {
        let make = |ps: u64| RawVmSample {
            page_size: ps,
            total_ram: 16 * 1024 * 1024 * 1024,
            free_pages: 1000,
            active_pages: 2000,
            inactive_pages: 500,
            wired_pages: 1000,
            compressed_pages: 500,
            speculative_pages: 200,
            swap_total: 1024 * 1024,
            swap_used: 512 * 1024,
            pressure: MemoryPressure::Normal,
        };
        let intel = scale_vm_sample(&make(4096));
        let arm = scale_vm_sample(&make(16384));
        assert_eq!(intel.used_bytes, 3500 * 4096);
        assert_eq!(arm.used_bytes, 3500 * 16384);
        assert_eq!(arm.used_bytes, intel.used_bytes * 4);
        assert_eq!(intel.free_bytes, 800 * 4096);
        assert_eq!(arm.free_bytes, 800 * 16384);
    }
}
