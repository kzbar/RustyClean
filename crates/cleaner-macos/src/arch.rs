//! Runtime (Rosetta-aware) architecture detection.
//!
//! Host decisions (binary thinning, Homebrew prefix order, battery keys) must use the
//! **native** architecture, never `cfg!(target_arch)`: an `x86_64` slice running under
//! Rosetta 2 on Apple Silicon would otherwise mis-identify the machine.

use std::io;

use cleaner_core::env::Arch;
use serde::Serialize;

use crate::sysctl;

/// Architecture facts about the running host and process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct HostArch {
    /// The machine's native CPU architecture.
    pub native: Arch,
    /// Architecture of the running binary slice.
    pub process: Arch,
    /// `true` if this process runs under Rosetta 2 translation.
    pub translated: bool,
    /// VM page size in bytes (4 KiB on Intel, 16 KiB on Apple Silicon).
    pub page_size: u64,
}

impl HostArch {
    /// Detects the host architecture via `hw.optional.arm64`, `sysctl.proc_translated` and
    /// `hw.pagesize`.
    pub fn detect() -> io::Result<Self> {
        let process = Self::compiled();
        let arm64_capable = sysctl::int_opt("hw.optional.arm64")?.unwrap_or(0) == 1;
        let translated = sysctl::int_opt("sysctl.proc_translated")?.unwrap_or(0) == 1;
        let native = if arm64_capable || translated {
            Arch::Aarch64
        } else {
            Arch::X86_64
        };
        let page_size = u64::try_from(sysctl::int("hw.pagesize")?)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        Ok(Self {
            native,
            process,
            translated,
            page_size,
        })
    }

    /// Architecture this binary slice was compiled for.
    pub const fn compiled() -> Arch {
        if cfg!(target_arch = "aarch64") {
            Arch::Aarch64
        } else {
            Arch::X86_64
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detection_is_consistent() {
        let a = HostArch::detect().unwrap();
        assert_eq!(a.process, HostArch::compiled());
        assert!(
            a.page_size == 4096 || a.page_size == 16384,
            "{}",
            a.page_size
        );
        if a.translated {
            assert_eq!(a.native, Arch::Aarch64);
            assert_eq!(a.process, Arch::X86_64);
        }
        if a.process == Arch::Aarch64 {
            assert_eq!(a.native, Arch::Aarch64);
        }
    }
}
