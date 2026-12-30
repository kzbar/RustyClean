//! Runtime (Rosetta-aware) architecture detection.
//!
//! Host decisions (binary thinning, Homebrew prefix order, battery keys) must use the
//! **native** architecture, never `cfg!(target_arch)`: an `x86_64` slice running under
//! Rosetta 2 on Apple Silicon would otherwise mis-identify the machine.

use std::io;

use cleaner_core::env::Arch;
pub use cleaner_core::platform_types::HostArch;

use crate::sysctl;

/// Detects the host architecture via `hw.optional.arm64`, `sysctl.proc_translated` and
/// `hw.pagesize`.
pub fn detect_host_arch() -> io::Result<HostArch> {
    let process = HostArch::compiled();
    let arm64_capable = sysctl::int_opt("hw.optional.arm64")?.unwrap_or(0) == 1;
    let translated = sysctl::int_opt("sysctl.proc_translated")?.unwrap_or(0) == 1;
    let native = if arm64_capable || translated {
        Arch::Aarch64
    } else {
        Arch::X86_64
    };
    let page_size = u64::try_from(sysctl::int("hw.pagesize")?)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(HostArch {
        native,
        process,
        translated,
        page_size,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detection_is_consistent() {
        let a = detect_host_arch().unwrap();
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
