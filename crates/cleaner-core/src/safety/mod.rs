//! The non-bypassable safety layer.
//!
//! * [`DenyList`] — immutable built-in protected paths (plus additive user/dynamic entries).
//! * [`SafetyGuard`] — authorizes a `(path, action, allow_roots)` triple and yields a
//!   [`GuardedPath`], the only path type executors accept.
//!
//! Every destructive code path in RustyClean must obtain a [`GuardedPath`] first.

mod deny;
mod guard;

#[cfg(all(test, unix))]
mod tests;

pub use deny::{DenyEntry, DenyList, DenyRule, DenyScope};
pub use guard::{BuildError, GuardedPath, SafetyGuard, SafetyGuardBuilder, Violation};

/// `SF_RESTRICTED` (`<sys/stat.h>`): set on SIP-protected files.
pub const SF_RESTRICTED: u32 = 0x0008_0000;
