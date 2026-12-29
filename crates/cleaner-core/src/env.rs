//! Runtime environment resolution for rule path templates (`${HOME}`, `${BREW_PREFIX}`, ...).
//!
//! No architecture-specific path is hardcoded in rules: Homebrew, Xcode and toolchain
//! locations are discovered at runtime from [`HostInfo`] (supplied by `cleaner-macos`)
//! and a [`PathProbe`].

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::path::{PathError, lexical_normalize};

/// CPU architecture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Arch {
    /// Intel 64-bit.
    X86_64,
    /// Apple Silicon.
    Aarch64,
}

impl Arch {
    /// Architecture name as used by `lipo` / Mach-O tooling.
    pub fn lipo_name(self) -> &'static str {
        match self {
            Arch::X86_64 => "x86_64",
            Arch::Aarch64 => "arm64",
        }
    }
}

/// Facts about the host and user, gathered by the platform layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostInfo {
    /// User home directory.
    pub home: PathBuf,
    /// Numeric user id.
    pub uid: u32,
    /// Short user name.
    pub user: String,
    /// Per-user temporary directory (`$TMPDIR`).
    pub tmpdir: PathBuf,
    /// The machine's native architecture (Rosetta-aware; not the binary's arch).
    pub native_arch: Arch,
    /// Selected environment variables (`HOMEBREW_PREFIX`, `CARGO_HOME`, `DEVELOPER_DIR`, ...).
    pub env: BTreeMap<String, String>,
}

/// Filesystem existence checks (mockable).
pub trait PathProbe {
    /// `true` if `path` is a regular file (following symlinks).
    fn is_file(&self, path: &Path) -> bool;
    /// `true` if `path` is a directory (following symlinks).
    fn is_dir(&self, path: &Path) -> bool;
}

/// [`PathProbe`] backed by the real filesystem.
#[derive(Debug, Clone, Copy, Default)]
pub struct RealFs;

impl PathProbe for RealFs {
    fn is_file(&self, path: &Path) -> bool {
        path.is_file()
    }
    fn is_dir(&self, path: &Path) -> bool {
        path.is_dir()
    }
}

/// Environment variables the platform layer should capture into [`HostInfo::env`].
pub const CAPTURED_ENV_VARS: &[&str] = &[
    "HOMEBREW_PREFIX",
    "HOMEBREW_CACHE",
    "CARGO_HOME",
    "RUSTUP_HOME",
    "DEVELOPER_DIR",
    "npm_config_cache",
    "PUB_CACHE",
    "GRADLE_USER_HOME",
    "GOMODCACHE",
];

/// Tokens understood by [`EnvResolver::expand`].
pub const KNOWN_TOKENS: &[&str] = &[
    "HOME",
    "UID",
    "USER",
    "TMPDIR",
    "BREW_PREFIX",
    "BREW_CACHE",
    "CARGO_HOME",
    "RUSTUP_HOME",
    "XCODE_DEVELOPER_DIR",
    "NPM_CACHE",
    "PNPM_STORE",
    "PUB_CACHE",
    "GRADLE_HOME",
    "GO_MOD_CACHE",
];

/// Template expansion errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ExpandError {
    /// `${NAME}` with a name not in [`KNOWN_TOKENS`].
    #[error("unknown token ${{{0}}}")]
    UnknownToken(String),
    /// Known token that is not available on this machine (e.g. no Homebrew).
    #[error("token ${{{0}}} is not available on this system")]
    Unresolved(String),
    /// Malformed template (unterminated `${`).
    #[error("malformed template: {0}")]
    Malformed(String),
    /// The expanded path is invalid / not absolute.
    #[error("expanded path is invalid: {0}")]
    InvalidPath(#[from] PathError),
}

/// Resolves rule path tokens for the current machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvResolver {
    tokens: BTreeMap<&'static str, String>,
}

impl EnvResolver {
    /// Detects all token values from `host` using `probe` for existence checks.
    pub fn new(host: &HostInfo, probe: &dyn PathProbe) -> Self {
        let mut tokens = BTreeMap::new();
        let home = host.home.to_string_lossy().into_owned();
        let env = |k: &str| host.env.get(k).filter(|v| !v.is_empty()).cloned();

        tokens.insert("HOME", home.clone());
        tokens.insert("UID", host.uid.to_string());
        tokens.insert("USER", host.user.clone());
        tokens.insert(
            "TMPDIR",
            host.tmpdir
                .to_string_lossy()
                .trim_end_matches('/')
                .to_string(),
        );
        if let Some(prefix) = detect_brew_prefix(host, probe) {
            tokens.insert("BREW_PREFIX", prefix.to_string_lossy().into_owned());
        }
        tokens.insert(
            "BREW_CACHE",
            env("HOMEBREW_CACHE").unwrap_or_else(|| format!("{home}/Library/Caches/Homebrew")),
        );
        tokens.insert(
            "CARGO_HOME",
            env("CARGO_HOME").unwrap_or_else(|| format!("{home}/.cargo")),
        );
        tokens.insert(
            "RUSTUP_HOME",
            env("RUSTUP_HOME").unwrap_or_else(|| format!("{home}/.rustup")),
        );
        if let Some(dev) = detect_xcode_developer_dir(host, probe) {
            tokens.insert("XCODE_DEVELOPER_DIR", dev.to_string_lossy().into_owned());
        }
        tokens.insert(
            "NPM_CACHE",
            env("npm_config_cache").unwrap_or_else(|| format!("{home}/.npm")),
        );
        tokens.insert("PNPM_STORE", format!("{home}/Library/pnpm/store"));
        tokens.insert(
            "PUB_CACHE",
            env("PUB_CACHE").unwrap_or_else(|| format!("{home}/.pub-cache")),
        );
        tokens.insert(
            "GRADLE_HOME",
            env("GRADLE_USER_HOME").unwrap_or_else(|| format!("{home}/.gradle")),
        );
        tokens.insert(
            "GO_MOD_CACHE",
            env("GOMODCACHE").unwrap_or_else(|| format!("{home}/go/pkg/mod")),
        );
        Self { tokens }
    }

    /// Value of a token, if resolved on this machine.
    pub fn get(&self, token: &str) -> Option<&str> {
        self.tokens.get(token).map(String::as_str)
    }

    /// All resolved tokens.
    pub fn tokens(&self) -> &BTreeMap<&'static str, String> {
        &self.tokens
    }

    /// Expands `${TOKEN}` occurrences and returns a lexically normalized absolute path.
    pub fn expand(&self, template: &str) -> Result<PathBuf, ExpandError> {
        let mut out = String::with_capacity(template.len() + 32);
        let mut rest = template;
        while let Some(start) = rest.find("${") {
            out.push_str(&rest[..start]);
            let after = &rest[start + 2..];
            let end = after
                .find('}')
                .ok_or_else(|| ExpandError::Malformed(template.to_string()))?;
            let name = &after[..end];
            if !KNOWN_TOKENS.contains(&name) {
                return Err(ExpandError::UnknownToken(name.to_string()));
            }
            let value = self
                .get(name)
                .ok_or_else(|| ExpandError::Unresolved(name.to_string()))?;
            out.push_str(value);
            rest = &after[end + 1..];
        }
        out.push_str(rest);
        Ok(lexical_normalize(Path::new(&out))?)
    }
}

/// Finds the Homebrew prefix: `$HOMEBREW_PREFIX`, then the native-arch default, then the
/// other architecture's default (Rosetta installs). A prefix counts only if `bin/brew` exists.
pub fn detect_brew_prefix(host: &HostInfo, probe: &dyn PathProbe) -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(p) = host.env.get("HOMEBREW_PREFIX").filter(|p| !p.is_empty()) {
        candidates.push(PathBuf::from(p));
    }
    let (first, second) = match host.native_arch {
        Arch::Aarch64 => ("/opt/homebrew", "/usr/local"),
        Arch::X86_64 => ("/usr/local", "/opt/homebrew"),
    };
    candidates.push(PathBuf::from(first));
    candidates.push(PathBuf::from(second));
    candidates
        .into_iter()
        .find(|prefix| probe.is_file(&prefix.join("bin/brew")))
}

/// Finds the active Xcode developer directory (`$DEVELOPER_DIR` or the default Xcode.app).
pub fn detect_xcode_developer_dir(host: &HostInfo, probe: &dyn PathProbe) -> Option<PathBuf> {
    host.env
        .get("DEVELOPER_DIR")
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
        .into_iter()
        .chain([PathBuf::from("/Applications/Xcode.app/Contents/Developer")])
        .find(|p| probe.is_dir(p))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[derive(Default)]
    struct FakeFs {
        files: BTreeSet<PathBuf>,
        dirs: BTreeSet<PathBuf>,
    }

    impl PathProbe for FakeFs {
        fn is_file(&self, p: &Path) -> bool {
            self.files.contains(p)
        }
        fn is_dir(&self, p: &Path) -> bool {
            self.dirs.contains(p)
        }
    }

    fn host(arch: Arch) -> HostInfo {
        HostInfo {
            home: "/Users/tester".into(),
            uid: 501,
            user: "tester".into(),
            tmpdir: "/var/folders/xy/abc/T/".into(),
            native_arch: arch,
            env: BTreeMap::new(),
        }
    }

    fn fs_with_brew(prefixes: &[&str]) -> FakeFs {
        let mut fs = FakeFs::default();
        for p in prefixes {
            fs.files.insert(Path::new(p).join("bin/brew"));
        }
        fs
    }

    #[test]
    fn brew_prefix_prefers_native_arch() {
        let both = fs_with_brew(&["/usr/local", "/opt/homebrew"]);
        assert_eq!(
            detect_brew_prefix(&host(Arch::X86_64), &both),
            Some("/usr/local".into())
        );
        assert_eq!(
            detect_brew_prefix(&host(Arch::Aarch64), &both),
            Some("/opt/homebrew".into())
        );
        let intel_only = fs_with_brew(&["/usr/local"]);
        assert_eq!(
            detect_brew_prefix(&host(Arch::Aarch64), &intel_only),
            Some("/usr/local".into())
        );
        assert_eq!(
            detect_brew_prefix(&host(Arch::X86_64), &FakeFs::default()),
            None
        );
    }

    #[test]
    fn brew_prefix_env_override_requires_brew_binary() {
        let mut h = host(Arch::X86_64);
        h.env
            .insert("HOMEBREW_PREFIX".into(), "/custom/brew".into());
        let fs = fs_with_brew(&["/custom/brew", "/usr/local"]);
        assert_eq!(detect_brew_prefix(&h, &fs), Some("/custom/brew".into()));
        let fs = fs_with_brew(&["/usr/local"]);
        assert_eq!(detect_brew_prefix(&h, &fs), Some("/usr/local".into()));
    }

    #[test]
    fn expands_tokens_and_normalizes() {
        let fs = fs_with_brew(&["/opt/homebrew"]);
        let r = EnvResolver::new(&host(Arch::Aarch64), &fs);
        assert_eq!(
            r.expand("${HOME}/Library/Caches").unwrap(),
            PathBuf::from("/Users/tester/Library/Caches")
        );
        assert_eq!(
            r.expand("${BREW_PREFIX}/var/log/").unwrap(),
            PathBuf::from("/opt/homebrew/var/log")
        );
        assert_eq!(
            r.expand("${TMPDIR}/../C").unwrap(),
            PathBuf::from("/var/folders/xy/abc/C")
        );
        assert_eq!(
            r.expand("${CARGO_HOME}/registry/cache").unwrap(),
            PathBuf::from("/Users/tester/.cargo/registry/cache")
        );
    }

    #[test]
    fn expansion_errors() {
        let r = EnvResolver::new(&host(Arch::X86_64), &FakeFs::default());
        assert_eq!(
            r.expand("${NOPE}/x"),
            Err(ExpandError::UnknownToken("NOPE".into()))
        );
        assert_eq!(
            r.expand("${BREW_PREFIX}/x"),
            Err(ExpandError::Unresolved("BREW_PREFIX".into()))
        );
        assert!(matches!(
            r.expand("${HOME/x"),
            Err(ExpandError::Malformed(_))
        ));
        assert!(matches!(
            r.expand("relative/${USER}"),
            Err(ExpandError::InvalidPath(_))
        ));
    }

    #[test]
    fn env_overrides_toolchain_homes() {
        let mut h = host(Arch::X86_64);
        h.env.insert("CARGO_HOME".into(), "/opt/cargo".into());
        h.env.insert(
            "DEVELOPER_DIR".into(),
            "/Applications/Xcode-beta.app/Contents/Developer".into(),
        );
        let mut fs = FakeFs::default();
        fs.dirs
            .insert("/Applications/Xcode-beta.app/Contents/Developer".into());
        let r = EnvResolver::new(&h, &fs);
        assert_eq!(r.get("CARGO_HOME"), Some("/opt/cargo"));
        assert_eq!(
            r.get("XCODE_DEVELOPER_DIR"),
            Some("/Applications/Xcode-beta.app/Contents/Developer")
        );
    }
}
