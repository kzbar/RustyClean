//! Built-in immutable deny-list.

use std::path::Path;

use crate::model::ActionKind;
#[cfg(not(target_os = "windows"))]
use crate::path::fold_component;
use crate::path::{PathError, PathKey};

/// Which actions a deny entry blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyScope {
    /// Blocks every action.
    All,
    /// Blocks everything except [`ActionKind::Evict`] (cloud storage roots).
    AllExceptEvict,
}

impl DenyScope {
    fn blocks(self, action: ActionKind) -> bool {
        match self {
            DenyScope::All => true,
            DenyScope::AllExceptEvict => action != ActionKind::Evict,
        }
    }
}

/// Matching semantics of a deny entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DenyRule {
    /// The root itself and everything beneath it, except paths strictly under one of `except`.
    Subtree {
        /// Protected root.
        root: PathKey,
        /// Carve-outs (e.g. `/usr/local` under `/usr`). The carve-out root itself stays denied.
        except: Vec<PathKey>,
    },
    /// Exactly this path (its contents are governed by other rules / allow-lists).
    Exact(PathKey),
    /// Direct children of this path only (e.g. every home directory under `/Users`).
    ExactChildrenOf(PathKey),
    /// Any path containing a component ending with this (folded) suffix, e.g. `.photoslibrary`.
    ComponentSuffix(String),
}

impl DenyRule {
    fn matches(&self, key: &PathKey) -> bool {
        match self {
            DenyRule::Subtree { root, except } => {
                key.starts_with(root) && !except.iter().any(|e| key.is_strictly_under(e))
            }
            DenyRule::Exact(p) => key == p,
            DenyRule::ExactChildrenOf(p) => key.depth() == p.depth() + 1 && key.starts_with(p),
            DenyRule::ComponentSuffix(suffix) => key
                .components()
                .iter()
                .any(|c| c.ends_with(suffix.as_str())),
        }
    }
}

/// One deny-list entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DenyEntry {
    /// Matching semantics.
    pub rule: DenyRule,
    /// Which actions are blocked.
    pub scope: DenyScope,
    /// Human-readable reason surfaced in skip reports.
    pub reason: &'static str,
    /// Whether this entry is compiled in (immutable) or was added at runtime.
    pub builtin: bool,
}

#[derive(Debug, Clone, Copy)]
enum Kind {
    Subtree,
    #[cfg(not(target_os = "windows"))]
    SubtreeExcept(&'static [&'static str]),
    Exact,
    ExactChildren,
    #[cfg(not(target_os = "windows"))]
    Suffix,
}

#[derive(Debug, Clone, Copy)]
struct Spec {
    pattern: &'static str,
    kind: Kind,
    scope: DenyScope,
    reason: &'static str,
}

const fn spec(pattern: &'static str, kind: Kind, reason: &'static str) -> Spec {
    Spec {
        pattern,
        kind,
        scope: DenyScope::All,
        reason,
    }
}

#[cfg(not(target_os = "windows"))]
const OS: &str = "macOS system location (SIP / sealed system volume)";
#[cfg(target_os = "windows")]
const OS: &str = "Windows system location";
const ROOT: &str = "top-level container; only its contents may be acted upon";
const SECRETS: &str = "credentials / keychains";
#[cfg(not(target_os = "windows"))]
const DATA: &str = "user library data that must never be bulk-removed";
const SELF: &str = "RustyClean's own data";

/// `~` is replaced with the user's home directory.
#[cfg(not(target_os = "windows"))]
const BUILTIN: &[Spec] = &[
    // --- OS / SIP ---------------------------------------------------------------------
    spec("/System", Kind::Subtree, OS),
    spec("/bin", Kind::Subtree, OS),
    spec("/sbin", Kind::Subtree, OS),
    spec("/usr", Kind::SubtreeExcept(&["/usr/local"]), OS),
    spec("/private/etc", Kind::Subtree, OS),
    spec("/etc", Kind::Subtree, OS),
    spec("/private/var/db", Kind::Subtree, OS),
    spec("/var/db", Kind::Subtree, OS),
    spec("/private/var/vm", Kind::Subtree, OS),
    spec("/var/vm", Kind::Subtree, OS),
    spec("/private/var/root", Kind::Subtree, OS),
    spec("/var/root", Kind::Subtree, OS),
    spec("/private/var/protected", Kind::Subtree, OS),
    spec("/var/protected", Kind::Subtree, OS),
    spec("/dev", Kind::Subtree, OS),
    spec("/.vol", Kind::Subtree, OS),
    spec("/.fseventsd", Kind::Subtree, OS),
    spec("/.Spotlight-V100", Kind::Subtree, OS),
    spec("/.DocumentRevisions-V100", Kind::Subtree, OS),
    spec("/.MobileBackups", Kind::Subtree, OS),
    spec("/Library/Apple", Kind::Subtree, OS),
    spec("/Library/Keychains", Kind::Subtree, SECRETS),
    spec("/Library/Security", Kind::Subtree, SECRETS),
    // --- Top-level containers (contents only) -----------------------------------------
    spec("/", Kind::Exact, ROOT),
    spec("/Applications", Kind::Exact, ROOT),
    spec("/Applications/Utilities", Kind::Exact, ROOT),
    spec("/Users", Kind::Exact, ROOT),
    spec("/Users", Kind::ExactChildren, "a user's home directory"),
    spec("/Users/Shared", Kind::Exact, ROOT),
    spec("/Library", Kind::Exact, ROOT),
    spec("/Library", Kind::ExactChildren, ROOT),
    spec("/Volumes", Kind::Exact, ROOT),
    spec("/Volumes", Kind::ExactChildren, "a mounted volume root"),
    spec("/private", Kind::Exact, ROOT),
    spec("/private/var", Kind::Exact, ROOT),
    spec("/private/tmp", Kind::Exact, ROOT),
    spec("/tmp", Kind::Exact, ROOT),
    spec("/var", Kind::Exact, ROOT),
    spec("/opt", Kind::Exact, ROOT),
    spec("/opt/homebrew", Kind::Exact, ROOT),
    spec("/cores", Kind::Exact, ROOT),
    spec("~", Kind::Exact, ROOT),
    spec("~", Kind::ExactChildren, ROOT),
    spec("~/Library", Kind::ExactChildren, ROOT),
    spec("~/.Trash", Kind::Exact, ROOT),
    // --- User secrets & critical data -------------------------------------------------
    spec("~/Library/Keychains", Kind::Subtree, SECRETS),
    spec("~/.ssh", Kind::Subtree, SECRETS),
    spec("~/.gnupg", Kind::Subtree, SECRETS),
    spec("~/Library/Mail", Kind::Subtree, DATA),
    spec(
        "~/Library/Application Support/com.apple.TCC",
        Kind::Subtree,
        OS,
    ),
    spec(
        "~/Library/Application Support/AddressBook",
        Kind::Subtree,
        DATA,
    ),
    spec("~/Library/Calendars", Kind::Subtree, DATA),
    spec("~/Library/Messages", Kind::Subtree, DATA),
    Spec {
        pattern: "~/Library/Mobile Documents",
        kind: Kind::Subtree,
        scope: DenyScope::AllExceptEvict,
        reason: "iCloud Drive: local copies may only be evicted, never deleted",
    },
    Spec {
        pattern: "~/Library/CloudStorage",
        kind: Kind::Subtree,
        scope: DenyScope::AllExceptEvict,
        reason: "File Provider cloud storage: local copies may only be evicted, never deleted",
    },
    // --- RustyClean itself -------------------------------------------------------------
    spec(
        "~/Library/Application Support/RustyClean",
        Kind::Subtree,
        SELF,
    ),
    spec("~/Library/Logs/RustyClean", Kind::Subtree, SELF),
    // --- Package / library bundles anywhere -------------------------------------------
    spec(
        ".photoslibrary",
        Kind::Suffix,
        "Photos library internals (manage in Photos.app)",
    ),
    spec(
        ".photolibrary",
        Kind::Suffix,
        "legacy iPhoto library internals",
    ),
    spec(".backupdb", Kind::Suffix, "Time Machine backup"),
    spec(".keychain", Kind::Suffix, SECRETS),
    spec(".keychain-db", Kind::Suffix, SECRETS),
];

/// Built-in Windows protected locations (`~` is expanded to `home`, `{SYS}` to system drive).
#[cfg(target_os = "windows")]
const BUILTIN: &[Spec] = &[
    // --- OS / System ------------------------------------------------------------------
    spec(r"{SYS}\Windows", Kind::Subtree, OS),
    spec(r"{SYS}\Program Files", Kind::Subtree, OS),
    spec(r"{SYS}\Program Files (x86)", Kind::Subtree, OS),
    spec(r"{SYS}\ProgramData", Kind::Exact, ROOT),
    spec(r"{SYS}\System Volume Information", Kind::Subtree, OS),
    spec(r"{SYS}\$Recycle.Bin", Kind::Exact, ROOT),
    spec(r"{SYS}\Recovery", Kind::Subtree, OS),
    spec(r"{SYS}\Boot", Kind::Subtree, OS),
    // --- Top-level containers ---------------------------------------------------------
    spec(r"{SYS}\", Kind::Exact, ROOT),
    spec(r"{SYS}\Users", Kind::Exact, ROOT),
    spec(
        r"{SYS}\Users",
        Kind::ExactChildren,
        "a user's home directory",
    ),
    spec("~", Kind::Exact, ROOT),
    spec("~", Kind::ExactChildren, ROOT),
    spec(r"~\AppData", Kind::Exact, ROOT),
    spec(r"~\AppData", Kind::ExactChildren, ROOT),
    // --- User secrets -----------------------------------------------------------------
    spec(r"~\.ssh", Kind::Subtree, SECRETS),
    spec(r"~\.gnupg", Kind::Subtree, SECRETS),
    // --- RustyClean itself ------------------------------------------------------------
    spec(r"~\AppData\Local\RustyClean", Kind::Subtree, SELF),
    spec(r"~\AppData\Roaming\RustyClean", Kind::Subtree, SELF),
];

/// Homebrew internals that are managed exclusively through `brew` commands.
#[cfg(not(target_os = "windows"))]
const BREW_PREFIXES: &[&str] = &["/usr/local", "/opt/homebrew"];
#[cfg(not(target_os = "windows"))]
const BREW_INTERNALS: &[&str] = &[
    "bin",
    "sbin",
    "lib",
    "libexec",
    "include",
    "etc",
    "opt",
    "share",
    "Cellar",
    "Caskroom",
    "Homebrew",
    "Frameworks",
    "var/homebrew",
];

/// Ordered collection of deny entries. Entries can be added but never removed.
#[derive(Debug, Clone)]
pub struct DenyList {
    entries: Vec<DenyEntry>,
}

impl DenyList {
    /// The built-in deny-list with `~` expanded to `home`.
    pub fn builtin(home: &Path) -> Result<Self, PathError> {
        let home_key = PathKey::new(home)?;
        #[cfg(target_os = "windows")]
        let sys_drive = std::env::var("SystemDrive")
            .ok()
            .filter(|d| !d.is_empty())
            .unwrap_or_else(|| "C:".to_string());

        let key_of = |pattern: &str| -> Result<PathKey, PathError> {
            if pattern == "~" {
                Ok(home_key.clone())
            } else if let Some(rest) = pattern
                .strip_prefix("~/")
                .or_else(|| pattern.strip_prefix(r"~\"))
            {
                PathKey::new(&home.join(rest))
            } else {
                #[cfg(target_os = "windows")]
                {
                    let expanded = pattern.replace("{SYS}", &sys_drive);
                    PathKey::new(Path::new(&expanded))
                }
                #[cfg(not(target_os = "windows"))]
                {
                    PathKey::new(Path::new(pattern))
                }
            }
        };

        let mut entries = Vec::with_capacity(BUILTIN.len());
        for spec in BUILTIN {
            let rule = match spec.kind {
                Kind::Subtree => DenyRule::Subtree {
                    root: key_of(spec.pattern)?,
                    except: Vec::new(),
                },
                #[cfg(not(target_os = "windows"))]
                Kind::SubtreeExcept(except) => DenyRule::Subtree {
                    root: key_of(spec.pattern)?,
                    except: except.iter().map(|e| key_of(e)).collect::<Result<_, _>>()?,
                },
                Kind::Exact => DenyRule::Exact(key_of(spec.pattern)?),
                Kind::ExactChildren => DenyRule::ExactChildrenOf(key_of(spec.pattern)?),
                #[cfg(not(target_os = "windows"))]
                Kind::Suffix => DenyRule::ComponentSuffix(fold_component(spec.pattern)),
            };
            entries.push(DenyEntry {
                rule,
                scope: spec.scope,
                reason: spec.reason,
                builtin: true,
            });
        }
        #[cfg(not(target_os = "windows"))]
        for prefix in BREW_PREFIXES {
            for internal in BREW_INTERNALS {
                entries.push(DenyEntry {
                    rule: DenyRule::Subtree {
                        root: PathKey::new(&Path::new(prefix).join(internal))?,
                        except: Vec::new(),
                    },
                    scope: DenyScope::All,
                    reason: "Homebrew internals (use `brew cleanup` instead)",
                    builtin: true,
                });
            }
        }
        Ok(Self { entries })
    }

    /// Adds a protected subtree (user configuration, running app bundles, ...).
    pub fn add_subtree(&mut self, path: &Path, reason: &'static str) -> Result<(), PathError> {
        self.entries.push(DenyEntry {
            rule: DenyRule::Subtree {
                root: PathKey::new(path)?,
                except: Vec::new(),
            },
            scope: DenyScope::All,
            reason,
            builtin: false,
        });
        Ok(())
    }

    /// Returns the first entry that blocks `action` on `key`, if any.
    pub fn matches(&self, key: &PathKey, action: ActionKind) -> Option<&DenyEntry> {
        self.entries
            .iter()
            .find(|e| e.scope.blocks(action) && e.rule.matches(key))
    }

    /// All entries (built-in first).
    pub fn entries(&self) -> &[DenyEntry] {
        &self.entries
    }
}
