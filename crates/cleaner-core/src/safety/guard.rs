//! [`SafetyGuard`]: the single authority deciding whether a path may be acted upon.

use std::io;
use std::path::{Path, PathBuf};

use super::deny::DenyList;
use crate::JAIL_ENV_VAR;
use crate::model::ActionKind;
use crate::path::{PathError, PathKey, lexical_normalize};

/// Why the guard refused a path.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Violation {
    /// The path could not be normalized.
    #[error("invalid path: {0}")]
    InvalidPath(#[from] PathError),
    /// The path hit the deny-list.
    #[error("{path:?} is protected: {reason}")]
    DenyListed {
        /// Offending path (lexical or resolved form).
        path: PathBuf,
        /// Deny entry reason.
        reason: &'static str,
    },
    /// The parent directory could not be canonicalized.
    #[error("cannot resolve parent of {path:?}: {error}")]
    Unresolvable {
        /// Offending path.
        path: PathBuf,
        /// Underlying I/O error.
        error: String,
    },
    /// `RUSTYCLEAN_JAIL` is active and the resolved path lies outside it.
    #[error("{path:?} is outside the jail {jail:?}")]
    OutsideJail {
        /// Resolved path.
        path: PathBuf,
        /// Active jail.
        jail: PathBuf,
    },
    /// The resolved path is not strictly inside any of the rule's allow-listed roots.
    #[error("{path:?} is not inside any allow-listed root of its rule")]
    NotInAllowList {
        /// Resolved path.
        path: PathBuf,
    },
    /// The rule that produced the candidate declares no allow-listed roots.
    #[error("rule {rule} has no allow-listed roots")]
    NoAllowRoots {
        /// Rule identifier.
        rule: String,
    },
    /// The file carries the `SF_RESTRICTED` (SIP) flag.
    #[error("{path:?} is SIP-restricted")]
    SipProtected {
        /// Resolved path.
        path: PathBuf,
    },
    /// The path no longer exists.
    #[error("{path:?} does not exist")]
    NotFound {
        /// Resolved path.
        path: PathBuf,
    },
    /// The object changed since it was scanned (TOCTOU protection).
    #[error("{path:?} changed since it was scanned")]
    Changed {
        /// Resolved path.
        path: PathBuf,
    },
    /// The candidate is report-only and cannot be approved for deletion.
    #[error("{path:?} is report-only and cannot be deleted automatically")]
    ReportOnly {
        /// Candidate path.
        path: PathBuf,
    },
}

/// Errors building a [`SafetyGuard`].
#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    /// Invalid home directory.
    #[error("invalid home directory: {0}")]
    Home(#[from] PathError),
    /// The jail directory is unusable.
    #[error("invalid jail {path:?}: {reason}")]
    Jail {
        /// Requested jail.
        path: PathBuf,
        /// Why it was rejected.
        reason: String,
    },
    /// Unit tests must always run with a jail.
    #[error("a jail is required in test builds (set {JAIL_ENV_VAR} or call .jail())")]
    JailRequired,
}

/// A path that passed every guard check for a specific action. Only the guard creates these.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardedPath {
    resolved: PathBuf,
    action: ActionKind,
}

impl GuardedPath {
    /// Fully resolved path (parent canonicalized; leaf symlinks are *not* followed).
    pub fn resolved(&self) -> &Path {
        &self.resolved
    }

    /// The action this authorization is valid for.
    pub fn action(&self) -> ActionKind {
        self.action
    }
}

/// Builder for [`SafetyGuard`].
#[derive(Debug)]
pub struct SafetyGuardBuilder {
    home: PathBuf,
    jail: Option<PathBuf>,
    use_env_jail: bool,
    extra_denies: Vec<(PathBuf, &'static str)>,
}

impl SafetyGuardBuilder {
    /// Confines every authorization to `jail` (must exist, must not be `/`).
    pub fn jail(mut self, jail: impl Into<PathBuf>) -> Self {
        self.jail = Some(jail.into());
        self
    }

    /// Ignore `RUSTYCLEAN_JAIL` (only meaningful for tests of the env handling itself).
    #[doc(hidden)]
    pub fn ignore_env_jail(mut self) -> Self {
        self.use_env_jail = false;
        self
    }

    /// Adds a protected subtree (additive only; built-ins can never be removed).
    pub fn deny_subtree(mut self, path: impl Into<PathBuf>, reason: &'static str) -> Self {
        self.extra_denies.push((path.into(), reason));
        self
    }

    /// Builds the guard.
    pub fn build(self) -> Result<SafetyGuard, BuildError> {
        let mut deny = DenyList::builtin(&self.home)?;
        for (path, reason) in &self.extra_denies {
            deny.add_subtree(path, reason)?;
        }

        let env_jail = if self.use_env_jail {
            std::env::var_os(JAIL_ENV_VAR).map(PathBuf::from)
        } else {
            None
        };
        let env_jail = env_jail.map(|j| canonical_jail(&j, &deny)).transpose()?;
        let explicit = self.jail.map(|j| canonical_jail(&j, &deny)).transpose()?;

        let jail = match (explicit, env_jail) {
            (Some(explicit), Some(env)) => {
                if !explicit.1.starts_with(&env.1) {
                    return Err(BuildError::Jail {
                        path: explicit.0,
                        reason: format!("must be inside {JAIL_ENV_VAR}={}", env.0.display()),
                    });
                }
                Some(explicit)
            }
            (explicit, env) => explicit.or(env),
        };

        if cfg!(test) && jail.is_none() {
            return Err(BuildError::JailRequired);
        }

        Ok(SafetyGuard { deny, jail })
    }
}

fn canonical_jail(path: &Path, deny: &DenyList) -> Result<(PathBuf, PathKey), BuildError> {
    let err = |reason: String| BuildError::Jail {
        path: path.to_path_buf(),
        reason,
    };
    if path.as_os_str().is_empty() {
        return Err(err("empty".into()));
    }
    let canonical = std::fs::canonicalize(path).map_err(|e| err(e.to_string()))?;
    if !canonical.is_dir() {
        return Err(err("not a directory".into()));
    }
    let key = PathKey::new(&canonical).map_err(|e| err(e.to_string()))?;
    if key.depth() < 2 || deny.matches(&key, ActionKind::Trash).is_some() {
        return Err(err(
            "too broad or protected (must be a dedicated non-protected subdirectory)".into(),
        ));
    }
    Ok((canonical, key))
}

/// Authorizes paths against the deny-list, allow-lists, jail and SIP flags.
#[derive(Debug, Clone)]
pub struct SafetyGuard {
    deny: DenyList,
    jail: Option<(PathBuf, PathKey)>,
}

impl SafetyGuard {
    /// Starts building a guard for the user whose home directory is `home`.
    pub fn builder(home: impl Into<PathBuf>) -> SafetyGuardBuilder {
        SafetyGuardBuilder {
            home: home.into(),
            jail: None,
            use_env_jail: true,
            extra_denies: Vec::new(),
        }
    }

    /// The active deny-list.
    pub fn deny_list(&self) -> &DenyList {
        &self.deny
    }

    /// The active jail, if any.
    pub fn jail(&self) -> Option<&Path> {
        self.jail.as_ref().map(|(p, _)| p.as_path())
    }

    /// Authorizes `action` on `path`, which must lie strictly inside one of `allow_roots`.
    ///
    /// Checks, in order: lexical normalization → deny-list (lexical form) → parent
    /// canonicalization (leaf symlink is not followed) → deny-list (resolved form) →
    /// jail → allow-list → existence → SIP flag.
    pub fn check(
        &self,
        path: &Path,
        action: ActionKind,
        allow_roots: &[PathBuf],
    ) -> Result<GuardedPath, Violation> {
        let lexical = lexical_normalize(path)?;
        self.check_deny(&lexical, action)?;

        let resolved = resolve_parent(&lexical)?;
        let resolved_key = self.check_deny(&resolved, action)?;

        if let Some((jail, jail_key)) = &self.jail
            && !resolved_key.is_strictly_under(jail_key)
        {
            return Err(Violation::OutsideJail {
                path: resolved,
                jail: jail.clone(),
            });
        }

        let inside_allow_root = allow_roots.iter().any(|root| {
            resolve_root(root).is_some_and(|root_key| resolved_key.is_strictly_under(&root_key))
        });
        if !inside_allow_root {
            return Err(Violation::NotInAllowList { path: resolved });
        }

        let meta = match std::fs::symlink_metadata(&resolved) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(Violation::NotFound { path: resolved });
            }
            Err(e) => {
                return Err(Violation::Unresolvable {
                    path: resolved,
                    error: e.to_string(),
                });
            }
        };
        if is_sip_restricted(&meta) {
            return Err(Violation::SipProtected { path: resolved });
        }

        Ok(GuardedPath { resolved, action })
    }

    fn check_deny(&self, path: &Path, action: ActionKind) -> Result<PathKey, Violation> {
        let key = PathKey::new(path)?;
        match self.deny.matches(&key, action) {
            Some(entry) => Err(Violation::DenyListed {
                path: path.to_path_buf(),
                reason: entry.reason,
            }),
            None => Ok(key),
        }
    }
}

/// Canonicalizes the parent directory and re-attaches the (unfollowed) leaf name.
fn resolve_parent(lexical: &Path) -> Result<PathBuf, Violation> {
    let (Some(parent), Some(leaf)) = (lexical.parent(), lexical.file_name()) else {
        // Only `/` has no parent/leaf, and it is always deny-listed before we get here.
        return Err(Violation::NotInAllowList {
            path: lexical.to_path_buf(),
        });
    };
    let parent = std::fs::canonicalize(parent).map_err(|e| Violation::Unresolvable {
        path: lexical.to_path_buf(),
        error: e.to_string(),
    })?;
    Ok(lexical_normalize(&parent.join(leaf))?)
}

/// Allow roots are canonicalized when they exist (so `/var` → `/private/var` matches).
fn resolve_root(root: &Path) -> Option<PathKey> {
    let lexical = lexical_normalize(root).ok()?;
    match std::fs::canonicalize(&lexical) {
        Ok(canonical) => PathKey::new(&canonical).ok(),
        Err(_) => PathKey::new(&lexical).ok(),
    }
}

#[cfg(target_os = "macos")]
fn is_sip_restricted(meta: &std::fs::Metadata) -> bool {
    use std::os::macos::fs::MetadataExt;
    meta.st_flags() & super::SF_RESTRICTED != 0
}

#[cfg(not(target_os = "macos"))]
fn is_sip_restricted(_meta: &std::fs::Metadata) -> bool {
    false
}

#[cfg(test)]
pub(crate) fn sip_flag_of(path: &Path) -> io::Result<bool> {
    Ok(is_sip_restricted(&std::fs::symlink_metadata(path)?))
}
