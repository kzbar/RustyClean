//! Offline YARA-X file scanner with embedded baseline rules and optional user `.yar`/`.yara`
//! rule loading from `~/Library/Application Support/RustyClean/yara.d/`.

use std::fs;
use std::path::{Path, PathBuf};

use cleaner_core::model::ModuleId;
use cleaner_core::scanner::{EventSink, ScanEvent};
use cleaner_core::walker::{WalkConfig, walk_dir};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio_util::sync::CancellationToken;

/// Default maximum file size scanned by YARA-X (32 MiB).
pub const DEFAULT_MAX_SCAN_FILE_BYTES: u64 = 32 * 1024 * 1024;

/// Embedded offline baseline YARA-X ruleset for macOS adware/PUP/suspicious script indicators
/// plus standard EICAR test string detection. Zero network or telemetry.
pub const BASELINE_YARA_RULES: &str = r#"
rule EICAR_Test_File {
    meta:
        severity = "high"
        description = "Standard EICAR antivirus test string"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}

rule MacOS_Suspicious_CurlPipeShell {
    meta:
        severity = "medium"
        description = "Shell script downloading and piping remote content directly to sh/bash/zsh"
    strings:
        $curl = "curl " ascii
        $pipe_sh = "| sh" ascii
        $pipe_bash = "| bash" ascii
        $pipe_zsh = "| zsh" ascii
        $hidden_tmp = "/tmp/." ascii
    condition:
        $curl and ($pipe_sh or $pipe_bash or $pipe_zsh) and $hidden_tmp
}

rule MacOS_Suspicious_OsascriptPasswordPrompt {
    meta:
        severity = "high"
        description = "AppleScript phishing prompt requesting user password with hidden answer"
    strings:
        $osa = "osascript" ascii nocase
        $dlg = "display dialog" ascii nocase
        $hid = "with hidden answer" ascii nocase
        $pwd = "password" ascii nocase
    condition:
        $osa and $dlg and $hid and $pwd
}

rule MacOS_Suspicious_Base64DecodeExec {
    meta:
        severity = "medium"
        description = "Obfuscated base64 decode piped directly into shell execution"
    strings:
        $b64_d = "base64 -d" ascii
        $b64_D = "base64 -D" ascii
        $pipe_sh = "| sh" ascii
        $pipe_bash = "| bash" ascii
        $pipe_zsh = "| zsh" ascii
    condition:
        ($b64_d or $b64_D) and ($pipe_sh or $pipe_bash or $pipe_zsh)
}

rule MacOS_Suspicious_QuarantineStrip {
    meta:
        severity = "medium"
        description = "Script stripping com.apple.quarantine extended attribute alongside execution"
    strings:
        $xattr = "xattr -dr com.apple.quarantine" ascii
        $chmod = "chmod +x" ascii
        $tmp = "/tmp/" ascii
    condition:
        $xattr and $chmod and $tmp
}
"#;

/// Extensions skipped by default during YARA scans (large media/archives).
const SKIPPED_EXTENSIONS: &[&str] = &[
    "mp4", "mov", "mkv", "avi", "webm", "m4v", "mp3", "wav", "flac", "aiff", "jpg", "jpeg", "png",
    "heic", "heif", "webp", "tif", "tiff", "raw", "dng", "cr2", "nef", "dmg", "iso", "img", "zip",
    "tar", "gz", "tgz", "bz2", "xz", "7z", "rar", "zst", "pkg", "vmdk", "qcow2",
];

/// Errors produced while compiling or running YARA-X rules.
#[derive(Debug, Error)]
pub enum ProtectError {
    /// Failed to compile YARA-X rules.
    #[error("YARA-X rule compilation failed: {0}")]
    Compile(String),
    /// I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Quarantine or safety error.
    #[error("{0}")]
    Safety(String),
}

/// Configuration for [`scan_yara`].
#[derive(Debug, Clone)]
pub struct YaraScanConfig {
    /// Maximum single-file size to scan (default 32 MiB).
    pub max_file_bytes: u64,
    /// Optional directory containing user-supplied `.yar` / `.yara` rule files.
    pub user_rules_dir: Option<PathBuf>,
    /// Whether to include the embedded baseline macOS ruleset (default `true`).
    pub include_baseline: bool,
    /// Skip common large media/archive extensions (default `true`).
    pub skip_media_archives: bool,
}

impl Default for YaraScanConfig {
    fn default() -> Self {
        Self {
            max_file_bytes: DEFAULT_MAX_SCAN_FILE_BYTES,
            user_rules_dir: None,
            include_baseline: true,
            skip_media_archives: true,
        }
    }
}

/// One YARA-X rule match against a scanned file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct YaraMatch {
    /// Matched file path.
    pub path: PathBuf,
    /// Matched YARA rule identifier(s).
    pub rules: Vec<String>,
    /// File size in bytes.
    pub size_bytes: u64,
    /// Severity derived from rule metadata (`"high"`, `"medium"`, `"low"`).
    pub severity: String,
    /// Human-readable description from rule metadata.
    pub description: String,
}

/// Complete output of [`scan_yara`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct YaraScanReport {
    /// Scanned root directory or file.
    pub root: PathBuf,
    /// Number of rule sources loaded (baseline + user `.yar`/`.yara` files).
    pub rule_sources_loaded: usize,
    /// User rule files that failed to parse (non-fatal warnings).
    pub rule_warnings: Vec<String>,
    /// Total files scanned with YARA-X.
    pub files_scanned: u64,
    /// Files skipped (oversized, media/archives, unreadable, or symlinks).
    pub files_skipped: u64,
    /// Matched suspicious files.
    pub matches: Vec<YaraMatch>,
    /// `true` if cancelled before completion.
    pub cancelled: bool,
}

fn should_skip_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| SKIPPED_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str()))
}

fn compile_rules(
    config: &YaraScanConfig,
) -> Result<(yara_x::Rules, usize, Vec<String>), ProtectError> {
    let mut compiler = yara_x::Compiler::new();
    let mut loaded = 0usize;
    let mut warnings = Vec::new();

    if config.include_baseline {
        compiler
            .add_source(BASELINE_YARA_RULES)
            .map_err(|e| ProtectError::Compile(e.to_string()))?;
        loaded += 1;
    }

    if let Some(dir) = &config.user_rules_dir
        && dir.is_dir()
        && let Ok(rd) = fs::read_dir(dir)
    {
        let mut paths: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|ext| matches!(ext.to_ascii_lowercase().as_str(), "yar" | "yara"))
            })
            .collect();
        paths.sort();

        for path in paths {
            match fs::read_to_string(&path) {
                Ok(src) => match compiler.add_source(src.as_str()) {
                    Ok(_) => loaded += 1,
                    Err(e) => warnings.push(format!("{}: {e}", path.display())),
                },
                Err(e) => warnings.push(format!("{}: {e}", path.display())),
            }
        }
    }

    Ok((compiler.build(), loaded, warnings))
}

/// Scans `root` (a file or directory) offline using `yara-x` on a bounded rayon pool.
pub fn scan_yara(
    root: &Path,
    config: &YaraScanConfig,
    walk_config: &WalkConfig,
    sink: &EventSink,
    cancel: &CancellationToken,
) -> Result<YaraScanReport, ProtectError> {
    let (rules, rule_sources_loaded, rule_warnings) = compile_rules(config)?;
    let module = ModuleId("protect.yara".into());

    sink.emit(ScanEvent::Progress {
        module: module.clone(),
        items: 0,
        bytes: 0,
        current: Some(root.to_path_buf()),
    });

    let mut targets: Vec<(PathBuf, u64)> = Vec::new();
    let mut files_skipped = 0u64;
    let mut walk_cancelled = false;

    if root.is_file() {
        let sz = fs::symlink_metadata(root).map(|m| m.len()).unwrap_or(0);
        if sz > 0 && sz <= config.max_file_bytes {
            targets.push((root.to_path_buf(), sz));
        } else {
            files_skipped += 1;
        }
    } else {
        let walk = walk_dir(root, &module, walk_config, None, sink, cancel);
        walk_cancelled = walk.cancelled;
        files_skipped += walk.skipped.len() as u64;
        for entry in walk.entries {
            if entry.is_dir || entry.is_symlink {
                continue;
            }
            if entry.sizes.logical == 0 || entry.sizes.logical > config.max_file_bytes {
                files_skipped += 1;
                continue;
            }
            if config.skip_media_archives && should_skip_extension(&entry.path) {
                files_skipped += 1;
                continue;
            }
            targets.push((entry.path, entry.sizes.logical));
        }
    }

    if cancel.is_cancelled() {
        return Ok(YaraScanReport {
            root: root.to_path_buf(),
            rule_sources_loaded,
            rule_warnings,
            files_scanned: 0,
            files_skipped,
            matches: Vec::new(),
            cancelled: true,
        });
    }

    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(walk_config.threads.clamp(1, 4))
        .thread_name(|i| format!("rustyclean-yara-{i}"))
        .build()
        .map_err(|e| ProtectError::Safety(format!("rayon pool: {e}")))?;

    let (scanned_count, mut matches) = pool.install(|| {
        targets
            .into_par_iter()
            .fold(
                || (0u64, Vec::<YaraMatch>::new()),
                |mut acc, (path, size_bytes)| {
                    if cancel.is_cancelled() {
                        return acc;
                    }
                    sink.record_progress(&module, 1, size_bytes, Some(path.clone()));
                    let Ok(bytes) = fs::read(&path) else {
                        return acc;
                    };
                    acc.0 += 1;
                    let mut scanner = yara_x::Scanner::new(&rules);
                    if let Ok(results) = scanner.scan(&bytes) {
                        let matching: Vec<_> = results.matching_rules().collect();
                        if !matching.is_empty() {
                            let mut rule_names = Vec::with_capacity(matching.len());
                            let mut best_severity = "medium".to_string();
                            let mut description = String::new();
                            for r in matching {
                                rule_names.push(r.identifier().to_string());
                                for (k, v) in r.metadata() {
                                    if k == "severity"
                                        && let yara_x::MetaValue::String(s) = v
                                        && s.eq_ignore_ascii_case("high")
                                    {
                                        best_severity = "high".to_string();
                                    }
                                    if k == "description"
                                        && description.is_empty()
                                        && let yara_x::MetaValue::String(s) = v
                                    {
                                        description = s.to_string();
                                    }
                                }
                            }
                            if description.is_empty() {
                                description =
                                    format!("Matched YARA rule(s): {}", rule_names.join(", "));
                            }
                            acc.1.push(YaraMatch {
                                path,
                                rules: rule_names,
                                size_bytes,
                                severity: best_severity,
                                description,
                            });
                        }
                    }
                    acc
                },
            )
            .reduce(
                || (0u64, Vec::new()),
                |(c1, mut m1), (c2, m2)| {
                    m1.extend(m2);
                    (c1 + c2, m1)
                },
            )
    });

    matches.sort_by(|a, b| a.path.cmp(&b.path));

    Ok(YaraScanReport {
        root: root.to_path_buf(),
        rule_sources_loaded,
        rule_warnings,
        files_scanned: scanned_count,
        files_skipped,
        matches,
        cancelled: walk_cancelled || cancel.is_cancelled(),
    })
}
