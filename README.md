<p align="center">
  <img src="assets/icon_1024.png" alt="RustyClean App Icon" width="144" />
</p>

<h1 align="center">RustyClean</h1>

<p align="center">
  <strong>Fast, local-first macOS system cleaner, disk analyzer, and offline security utility built in pure Rust.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/macOS-13%2B%20Intel%20%26%20Apple%20Silicon-0B0E14?style=flat-square&logo=apple&logoColor=F1F5F9" alt="macOS 13+ Intel & Apple Silicon" />
  <img src="https://img.shields.io/badge/Rust-2024%20(1.88%2B)-2563EB?style=flat-square&logo=rust&logoColor=F1F5F9" alt="Rust 2024 (1.88+)" />
  <img src="https://img.shields.io/badge/Telemetry-Zero%20%2F%20Offline-10B981?style=flat-square" alt="Zero Telemetry / Offline" />
  <img src="https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-2563EB?style=flat-square" alt="License: MIT OR Apache-2.0" />
</p>

---

## Why RustyClean

RustyClean is a native macOS maintenance, storage analysis, and system monitoring desktop application (plus CLI and lightweight Menu Bar monitor) written in pure Rust—no Electron, no WebView, no Node.js runtime, and no cloud subscriptions.

- **100% Offline & Zero Telemetry:** Every scan, cleanup, and YARA-X malware check executes locally. The only optional network request in the entire app is an explicit, user-triggered Sparkle appcast check in the Applications Updater.
- **Strict Memory & Safety Boundaries:** `#![forbid(unsafe_code)]` is enforced across all seven non-FFI crates (`cleaner-core`, `cleaner-monitor`, `cleaner-protect`, `cleaner-cli`, `cleaner-gui`, `cleaner-menubar`, and `xtask`). Native macOS FFI (`objc2`, Mach, `sysctl`, IOKit, `getattrlistbulk`, `openat`/`unlinkat`) is isolated in `cleaner-macos` with `clippy::undocumented_unsafe_blocks = "deny"` and `clippy::multiple_unsafe_ops_per_block = "deny"`.
- **Reversible-First Safety:** Cleanup defaults to macOS Trash (`NSFileManager::trashItemAtURL`), enforces a hard-coded SIP/protected-path `SafetyGuard` deny-list, validates TOCTOU fingerprints before every operation, supports full dry-run simulation, and records every action in a structured JSONL audit log for one-click session restore.
- **Sharp Engineering UI:** High-contrast deep-carbon dark theme (`#0B0E14` / `#11161F` / `#2563EB`), unified monospace typography, hairline `1 px` borders, and zero idle CPU usage when animations are not running.

---

## Features & Modules

| Module | Capabilities |
| --- | --- |
| **Smart Care** | Single-click parallel scan across safe System Junk, Trash, and Developer Caches using `tokio::task::JoinSet`, live progress counters, cancellation, and itemized collapsible preview grouped by rule ID (sorted largest-first). |
| **System & Dev Cleanup** | Declarative TOML rule packs (`rules/system.toml`, `rules/developer.toml`) plus user overrides in `~/Library/Application Support/RustyClean/rules.d/`. Covers user/system caches, logs (≥ 7d), Mail Downloads, Xcode (`DerivedData`, `Archives`, `iOS DeviceSupport`, Simulators), Homebrew cache (cross-arch `/usr/local` & `/opt/homebrew`), Cargo/Rust caches + `CACHEDIR.TAG` project `target/` folders, npm/pnpm/yarn, Flutter/Dart/CocoaPods/Gradle/Go, and Docker `Docker.raw` (report-only). |
| **Space Lens** | Interactive **Treemap** & **Bubbles** storage map backed by a compact arena tree and native macOS `getattrlistbulk(2)` fast walker. APFS clone-aware (`Reclaimable` vs. `Allocated`), hardlink-deduplicated `(dev, ino)`, firmlink-safe, cloud-placeholder aware (`SF_DATALESS`), with click-drag pan, scroll-wheel & toolbar zoom, drill-down breadcrumbs, expandable `Others` grouping, hover HUD tooltips, and a Removal Basket routed through the standard confirmation flow. |
| **Applications** | Bundle inspection via `Info.plist`, Mach-O slice detection (`Universal` / `Intel` / `ARM64`), code-signing Team ID (`SecStaticCode`), and Mac App Store (`_MASReceipt`) badges. Includes confidence-scored (`High` / `Medium` / `Low`) Library leftover discovery with shared-vendor demotion, orphaned leftover detection (aged ≥ 30d), graceful app quit, `launchctl bootout`, Homebrew outdated/upgrade integration, and strictly opt-in Sparkle appcast checks. |
| **My Clutter** | **Exact Duplicates** (3-stage pipeline: size grouping with hardlink collapse → partial `blake3` → full `blake3` with `mmap` + `rayon`, APFS clone badges, and a strict keep-at-least-one invariant), **Similar Photos** (native macOS ImageIO thumbnail decoding for HEIC/RAW/JPEG/PNG + perceptual hashing + BK-tree clustering; excludes `*.photoslibrary` by default), and **Large & Old Files** (Spotlight last-used date + age/type buckets). |
| **Performance & Startup** | Safe macOS maintenance tasks clearly marked as **User Privilege** (Rebuild LaunchServices, Verify Boot Volume) or **Admin Required** via targeted `osascript` prompts (Flush DNS, Purge Inactive RAM with live memory pressure indicator, Reindex Spotlight, Thin Local Time Machine Snapshots). Includes a LaunchAgents/LaunchDaemons viewer with reversible `launchctl disable`/`enable` toggles (`com.apple.*` protected) and read-only Login Items (`sfltool dumpbtm`) inspection. |
| **Cloud & Privacy** | **Cloud Storage:** inspects iCloud Drive (`~/Library/Mobile Documents`) and File Provider roots (`~/Library/CloudStorage/*`), allowing safe **Evict Local Copy** (`NSFileManager::evictUbiquitousItemAtURL`) while strictly denying deletion and blocking un-uploaded items. **Browser Privacy:** file-level cleanup for Safari, Chrome, Brave, Arc, Edge, Vivaldi, and Firefox with automatic running-browser guards (never force-kills browsers). |
| **Protection** | 100% offline **YARA-X** malware/PUP scanner with embedded baseline rules plus user-supplied `.yar`/`.yara` rules in `~/Library/Application Support/RustyClean/yara.d/`. Includes a **Persistence & Code-Signing Audit** (`LaunchAgents`, `LaunchDaemons`, user `crontab`, shell startup files) and a reversible `0700` **Quarantine** directory with one-click restore. |
| **Menu Bar Monitor** (`RustyClean Menu.app`) | Standalone `LSUIElement` accessory app (`com.rustyclean.menubar`) displaying live CPU sparkline + `%` and RAM usage in the macOS menu bar strip, opening a dark Retina `NSPopover` with live **CPU % & Apple SMC temperature (`°C`)** (gracefully falling back to `Thermal: Nominal/Fair/Serious`), **Memory** (`Wired` / `Active` / `Comp` / `Swap`), **Disk I/O**, **Network ↑↓**, **Boot Disk capacity & free space**, **Battery health & cycles**, and quick actions (**Open RustyClean**, **Free RAM**, **Quit**). |
| **Audit Log & Settings** | Browse past cleanup sessions stored in `~/Library/Logs/RustyClean/audit-*.jsonl`, restore trashed sessions, toggle native macOS completion sounds (`NSSound`), configure Menu Bar auto-launch and `SMAppService` Login Item registration, and review safety defaults. |

---

## Architecture & Workspace Layout

```text
RustyClean/
├── Cargo.toml                  # Workspace manifest (Rust 2024, resolver 3, profiles)
├── assets/                     # Transparent 1024px master PNG, 64px UI PNG, AppIcon.icns
├── docs/
│   └── dev-signing.md          # Local self-signed Code Signing certificate guide
├── rules/                      # Embedded TOML rule packs (system.toml, developer.toml)
├── xtask/                      # Universal & native .app bundling, lipo, and inside-out codesign
└── crates/
    ├── cleaner-core/           # Domain logic, SafetyGuard, TOML rules, walker, Space Lens, apps, clutter, executor, audit log
    ├── cleaner-macos/          # Isolated macOS FFI (objc2, Mach, sysctl, IOKit, SMC, getattrlistbulk, ImageIO, AppKit popover)
    ├── cleaner-monitor/        # Pure-Rust 120-sample telemetry ring buffers & delta/page-size math
    ├── cleaner-protect/        # Offline YARA-X scanner, persistence audit, and reversible 0700 quarantine
    ├── cleaner-cli/            # `rustyclean` CLI binary (headless scripting, JSON output, dry-run, restore)
    ├── cleaner-gui/            # `rustyclean-gui` Iced 0.14 desktop app (Elm architecture, zero domain logic)
    └── cleaner-menubar/        # `rustyclean-menubar` lightweight status bar daemon (tiny-skia + CoreText, no wgpu/Iced/tokio)
```

### Key Technical Details
- **Parallel Traversal:** `cleaner-core` runs directory traversal on a bounded `rayon` pool (`min(physical_cores, 8)`), using macOS `getattrlistbulk(2)` in `cleaner-macos` with `jwalk` fallback, strict `lstat` semantics, `(dev, ino)` loop detection, and firmlink awareness.
- **Offline YARA-X (`wasmtime`):** `cleaner-protect` embeds `yara-x` (which compiles rule conditions via `wasmtime` JIT) with per-file size caps, bounded worker threads, and `CancellationToken` support.
- **Zero Hardcoded Architecture Paths:** `EnvResolver` resolves Intel (`/usr/local`) and Apple Silicon (`/opt/homebrew`) prefixes dynamically, and `cleaner-monitor` scales Mach VM page counts using runtime `hw.pagesize` (`4 KiB` on Intel, `16 KiB` on Apple Silicon).

---

## Security & macOS Permissions

- **Hardened Runtime & Entitlements:** `xtask` signs `rustyclean-gui` and `rustyclean` inside-out with `codesign --options runtime` and two minimal entitlements required by `yara-x` / `wasmtime` JIT execution on macOS:
  - `com.apple.security.cs.allow-jit`
  - `com.apple.security.cs.allow-unsigned-executable-memory`
  - `RustyClean Menu.app` does not link `yara-x` and is signed with Hardened Runtime and **no** JIT entitlements. All other Hardened Runtime protections remain enabled.
- **Targeted Admin Prompts (No Permanent Root Daemon):** Privileged maintenance actions (`FlushDns`, `PurgeRam`, `MdutilReindex`, `ThinSnapshots`, system daemon toggles) pass through a closed `enum PrivilegedOp` (zero free-form shell strings, POSIX-escaped arguments) executed on demand via `osascript` administrator authentication rather than installing a persistent root helper daemon.
- **Destructive Action Safeguards:**
  - Immutable `SafetyGuard` deny-list blocks `/System`, `/usr/bin`, `/sbin`, `/bin`, `/Library/Apple`, `*.photoslibrary` internals, and `~/Library/Mobile Documents` deletions regardless of UI or rule requests.
  - Every cleanup executes through `CleanupPlan -> ApprovedPlan` with pre-action TOCTOU `Fingerprint` re-checks.
  - Trash is the default everywhere; permanent deletion (`openat(O_NOFOLLOW | O_DIRECTORY)` + `unlinkat`) requires an explicit per-operation opt-in checkbox inside the confirmation modal (or `--permanent --yes` in CLI) and is always logged.
- **Full Disk Access (FDA):** Missing FDA is detected gracefully without stalling on `EPERM`; skipped TCC locations are counted and reported with a one-click link to **System Settings → Privacy & Security → Full Disk Access**.

---

## Installation

### Homebrew Cask (Recommended)

Install the prebuilt Universal Binary (`x86_64` + `arm64`, macOS 13.0+) via the official tap:

```bash
brew install --cask kzbar/tap/rustyclean
```

> **Gatekeeper Note (Ad-Hoc Signed Build):** Release builds are currently ad-hoc signed (no paid Apple Developer ID / notarization yet). If macOS Gatekeeper blocks the first launch, clear the quarantine attribute:
> ```bash
> xattr -cr /Applications/RustyClean.app
> ```

---

## Requirements & Building from Source

### Prerequisites
- **macOS 13.0 (Ventura)** or newer (Intel `x86_64` or Apple Silicon `arm64`)
- **Xcode Command Line Tools** (`xcode-select --install`)
- **Rust toolchain** (`1.88+`, managed automatically via `rust-toolchain.toml` with both `x86_64-apple-darwin` and `aarch64-apple-darwin` targets)
- *(Optional)* `cargo-nextest` for fast parallel test execution (`cargo install cargo-nextest --locked`)
- *(Recommended for local signing)* A self-signed local Code Signing certificate named **`RustyClean Local Dev`** in Keychain Access so Full Disk Access grants persist across rebuilds — see [docs/dev-signing.md](docs/dev-signing.md).

Verify your local signing certificate:

```bash
cargo xtask signing-check
```

### Fast Local Dev Bundle (Host Architecture Only)

Builds only your host architecture using the `release-fast` profile (`lto = false`, `codegen-units = 16`), assembles `dist/RustyClean.app` (including `RustyClean Menu.app` and `rustyclean` CLI), and signs inside-out:

```bash
cargo xtask bundle --native --release-fast --sign "RustyClean Local Dev"
```

### Universal Binary Release Bundle (`x86_64` + `arm64`)

Compiles both architectures with full release optimizations (`lto = "thin"`, stripped symbols), merges binaries with `lipo -create`, signs inside-out, and runs `lipo -info` + `codesign --verify --deep --strict`:

```bash
cargo xtask bundle --release --sign "RustyClean Local Dev"
```

*(Omit `--sign ...` to fall back to ad-hoc signing `-`; note that macOS will not persist Full Disk Access across rebuilds with ad-hoc signatures.)*

### Installing to `/Applications`

```bash
# Quit any running instances first
pkill -x rustyclean-gui rustyclean-menubar 2>/dev/null || true

# Copy bundle cleanly preserving metadata and signatures
rm -rf /Applications/RustyClean.app
ditto dist/RustyClean.app /Applications/RustyClean.app
touch /Applications/RustyClean.app

# Verify signature and launch
codesign --verify --deep --strict --verbose=2 /Applications/RustyClean.app
open /Applications/RustyClean.app
```

### CLI Usage Examples

The bundled CLI (`dist/RustyClean.app/Contents/MacOS/rustyclean`, or via `cargo run -p cleaner-cli -- ...`) supports headless read-only scans, JSON output, dry-run cleanup, and restore:

```bash
rustyclean probe --json
rustyclean smart-care --dry-run --json
rustyclean space-lens ~ --json
rustyclean apps list --json
rustyclean clutter duplicates ~/Downloads --dry-run --json
rustyclean maintenance list --json
rustyclean monitor --once --json
rustyclean protect scan ~/Downloads --json
rustyclean protect audit --json
rustyclean restore --session <session-id> --dry-run
```

---

## Verification & Development Checks

```bash
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo nextest run --workspace
```

*(Optional micro-benchmarks for the directory walker and duplicate finder:)*

```bash
cargo bench -p cleaner-core --bench walk
cargo bench -p cleaner-core --bench dedup
```

---

## Screenshots

### Smart Care
![Smart Care](assets/screenshots/smart-care.png)

### RustyClean Menu (Menu Bar Telemetry Popover)
<p align="left">
  <img src="assets/screenshots/menu-bar.png" alt="RustyClean Menu Bar Monitor" width="340" />
</p>

### My Clutter
![My Clutter](assets/screenshots/my-clutter.png)

### Audit Log
![Audit Log](assets/screenshots/audit-log.png)

<!--
Drop additional sanitized screenshots into `assets/screenshots/` and uncomment below:

### Space Lens (Treemap & Bubbles)
![Space Lens](assets/screenshots/space-lens.png)

### Applications (Uninstaller, Leftovers & Updater)
![Applications](assets/screenshots/applications.png)

### Protection (Offline YARA-X & Persistence Audit)
![Protection](assets/screenshots/protection.png)
-->

---

## Contributing

Contributions are welcome. Before opening a pull request:

1. Keep `#![forbid(unsafe_code)]` intact outside `crates/cleaner-macos`, and document every single-operation `unsafe` block inside `cleaner-macos` with a `// SAFETY:` invariant.
2. Preserve all `SafetyGuard`, `ApprovedPlan`, TOCTOU, and Trash-default invariants; write filesystem tests inside temporary directories (`tempfile` / `RUSTYCLEAN_JAIL`).
3. Ensure `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo nextest run --workspace` pass cleanly.

---

## License

RustyClean is dual-licensed under either of the following, at your option:

- **MIT License** ([LICENSE-MIT](LICENSE-MIT))
- **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE))

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in RustyClean shall be dual-licensed as above, without any additional terms or conditions.
