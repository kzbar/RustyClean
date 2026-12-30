//! RustyClean native macOS desktop GUI (Iced 0.14 Elm architecture).
//!
//! Contains `#![forbid(unsafe_code)]` and zero domain/business logic — all scanning,
//! safety enforcement, execution, and audit restore live in `cleaner-core` and `cleaner-macos`.
#![forbid(unsafe_code)]
#![cfg_attr(
    all(not(debug_assertions), target_os = "windows"),
    windows_subsystem = "windows"
)]

mod apps_view;
mod cloud_privacy_view;
mod clutter_view;
mod performance_view;
mod platform;
mod protect_view;
mod review;
mod space_lens_view;
mod state;
mod theme;
mod widgets;

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::platform::{
    FdaProbe, FdaStatus, LoginItemStatus, MacApfsProbe, MacAppPlatform, MacCloudProbe,
    MacImageIoDecoder, MacLaunchController, MacProcessInspector, MacSpotlightProbe, MacTrasher,
    SafePermanentDeleter, SoundEffect, fetch_sparkle_feed, host_info, is_low_power_mode_enabled,
    launch_bundled_menubar, live_launchctl_snapshots, login_item_status, memory_pressure,
    open_external_url, open_full_disk_access_settings, open_login_items_settings,
    play_system_sound, probe_fda, read_btm_login_items, register_login_item, reveal_in_finder,
    run_maintenance_task, unregister_login_item, volume_capacity_for_path,
};
use bytesize::ByteSize;
use cleaner_core::apps::leftovers::{
    DEFAULT_ORPHAN_MIN_AGE_DAYS, SYSTEM_LIBRARY_DIRS, USER_LIBRARY_DIRS, discover_leftovers,
    find_orphans,
};
use cleaner_core::apps::updater::{
    SparkleUpdate, UpgradeStage, UpgradeStreamEvent, parse_sparkle_appcast_xml, version_is_newer,
};
use cleaner_core::apps::{AppPlatform, default_app_roots, scan_installed_apps};
use cleaner_core::audit::{AuditLog, AuditResult, AuditSessionSummary};
use cleaner_core::cloud_privacy::cloud::{CloudProbe, authorize_evict, scan_cloud};
use cleaner_core::cloud_privacy::privacy::{browser_allow_roots, scan_browser_privacy};
use cleaner_core::clutter::duplicates::{DupConfig, find_duplicates};
use cleaner_core::clutter::large_old::find_large_old;
use cleaner_core::clutter::photos::find_similar_photos;
use cleaner_core::env::{AppDirs, EnvResolver, HostInfo, RealFs};
use cleaner_core::executor::{
    ExecOptions, ExecProgress, ExecReport, ProcessInspector, RestoreReport, execute_plan,
    execute_plan_with_progress, restore_session,
};
use cleaner_core::maintenance::MaintenanceTaskId;
use cleaner_core::maintenance::startup::{
    LaunchController, default_launch_dirs, discover_launch_items,
};
use cleaner_core::model::{
    ActionKind, Candidate, Confidence, Fingerprint, ModuleId, Risk, RuleId, SessionId, Sizes,
};
use cleaner_core::plan::CleanupPlan;
use cleaner_core::rules::{RuleRegistry, scan_rules};
use cleaner_core::safety::SafetyGuard;
use cleaner_core::scanner::{EventSink, ScanEvent};
use cleaner_core::smart_care::{SmartCare, SmartCareConfig, is_smart_care_preselected};
use cleaner_core::space_lens::{DEFAULT_TOP_K, SpaceTree};
use cleaner_core::walker::WalkConfig;
use cleaner_protect::audit::{CodeSignSummary, run_persistence_audit};
use cleaner_protect::quarantine::{
    list_quarantined, quarantine_approved, restore_quarantine_session,
};
use cleaner_protect::yara_scan::{YaraScanConfig, scan_yara};
use cleaner_protect::{default_quarantine_dir, default_yara_rules_dir};
use iced::futures::SinkExt;
use iced::widget::{
    button, canvas, checkbox, column, container, image, row, scrollable, stack, svg, text,
    text_input,
};
use iced::{Alignment, Element, Length, Subscription, Task, Theme};
use tokio_util::sync::CancellationToken;

use crate::apps_view::{AppsMsg, AppsState, AppsTab};
use crate::cloud_privacy_view::{CloudPrivacyMsg, CloudPrivacyState, CloudPrivacyTab};
use crate::clutter_view::{ClutterMsg, ClutterState, ClutterTab};
use crate::performance_view::{PerfMsg, PerfTab, PerformanceState};
use crate::protect_view::{ProtectMsg, ProtectState, ProtectTab};
use crate::review::{ReviewSort, build_review_groups, compact_path};
use crate::space_lens_view::{SpaceLensState, SpaceMsg};
use crate::state::{
    ConfirmModal, GuiSettings, ModuleState, NavSection, ReviewData, ToastNotification,
};
use crate::theme::{
    FONT_MONO, SCROLL_CONTENT_PAD, badge_style, banner_warn_style, card_style, danger_button_style,
    elevated_card_style, ghost_button_style, modal_card_style, mono_chip_style, nav_button_style,
    palette, primary_button_style, rustyclean_theme, search_input_style, secondary_button_style,
    sidebar_style, tab_button_style, toast_style,
};
use crate::widgets::{
    CompletionRing, HeroRing, confidence_badge, divider, ease_out_cubic, format_compact_path,
    path_tooltip, risk_badge,
};

/// Embedded 64×64 RGBA app icon (`@2x` for the 28×28 sidebar header logo and window icon).
const SIDEBAR_LOGO_PNG: &[u8] = include_bytes!("../../../assets/icon_64.png");

fn load_app_icon() -> Option<iced::window::Icon> {
    iced::window::icon::from_file_data(SIDEBAR_LOGO_PNG, None).ok()
}

#[cfg(target_os = "windows")]
fn windows_tray_stream() -> impl iced::futures::Stream<Item = Message> {
    iced::stream::channel(
        8,
        |mut output: iced::futures::channel::mpsc::Sender<Message>| async move {
            let mut rx = crate::platform::spawn_tray();
            loop {
                let next = tokio::task::spawn_blocking(move || rx.recv().map(|cmd| (cmd, rx)))
                    .await
                    .ok()
                    .and_then(Result::ok);
                match next {
                    Some((cmd, rx_back)) => {
                        let is_quit = cmd == crate::platform::TrayCommand::Quit;
                        let _ = output.send(Message::TrayAction(cmd)).await;
                        if is_quit {
                            break;
                        }
                        rx = rx_back;
                    }
                    None => break,
                }
            }
        },
    )
}

fn main() -> iced::Result {
    iced::application(App::new, App::update, App::view)
        .title(App::title)
        .theme(App::theme)
        .default_font(FONT_MONO)
        .subscription(App::subscription)
        .window(iced::window::Settings {
            size: iced::Size::new(1180.0, 760.0),
            min_size: Some(iced::Size::new(980.0, 660.0)),
            icon: load_app_icon(),
            ..Default::default()
        })
        .run()
}

/// Shared host context built once off the main path (or on startup).
#[derive(Debug, Clone)]
struct HostContext {
    host: HostInfo,
    guard: Arc<SafetyGuard>,
    registry: Arc<RuleRegistry>,
    audit_dir: PathBuf,
    settings_path: PathBuf,
}

impl HostContext {
    fn load() -> Result<Self, String> {
        let host = host_info().map_err(|e| format!("host info: {e}"))?;
        let guard = SafetyGuard::builder(&host.home)
            .build()
            .map_err(|e| format!("safety guard: {e}"))?;
        let resolver = EnvResolver::new(&host, &RealFs);
        let dirs = AppDirs::for_host(&host);
        let registry = RuleRegistry::load_default(&resolver, Some(&dirs.rules_dir))
            .map_err(|e| format!("rules: {e}"))?;
        let audit_dir = if let Some(jail) = guard.jail() {
            jail.join("rustyclean-audit")
        } else {
            dirs.audit_dir
        };
        let settings_path = if let Some(jail) = guard.jail() {
            jail.join("rustyclean-settings.json")
        } else {
            dirs.settings_path
        };
        Ok(Self {
            host,
            guard: Arc::new(guard),
            registry: Arc::new(registry),
            audit_dir,
            settings_path,
        })
    }
}

#[derive(Debug, Clone)]
enum StreamEvent {
    Progress {
        items: u64,
        bytes: u64,
        current: Option<PathBuf>,
    },
    Finished(ReviewData),
}

#[derive(Debug, Clone)]
enum ExecStreamEvent {
    Progress(ExecProgress),
    Finished(Result<(ExecReport, usize), String>),
}

#[derive(Debug, Clone)]
enum Message {
    SelectNav(NavSection),
    StartScan(NavSection),
    CancelScan(NavSection),
    ScanStream(NavSection, StreamEvent),
    ToggleCandidate(NavSection, u64, bool),
    ToggleGroup(NavSection, String, bool),
    ToggleGroupExpanded(NavSection, String),
    ExpandAllGroups(NavSection),
    CollapseAllGroups(NavSection),
    SelectSafeOnly(NavSection),
    ClearSelection(NavSection),
    SetReviewSort(NavSection, ReviewSort),
    SetReviewFilter(NavSection, String),
    SimulateClean(NavSection),
    RequestClean(NavSection),
    ToggleModalPermanent(bool),
    DismissConfirm,
    ConfirmClean,
    ExecStream(NavSection, ExecStreamEvent),
    CancelExec(NavSection),
    CleanFinished(NavSection, Result<(ExecReport, usize), String>),
    ResetModule(NavSection),
    OpenFdaSettings,
    RecheckFda,
    FdaChecked(FdaProbe),
    RefreshAudit,
    AuditLoaded(Result<Vec<AuditSessionSummary>, String>),
    RestoreSession(SessionId),
    RestoreFinished(Result<RestoreReport, String>),
    TogglePermanentOptIn(bool),
    ToggleDryRunDefault(bool),
    #[allow(dead_code)]
    ToggleSoundEffects(bool),
    #[allow(dead_code)]
    TestSound,
    #[allow(dead_code)]
    ToggleShowMenubar(bool),
    #[allow(dead_code)]
    ToggleLoginItem(bool),
    #[allow(dead_code)]
    RelaunchMenubar,
    MenubarLaunchResult(Result<bool, String>),
    DismissToast(u64),
    SpaceLens(SpaceMsg),
    Apps(AppsMsg),
    Clutter(ClutterMsg),
    Performance(PerfMsg),
    CloudPrivacy(CloudPrivacyMsg),
    Protect(ProtectMsg),
    WindowResized(iced::Size),
    FrameTick,
    #[cfg(target_os = "windows")]
    TrayAction(crate::platform::TrayCommand),
}

struct App {
    ctx: Result<HostContext, String>,
    /// Stable pre-created handle for the sidebar app icon so Iced never re-uploads
    /// or evicts the texture across redraws.
    logo_handle: image::Handle,
    nav: NavSection,
    smart_care: ModuleState,
    cleanup: ModuleState,
    space_lens: SpaceLensState,
    apps: AppsState,
    clutter: ClutterState,
    performance: PerformanceState,
    cloud_privacy: CloudPrivacyState,
    protect: ProtectState,
    pending_evict: Option<(PathBuf, PathBuf)>,
    pending_maint_task: Option<MaintenanceTaskId>,
    pending_win_uninstall: Option<(String, String)>,
    apps_confirm_orphans: bool,
    smart_cancel: Option<CancellationToken>,
    cleanup_cancel: Option<CancellationToken>,
    confirm_modal: Option<ConfirmModal>,
    /// Per-operation opt-in inside the confirmation modal ("Delete permanently (bypass Trash)").
    /// Always resets to `false` when the modal closes or executes.
    modal_bypass_trash: bool,
    fda: FdaProbe,
    audit_sessions: Vec<AuditSessionSummary>,
    audit_status: Option<String>,
    /// Per-session opt-in for permanent delete (always defaults to `false` = Trash).
    allow_permanent_session: bool,
    /// Dry-run default indicator in Settings.
    dry_run_default: bool,
    /// Persisted GUI preferences (sound effects, menu bar auto-launch, login item).
    settings: GuiSettings,
    /// Current `SMAppService` registration status for `com.rustyclean.menubar`.
    login_item_state: LoginItemStatus,
    /// Status note shown in the Menu Bar Settings card.
    menubar_note: Option<String>,
    /// Active bottom-right toast notification (auto-dismisses after ~4 s).
    toast: Option<ToastNotification>,
    /// Monotonic toast ID counter.
    toast_seq: u64,
    /// Animation phase for hero progress ring while scanning/executing.
    ring_phase: f32,
    /// Sidebar active-indicator transition timestamp (`180 ms`, cleared when complete).
    nav_anim_start: Option<Instant>,
    /// Completion ring draw-in timestamp (`320 ms`, cleared when complete).
    done_anim_start: Option<Instant>,
    /// Toast slide-in timestamp (`220 ms`, cleared when complete).
    toast_anim_start: Option<Instant>,
    /// Toast slide-out timestamp (`200 ms`, clears `toast` when complete).
    toast_exiting: Option<Instant>,
    /// Smoothly interpolated execution progress (`0.0..=100.0`) during active cleanup.
    exec_display_pct: f32,
}

impl App {
    fn new() -> (Self, Task<Message>) {
        let ctx = HostContext::load();
        let settings = match &ctx {
            Ok(c) => GuiSettings::load(&c.settings_path),
            Err(_) => GuiSettings::default(),
        };
        let fda = match &ctx {
            Ok(c) => probe_fda(&c.host.home),
            Err(_) => FdaProbe {
                status: FdaStatus::Undetermined,
                evidence: Vec::new(),
            },
        };
        let home = ctx
            .as_ref()
            .map(|c| c.host.home.clone())
            .unwrap_or_else(|_| PathBuf::from("/"));
        let login_item_state = login_item_status(cleaner_core::bundle_ids::MENUBAR);
        let auto_launch_menubar = settings.show_menubar;
        let app = Self {
            ctx,
            logo_handle: image::Handle::from_bytes(SIDEBAR_LOGO_PNG),
            nav: NavSection::SmartCare,
            smart_care: ModuleState::Idle,
            cleanup: ModuleState::Idle,
            space_lens: SpaceLensState::new(home.clone()),
            apps: AppsState::default(),
            clutter: ClutterState::new(home.clone()),
            performance: PerformanceState::default(),
            cloud_privacy: CloudPrivacyState::default(),
            protect: ProtectState::new(home),
            pending_evict: None,
            pending_maint_task: None,
            pending_win_uninstall: None,
            apps_confirm_orphans: false,
            smart_cancel: None,
            cleanup_cancel: None,
            confirm_modal: None,
            modal_bypass_trash: false,
            fda,
            audit_sessions: Vec::new(),
            audit_status: None,
            allow_permanent_session: false,
            dry_run_default: false,
            settings,
            login_item_state,
            menubar_note: None,
            toast: None,
            toast_seq: 0,
            ring_phase: 0.0,
            nav_anim_start: None,
            done_anim_start: None,
            toast_anim_start: None,
            toast_exiting: None,
            exec_display_pct: 0.0,
        };
        let load_audit = app.load_audit_task();
        if auto_launch_menubar {
            let launch_task = Task::perform(
                async {
                    tokio::task::spawn_blocking(launch_bundled_menubar)
                        .await
                        .map_err(|e| e.to_string())?
                },
                Message::MenubarLaunchResult,
            );
            (app, Task::batch([load_audit, launch_task]))
        } else {
            (app, load_audit)
        }
    }

    fn notify(
        &mut self,
        message: impl Into<String>,
        sound: Option<SoundEffect>,
        is_error: bool,
    ) -> Task<Message> {
        if self.settings.sound_effects
            && let Some(kind) = sound
        {
            play_system_sound(kind);
        }
        self.toast_seq = self.toast_seq.wrapping_add(1);
        let id = self.toast_seq;
        self.toast = Some(ToastNotification {
            id,
            message: message.into(),
            is_error,
        });
        self.toast_anim_start = Some(Instant::now());
        self.toast_exiting = None;
        Task::perform(
            async move {
                tokio::time::sleep(Duration::from_secs(4)).await;
                id
            },
            Message::DismissToast,
        )
    }

    fn title(&self) -> String {
        format!("RustyClean — {}", self.nav.label())
    }

    fn theme(&self) -> Theme {
        rustyclean_theme()
    }

    fn is_any_scanning(&self) -> bool {
        matches!(
            self.smart_care,
            ModuleState::Scanning { .. } | ModuleState::Executing { .. }
        ) || matches!(
            self.cleanup,
            ModuleState::Scanning { .. } | ModuleState::Executing { .. }
        )
    }

    fn is_any_animating(&self) -> bool {
        self.is_any_scanning()
            || self.space_lens.is_animating()
            || self.nav_anim_start.is_some()
            || self.done_anim_start.is_some()
            || self.toast_anim_start.is_some()
            || self.toast_exiting.is_some()
    }

    fn subscription(&self) -> Subscription<Message> {
        let mut subs =
            vec![iced::window::resize_events().map(|(_, size)| Message::WindowResized(size))];
        if self.is_any_animating() {
            subs.push(iced::window::frames().map(|_| Message::FrameTick));
        }
        #[cfg(target_os = "windows")]
        {
            subs.push(Subscription::run(windows_tray_stream));
        }
        Subscription::batch(subs)
    }

    fn module_state_mut(&mut self, section: NavSection) -> Option<&mut ModuleState> {
        match section {
            NavSection::SmartCare => Some(&mut self.smart_care),
            NavSection::Cleanup => Some(&mut self.cleanup),
            _ => None,
        }
    }

    fn module_state(&self, section: NavSection) -> Option<&ModuleState> {
        match section {
            NavSection::SmartCare => Some(&self.smart_care),
            NavSection::Cleanup => Some(&self.cleanup),
            _ => None,
        }
    }

    fn load_audit_task(&self) -> Task<Message> {
        let Ok(ctx) = &self.ctx else {
            return Task::none();
        };
        let dir = ctx.audit_dir.clone();
        Task::perform(
            async move {
                tokio::task::spawn_blocking(move || {
                    if !dir.is_dir() {
                        return Ok(Vec::new());
                    }
                    AuditLog::open(&dir)
                        .and_then(|log| log.list_sessions())
                        .map_err(|e| e.to_string())
                })
                .await
                .map_err(|e| e.to_string())?
            },
            Message::AuditLoaded,
        )
    }

    fn start_scan_task(&mut self, section: NavSection) -> Task<Message> {
        let Ok(ctx) = self.ctx.clone() else {
            if let Some(st) = self.module_state_mut(section) {
                *st = ModuleState::Error("Host context failed to initialize".into());
            }
            return Task::none();
        };

        let cancel = CancellationToken::new();
        match section {
            NavSection::SmartCare => {
                self.smart_cancel = Some(cancel.clone());
                self.smart_care = ModuleState::Scanning {
                    items: 0,
                    bytes: 0,
                    current: None,
                };
            }
            NavSection::Cleanup => {
                self.cleanup_cancel = Some(cancel.clone());
                self.cleanup = ModuleState::Scanning {
                    items: 0,
                    bytes: 0,
                    current: None,
                };
            }
            _ => return Task::none(),
        }

        let stream = iced::stream::channel(
            64,
            move |mut output: iced::futures::channel::mpsc::Sender<StreamEvent>| async move {
                let (tx, mut rx) = tokio::sync::mpsc::channel::<StreamEvent>(64);
                let tx_sink = tx.clone();
                let sink = EventSink::new(move |ev| {
                    if let ScanEvent::Progress {
                        items,
                        bytes,
                        current,
                        ..
                    } = ev
                    {
                        let _ = tx_sink.try_send(StreamEvent::Progress {
                            items,
                            bytes,
                            current,
                        });
                    }
                });

                let scan_handle = tokio::spawn(async move {
                    let review = match section {
                        NavSection::SmartCare => {
                            let low_power_mode = is_low_power_mode_enabled();
                            let plan = SmartCare::scan(
                                ctx.registry,
                                ctx.guard,
                                SmartCareConfig {
                                    low_power_mode,
                                    walk_config: WalkConfig::default(),
                                },
                                sink,
                                cancel,
                            )
                            .await;
                            let candidates = plan.all_candidates();
                            let selected: HashSet<u64> = candidates
                                .iter()
                                .filter(|c| is_smart_care_preselected(c))
                                .map(|c| c.id)
                                .collect();
                            let section_errors = plan
                                .sections
                                .iter()
                                .filter_map(|s| {
                                    s.error.as_ref().map(|e| format!("{}: {e}", s.title))
                                })
                                .collect();
                            ReviewData {
                                candidates,
                                selected,
                                skipped_total: plan.totals.skipped_total,
                                tcc_denied: plan.totals.tcc_denied,
                                incomplete: plan.incomplete,
                                section_errors,
                                ..ReviewData::default()
                            }
                        }
                        _ => {
                            let report = tokio::task::spawn_blocking(move || {
                                scan_rules(
                                    &ctx.registry,
                                    &["system".into(), "developer".into()],
                                    None,
                                    &ctx.guard,
                                    &WalkConfig::default(),
                                    &sink,
                                    &cancel,
                                )
                            })
                            .await
                            .unwrap_or_default();
                            let selected: HashSet<u64> = report
                                .candidates
                                .iter()
                                .filter(|c| {
                                    !c.report_only
                                        && c.risk == Risk::Safe
                                        && c.confidence == Confidence::High
                                })
                                .map(|c| c.id)
                                .collect();
                            ReviewData {
                                candidates: report.candidates,
                                selected,
                                skipped_total: report.totals.skipped_total,
                                tcc_denied: report.totals.tcc_denied,
                                incomplete: report.cancelled,
                                section_errors: Vec::new(),
                                ..ReviewData::default()
                            }
                        }
                    };
                    let _ = tx.send(StreamEvent::Finished(review)).await;
                });

                while let Some(ev) = rx.recv().await {
                    if output.send(ev).await.is_err() {
                        break;
                    }
                }
                let _ = scan_handle.await;
            },
        );

        Task::run(stream, move |ev| Message::ScanStream(section, ev))
    }

    fn update_protect(&mut self, msg: ProtectMsg) -> Task<Message> {
        match msg {
            ProtectMsg::SelectTab(tab) => {
                self.protect.tab = tab;
                self.protect.status_note = None;
                if tab == ProtectTab::Quarantine {
                    return self.update_protect(ProtectMsg::LoadQuarantine);
                }
                Task::none()
            }
            ProtectMsg::CancelScan => {
                if let Some(c) = self.protect.cancel.take() {
                    c.cancel();
                }
                Task::none()
            }
            ProtectMsg::ScanProgress {
                items,
                bytes,
                current,
            } => {
                self.protect.progress_items = items;
                self.protect.progress_bytes = bytes;
                if current.is_some() {
                    self.protect.progress_current = current;
                }
                Task::none()
            }
            ProtectMsg::ScanYara(path) => {
                let Ok(ctx) = self.ctx.clone() else {
                    return Task::none();
                };
                if let Some(prev) = self.protect.cancel.take() {
                    prev.cancel();
                }
                let cancel = CancellationToken::new();
                self.protect.scan_root = path.clone();
                self.protect.scanning = true;
                self.protect.cancel = Some(cancel.clone());
                self.protect.progress_items = 0;
                self.protect.progress_bytes = 0;
                self.protect.progress_current = Some(path.clone());
                self.protect.status_note = None;

                let rules_dir = default_yara_rules_dir(&ctx.host.home);
                let stream = iced::stream::channel(
                    64,
                    move |mut output: iced::futures::channel::mpsc::Sender<ProtectMsg>| async move {
                        let (tx, mut rx) = tokio::sync::mpsc::channel::<ProtectMsg>(64);
                        let tx_sink = tx.clone();
                        let sink = EventSink::new(move |ev| {
                            if let ScanEvent::Progress {
                                items,
                                bytes,
                                current,
                                ..
                            } = ev
                            {
                                let _ = tx_sink.try_send(ProtectMsg::ScanProgress {
                                    items,
                                    bytes,
                                    current,
                                });
                            }
                        });
                        let handle = tokio::task::spawn_blocking(move || {
                            let cfg = YaraScanConfig {
                                user_rules_dir: Some(rules_dir),
                                ..YaraScanConfig::default()
                            };
                            let res =
                                scan_yara(&path, &cfg, &WalkConfig::default(), &sink, &cancel)
                                    .map_err(|e| e.to_string());
                            let _ = tx.blocking_send(ProtectMsg::YaraLoaded(res));
                        });
                        while let Some(ev) = rx.recv().await {
                            if output.send(ev).await.is_err() {
                                break;
                            }
                        }
                        let _ = handle.await;
                    },
                );
                Task::run(stream, Message::Protect)
            }
            ProtectMsg::YaraLoaded(res) => {
                self.protect.scanning = false;
                self.protect.cancel = None;
                self.protect.selected_matches.clear();
                match res {
                    Ok(rep) => self.protect.yara_report = Some(rep),
                    Err(e) => self.protect.status_note = Some(format!("YARA scan error: {e}")),
                }
                Task::none()
            }
            ProtectMsg::ToggleMatch(path, checked) => {
                if checked {
                    self.protect.selected_matches.insert(path);
                } else {
                    self.protect.selected_matches.remove(&path);
                }
                Task::none()
            }
            ProtectMsg::RequestQuarantineSelected => {
                let (count, bytes) = self.protect.selected_match_summary();
                if count == 0 {
                    return Task::none();
                }
                if self.dry_run_default {
                    return self.execute_protect_quarantine_task(true);
                }
                self.confirm_modal = Some(ConfirmModal {
                    module: NavSection::Protection,
                    item_count: count,
                    allocated_bytes: bytes,
                    permanent_enabled: false,
                });
                Task::none()
            }
            ProtectMsg::QuarantineFinished(res) => {
                match res {
                    Ok(msg) => {
                        self.protect.status_note = Some(msg);
                        self.protect.selected_matches.clear();
                        return self.update_protect(ProtectMsg::LoadQuarantine);
                    }
                    Err(e) => self.protect.status_note = Some(format!("Quarantine failed: {e}")),
                }
                Task::none()
            }
            ProtectMsg::RunAudit => {
                let Ok(ctx) = self.ctx.clone() else {
                    return Task::none();
                };
                self.protect.audit_loading = true;
                self.protect.status_note = None;
                Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            let dirs = default_launch_dirs(&ctx.host.home);
                            let (gui_live, sys_live) = live_launchctl_snapshots(ctx.host.uid);
                            let items = discover_launch_items(&dirs, &gui_live, &sys_live, |p| {
                                MacAppPlatform::inspect_code_sign(p).team_id
                            });
                            let cron = MacAppPlatform::read_user_crontab();
                            run_persistence_audit(&ctx.host.home, &items, &cron, |p| {
                                let (valid, team_id, ad_hoc) =
                                    MacAppPlatform::inspect_binary_signature(p);
                                CodeSignSummary {
                                    valid,
                                    team_id,
                                    ad_hoc,
                                }
                            })
                        })
                        .await
                        .unwrap_or_default()
                    },
                    |rep| Message::Protect(ProtectMsg::AuditLoaded(rep)),
                )
            }
            ProtectMsg::AuditLoaded(rep) => {
                self.protect.audit_loading = false;
                self.protect.audit_report = Some(rep);
                Task::none()
            }
            ProtectMsg::LoadQuarantine => {
                let Ok(ctx) = self.ctx.clone() else {
                    return Task::none();
                };
                let q_dir = if let Some(jail) = ctx.guard.jail() {
                    jail.join("rustyclean-quarantine")
                } else {
                    default_quarantine_dir(&ctx.host.home)
                };
                Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            list_quarantined(&q_dir).map_err(|e| e.to_string())
                        })
                        .await
                        .map_err(|e| e.to_string())?
                    },
                    |res| Message::Protect(ProtectMsg::QuarantineListLoaded(res)),
                )
            }
            ProtectMsg::QuarantineListLoaded(res) => {
                match res {
                    Ok(sessions) => self.protect.quarantine_sessions = sessions,
                    Err(e) => {
                        self.protect.status_note = Some(format!("Quarantine list error: {e}"))
                    }
                }
                Task::none()
            }
            ProtectMsg::RestoreSession(session_id) => {
                let Ok(ctx) = self.ctx.clone() else {
                    return Task::none();
                };
                let q_dir = if let Some(jail) = ctx.guard.jail() {
                    jail.join("rustyclean-quarantine")
                } else {
                    default_quarantine_dir(&ctx.host.home)
                };
                Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            let audit = AuditLog::open(&ctx.audit_dir).ok();
                            let summary = restore_quarantine_session(
                                &q_dir,
                                &session_id,
                                &ctx.guard,
                                audit.as_ref(),
                            )
                            .map_err(|e| e.to_string())?;
                            Ok(format!(
                                "Restored {} item(s) from quarantine session {} ({} errors).",
                                summary.restored,
                                summary.session_id,
                                summary.errors.len()
                            ))
                        })
                        .await
                        .map_err(|e| e.to_string())?
                    },
                    |res| Message::Protect(ProtectMsg::RestoreFinished(res)),
                )
            }
            ProtectMsg::RestoreFinished(res) => {
                match res {
                    Ok(msg) => {
                        self.protect.status_note = Some(msg);
                        return self.update_protect(ProtectMsg::LoadQuarantine);
                    }
                    Err(e) => self.protect.status_note = Some(format!("Restore failed: {e}")),
                }
                Task::none()
            }
        }
    }

    fn execute_protect_quarantine_task(&mut self, dry_run: bool) -> Task<Message> {
        let Ok(ctx) = self.ctx.clone() else {
            return Task::none();
        };
        let Some(rep) = self.protect.yara_report.clone() else {
            return Task::none();
        };
        let selected = self.protect.selected_matches.clone();
        let root = rep.root.clone();
        let q_dir = if let Some(jail) = ctx.guard.jail() {
            jail.join("rustyclean-quarantine")
        } else {
            default_quarantine_dir(&ctx.host.home)
        };

        Task::perform(
            async move {
                tokio::task::spawn_blocking(move || {
                    let mut candidates = Vec::new();
                    for (idx, m) in rep.matches.into_iter().enumerate() {
                        if !selected.contains(&m.path) {
                            continue;
                        }
                        if let Ok(fp) = Fingerprint::capture(&m.path) {
                            candidates.push(Candidate {
                                id: (idx as u64) + 1,
                                module: ModuleId("protect.yara".into()),
                                rule_id: RuleId("protect.quarantine".into()),
                                path: m.path,
                                fingerprint: fp,
                                sizes: Sizes {
                                    logical: m.size_bytes,
                                    allocated: m.size_bytes,
                                },
                                risk: Risk::Review,
                                confidence: Confidence::High,
                                action: ActionKind::Trash,
                                reason: format!("YARA: {}", m.rules.join(", ")),
                                requires_closed: Vec::new(),
                                report_only: false,
                            });
                        }
                    }
                    let mut roots = HashMap::new();
                    roots.insert(RuleId("protect.quarantine".into()), vec![root]);
                    let outcome =
                        CleanupPlan::new(candidates, |_| true).approve(&ctx.guard, &roots);
                    let rejected = outcome.rejected.len();
                    if dry_run {
                        return Ok(format!(
                            "[DRY-RUN] Verified {} item(s) eligible for 0700 quarantine ({rejected} guard-rejected).",
                            outcome.approved.items().len()
                        ));
                    }
                    let audit = AuditLog::open(&ctx.audit_dir).ok();
                    let sess = quarantine_approved(outcome.approved, &q_dir, audit.as_ref())
                        .map_err(|e| e.to_string())?;
                    Ok(format!(
                        "Quarantined {} item(s) in session {} ({rejected} guard-rejected).",
                        sess.items.len(),
                        sess.session_id
                    ))
                })
                .await
                .map_err(|e| e.to_string())?
            },
            |res| Message::Protect(ProtectMsg::QuarantineFinished(res)),
        )
    }

    fn update_cloud_privacy(&mut self, msg: CloudPrivacyMsg) -> Task<Message> {
        match msg {
            CloudPrivacyMsg::SelectTab(tab) => {
                self.cloud_privacy.tab = tab;
                self.cloud_privacy.status_note = None;
                if tab == CloudPrivacyTab::BrowserPrivacy && self.cloud_privacy.privacy.is_none() {
                    return self.update_cloud_privacy(CloudPrivacyMsg::ScanPrivacy);
                }
                Task::none()
            }
            CloudPrivacyMsg::ScanCloud => {
                let Ok(ctx) = self.ctx.clone() else {
                    return Task::none();
                };
                self.cloud_privacy.scanning = true;
                self.cloud_privacy.status_note = None;
                Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            let running = MacProcessInspector.running_bundle_ids();
                            scan_cloud(&ctx.host.home, &MacCloudProbe, &running, 120)
                        })
                        .await
                        .unwrap_or_default()
                    },
                    |rep| Message::CloudPrivacy(CloudPrivacyMsg::CloudLoaded(rep)),
                )
            }
            CloudPrivacyMsg::CloudLoaded(rep) => {
                self.cloud_privacy.scanning = false;
                self.cloud_privacy.cloud = Some(rep);
                Task::none()
            }
            CloudPrivacyMsg::RequestEvict(path, root) => {
                if self.dry_run_default {
                    return self.execute_cloud_evict_task(path, root, true);
                }
                let bytes =
                    cleaner_core::cloud_privacy::cloud::file_allocated_bytes(&path).unwrap_or(0);
                self.pending_evict = Some((path, root));
                self.confirm_modal = Some(ConfirmModal {
                    module: NavSection::CloudPrivacy,
                    item_count: 1,
                    allocated_bytes: bytes,
                    permanent_enabled: false,
                });
                Task::none()
            }
            CloudPrivacyMsg::EvictFinished(res) => {
                match res {
                    Ok(msg) => {
                        self.cloud_privacy.status_note = Some(msg);
                        return self.update_cloud_privacy(CloudPrivacyMsg::ScanCloud);
                    }
                    Err(e) => self.cloud_privacy.status_note = Some(format!("Evict failed: {e}")),
                }
                Task::none()
            }
            CloudPrivacyMsg::RevealInFinder(path) => {
                if let Err(e) = reveal_in_finder(&path) {
                    self.cloud_privacy.status_note = Some(format!("Reveal failed: {e}"));
                }
                Task::none()
            }
            CloudPrivacyMsg::ScanPrivacy => {
                let Ok(ctx) = self.ctx.clone() else {
                    return Task::none();
                };
                self.cloud_privacy.scanning = true;
                self.cloud_privacy.status_note = None;
                Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            let running = MacProcessInspector.running_bundle_ids();
                            scan_browser_privacy(&ctx.host.home, &running, None)
                        })
                        .await
                        .unwrap_or_default()
                    },
                    |rep| Message::CloudPrivacy(CloudPrivacyMsg::PrivacyLoaded(rep)),
                )
            }
            CloudPrivacyMsg::PrivacyLoaded(rep) => {
                self.cloud_privacy.scanning = false;
                // Preselect only closed-browser Safe items (Cache); Review items never preselected.
                self.cloud_privacy.selected_privacy = rep
                    .items
                    .iter()
                    .filter(|i| !i.browser_running && i.risk == Risk::Safe)
                    .map(|i| i.path.clone())
                    .collect();
                self.cloud_privacy.privacy = Some(rep);
                Task::none()
            }
            CloudPrivacyMsg::TogglePrivacyItem(path, checked) => {
                if checked {
                    self.cloud_privacy.selected_privacy.insert(path);
                } else {
                    self.cloud_privacy.selected_privacy.remove(&path);
                }
                Task::none()
            }
            CloudPrivacyMsg::RequestCleanPrivacy => {
                let (count, bytes) = self.cloud_privacy.privacy_selection_summary();
                if count == 0 {
                    return Task::none();
                }
                self.pending_evict = None;
                if self.dry_run_default {
                    return self.execute_privacy_trash_task(true);
                }
                self.confirm_modal = Some(ConfirmModal {
                    module: NavSection::CloudPrivacy,
                    item_count: count,
                    allocated_bytes: bytes,
                    permanent_enabled: false,
                });
                Task::none()
            }
        }
    }

    fn execute_cloud_evict_task(
        &mut self,
        path: PathBuf,
        root: PathBuf,
        dry_run: bool,
    ) -> Task<Message> {
        let Ok(ctx) = self.ctx.clone() else {
            return Task::none();
        };
        Task::perform(
            async move {
                tokio::task::spawn_blocking(move || {
                    let guarded = authorize_evict(&path, &MacCloudProbe, &ctx.guard, &[root])?;
                    if dry_run {
                        return Ok(format!(
                            "[DRY-RUN] Verified safe to evict: {}",
                            guarded.resolved().display()
                        ));
                    }
                    let outcome = MacCloudProbe
                        .evict(guarded.resolved())
                        .map_err(|e| e.to_string())?;
                    Ok(format!("{}: {outcome:?}", guarded.resolved().display()))
                })
                .await
                .map_err(|e| e.to_string())?
            },
            |res| Message::CloudPrivacy(CloudPrivacyMsg::EvictFinished(res)),
        )
    }

    fn execute_privacy_trash_task(&mut self, dry_run: bool) -> Task<Message> {
        let Ok(ctx) = self.ctx.clone() else {
            return Task::none();
        };
        let Some(rep) = self.cloud_privacy.privacy.clone() else {
            return Task::none();
        };
        let selected = self.cloud_privacy.selected_privacy.clone();

        Task::perform(
            async move {
                tokio::task::spawn_blocking(move || {
                    let mut candidates = Vec::new();
                    for (idx, item) in rep.items.into_iter().enumerate() {
                        if item.browser_running || !selected.contains(&item.path) {
                            continue;
                        }
                        if let Ok(fp) = Fingerprint::capture(&item.path) {
                            candidates.push(Candidate {
                                id: (idx as u64) + 1,
                                module: ModuleId("privacy".into()),
                                rule_id: RuleId("privacy.browser".into()),
                                path: item.path,
                                fingerprint: fp,
                                sizes: item.sizes,
                                risk: item.risk,
                                confidence: Confidence::High,
                                action: ActionKind::Trash,
                                reason: format!(
                                    "{} {} ({})",
                                    item.browser.display_name(),
                                    item.category.label(),
                                    item.profile
                                ),
                                requires_closed: vec![item.browser.bundle_id().to_string()],
                                report_only: false,
                            });
                        }
                    }
                    let mut roots = HashMap::new();
                    roots.insert(
                        RuleId("privacy.browser".into()),
                        browser_allow_roots(&ctx.host.home),
                    );
                    let outcome =
                        CleanupPlan::new(candidates, |_| true).approve(&ctx.guard, &roots);
                    let rejected = outcome.rejected.len();
                    let audit = if dry_run {
                        None
                    } else {
                        Some(
                            AuditLog::open(&ctx.audit_dir)
                                .map_err(|e| format!("audit log: {e}"))?,
                        )
                    };
                    let report = execute_plan(
                        outcome.approved,
                        ExecOptions {
                            dry_run,
                            allow_permanent: false,
                            force_permanent: false,
                        },
                        &MacTrasher,
                        &SafePermanentDeleter,
                        &MacProcessInspector,
                        audit.as_ref(),
                        &CancellationToken::new(),
                    )
                    .map_err(|e| format!("execute: {e}"))?;
                    Ok((report, rejected))
                })
                .await
                .map_err(|e| e.to_string())?
            },
            |res| Message::CleanFinished(NavSection::CloudPrivacy, res),
        )
    }

    fn update_performance(&mut self, msg: PerfMsg) -> Task<Message> {
        match msg {
            PerfMsg::SelectTab(tab) => {
                self.performance.tab = tab;
                if tab == PerfTab::Startup && self.performance.launch_items.is_empty() {
                    return self.update_performance(PerfMsg::LoadStartup);
                }
                Task::none()
            }
            PerfMsg::Refresh => {
                self.performance.tasks = crate::platform::maintenance_tasks();
                self.performance.pressure = Some(memory_pressure());
                Task::none()
            }
            PerfMsg::PreviewTask(id) => self.run_perf_task(id, true),
            PerfMsg::RequestRunTask(id) => {
                if self.dry_run_default {
                    return self.run_perf_task(id, true);
                }
                self.pending_maint_task = Some(id);
                self.confirm_modal = Some(ConfirmModal {
                    module: NavSection::Performance,
                    item_count: 1,
                    allocated_bytes: 0,
                    permanent_enabled: false,
                });
                Task::none()
            }
            PerfMsg::TaskFinished(res) => {
                self.performance.busy = false;
                self.performance.pressure = Some(memory_pressure());
                match res {
                    Ok(msg) => self.performance.output_log = Some(msg),
                    Err(e) => self.performance.output_log = Some(format!("Error: {e}")),
                }
                Task::none()
            }
            PerfMsg::LoadStartup => {
                let Ok(ctx) = self.ctx.clone() else {
                    return Task::none();
                };
                self.performance.busy = true;
                Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            let dirs = default_launch_dirs(&ctx.host.home);
                            let (gui_live, sys_live) = live_launchctl_snapshots(ctx.host.uid);
                            let items = discover_launch_items(&dirs, &gui_live, &sys_live, |p| {
                                MacAppPlatform::inspect_code_sign(p).team_id
                            });
                            let btm = read_btm_login_items();
                            (items, btm)
                        })
                        .await
                        .unwrap_or_default()
                    },
                    |(items, btm)| Message::Performance(PerfMsg::StartupLoaded(items, btm)),
                )
            }
            PerfMsg::StartupLoaded(items, btm) => {
                self.performance.busy = false;
                self.performance.launch_items = items;
                self.performance.btm_items = btm;
                Task::none()
            }
            PerfMsg::ToggleLaunchItem(idx, disable) => {
                let Ok(ctx) = self.ctx.clone() else {
                    return Task::none();
                };
                let Some(item) = self.performance.launch_items.get(idx).cloned() else {
                    return Task::none();
                };
                let dry_run = self.dry_run_default;
                Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            let cmds = if disable {
                                MacLaunchController.disable_item(&item, ctx.host.uid, dry_run)
                            } else {
                                MacLaunchController.enable_item(&item, ctx.host.uid, dry_run)
                            }
                            .map_err(|e| e.to_string())?;
                            Ok(format!(
                                "{}{}: {}",
                                if dry_run { "[DRY-RUN] " } else { "" },
                                if disable { "Disabled" } else { "Enabled" },
                                cmds.join(" ; ")
                            ))
                        })
                        .await
                        .map_err(|e| e.to_string())?
                    },
                    |res| Message::Performance(PerfMsg::ToggleFinished(res)),
                )
            }
            PerfMsg::ToggleFinished(res) => {
                match res {
                    Ok(msg) => {
                        self.performance.output_log = Some(msg);
                        return self.update_performance(PerfMsg::LoadStartup);
                    }
                    Err(e) => self.performance.output_log = Some(format!("Toggle failed: {e}")),
                }
                Task::none()
            }
            PerfMsg::OpenLoginItemsSettings => {
                let _ = open_login_items_settings();
                Task::none()
            }
        }
    }

    fn run_perf_task(&mut self, id: MaintenanceTaskId, dry_run: bool) -> Task<Message> {
        self.performance.busy = true;
        Task::perform(
            async move {
                tokio::task::spawn_blocking(move || {
                    let res = run_maintenance_task(id, dry_run).map_err(|e| e.to_string())?;
                    let prefix = if res.dry_run { "[DRY-RUN] " } else { "[DONE] " };
                    let mut out = format!("{prefix}{}", res.commands.join(" && "));
                    if !res.stdout.trim().is_empty() {
                        out.push('\n');
                        out.push_str(res.stdout.trim());
                    }
                    Ok(out)
                })
                .await
                .map_err(|e| e.to_string())?
            },
            |res| Message::Performance(PerfMsg::TaskFinished(res)),
        )
    }

    fn update_clutter(&mut self, msg: ClutterMsg) -> Task<Message> {
        match msg {
            ClutterMsg::SelectTab(tab) => {
                self.clutter.tab = tab;
                self.clutter.status_note = None;
                Task::none()
            }
            ClutterMsg::CancelScan => {
                if let Some(c) = self.clutter.cancel.take() {
                    c.cancel();
                }
                self.clutter.progress_stage = "Cancelling…".into();
                Task::none()
            }
            ClutterMsg::ScanProgress {
                stage,
                items,
                bytes,
                current,
            } => {
                self.clutter.progress_stage = stage;
                self.clutter.progress_items = items;
                self.clutter.progress_bytes = bytes;
                if current.is_some() {
                    self.clutter.progress_current = current;
                }
                Task::none()
            }
            ClutterMsg::ScanDuplicates(path) => {
                if let Some(prev) = self.clutter.cancel.take() {
                    prev.cancel();
                }
                let cancel = CancellationToken::new();
                self.clutter.root = path.clone();
                self.clutter.scanning = true;
                self.clutter.cancel = Some(cancel.clone());
                self.clutter.progress_stage = "Stage 1/3: Size grouping".into();
                self.clutter.progress_items = 0;
                self.clutter.progress_bytes = 0;
                self.clutter.progress_current = Some(path.clone());
                self.clutter.status_note = None;

                let stream = iced::stream::channel(
                    64,
                    move |mut output: iced::futures::channel::mpsc::Sender<ClutterMsg>| async move {
                        let (tx, mut rx) = tokio::sync::mpsc::channel::<ClutterMsg>(64);
                        let tx_sink = tx.clone();
                        let sink = EventSink::new(move |ev| {
                            if let ScanEvent::Progress {
                                module,
                                items,
                                bytes,
                                current,
                            } = ev
                            {
                                let stage = match module.0.as_str() {
                                    "clutter.duplicates.stage2" => "Stage 2/3: Partial blake3 hash",
                                    "clutter.duplicates.stage3" => "Stage 3/3: Full blake3 hash",
                                    _ => "Stage 1/3: Size grouping",
                                };
                                let _ = tx_sink.try_send(ClutterMsg::ScanProgress {
                                    stage: stage.to_string(),
                                    items,
                                    bytes,
                                    current,
                                });
                            }
                        });
                        let handle = tokio::task::spawn_blocking(move || {
                            let rep = find_duplicates(
                                &path,
                                &DupConfig::default(),
                                &MacApfsProbe,
                                &WalkConfig::default(),
                                &sink,
                                &cancel,
                            );
                            let _ = tx.blocking_send(ClutterMsg::DuplicatesLoaded(rep));
                        });
                        while let Some(ev) = rx.recv().await {
                            if output.send(ev).await.is_err() {
                                break;
                            }
                        }
                        let _ = handle.await;
                    },
                );
                Task::run(stream, Message::Clutter)
            }
            ClutterMsg::DuplicatesLoaded(rep) => {
                self.clutter.scanning = false;
                self.clutter.cancel = None;
                self.clutter.duplicates = Some(rep);
                self.clutter.apply_keep_strategy();
                Task::none()
            }
            ClutterMsg::SetKeepStrategy(s) => {
                self.clutter.keep_strategy = s;
                self.clutter.apply_keep_strategy();
                Task::none()
            }
            ClutterMsg::ToggleDuplicate(gi, path, checked) => {
                self.clutter.toggle_duplicate(gi, path, checked);
                Task::none()
            }
            ClutterMsg::ScanPhotos(path) => {
                if let Some(prev) = self.clutter.cancel.take() {
                    prev.cancel();
                }
                let cancel = CancellationToken::new();
                self.clutter.root = path.clone();
                self.clutter.scanning = true;
                self.clutter.cancel = Some(cancel.clone());
                self.clutter.progress_stage = "Scanning & hashing photos".into();
                self.clutter.progress_items = 0;
                self.clutter.progress_bytes = 0;
                self.clutter.progress_current = Some(path.clone());
                self.clutter.status_note = None;
                let dist = self.clutter.photo_distance;

                let stream = iced::stream::channel(
                    64,
                    move |mut output: iced::futures::channel::mpsc::Sender<ClutterMsg>| async move {
                        let (tx, mut rx) = tokio::sync::mpsc::channel::<ClutterMsg>(64);
                        let tx_sink = tx.clone();
                        let sink = EventSink::new(move |ev| {
                            if let ScanEvent::Progress {
                                items,
                                bytes,
                                current,
                                ..
                            } = ev
                            {
                                let _ = tx_sink.try_send(ClutterMsg::ScanProgress {
                                    stage: "Scanning & hashing photos".into(),
                                    items,
                                    bytes,
                                    current,
                                });
                            }
                        });
                        let handle = tokio::task::spawn_blocking(move || {
                            let rep = find_similar_photos(
                                &path,
                                dist,
                                None,
                                &MacImageIoDecoder,
                                &WalkConfig::default(),
                                &sink,
                                &cancel,
                            );
                            let _ = tx.blocking_send(ClutterMsg::PhotosLoaded(rep));
                        });
                        while let Some(ev) = rx.recv().await {
                            if output.send(ev).await.is_err() {
                                break;
                            }
                        }
                        let _ = handle.await;
                    },
                );
                Task::run(stream, Message::Clutter)
            }
            ClutterMsg::SetPhotoDistance(d) => {
                self.clutter.photo_distance = d;
                Task::none()
            }
            ClutterMsg::PhotosLoaded(rep) => {
                self.clutter.scanning = false;
                self.clutter.cancel = None;
                self.clutter.selected_photos.clear();
                self.clutter.photos = Some(rep);
                Task::none()
            }
            ClutterMsg::TogglePhoto(path, checked) => {
                if checked {
                    self.clutter.selected_photos.insert(path);
                } else {
                    self.clutter.selected_photos.remove(&path);
                }
                Task::none()
            }
            ClutterMsg::ScanLargeOld(path) => {
                if let Some(prev) = self.clutter.cancel.take() {
                    prev.cancel();
                }
                let cancel = CancellationToken::new();
                self.clutter.root = path.clone();
                self.clutter.scanning = true;
                self.clutter.cancel = Some(cancel.clone());
                self.clutter.progress_stage = "Scanning large & old files".into();
                self.clutter.progress_items = 0;
                self.clutter.progress_bytes = 0;
                self.clutter.progress_current = Some(path.clone());
                self.clutter.status_note = None;
                let min_size = self.clutter.large_min_size;

                let stream = iced::stream::channel(
                    64,
                    move |mut output: iced::futures::channel::mpsc::Sender<ClutterMsg>| async move {
                        let (tx, mut rx) = tokio::sync::mpsc::channel::<ClutterMsg>(64);
                        let tx_sink = tx.clone();
                        let sink = EventSink::new(move |ev| {
                            if let ScanEvent::Progress {
                                items,
                                bytes,
                                current,
                                ..
                            } = ev
                            {
                                let _ = tx_sink.try_send(ClutterMsg::ScanProgress {
                                    stage: "Scanning large & old files".into(),
                                    items,
                                    bytes,
                                    current,
                                });
                            }
                        });
                        let handle = tokio::task::spawn_blocking(move || {
                            let rep = find_large_old(
                                &path,
                                min_size,
                                &MacSpotlightProbe,
                                &WalkConfig::default(),
                                &sink,
                                &cancel,
                            );
                            let _ = tx.blocking_send(ClutterMsg::LargeOldLoaded(rep));
                        });
                        while let Some(ev) = rx.recv().await {
                            if output.send(ev).await.is_err() {
                                break;
                            }
                        }
                        let _ = handle.await;
                    },
                );
                Task::run(stream, Message::Clutter)
            }
            ClutterMsg::SetLargeMinSize(sz) => {
                self.clutter.large_min_size = sz;
                Task::none()
            }
            ClutterMsg::LargeOldLoaded(rep) => {
                self.clutter.scanning = false;
                self.clutter.cancel = None;
                self.clutter.selected_large.clear();
                self.clutter.large_old = Some(rep);
                Task::none()
            }
            ClutterMsg::ToggleLargeOld(path, checked) => {
                if checked {
                    self.clutter.selected_large.insert(path);
                } else {
                    self.clutter.selected_large.remove(&path);
                }
                Task::none()
            }
            ClutterMsg::RequestTrashSelected => {
                let (count, bytes) = self.clutter.current_selection_summary();
                if count == 0 {
                    return Task::none();
                }
                if self.dry_run_default {
                    return self.execute_clutter_trash_task(true);
                }
                self.confirm_modal = Some(ConfirmModal {
                    module: NavSection::MyClutter,
                    item_count: count,
                    allocated_bytes: bytes,
                    permanent_enabled: false,
                });
                Task::none()
            }
        }
    }

    fn execute_clutter_trash_task(&mut self, dry_run: bool) -> Task<Message> {
        let Ok(ctx) = self.ctx.clone() else {
            return Task::none();
        };

        let paths: Vec<PathBuf> = match self.clutter.tab {
            ClutterTab::Duplicates => {
                // Re-verify keep-at-least-one invariant across every group before building plan.
                if let Some(rep) = &self.clutter.duplicates {
                    for g in &rep.groups {
                        if !g.keeps_at_least_one(&self.clutter.selected_dups) {
                            self.clutter.status_note = Some(
                                "Blocked: at least one copy in every duplicate group must remain kept."
                                    .into(),
                            );
                            return Task::none();
                        }
                    }
                }
                self.clutter.selected_dups.iter().cloned().collect()
            }
            ClutterTab::SimilarPhotos => self.clutter.selected_photos.iter().cloned().collect(),
            ClutterTab::LargeOld => self.clutter.selected_large.iter().cloned().collect(),
        };

        let scan_root = self.clutter.root.clone();
        Task::perform(
            async move {
                tokio::task::spawn_blocking(move || {
                    let mut candidates = Vec::new();
                    for (i, path) in paths.into_iter().enumerate() {
                        if let (Ok(fp), Ok(sizes)) = (Fingerprint::capture(&path), Sizes::of(&path))
                        {
                            candidates.push(Candidate {
                                id: (i as u64) + 1,
                                module: ModuleId("clutter".into()),
                                rule_id: RuleId("clutter.selected".into()),
                                path,
                                fingerprint: fp,
                                sizes,
                                risk: Risk::Review,
                                confidence: Confidence::High,
                                action: ActionKind::Trash,
                                reason: "Selected in My Clutter".into(),
                                requires_closed: Vec::new(),
                                report_only: false,
                            });
                        }
                    }
                    let mut roots = HashMap::new();
                    roots.insert(RuleId("clutter.selected".into()), vec![scan_root]);
                    let plan = CleanupPlan::new(candidates, |_| true);
                    let outcome = plan.approve(&ctx.guard, &roots);
                    let rejected = outcome.rejected.len();
                    let audit = if dry_run {
                        None
                    } else {
                        Some(
                            AuditLog::open(&ctx.audit_dir)
                                .map_err(|e| format!("audit log: {e}"))?,
                        )
                    };
                    let report = execute_plan(
                        outcome.approved,
                        ExecOptions {
                            dry_run,
                            allow_permanent: false,
                            force_permanent: false,
                        },
                        &MacTrasher,
                        &SafePermanentDeleter,
                        &MacProcessInspector,
                        audit.as_ref(),
                        &CancellationToken::new(),
                    )
                    .map_err(|e| format!("execute: {e}"))?;
                    Ok((report, rejected))
                })
                .await
                .map_err(|e| e.to_string())?
            },
            |res| Message::CleanFinished(NavSection::MyClutter, res),
        )
    }

    fn update_apps(&mut self, msg: AppsMsg) -> Task<Message> {
        match msg {
            AppsMsg::SelectTab(tab) => {
                self.apps.tab = tab;
                if tab == AppsTab::Uninstaller && self.apps.apps.is_empty() {
                    return self.update_apps(AppsMsg::ScanApps);
                }
                Task::none()
            }
            AppsMsg::SetSearch(q) => {
                self.apps.search_query = q;
                Task::none()
            }
            AppsMsg::SetFilter(f) => {
                self.apps.filter = f;
                Task::none()
            }
            AppsMsg::ScanApps => {
                let Ok(ctx) = self.ctx.clone() else {
                    return Task::none();
                };
                self.apps.loading = true;
                self.apps.status_note = None;
                Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            let running = MacProcessInspector.running_bundle_ids();
                            crate::platform::scan_apps(&ctx.host.home, &running)
                        })
                        .await
                        .unwrap_or_default()
                    },
                    |apps| Message::Apps(AppsMsg::AppsLoaded(apps)),
                )
            }
            AppsMsg::AppsLoaded(apps) => {
                self.apps.loading = false;
                self.apps.apps = apps;
                self.apps.selected_app = None;
                self.apps.leftovers.clear();
                Task::none()
            }
            AppsMsg::SelectApp(idx) => {
                self.apps.selected_app = Some(idx);
                self.apps.leftovers.clear();
                self.apps.selected_leftovers.clear();
                self.apps.include_bundle = true;
                let Ok(ctx) = self.ctx.clone() else {
                    return Task::none();
                };
                let Some(app) = self.apps.apps.get(idx).cloned() else {
                    return Task::none();
                };
                let installed = self.apps.apps.clone();
                Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            discover_leftovers(
                                &app,
                                &installed,
                                &ctx.host.home,
                                true,
                                &MacAppPlatform,
                            )
                        })
                        .await
                        .unwrap_or_default()
                    },
                    move |items| Message::Apps(AppsMsg::LeftoversLoaded(idx, items)),
                )
            }
            AppsMsg::LeftoversLoaded(idx, items) => {
                if self.apps.selected_app == Some(idx) {
                    // Preselect High-confidence leftovers only; Low is never preselected.
                    self.apps.selected_leftovers = items
                        .iter()
                        .filter(|l| l.confidence == Confidence::High)
                        .map(|l| l.path.clone())
                        .collect();
                    self.apps.leftovers = items;
                }
                Task::none()
            }
            AppsMsg::ToggleIncludeBundle(v) => {
                self.apps.include_bundle = v;
                Task::none()
            }
            AppsMsg::ToggleLeftover(path, checked) => {
                if checked {
                    self.apps.selected_leftovers.insert(path);
                } else {
                    self.apps.selected_leftovers.remove(&path);
                }
                Task::none()
            }
            AppsMsg::QuitRunningApp(bid) => {
                match MacAppPlatform.terminate_app(&bid) {
                    Ok(true) => {
                        self.apps.status_note = Some(format!(
                            "Sent graceful quit request to {bid}. Re-scan once it has exited."
                        ));
                    }
                    Ok(false) => {
                        self.apps.status_note = Some(format!("{bid} is no longer running."));
                    }
                    Err(e) => {
                        self.apps.status_note = Some(format!("Quit failed: {e}"));
                    }
                }
                Task::none()
            }
            AppsMsg::RequestUninstall => {
                let (count, bytes) = self.apps.uninstall_selection_summary();
                if count == 0 {
                    return Task::none();
                }
                self.apps_confirm_orphans = false;
                if self.dry_run_default {
                    return self.execute_apps_trash_task(false, true);
                }
                self.confirm_modal = Some(ConfirmModal {
                    module: NavSection::Applications,
                    item_count: count,
                    allocated_bytes: bytes,
                    permanent_enabled: false,
                });
                Task::none()
            }
            AppsMsg::RequestWinUninstall(name, cmd) => {
                self.pending_win_uninstall = Some((name, cmd));
                self.apps_confirm_orphans = false;
                self.confirm_modal = Some(ConfirmModal {
                    module: NavSection::Applications,
                    item_count: 1,
                    allocated_bytes: 0,
                    permanent_enabled: false,
                });
                Task::none()
            }
            AppsMsg::WinUninstallFinished(res) => {
                match res {
                    Ok(msg) => self.apps.status_note = Some(msg),
                    Err(e) => self.apps.status_note = Some(format!("Uninstall failed: {e}")),
                }
                Task::none()
            }
            AppsMsg::ScanOrphans => {
                let Ok(ctx) = self.ctx.clone() else {
                    return Task::none();
                };
                self.apps.loading = true;
                Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            let roots = default_app_roots(&ctx.host.home);
                            let running = MacProcessInspector.running_bundle_ids();
                            let installed =
                                scan_installed_apps(&roots, &MacAppPlatform, &running, false);
                            find_orphans(
                                &ctx.host.home,
                                &installed,
                                &MacAppPlatform,
                                &running,
                                DEFAULT_ORPHAN_MIN_AGE_DAYS,
                            )
                        })
                        .await
                        .unwrap_or_default()
                    },
                    |orphans| Message::Apps(AppsMsg::OrphansLoaded(orphans)),
                )
            }
            AppsMsg::OrphansLoaded(orphans) => {
                self.apps.loading = false;
                self.apps.selected_orphans.clear();
                self.apps.orphans = orphans;
                Task::none()
            }
            AppsMsg::ToggleOrphan(path, checked) => {
                if checked {
                    self.apps.selected_orphans.insert(path);
                } else {
                    self.apps.selected_orphans.remove(&path);
                }
                Task::none()
            }
            AppsMsg::RequestTrashOrphans => {
                let (count, bytes) = self.apps.orphan_selection_summary();
                if count == 0 {
                    return Task::none();
                }
                self.apps_confirm_orphans = true;
                if self.dry_run_default {
                    return self.execute_apps_trash_task(true, true);
                }
                self.confirm_modal = Some(ConfirmModal {
                    module: NavSection::Applications,
                    item_count: count,
                    allocated_bytes: bytes,
                    permanent_enabled: false,
                });
                Task::none()
            }
            AppsMsg::ToggleGreedy(v) => {
                self.apps.brew_greedy = v;
                Task::none()
            }
            AppsMsg::CheckBrewOutdated => {
                if self.apps.updater_checking || self.apps.upgrade_active {
                    return Task::none();
                }
                let Ok(ctx) = self.ctx.clone() else {
                    return Task::none();
                };
                let greedy = self.apps.brew_greedy;
                let mgr = if cfg!(target_os = "windows") {
                    "winget"
                } else {
                    "Homebrew"
                };
                self.apps.updater_checking = true;
                self.apps.status_note = Some(format!("Checking {mgr} outdated packages…"));
                Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            let resolver = EnvResolver::new(&ctx.host, &RealFs);
                            let prefix = resolver.get("BREW_PREFIX").map(PathBuf::from);
                            crate::platform::check_app_updates(prefix.as_deref(), greedy)
                                .map_err(|e| e.to_string())
                        })
                        .await
                        .map_err(|e| e.to_string())?
                    },
                    |res| Message::Apps(AppsMsg::BrewLoaded(res)),
                )
            }
            AppsMsg::BrewLoaded(res) => {
                self.apps.updater_checking = false;
                let mgr = if cfg!(target_os = "windows") {
                    "winget"
                } else {
                    "Homebrew"
                };
                match res {
                    Ok(rep) => {
                        self.apps.status_note =
                            Some(format!("{mgr} check complete: {} outdated.", rep.total()));
                        self.apps.brew_outdated = Some(rep);
                    }
                    Err(e) => self.apps.status_note = Some(format!("{mgr} check failed: {e}")),
                }
                Task::none()
            }
            AppsMsg::UpgradeBrew(names) => {
                if names.is_empty() || self.apps.upgrade_active {
                    return Task::none();
                }
                let Ok(ctx) = self.ctx.clone() else {
                    return Task::none();
                };
                let cancel = Arc::new(AtomicBool::new(false));
                self.apps.upgrade_active = true;
                self.apps.upgrade_current = names.first().cloned();
                self.apps.upgrade_completed_count = 0;
                self.apps.upgrade_total_count = names.len();
                self.apps.upgrade_stages.clear();
                for name in &names {
                    self.apps
                        .upgrade_stages
                        .insert(name.clone(), UpgradeStage::Queued);
                }
                self.apps.upgrade_log_lines.clear();
                self.apps.upgrade_cancel = Some(cancel.clone());
                self.apps.status_note = Some(format!("Upgrading {} package(s)…", names.len()));

                let stream = iced::stream::channel(
                    64,
                    move |mut output: iced::futures::channel::mpsc::Sender<UpgradeStreamEvent>| async move {
                        let (tx, mut rx) = tokio::sync::mpsc::channel::<UpgradeStreamEvent>(128);
                        let tx_ev = tx.clone();
                        let handle = tokio::task::spawn_blocking(move || {
                            let resolver = EnvResolver::new(&ctx.host, &RealFs);
                            let prefix = resolver.get("BREW_PREFIX").map(PathBuf::from);
                            let res = crate::platform::upgrade_app_packages_streaming(
                                prefix.as_deref(),
                                &names,
                                &cancel,
                                move |ev| {
                                    let _ = tx_ev.try_send(ev);
                                },
                            )
                            .map_err(|e| e.to_string());
                            let _ = tx.blocking_send(UpgradeStreamEvent::Finished(res));
                        });
                        while let Some(ev) = rx.recv().await {
                            let _ = output.send(ev).await;
                        }
                        let _ = handle.await;
                    },
                );
                Task::run(stream, |ev| Message::Apps(AppsMsg::UpgradeStream(ev)))
            }
            AppsMsg::UpgradeStream(ev) => match ev {
                UpgradeStreamEvent::Started(id) => {
                    self.apps.upgrade_current = Some(id);
                    Task::none()
                }
                UpgradeStreamEvent::Stage(id, stage) => {
                    if matches!(stage, UpgradeStage::Completed | UpgradeStage::Failed(_)) {
                        self.apps.upgrade_completed_count = (self.apps.upgrade_completed_count + 1)
                            .min(self.apps.upgrade_total_count);
                    }
                    self.apps.upgrade_stages.insert(id, stage);
                    Task::none()
                }
                UpgradeStreamEvent::LogLine(line) => {
                    self.apps.upgrade_log_lines.push_back(line);
                    while self.apps.upgrade_log_lines.len() > 60 {
                        self.apps.upgrade_log_lines.pop_front();
                    }
                    Task::none()
                }
                UpgradeStreamEvent::Finished(res) => {
                    self.apps.upgrade_active = false;
                    self.apps.upgrade_current = None;
                    self.apps.upgrade_cancel = None;
                    match res {
                        Ok(msg) => {
                            self.apps.status_note = Some(msg);
                            return self.update_apps(AppsMsg::CheckBrewOutdated);
                        }
                        Err(e) => {
                            self.apps.status_note = Some(e);
                        }
                    }
                    Task::none()
                }
            },
            AppsMsg::ToggleUpgradeLog => {
                self.apps.upgrade_log_expanded = !self.apps.upgrade_log_expanded;
                Task::none()
            }
            AppsMsg::CancelUpgradeQueue => {
                if let Some(flag) = &self.apps.upgrade_cancel {
                    flag.store(true, Ordering::Relaxed);
                    self.apps.status_note = Some(
                        "Cancelling remaining queued upgrades after the active package finishes…"
                            .into(),
                    );
                }
                Task::none()
            }
            AppsMsg::CheckSparkleOptIn => {
                let apps = self.apps.apps.clone();
                self.apps.status_note = Some("Checking Sparkle appcasts (opt-in)…".into());
                Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            let mut updates = Vec::new();
                            for app in apps {
                                let Some(feed_url) = app.sparkle_feed_url else {
                                    continue;
                                };
                                let current = app.version.unwrap_or_default();
                                if let Ok(xml) = fetch_sparkle_feed(&feed_url)
                                    && let Some((latest, download_url)) =
                                        parse_sparkle_appcast_xml(&xml)
                                    && version_is_newer(&latest, &current)
                                {
                                    updates.push(SparkleUpdate {
                                        bundle_id: app.bundle_id,
                                        app_name: app.name,
                                        current_version: current,
                                        latest_version: latest,
                                        download_url,
                                    });
                                }
                            }
                            updates
                        })
                        .await
                        .unwrap_or_default()
                    },
                    |u| Message::Apps(AppsMsg::SparkleLoaded(u)),
                )
            }
            AppsMsg::SparkleLoaded(updates) => {
                self.apps.status_note = Some(format!(
                    "Sparkle check complete: {} update(s) available.",
                    updates.len()
                ));
                self.apps.sparkle_updates = updates;
                Task::none()
            }
            AppsMsg::OpenUrl(url) => {
                if let Err(e) = open_external_url(&url) {
                    self.apps.status_note = Some(format!("Failed to open URL: {e}"));
                }
                Task::none()
            }
            AppsMsg::RevealPath(path) => {
                if let Err(e) = reveal_in_finder(&path) {
                    self.apps.status_note = Some(format!("Failed to reveal path: {e}"));
                }
                Task::none()
            }
        }
    }

    fn execute_apps_trash_task(&mut self, orphans_mode: bool, dry_run: bool) -> Task<Message> {
        let Ok(ctx) = self.ctx.clone() else {
            return Task::none();
        };

        let mut candidates = Vec::new();
        let mut launch_agents = Vec::new();
        let mut next_id = 1u64;

        if orphans_mode {
            for o in &self.apps.orphans {
                if !self.apps.selected_orphans.contains(&o.path) {
                    continue;
                }
                if let Ok(fp) = Fingerprint::capture(&o.path) {
                    candidates.push(Candidate {
                        id: next_id,
                        module: ModuleId("applications".into()),
                        rule_id: RuleId("apps.uninstall".into()),
                        path: o.path.clone(),
                        fingerprint: fp,
                        sizes: o.sizes,
                        risk: Risk::Review,
                        confidence: o.confidence,
                        action: ActionKind::Trash,
                        reason: format!("Orphaned leftover ({})", o.bundle_id),
                        requires_closed: Vec::new(),
                        report_only: false,
                    });
                    next_id += 1;
                }
            }
        } else if let Some(app) = self.apps.selected_app_entry() {
            if self.apps.include_bundle
                && !app.is_system
                && let Ok(fp) = Fingerprint::capture(&app.path)
            {
                candidates.push(Candidate {
                    id: next_id,
                    module: ModuleId("applications".into()),
                    rule_id: RuleId("apps.uninstall".into()),
                    path: app.path.clone(),
                    fingerprint: fp,
                    sizes: Sizes {
                        logical: app.size_allocated,
                        allocated: app.size_allocated,
                    },
                    risk: Risk::High,
                    confidence: Confidence::High,
                    action: ActionKind::Trash,
                    reason: format!("Uninstall {}", app.name),
                    requires_closed: vec![app.bundle_id.clone()],
                    report_only: false,
                });
                next_id += 1;
            }
            for l in &self.apps.leftovers {
                if !self.apps.selected_leftovers.contains(&l.path) {
                    continue;
                }
                if l.is_launch_agent {
                    launch_agents.push(l.path.clone());
                }
                if let Ok(fp) = Fingerprint::capture(&l.path) {
                    candidates.push(Candidate {
                        id: next_id,
                        module: ModuleId("applications".into()),
                        rule_id: RuleId("apps.uninstall".into()),
                        path: l.path.clone(),
                        fingerprint: fp,
                        sizes: l.sizes,
                        risk: Risk::Review,
                        confidence: l.confidence,
                        action: ActionKind::Trash,
                        reason: l.reason.clone(),
                        requires_closed: vec![app.bundle_id.clone()],
                        report_only: false,
                    });
                    next_id += 1;
                }
            }
        }

        Task::perform(
            async move {
                tokio::task::spawn_blocking(move || {
                    if !dry_run {
                        for plist in &launch_agents {
                            let _ = MacAppPlatform.bootout_launch_agent(plist, ctx.host.uid);
                        }
                    }
                    let mut allow_roots: Vec<PathBuf> = default_app_roots(&ctx.host.home);
                    for rel in USER_LIBRARY_DIRS {
                        allow_roots.push(ctx.host.home.join(rel));
                    }
                    for sys in SYSTEM_LIBRARY_DIRS {
                        allow_roots.push(PathBuf::from(sys));
                    }
                    let mut roots = HashMap::new();
                    roots.insert(RuleId("apps.uninstall".into()), allow_roots);

                    let plan = CleanupPlan::new(candidates, |_| true);
                    let outcome = plan.approve(&ctx.guard, &roots);
                    let rejected = outcome.rejected.len();
                    let audit = if dry_run {
                        None
                    } else {
                        Some(
                            AuditLog::open(&ctx.audit_dir)
                                .map_err(|e| format!("audit log: {e}"))?,
                        )
                    };
                    let report = execute_plan(
                        outcome.approved,
                        ExecOptions {
                            dry_run,
                            allow_permanent: false,
                            force_permanent: false,
                        },
                        &MacTrasher,
                        &SafePermanentDeleter,
                        &MacProcessInspector,
                        audit.as_ref(),
                        &CancellationToken::new(),
                    )
                    .map_err(|e| format!("execute: {e}"))?;
                    Ok((report, rejected))
                })
                .await
                .map_err(|e| e.to_string())?
            },
            |res| Message::CleanFinished(NavSection::Applications, res),
        )
    }

    fn update_space_lens(&mut self, msg: SpaceMsg) -> Task<Message> {
        match msg {
            SpaceMsg::ScanPath(path) => {
                if let Some(prev) = self.space_lens.cancel.take() {
                    prev.cancel();
                }
                let cancel = CancellationToken::new();
                self.space_lens.scan_id = self.space_lens.scan_id.wrapping_add(1);
                let scan_id = self.space_lens.scan_id;
                self.space_lens.root = path.clone();
                self.space_lens.scanning = true;
                self.space_lens.progress_items = 0;
                self.space_lens.progress_bytes = 0;
                self.space_lens.cancel = Some(cancel.clone());
                self.space_lens.status_note = None;

                let stream = iced::stream::channel(
                    64,
                    move |mut output: iced::futures::channel::mpsc::Sender<SpaceMsg>| async move {
                        let (tx, mut rx) = tokio::sync::mpsc::channel::<SpaceMsg>(64);
                        let tx_sink = tx.clone();
                        let sink = EventSink::new(move |ev| {
                            if let ScanEvent::Progress { items, bytes, .. } = ev {
                                let _ = tx_sink.try_send(SpaceMsg::Progress {
                                    scan_id,
                                    items,
                                    bytes,
                                });
                            }
                        });
                        let handle = tokio::task::spawn_blocking(move || {
                            let volume = volume_capacity_for_path(&path).ok();
                            let tree = SpaceTree::scan(
                                &path,
                                DEFAULT_TOP_K,
                                &MacApfsProbe,
                                &WalkConfig::default(),
                                &sink,
                                &cancel,
                            );
                            let _ = tx.blocking_send(SpaceMsg::ScanFinished(
                                scan_id,
                                Arc::new(tree),
                                volume,
                            ));
                        });
                        while let Some(ev) = rx.recv().await {
                            if output.send(ev).await.is_err() {
                                break;
                            }
                        }
                        let _ = handle.await;
                    },
                );
                Task::run(stream, Message::SpaceLens)
            }
            SpaceMsg::CancelScan => {
                if let Some(c) = self.space_lens.cancel.take() {
                    c.cancel();
                }
                self.space_lens.scan_id = self.space_lens.scan_id.wrapping_add(1);
                self.space_lens.scanning = false;
                self.space_lens.status_note = Some("Scan cancelled.".into());
                Task::none()
            }
            SpaceMsg::Progress {
                scan_id,
                items,
                bytes,
            } => {
                if scan_id == self.space_lens.scan_id && self.space_lens.scanning {
                    self.space_lens.progress_items = items;
                    self.space_lens.progress_bytes = bytes;
                }
                Task::none()
            }
            SpaceMsg::ScanFinished(scan_id, tree, volume) => {
                if scan_id != self.space_lens.scan_id {
                    return Task::none();
                }
                self.space_lens.scanning = false;
                self.space_lens.cancel = None;
                if tree.cancelled {
                    self.space_lens.status_note = Some("Scan cancelled.".into());
                    return Task::none();
                }
                self.space_lens.tree = Some(tree);
                self.space_lens.volume = volume;
                self.space_lens.focus_node = 0;
                self.space_lens.hovered = None;
                self.space_lens.selected = None;
                self.space_lens.expand_others = false;
                self.space_lens.reset_viewport();
                self.space_lens.recompute_layouts();
                Task::none()
            }
            SpaceMsg::VolumeRefreshed(volume) => {
                if volume.is_some() {
                    self.space_lens.volume = volume;
                }
                Task::none()
            }
            SpaceMsg::FocusNode(nid) => {
                self.space_lens.focus(nid);
                Task::none()
            }
            SpaceMsg::HoverNode(nid) => {
                self.space_lens.hovered = nid;
                Task::none()
            }
            SpaceMsg::PanBy(dx, dy) => {
                self.space_lens.pan_by(dx, dy);
                Task::none()
            }
            SpaceMsg::ZoomAt {
                factor,
                anchor_x,
                anchor_y,
            } => {
                self.space_lens.zoom_at(factor, anchor_x, anchor_y);
                Task::none()
            }
            SpaceMsg::ZoomStep(factor) => {
                self.space_lens.zoom_at(
                    factor,
                    self.space_lens.canvas_size.width * 0.5,
                    self.space_lens.canvas_size.height * 0.5,
                );
                Task::none()
            }
            SpaceMsg::ResetView => {
                self.space_lens.reset_viewport();
                Task::none()
            }
            SpaceMsg::ToggleExpandOthers => {
                self.space_lens.expand_others = !self.space_lens.expand_others;
                self.space_lens.recompute_layouts();
                Task::none()
            }
            SpaceMsg::SetLayout(mode) => {
                self.space_lens.layout_mode = mode;
                self.space_lens.reset_viewport();
                Task::none()
            }
            SpaceMsg::SetSort(sort) => {
                self.space_lens.sort = sort;
                Task::none()
            }
            SpaceMsg::RevealInFinder(path) => {
                if let Err(e) = reveal_in_finder(&path) {
                    let fm = if cfg!(target_os = "windows") {
                        "Explorer"
                    } else {
                        "Finder"
                    };
                    self.space_lens.status_is_error = true;
                    self.space_lens.status_note = Some(format!("Reveal in {fm} failed: {e}"));
                }
                Task::none()
            }
            SpaceMsg::AddToBasket(nid) => {
                if !self.space_lens.cleaning {
                    self.space_lens.add_node_to_basket(nid);
                }
                Task::none()
            }
            SpaceMsg::ClearBasket => {
                if !self.space_lens.cleaning {
                    self.space_lens.basket.clear();
                }
                Task::none()
            }
            SpaceMsg::ReviewBasket => {
                if self.space_lens.basket.is_empty() || self.space_lens.cleaning {
                    return Task::none();
                }
                if self.dry_run_default {
                    return self.execute_space_basket_task(true, false);
                }
                self.modal_bypass_trash = false;
                self.confirm_modal = Some(ConfirmModal {
                    module: NavSection::SpaceLens,
                    item_count: self.space_lens.basket.len(),
                    allocated_bytes: self.space_lens.basket_allocated(),
                    permanent_enabled: self.allow_permanent_session,
                });
                Task::none()
            }
        }
    }

    fn execute_space_basket_task(&mut self, dry_run: bool, bypass_trash: bool) -> Task<Message> {
        let Ok(ctx) = self.ctx.clone() else {
            return Task::none();
        };
        let candidates: Vec<Candidate> = self.space_lens.basket.values().cloned().collect();
        let total_items = candidates.len() as u64;
        let first_path = candidates.first().map(|c| c.path.clone());
        let basket_root = self.space_lens.root.clone();
        let allow_permanent = self.allow_permanent_session || bypass_trash;
        let force_permanent = bypass_trash && !dry_run;
        let phase = if dry_run {
            "Simulating (dry-run)…"
        } else if force_permanent {
            "Deleting permanently…"
        } else if cfg!(target_os = "windows") {
            "Moving to Recycle Bin…"
        } else {
            "Moving to Trash…"
        };

        self.space_lens.cleaning = true;
        self.space_lens.clean_permanent = force_permanent;
        self.space_lens.clean_completed = 0;
        self.space_lens.clean_total = total_items;
        self.space_lens.clean_phase = phase.to_string();
        self.space_lens.clean_current_path = first_path;
        self.space_lens.status_note = None;
        self.space_lens.status_is_error = false;

        let stream = iced::stream::channel(
            64,
            move |mut output: iced::futures::channel::mpsc::Sender<ExecStreamEvent>| async move {
                let (tx, mut rx) = tokio::sync::mpsc::channel::<ExecStreamEvent>(64);
                let tx_prog = tx.clone();
                let handle = tokio::task::spawn_blocking(move || {
                    let res = (|| -> Result<(ExecReport, usize), String> {
                        let mut roots = HashMap::new();
                        roots.insert(RuleId("space_lens.basket".into()), vec![basket_root]);
                        let plan = CleanupPlan::new(candidates, |_| true);
                        let outcome = plan.approve(&ctx.guard, &roots);
                        let rejected = outcome.rejected.len();
                        let audit = if dry_run {
                            None
                        } else {
                            Some(
                                AuditLog::open(&ctx.audit_dir)
                                    .map_err(|e| format!("audit log: {e}"))?,
                            )
                        };
                        let report = execute_plan_with_progress(
                            outcome.approved,
                            ExecOptions {
                                dry_run,
                                allow_permanent,
                                force_permanent,
                            },
                            &MacTrasher,
                            &SafePermanentDeleter,
                            &MacProcessInspector,
                            audit.as_ref(),
                            &CancellationToken::new(),
                            move |prog| {
                                let _ = tx_prog.try_send(ExecStreamEvent::Progress(prog));
                            },
                        )
                        .map_err(|e| format!("execute: {e}"))?;
                        Ok((report, rejected))
                    })();
                    let _ = tx.blocking_send(ExecStreamEvent::Finished(res));
                });

                while let Some(ev) = rx.recv().await {
                    let _ = output.send(ev).await;
                }
                let _ = handle.await;
            },
        );
        Task::run(stream, |ev| Message::ExecStream(NavSection::SpaceLens, ev))
    }

    fn execute_cleanup_task(
        &mut self,
        section: NavSection,
        dry_run: bool,
        bypass_trash: bool,
    ) -> Task<Message> {
        let Ok(ctx) = self.ctx.clone() else {
            return Task::none();
        };
        let Some(ModuleState::Review(review)) = self.module_state(section).cloned() else {
            return Task::none();
        };
        let total_items = review.selected_count() as u64;
        let total_bytes = review.selected_bytes();
        let allow_permanent = self.allow_permanent_session || bypass_trash;
        let force_permanent = bypass_trash && !dry_run;
        let phase = if dry_run {
            "Simulating (dry-run)"
        } else if force_permanent {
            "Deleting permanently"
        } else {
            "Moving to Trash"
        };

        let cancel = CancellationToken::new();
        match section {
            NavSection::SmartCare => {
                if let Some(prev) = self.smart_cancel.replace(cancel.clone()) {
                    prev.cancel();
                }
            }
            NavSection::Cleanup => {
                if let Some(prev) = self.cleanup_cancel.replace(cancel.clone()) {
                    prev.cancel();
                }
            }
            _ => {}
        }

        self.exec_display_pct = 0.0;
        if let Some(st) = self.module_state_mut(section) {
            *st = ModuleState::Executing {
                dry_run,
                permanent: force_permanent,
                completed_items: 0,
                total_items,
                bytes_processed: 0,
                total_bytes,
                current_path: None,
                current_phase: phase.to_string(),
            };
        }

        let stream = iced::stream::channel(
            64,
            move |mut output: iced::futures::channel::mpsc::Sender<ExecStreamEvent>| async move {
                let (tx, mut rx) = tokio::sync::mpsc::channel::<ExecStreamEvent>(64);
                let tx_prog = tx.clone();
                let handle = tokio::task::spawn_blocking(move || {
                    let res = (|| -> Result<(ExecReport, usize), String> {
                        let plan = CleanupPlan::new(review.candidates, |c| {
                            review.selected.contains(&c.id)
                        });
                        let outcome = plan.approve(&ctx.guard, ctx.registry.as_ref());
                        let rejected = outcome.rejected.len();
                        let audit = if dry_run {
                            None
                        } else {
                            Some(
                                AuditLog::open(&ctx.audit_dir)
                                    .map_err(|e| format!("audit log: {e}"))?,
                            )
                        };
                        let report = execute_plan_with_progress(
                            outcome.approved,
                            ExecOptions {
                                dry_run,
                                allow_permanent,
                                force_permanent,
                            },
                            &MacTrasher,
                            &SafePermanentDeleter,
                            &MacProcessInspector,
                            audit.as_ref(),
                            &cancel,
                            |prog| {
                                let _ = tx_prog.try_send(ExecStreamEvent::Progress(prog));
                            },
                        )
                        .map_err(|e| format!("execute: {e}"))?;
                        Ok((report, rejected))
                    })();
                    let _ = tx.blocking_send(ExecStreamEvent::Finished(res));
                });
                while let Some(ev) = rx.recv().await {
                    if output.send(ev).await.is_err() {
                        break;
                    }
                }
                let _ = handle.await;
            },
        );
        Task::run(stream, move |ev| Message::ExecStream(section, ev))
    }

    fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::SelectNav(section) => {
                if self.nav != section {
                    self.nav = section;
                    self.nav_anim_start = Some(Instant::now());
                }
                if section == NavSection::AuditLog {
                    return self.load_audit_task();
                }
                if section == NavSection::Performance && self.performance.tasks.is_empty() {
                    return self.update_performance(PerfMsg::Refresh);
                }
                if section == NavSection::Applications
                    && self.apps.apps.is_empty()
                    && !self.apps.loading
                {
                    return self.update_apps(AppsMsg::ScanApps);
                }
                Task::none()
            }
            Message::StartScan(section) => self.start_scan_task(section),
            Message::CancelScan(section) => {
                let token = match section {
                    NavSection::SmartCare => self.smart_cancel.take(),
                    NavSection::Cleanup => self.cleanup_cancel.take(),
                    _ => None,
                };
                if let Some(t) = token {
                    t.cancel();
                }
                Task::none()
            }
            Message::ScanStream(section, ev) => {
                match ev {
                    StreamEvent::Progress {
                        items,
                        bytes,
                        current,
                    } => {
                        if let Some(ModuleState::Scanning {
                            items: cur_i,
                            bytes: cur_b,
                            current: cur_p,
                        }) = self.module_state_mut(section)
                        {
                            *cur_i = items;
                            *cur_b = bytes;
                            *cur_p = current;
                        }
                    }
                    StreamEvent::Finished(mut review) => {
                        match section {
                            NavSection::SmartCare => self.smart_cancel = None,
                            NavSection::Cleanup => self.cleanup_cancel = None,
                            _ => {}
                        }
                        review.init_default_expansion();
                        let found_bytes: u64 =
                            review.candidates.iter().map(|c| c.sizes.allocated).sum();
                        let count = review.candidates.len();
                        let tcc = review.tcc_denied;
                        let incomplete = review.incomplete;
                        if let Some(st) = self.module_state_mut(section) {
                            *st = ModuleState::Review(review);
                        }
                        let msg = if incomplete {
                            format!(
                                "{} scan cancelled — {count} items ({}) discovered so far",
                                section.label(),
                                ByteSize::b(found_bytes)
                            )
                        } else if tcc > 0 {
                            format!(
                                "{} scan complete — {} found ({count} items • {tcc} TCC skipped)",
                                section.label(),
                                ByteSize::b(found_bytes)
                            )
                        } else {
                            format!(
                                "{} scan complete — {} found ({count} items)",
                                section.label(),
                                ByteSize::b(found_bytes)
                            )
                        };
                        return self.notify(msg, Some(SoundEffect::ScanComplete), false);
                    }
                }
                Task::none()
            }
            Message::ToggleCandidate(section, id, checked) => {
                if let Some(ModuleState::Review(review)) = self.module_state_mut(section) {
                    if checked {
                        if review
                            .candidates
                            .iter()
                            .any(|c| c.id == id && !c.report_only)
                        {
                            review.selected.insert(id);
                        }
                    } else {
                        review.selected.remove(&id);
                    }
                }
                Task::none()
            }
            Message::ToggleGroup(section, rule_id, checked) => {
                if let Some(ModuleState::Review(review)) = self.module_state_mut(section) {
                    let ids: Vec<u64> = review
                        .candidates
                        .iter()
                        .filter(|c| c.rule_id.0 == rule_id && !c.report_only)
                        .map(|c| c.id)
                        .collect();
                    for id in ids {
                        if checked {
                            review.selected.insert(id);
                        } else {
                            review.selected.remove(&id);
                        }
                    }
                }
                Task::none()
            }
            Message::SimulateClean(section) => self.execute_cleanup_task(section, true, false),
            Message::RequestClean(section) => {
                if self.dry_run_default {
                    return self.execute_cleanup_task(section, true, false);
                }
                if let Some((item_count, allocated_bytes)) =
                    self.module_state(section).and_then(|st| match st {
                        ModuleState::Review(r) if r.selected_count() > 0 => {
                            Some((r.selected_count(), r.selected_bytes()))
                        }
                        _ => None,
                    })
                {
                    self.modal_bypass_trash = false;
                    self.confirm_modal = Some(ConfirmModal {
                        module: section,
                        item_count,
                        allocated_bytes,
                        permanent_enabled: self.allow_permanent_session,
                    });
                }
                Task::none()
            }
            Message::ToggleModalPermanent(v) => {
                self.modal_bypass_trash = v;
                Task::none()
            }
            Message::DismissConfirm => {
                self.confirm_modal = None;
                self.modal_bypass_trash = false;
                self.pending_win_uninstall = None;
                Task::none()
            }
            Message::ConfirmClean => {
                let bypass_trash = std::mem::take(&mut self.modal_bypass_trash);
                if let Some(modal) = self.confirm_modal.take() {
                    if modal.module == NavSection::SpaceLens {
                        return self.execute_space_basket_task(false, bypass_trash);
                    }
                    if modal.module == NavSection::Applications {
                        if let Some((app_name, cmd)) = self.pending_win_uninstall.take() {
                            return Task::perform(
                                async move {
                                    tokio::task::spawn_blocking(move || {
                                        crate::platform::launch_uninstaller(&cmd)
                                            .map_err(|e| e.to_string())?;
                                        Ok(format!(
                                            "Launched uninstaller for {app_name}. Click Scan Apps after uninstall completes."
                                        ))
                                    })
                                    .await
                                    .map_err(|e| e.to_string())?
                                },
                                |res| Message::Apps(AppsMsg::WinUninstallFinished(res)),
                            );
                        }
                        return self.execute_apps_trash_task(self.apps_confirm_orphans, false);
                    }
                    if modal.module == NavSection::MyClutter {
                        return self.execute_clutter_trash_task(false);
                    }
                    if modal.module == NavSection::Performance
                        && let Some(task_id) = self.pending_maint_task.take()
                    {
                        return self.run_perf_task(task_id, false);
                    }
                    if modal.module == NavSection::CloudPrivacy {
                        if let Some((path, root)) = self.pending_evict.take() {
                            return self.execute_cloud_evict_task(path, root, false);
                        }
                        return self.execute_privacy_trash_task(false);
                    }
                    if modal.module == NavSection::Protection {
                        return self.execute_protect_quarantine_task(false);
                    }
                    return self.execute_cleanup_task(modal.module, false, bypass_trash);
                }
                Task::none()
            }
            Message::CancelExec(section) => {
                let token = match section {
                    NavSection::SmartCare => self.smart_cancel.take(),
                    NavSection::Cleanup => self.cleanup_cancel.take(),
                    _ => None,
                };
                if let Some(t) = token {
                    t.cancel();
                }
                if let Some(ModuleState::Executing { current_phase, .. }) =
                    self.module_state_mut(section)
                {
                    *current_phase = "Cancelling after current item…".to_string();
                }
                Task::none()
            }
            Message::ExecStream(section, ev) => match ev {
                ExecStreamEvent::Progress(prog) => {
                    if section == NavSection::SpaceLens {
                        self.space_lens.clean_completed = prog.completed_items;
                        self.space_lens.clean_total = prog.total_items;
                        if prog.current_path.is_some() {
                            self.space_lens.clean_current_path = prog.current_path;
                        }
                        if !prog.current_phase.is_empty() {
                            self.space_lens.clean_phase = prog.current_phase;
                        }
                        return Task::none();
                    }
                    if let Some(ModuleState::Executing {
                        completed_items,
                        total_items,
                        bytes_processed,
                        total_bytes,
                        current_path,
                        current_phase,
                        ..
                    }) = self.module_state_mut(section)
                    {
                        *completed_items = prog.completed_items;
                        *total_items = prog.total_items;
                        *bytes_processed = prog.bytes_processed;
                        *total_bytes = prog.total_bytes;
                        *current_path = prog.current_path;
                        *current_phase = prog.current_phase;
                    }
                    Task::none()
                }
                ExecStreamEvent::Finished(res) => {
                    match section {
                        NavSection::SmartCare => self.smart_cancel = None,
                        NavSection::Cleanup => self.cleanup_cancel = None,
                        _ => {}
                    }
                    self.update(Message::CleanFinished(section, res))
                }
            },
            Message::CleanFinished(section, res) => {
                if section == NavSection::CloudPrivacy {
                    match res {
                        Ok((report, rejected)) => {
                            self.cloud_privacy.status_note = Some(format!(
                                "Browser privacy cleanup complete (session {}): {} trashed, {} skipped, {} failed, {} guard-rejected.",
                                report.session_id,
                                report.succeeded,
                                report.skipped,
                                report.failed,
                                rejected
                            ));
                            self.cloud_privacy.selected_privacy.clear();
                        }
                        Err(e) => {
                            self.cloud_privacy.status_note = Some(format!("Cleanup failed: {e}"));
                        }
                    }
                    return self.load_audit_task();
                }
                if section == NavSection::MyClutter {
                    match res {
                        Ok((report, rejected)) => {
                            self.clutter.status_note = Some(format!(
                                "Clutter cleanup complete (session {}): {} trashed, {} skipped, {} failed, {} guard-rejected.",
                                report.session_id,
                                report.succeeded,
                                report.skipped,
                                report.failed,
                                rejected
                            ));
                            self.clutter.selected_dups.clear();
                            self.clutter.selected_photos.clear();
                            self.clutter.selected_large.clear();
                        }
                        Err(e) => {
                            self.clutter.status_note = Some(format!("Clutter cleanup failed: {e}"));
                        }
                    }
                    return self.load_audit_task();
                }
                if section == NavSection::Applications {
                    match res {
                        Ok((report, rejected)) => {
                            self.apps.status_note = Some(format!(
                                "Uninstall/orphan cleanup complete (session {}): {} trashed, {} skipped, {} failed, {} guard-rejected.",
                                report.session_id,
                                report.succeeded,
                                report.skipped,
                                report.failed,
                                rejected
                            ));
                            self.apps.selected_leftovers.clear();
                            self.apps.selected_orphans.clear();
                        }
                        Err(e) => {
                            self.apps.status_note = Some(format!("Action failed: {e}"));
                        }
                    }
                    return self.load_audit_task();
                }
                if section == NavSection::SpaceLens {
                    self.space_lens.cleaning = false;
                    self.space_lens.clean_current_path = None;
                    let mut should_refresh_volume = false;
                    match res {
                        Ok((report, rejected)) => {
                            let succeeded_paths: Vec<PathBuf> = report
                                .records
                                .iter()
                                .filter(|r| r.result == AuditResult::Success && !r.dry_run)
                                .map(|r| r.path.clone())
                                .collect();
                            if !succeeded_paths.is_empty() {
                                self.space_lens.prune_deleted_paths(&succeeded_paths);
                                should_refresh_volume = true;
                            }
                            let failed_details: Vec<String> = report
                                .records
                                .iter()
                                .filter(|r| r.result == AuditResult::Failed)
                                .map(|r| {
                                    let name = r
                                        .path
                                        .file_name()
                                        .map(|n| n.to_string_lossy().into_owned())
                                        .unwrap_or_else(|| r.path.display().to_string());
                                    let reason = r.error.as_deref().unwrap_or("unknown I/O error");
                                    format!("{name}: {reason}")
                                })
                                .collect();
                            let verb = if self.space_lens.clean_permanent {
                                "deleted"
                            } else if cfg!(target_os = "windows") {
                                "recycled"
                            } else {
                                "trashed"
                            };
                            if report.failed == 0 {
                                self.space_lens.basket.clear();
                                self.space_lens.status_is_error = false;
                                self.space_lens.status_note = Some(format!(
                                    "Basket cleaned (session {}): {} {verb}, {} skipped, 0 failed, {} guard-rejected.",
                                    report.session_id, report.succeeded, report.skipped, rejected
                                ));
                            } else {
                                // Remove succeeded items from basket while keeping failed ones so user can retry (e.g. with Permanent Deletion).
                                for rec in &report.records {
                                    if rec.result == AuditResult::Success {
                                        self.space_lens.basket.remove(&rec.path);
                                    }
                                }
                                self.space_lens.status_is_error = true;
                                let summary = if failed_details.is_empty() {
                                    String::new()
                                } else {
                                    format!(" — {}", failed_details.join("; "))
                                };
                                self.space_lens.status_note = Some(format!(
                                    "Basket cleanup finished (session {}): {} {verb}, {} skipped, {} failed, {} guard-rejected{summary}",
                                    report.session_id,
                                    report.succeeded,
                                    report.skipped,
                                    report.failed,
                                    rejected
                                ));
                            }
                        }
                        Err(e) => {
                            self.space_lens.status_is_error = true;
                            self.space_lens.status_note =
                                Some(format!("Basket cleanup failed: {e}"));
                        }
                    }
                    let audit_task = self.load_audit_task();
                    if should_refresh_volume {
                        let root = self.space_lens.root.clone();
                        let vol_task = Task::perform(
                            async move {
                                tokio::task::spawn_blocking(move || {
                                    volume_capacity_for_path(&root).ok()
                                })
                                .await
                                .ok()
                                .flatten()
                            },
                            |vol| Message::SpaceLens(SpaceMsg::VolumeRefreshed(vol)),
                        );
                        return Task::batch([audit_task, vol_task]);
                    }
                    return audit_task;
                }
                let toast_task = match &res {
                    Ok((report, _)) => {
                        let msg = if report.dry_run {
                            format!(
                                "Dry-run complete — {} items ({}) simulated",
                                report.succeeded,
                                ByteSize::b(report.bytes_allocated)
                            )
                        } else {
                            format!(
                                "Cleanup complete — {} freed ({} items moved to Trash)",
                                ByteSize::b(report.bytes_allocated),
                                report.succeeded
                            )
                        };
                        self.notify(msg, Some(SoundEffect::CleanComplete), false)
                    }
                    Err(e) => {
                        let msg = format!("Cleanup error: {e}");
                        self.notify(msg, Some(SoundEffect::WarningOrError), true)
                    }
                };
                if res.is_ok() {
                    self.done_anim_start = Some(Instant::now());
                    self.exec_display_pct = 100.0;
                }
                if let Some(st) = self.module_state_mut(section) {
                    match res {
                        Ok((report, guard_rejected)) => {
                            *st = ModuleState::Done {
                                report,
                                guard_rejected,
                            };
                        }
                        Err(e) => *st = ModuleState::Error(e),
                    }
                }
                Task::batch([self.load_audit_task(), toast_task])
            }
            Message::ResetModule(section) => {
                if let Some(st) = self.module_state_mut(section) {
                    *st = ModuleState::Idle;
                }
                Task::none()
            }
            Message::OpenFdaSettings => {
                let _ = open_full_disk_access_settings();
                Task::none()
            }
            Message::RecheckFda => {
                let Ok(ctx) = &self.ctx else {
                    return Task::none();
                };
                let home = ctx.host.home.clone();
                Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || probe_fda(&home))
                            .await
                            .unwrap_or(FdaProbe {
                                status: FdaStatus::Undetermined,
                                evidence: Vec::new(),
                            })
                    },
                    Message::FdaChecked,
                )
            }
            Message::FdaChecked(probe) => {
                self.fda = probe;
                Task::none()
            }
            Message::RefreshAudit => self.load_audit_task(),
            Message::AuditLoaded(res) => {
                match res {
                    Ok(sessions) => {
                        self.audit_sessions = sessions;
                        self.audit_status = None;
                    }
                    Err(e) => self.audit_status = Some(format!("Failed to load audit log: {e}")),
                }
                Task::none()
            }
            Message::RestoreSession(session) => {
                let Ok(ctx) = self.ctx.clone() else {
                    return Task::none();
                };
                self.audit_status = Some(format!("Restoring session {session}…"));
                Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            let log = AuditLog::open(&ctx.audit_dir).map_err(|e| e.to_string())?;
                            restore_session(&log, &session, &ctx.guard, false)
                                .map_err(|e| e.to_string())
                        })
                        .await
                        .map_err(|e| e.to_string())?
                    },
                    Message::RestoreFinished,
                )
            }
            Message::RestoreFinished(res) => {
                match res {
                    Ok(r) => {
                        self.audit_status = Some(format!(
                            "Restore complete for {}: {} restored, {} skipped, {} failed.",
                            r.session_id, r.restored, r.skipped, r.failed
                        ));
                    }
                    Err(e) => self.audit_status = Some(format!("Restore failed: {e}")),
                }
                self.load_audit_task()
            }
            Message::ToggleGroupExpanded(section, rule_id) => {
                if let Some(ModuleState::Review(review)) = self.module_state_mut(section) {
                    review.toggle_group_expanded(&rule_id);
                }
                Task::none()
            }
            Message::ExpandAllGroups(section) => {
                if let Some(ModuleState::Review(review)) = self.module_state_mut(section) {
                    review.expand_all();
                }
                Task::none()
            }
            Message::CollapseAllGroups(section) => {
                if let Some(ModuleState::Review(review)) = self.module_state_mut(section) {
                    review.collapse_all();
                }
                Task::none()
            }
            Message::SelectSafeOnly(section) => {
                if let Some(ModuleState::Review(review)) = self.module_state_mut(section) {
                    review.select_safe_only();
                }
                Task::none()
            }
            Message::ClearSelection(section) => {
                if let Some(ModuleState::Review(review)) = self.module_state_mut(section) {
                    review.clear_selection();
                }
                Task::none()
            }
            Message::SetReviewSort(section, sort) => {
                if let Some(ModuleState::Review(review)) = self.module_state_mut(section) {
                    review.sort = sort;
                }
                Task::none()
            }
            Message::SetReviewFilter(section, filter) => {
                if let Some(ModuleState::Review(review)) = self.module_state_mut(section) {
                    review.filter = filter;
                }
                Task::none()
            }
            Message::TogglePermanentOptIn(val) => {
                self.allow_permanent_session = val;
                Task::none()
            }
            Message::ToggleDryRunDefault(val) => {
                self.dry_run_default = val;
                Task::none()
            }
            Message::ToggleSoundEffects(val) => {
                self.settings.sound_effects = val;
                if let Ok(ctx) = &self.ctx {
                    self.settings.save(&ctx.settings_path);
                }
                Task::none()
            }
            Message::TestSound => {
                play_system_sound(SoundEffect::ScanComplete);
                self.notify("Played native macOS sound (Glass)", None, false)
            }
            Message::ToggleShowMenubar(val) => {
                self.settings.show_menubar = val;
                if let Ok(ctx) = &self.ctx {
                    self.settings.save(&ctx.settings_path);
                }
                if val {
                    return Task::perform(
                        async {
                            tokio::task::spawn_blocking(launch_bundled_menubar)
                                .await
                                .map_err(|e| e.to_string())?
                        },
                        Message::MenubarLaunchResult,
                    );
                }
                Task::none()
            }
            Message::ToggleLoginItem(val) => {
                self.settings.launch_menubar_at_login = val;
                if let Ok(ctx) = &self.ctx {
                    self.settings.save(&ctx.settings_path);
                }
                let res = if val {
                    register_login_item(cleaner_core::bundle_ids::MENUBAR)
                } else {
                    unregister_login_item(cleaner_core::bundle_ids::MENUBAR)
                };
                self.login_item_state = login_item_status(cleaner_core::bundle_ids::MENUBAR);
                match res {
                    Ok(()) => {
                        let msg = if val {
                            "Registered RustyClean Menu as Login Item."
                        } else {
                            "Unregistered RustyClean Menu Login Item."
                        };
                        self.menubar_note = Some(msg.to_string());
                        self.notify(msg, None, false)
                    }
                    Err(e) => {
                        self.menubar_note = Some(format!(
                            "Login Item requires RustyClean.app installed in /Applications ({e})."
                        ));
                        Task::none()
                    }
                }
            }
            Message::RelaunchMenubar => Task::perform(
                async {
                    tokio::task::spawn_blocking(launch_bundled_menubar)
                        .await
                        .map_err(|e| e.to_string())?
                },
                Message::MenubarLaunchResult,
            ),
            Message::MenubarLaunchResult(res) => {
                match res {
                    Ok(true) => {
                        self.menubar_note =
                            Some("RustyClean Menu launched in the menu bar.".into());
                    }
                    Ok(false) => {
                        self.menubar_note = Some("RustyClean Menu is already running.".into());
                    }
                    Err(reason) => {
                        // Quietly note dev sessions outside RustyClean.app without noisy error toasts.
                        self.menubar_note = Some(reason);
                    }
                }
                Task::none()
            }
            Message::DismissToast(id) => {
                if self.toast.as_ref().is_some_and(|t| t.id == id) && self.toast_exiting.is_none() {
                    self.toast_anim_start = None;
                    self.toast_exiting = Some(Instant::now());
                }
                Task::none()
            }
            Message::SpaceLens(msg) => self.update_space_lens(msg),
            Message::Apps(msg) => self.update_apps(msg),
            Message::Clutter(msg) => self.update_clutter(msg),
            Message::Performance(msg) => self.update_performance(msg),
            Message::CloudPrivacy(msg) => self.update_cloud_privacy(msg),
            Message::Protect(msg) => self.update_protect(msg),
            Message::WindowResized(size) => {
                // Sidebar (248) + main padding (48) + Space Lens side panel (356) + gaps/borders (~34).
                let chart_w = (size.width - 686.0).max(360.0);
                // Top bar + volume header + breadcrumbs + chart toolbar + spacing (~260).
                let chart_h = (size.height - 260.0).max(280.0);
                self.space_lens
                    .set_viewport_size(iced::Size::new(chart_w, chart_h));
                Task::none()
            }
            #[cfg(target_os = "windows")]
            Message::TrayAction(cmd) => match cmd {
                crate::platform::TrayCommand::Open => iced::window::oldest().and_then(|id| {
                    Task::batch([
                        iced::window::minimize(id, false),
                        iced::window::gain_focus(id),
                    ])
                }),
                crate::platform::TrayCommand::QuickSmartCare => {
                    self.nav = NavSection::SmartCare;
                    let focus = iced::window::oldest().and_then(|id| {
                        Task::batch([
                            iced::window::minimize(id, false),
                            iced::window::gain_focus(id),
                        ])
                    });
                    Task::batch([focus, Task::done(Message::StartScan(NavSection::SmartCare))])
                }
                crate::platform::TrayCommand::Quit => iced::exit(),
            },
            Message::FrameTick => {
                if self.is_any_scanning() {
                    self.ring_phase = (self.ring_phase + 0.08) % std::f32::consts::TAU;
                }
                // Smoothly interpolate execution progress bar toward live ratio.
                let active_target = self.module_state(self.nav).and_then(|st| match st {
                    ModuleState::Executing {
                        completed_items,
                        total_items,
                        ..
                    } if *total_items > 0 => {
                        Some((*completed_items as f32 / *total_items as f32) * 100.0)
                    }
                    _ => None,
                });
                if let Some(target) = active_target {
                    self.exec_display_pct += (target - self.exec_display_pct) * 0.25;
                }
                // Stop one-shot animations cleanly at t = 1.0 (0 CPU when idle).
                if let Some(start) = self.nav_anim_start
                    && start.elapsed() >= Duration::from_millis(180)
                {
                    self.nav_anim_start = None;
                }
                if let Some(start) = self.done_anim_start
                    && start.elapsed() >= Duration::from_millis(320)
                {
                    self.done_anim_start = None;
                }
                if let Some(start) = self.toast_anim_start
                    && start.elapsed() >= Duration::from_millis(220)
                {
                    self.toast_anim_start = None;
                }
                if let Some(start) = self.toast_exiting
                    && start.elapsed() >= Duration::from_millis(200)
                {
                    self.toast_exiting = None;
                    self.toast = None;
                }
                Task::none()
            }
        }
    }

    fn view(&self) -> Element<'_, Message> {
        let sidebar = self.view_sidebar();
        let main_area = self.view_main();

        let base: Element<'_, Message> = row![sidebar, main_area]
            .width(Length::Fill)
            .height(Length::Fill)
            .into();

        if let Some(modal) = &self.confirm_modal {
            return stack![base, self.view_confirm_modal(modal)].into();
        }

        if let Some(toast) = &self.toast {
            let icon = if toast.is_error { "▲" } else { "✓" };
            let icon_color = if toast.is_error {
                palette::RISK_HIGH
            } else {
                palette::RISK_SAFE
            };
            let toast_card = container(
                row![
                    text(icon).size(13).color(icon_color),
                    text(&toast.message)
                        .size(12)
                        .font(FONT_MONO)
                        .color(palette::TEXT_PRIMARY),
                    button(text("×").size(13))
                        .padding([0, 6])
                        .style(ghost_button_style)
                        .on_press(Message::DismissToast(toast.id)),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
            )
            .padding([10, 14])
            .style(toast_style(toast.is_error));

            let toast_t = if let Some(exit_start) = self.toast_exiting {
                1.0 - ease_out_cubic(exit_start.elapsed().as_secs_f32() / 0.20)
            } else if let Some(enter_start) = self.toast_anim_start {
                ease_out_cubic(enter_start.elapsed().as_secs_f32() / 0.22)
            } else {
                1.0
            };
            let bottom_pad = (4.0 + 16.0 * toast_t).round();

            let overlay = container(toast_card)
                .width(Length::Fill)
                .height(Length::Fill)
                .padding(iced::Padding {
                    top: 20.0,
                    right: 20.0,
                    bottom: bottom_pad,
                    left: 20.0,
                })
                .align_x(iced::alignment::Horizontal::Right)
                .align_y(iced::alignment::Vertical::Bottom);

            return stack![base, overlay].into();
        }

        base
    }

    fn sidebar_status_badge(&self, section: NavSection) -> Option<(String, iced::Color)> {
        match section {
            NavSection::SmartCare => match &self.smart_care {
                ModuleState::Scanning { .. } | ModuleState::Executing { .. } => {
                    Some(("●".into(), palette::ACCENT_HOVER))
                }
                ModuleState::Review(r) if !r.candidates.is_empty() => {
                    Some((r.candidates.len().to_string(), palette::RISK_SAFE))
                }
                _ => None,
            },
            NavSection::Cleanup => match &self.cleanup {
                ModuleState::Scanning { .. } | ModuleState::Executing { .. } => {
                    Some(("●".into(), palette::ACCENT_HOVER))
                }
                ModuleState::Review(r) if !r.candidates.is_empty() => {
                    Some((r.candidates.len().to_string(), palette::RISK_SAFE))
                }
                _ => None,
            },
            NavSection::SpaceLens => {
                if self.space_lens.scanning {
                    Some(("●".into(), palette::ACCENT_HOVER))
                } else if !self.space_lens.basket.is_empty() {
                    Some((
                        self.space_lens.basket.len().to_string(),
                        palette::RISK_REVIEW,
                    ))
                } else {
                    None
                }
            }
            NavSection::MyClutter if self.clutter.scanning => {
                Some(("●".into(), palette::ACCENT_HOVER))
            }
            NavSection::Protection if self.protect.scanning => {
                Some(("●".into(), palette::ACCENT_HOVER))
            }
            NavSection::AuditLog if !self.audit_sessions.is_empty() => {
                Some((self.audit_sessions.len().to_string(), palette::TEXT_DIM))
            }
            _ => None,
        }
    }

    fn sidebar_nav_row<'a>(&self, section: NavSection, label: &'a str) -> Element<'a, Message> {
        let active = self.nav == section;
        let nav_t = self
            .nav_anim_start
            .map(|s| ease_out_cubic(s.elapsed().as_secs_f32() / 0.18))
            .unwrap_or(1.0);
        let bar_h = if active { 6.0 + 18.0 * nav_t } else { 24.0 };
        let indicator = container(text(""))
            .width(3)
            .height(Length::Fixed(bar_h))
            .style(move |_theme| container::Style {
                background: Some(iced::Background::Color(if active {
                    iced::Color {
                        a: 0.45 + 0.55 * nav_t,
                        ..palette::ACCENT
                    }
                } else {
                    iced::Color::TRANSPARENT
                })),
                ..container::Style::default()
            });

        let icon_color = if active {
            palette::ACCENT_HOVER
        } else {
            palette::TEXT_DIM
        };
        let icon = svg(svg::Handle::from_memory(nav_icon_svg(section)))
            .width(Length::Fixed(15.0))
            .height(Length::Fixed(15.0))
            .style(move |_theme, _status| svg::Style {
                color: Some(icon_color),
            });

        let mut content = row![
            icon,
            text(label)
                .size(12)
                .color(if active {
                    palette::TEXT_PRIMARY
                } else {
                    palette::TEXT_SECONDARY
                })
                .width(Length::Fill),
        ]
        .spacing(9)
        .align_y(Alignment::Center);

        if let Some((badge_text, badge_color)) = self.sidebar_status_badge(section) {
            content = content.push(
                container(text(badge_text).size(10).color(badge_color))
                    .padding([1, 5])
                    .style(badge_style(badge_color)),
            );
        }

        row![
            indicator,
            button(content)
                .width(Length::Fill)
                .height(Length::Fixed(34.0))
                .padding([6, 10])
                .style(nav_button_style(active, palette::ACCENT))
                .on_press(Message::SelectNav(section)),
        ]
        .spacing(5)
        .align_y(Alignment::Center)
        .into()
    }

    fn sidebar_group_label<'a>(&self, title: &'a str) -> Element<'a, Message> {
        container(text(title).size(10).color(palette::TEXT_DIM))
            .padding(iced::Padding {
                top: 6.0,
                right: 0.0,
                bottom: 2.0,
                left: 10.0,
            })
            .into()
    }

    fn view_sidebar(&self) -> Element<'_, Message> {
        let logo = container(
            image(self.logo_handle.clone())
                .width(Length::Fill)
                .height(Length::Fill),
        )
        .width(Length::Fixed(32.0))
        .height(Length::Fixed(32.0));

        let header = row![
            logo,
            column![
                row![
                    text("RustyClean").size(16).color(palette::TEXT_PRIMARY),
                    container(text("v0.1").size(10))
                        .padding([1, 5])
                        .style(mono_chip_style),
                ]
                .spacing(6)
                .align_y(Alignment::Center),
                text("LOCAL • PURE RUST • OFFLINE")
                    .size(9)
                    .color(palette::TEXT_DIM),
            ]
            .spacing(2),
        ]
        .spacing(10)
        .align_y(Alignment::Center)
        .padding(iced::Padding {
            top: 2.0,
            right: 4.0,
            bottom: 6.0,
            left: 4.0,
        });

        let items = column![
            header,
            divider(),
            self.sidebar_group_label("CLEANUP"),
            self.sidebar_nav_row(NavSection::SmartCare, NavSection::SmartCare.label()),
            self.sidebar_nav_row(NavSection::Cleanup, NavSection::Cleanup.label()),
            self.sidebar_nav_row(NavSection::SpaceLens, NavSection::SpaceLens.label()),
            divider(),
            self.sidebar_group_label("ORGANIZE"),
            self.sidebar_nav_row(NavSection::Applications, NavSection::Applications.label()),
            self.sidebar_nav_row(NavSection::MyClutter, NavSection::MyClutter.label()),
            divider(),
            self.sidebar_group_label("SYSTEM"),
            self.sidebar_nav_row(NavSection::Performance, NavSection::Performance.label()),
            self.sidebar_nav_row(NavSection::CloudPrivacy, NavSection::CloudPrivacy.label()),
            self.sidebar_nav_row(NavSection::Protection, NavSection::Protection.label()),
        ]
        .spacing(3);

        let bottom = column![
            divider(),
            self.sidebar_nav_row(NavSection::AuditLog, "Audit Log"),
            self.sidebar_nav_row(NavSection::Settings, "Settings"),
        ]
        .spacing(3);

        container(
            column![items, container(text("")).height(Length::Fill), bottom]
                .height(Length::Fill)
                .spacing(8),
        )
        .width(248)
        .height(Length::Fill)
        .padding(12)
        .style(sidebar_style)
        .into()
    }

    fn view_main(&self) -> Element<'_, Message> {
        let mut col = column![]
            .spacing(16)
            .width(Length::Fill)
            .height(Length::Fill);

        if self.fda.status != FdaStatus::Granted {
            col = col.push(self.view_fda_banner());
        }

        let body: Element<'_, Message> = match self.nav {
            NavSection::SmartCare => self.view_module(
                NavSection::SmartCare,
                "Smart Care",
                "Parallel safe scan across System Junk, Trash Bins, and Developer Caches.",
                palette::ACCENT_SMART,
                &self.smart_care,
            ),
            NavSection::Cleanup => self.view_module(
                NavSection::Cleanup,
                "System & Developer Cleanup",
                "Full rule-based scan across system caches, logs, Mail downloads, Xcode, Cargo, Homebrew, npm/pnpm/yarn, and Docker.",
                palette::ACCENT_CLEANUP,
                &self.cleanup,
            ),
            NavSection::SpaceLens => self.space_lens.view(Message::SpaceLens),
            NavSection::Applications => self.apps.view(Message::Apps),
            NavSection::MyClutter => self.clutter.view(Message::Clutter),
            NavSection::Performance => self.performance.view(Message::Performance),
            NavSection::CloudPrivacy => self.cloud_privacy.view(Message::CloudPrivacy),
            NavSection::Protection => self.protect.view(Message::Protect),
            NavSection::AuditLog => self.view_audit_log(),
            NavSection::Settings => self.view_settings(),
        };

        col = col.push(body);
        container(col)
            .width(Length::Fill)
            .height(Length::Fill)
            .padding(24)
            .into()
    }

    fn view_fda_banner(&self) -> Element<'_, Message> {
        let tcc_skipped = [
            self.module_state(NavSection::SmartCare),
            self.module_state(NavSection::Cleanup),
        ]
        .into_iter()
        .flatten()
        .filter_map(|s| match s {
            ModuleState::Review(r) => Some(r.tcc_denied),
            _ => None,
        })
        .max()
        .unwrap_or(0);

        let detail = if tcc_skipped > 0 {
            format!(
                "Full Disk Access is not granted — {tcc_skipped} protected locations skipped. Grant access to scan Mail Downloads, Safari, and protected caches."
            )
        } else {
            "Full Disk Access is not granted. Some protected macOS locations will be skipped safely until enabled.".to_string()
        };

        container(
            row![
                column![
                    text("! Full Disk Access Recommended")
                        .size(14)
                        .color(palette::RISK_REVIEW),
                    text(detail).size(13).color(palette::TEXT_PRIMARY),
                ]
                .spacing(4)
                .width(Length::Fill),
                button(text("Open Settings").size(13))
                    .padding([6, 12])
                    .style(primary_button_style(palette::RISK_REVIEW))
                    .on_press(Message::OpenFdaSettings),
                button(text("Re-check").size(13))
                    .padding([6, 12])
                    .style(secondary_button_style)
                    .on_press(Message::RecheckFda),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
        )
        .padding(12)
        .width(Length::Fill)
        .style(banner_warn_style)
        .into()
    }

    fn view_module<'a>(
        &'a self,
        section: NavSection,
        title: &'a str,
        subtitle: &'a str,
        accent: iced::Color,
        state: &'a ModuleState,
    ) -> Element<'a, Message> {
        let header = column![
            text(title).size(26).color(palette::TEXT_PRIMARY),
            text(subtitle).size(14).color(palette::TEXT_MUTED),
        ]
        .spacing(4);

        let content: Element<'a, Message> = match state {
            ModuleState::Idle => self.view_hero(section, accent, false, 0, 0, None),
            ModuleState::Scanning {
                items,
                bytes,
                current,
            } => self.view_hero(section, accent, true, *items, *bytes, current.as_deref()),
            ModuleState::Review(review) => self.view_review(section, accent, review),
            ModuleState::Executing {
                dry_run,
                permanent,
                completed_items,
                total_items,
                bytes_processed,
                total_bytes,
                current_path,
                current_phase,
            } => {
                let pct = self.exec_display_pct.round().clamp(0.0, 100.0) as u64;
                let remaining = total_items.saturating_sub(*completed_items);
                let ring_accent = if *permanent {
                    palette::RISK_HIGH
                } else {
                    accent
                };
                let ring = canvas(HeroRing {
                    active: true,
                    phase: self.ring_phase,
                    accent: ring_accent,
                    primary_label: format!("{pct}%"),
                    secondary_label: format!("{completed_items} / {total_items}"),
                })
                .width(196)
                .height(196);

                let bar_fill_portion = (pct.clamp(0, 100) as u16).max(1);
                let bar_rem_portion = 100u16.saturating_sub(pct.clamp(0, 100) as u16);
                let mut bar_row = row![
                    container(text(""))
                        .width(Length::FillPortion(bar_fill_portion))
                        .height(6)
                        .style(move |_theme| container::Style {
                            background: Some(iced::Background::Color(ring_accent)),
                            ..container::Style::default()
                        }),
                ];
                if bar_rem_portion > 0 {
                    bar_row = bar_row.push(
                        container(text(""))
                            .width(Length::FillPortion(bar_rem_portion))
                            .height(6),
                    );
                }
                let progress_bar =
                    container(bar_row)
                        .width(420)
                        .height(6)
                        .style(|_theme| container::Style {
                            background: Some(iced::Background::Color(palette::SURFACE_ALT)),
                            border: iced::Border {
                                color: palette::BORDER,
                                width: 1.0,
                                radius: 3.0.into(),
                            },
                            ..container::Style::default()
                        });

                let home = self
                    .ctx
                    .as_ref()
                    .map(|c| c.host.home.as_path())
                    .unwrap_or_else(|_| Path::new("/"));
                let path_line = current_path
                    .as_deref()
                    .map(|p| compact_path(p, home, 72))
                    .unwrap_or_else(|| "Preparing execution batch…".to_string());

                let action_verb = if *dry_run {
                    "simulated"
                } else if *permanent {
                    "deleted"
                } else {
                    "moved"
                };

                container(
                    container(
                        column![
                            ring,
                            text(current_phase.as_str()).size(18).color(if *permanent {
                                palette::RISK_HIGH
                            } else {
                                palette::TEXT_PRIMARY
                            }),
                            progress_bar,
                            row![
                                container(
                                    text(format!("{completed_items} {action_verb}"))
                                        .size(12)
                                        .font(FONT_MONO)
                                )
                                .padding([3, 8])
                                .style(mono_chip_style),
                                container(
                                    text(format!("{remaining} remaining"))
                                        .size(12)
                                        .font(FONT_MONO)
                                )
                                .padding([3, 8])
                                .style(mono_chip_style),
                                container(
                                    text(format!(
                                        "{} / {}",
                                        ByteSize::b(*bytes_processed),
                                        ByteSize::b(*total_bytes)
                                    ))
                                    .size(12)
                                    .font(FONT_MONO)
                                )
                                .padding([3, 8])
                                .style(mono_chip_style),
                            ]
                            .spacing(8)
                            .align_y(Alignment::Center),
                            text(path_line)
                                .size(11)
                                .font(FONT_MONO)
                                .color(palette::TEXT_SECONDARY),
                            button(text("Cancel").size(13))
                                .padding([8, 22])
                                .style(danger_button_style)
                                .on_press(Message::CancelExec(section)),
                        ]
                        .spacing(12)
                        .align_x(Alignment::Center),
                    )
                    .padding(28)
                    .style(card_style),
                )
                .width(Length::Fill)
                .height(Length::Fill)
                .center_x(Length::Fill)
                .center_y(Length::Fill)
                .into()
            }
            ModuleState::Done {
                report,
                guard_rejected,
            } => self.view_done(section, accent, report, *guard_rejected),
            ModuleState::Error(err) => container(
                column![
                    text("Operation Error").size(20).color(palette::RISK_HIGH),
                    text(err).size(14).color(palette::TEXT_PRIMARY),
                    button(text("Back").size(14))
                        .padding([8, 16])
                        .style(secondary_button_style)
                        .on_press(Message::ResetModule(section)),
                ]
                .spacing(12)
                .align_x(Alignment::Center),
            )
            .width(Length::Fill)
            .height(Length::Fill)
            .center_x(Length::Fill)
            .center_y(Length::Fill)
            .into(),
        };

        column![header, content]
            .spacing(16)
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    }

    fn view_hero<'a>(
        &'a self,
        section: NavSection,
        accent: iced::Color,
        scanning: bool,
        items: u64,
        bytes: u64,
        current: Option<&'a Path>,
    ) -> Element<'a, Message> {
        let (primary_label, secondary_label) = if scanning {
            (ByteSize::b(bytes).to_string(), format!("{items} items"))
        } else {
            ("READY".to_string(), "LOCAL SCAN".to_string())
        };
        let ring = canvas(HeroRing {
            active: scanning,
            phase: self.ring_phase,
            accent,
            primary_label,
            secondary_label,
        })
        .width(216)
        .height(216);

        let action_btn = if scanning {
            button(text("Cancel Scan").size(15))
                .padding([10, 26])
                .style(danger_button_style)
                .on_press(Message::CancelScan(section))
        } else {
            button(text("Scan").size(16))
                .padding([10, 40])
                .style(primary_button_style(accent))
                .on_press(Message::StartScan(section))
        };

        let mut col = column![ring, action_btn]
            .spacing(18)
            .align_x(Alignment::Center);

        if scanning {
            if let Some(p) = current {
                let home = self
                    .ctx
                    .as_ref()
                    .map(|c| c.host.home.as_path())
                    .unwrap_or_else(|_| Path::new("/"));
                let shortened = compact_path(p, home, 76);
                col = col.push(
                    text(shortened)
                        .size(12)
                        .font(FONT_MONO)
                        .color(palette::TEXT_SECONDARY),
                );
            }
        } else {
            col = col.push(
                text(
                    "100% local, read-only scan. Nothing is deleted until you review and confirm.",
                )
                .size(13)
                .color(palette::TEXT_SECONDARY),
            );
        }

        container(col)
            .width(Length::Fill)
            .height(Length::Fill)
            .center_x(Length::Fill)
            .center_y(Length::Fill)
            .into()
    }

    fn view_review<'a>(
        &'a self,
        section: NavSection,
        accent: iced::Color,
        review: &'a ReviewData,
    ) -> Element<'a, Message> {
        let total_found_bytes: u64 = review.candidates.iter().map(|c| c.sizes.allocated).sum();

        // Top summary + primary action bar.
        let summary_bar = container(
            row![
                column![
                    row![
                        container(text("✓ SCAN COMPLETE").size(10).font(FONT_MONO))
                            .padding([2, 7])
                            .style(badge_style(if review.incomplete {
                                palette::RISK_REVIEW
                            } else {
                                palette::RISK_SAFE
                            })),
                        text(format!(
                            "{} selected / {} found",
                            ByteSize::b(review.selected_bytes()),
                            ByteSize::b(total_found_bytes),
                        ))
                        .size(15)
                        .font(FONT_MONO)
                        .color(palette::TEXT_PRIMARY),
                    ]
                    .spacing(10)
                    .align_y(Alignment::Center),
                    text(format!(
                        "{} of {} items selected • {} locations skipped ({} TCC){}",
                        review.selected_count(),
                        review.candidates.len(),
                        review.skipped_total,
                        review.tcc_denied,
                        if review.incomplete {
                            " • INCOMPLETE (cancelled)"
                        } else {
                            ""
                        }
                    ))
                    .size(12)
                    .font(FONT_MONO)
                    .color(palette::TEXT_SECONDARY),
                ]
                .spacing(4)
                .width(Length::Fill),
                button(text("Rescan").size(12))
                    .padding([7, 12])
                    .style(secondary_button_style)
                    .on_press(Message::StartScan(section)),
                button(text("Simulate (Dry-Run)").size(12))
                    .padding([7, 12])
                    .style(secondary_button_style)
                    .on_press(Message::SimulateClean(section)),
                button(
                    text(if self.dry_run_default {
                        "Run Dry-Run"
                    } else {
                        "Clean Selected"
                    })
                    .size(12),
                )
                .padding([7, 16])
                .style(primary_button_style(accent))
                .on_press(Message::RequestClean(section)),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        )
        .padding(12)
        .width(Length::Fill)
        .style(elevated_card_style);

        // Interactive Quick-Actions Bar: filter, sort toggle, selection & collapse controls.
        let quick_bar = row![
            text_input("Filter by rule or path…", &review.filter)
                .on_input(move |s| Message::SetReviewFilter(section, s))
                .padding([6, 10])
                .size(12)
                .font(FONT_MONO)
                .style(search_input_style)
                .width(Length::FillPortion(3)),
            text("Sort:").size(12).color(palette::TEXT_SECONDARY),
            button(text("Size ↓").size(11).font(FONT_MONO))
                .padding([5, 9])
                .style(tab_button_style(
                    review.sort == ReviewSort::SizeDesc,
                    palette::ACCENT
                ))
                .on_press(Message::SetReviewSort(section, ReviewSort::SizeDesc)),
            button(text("Name").size(11).font(FONT_MONO))
                .padding([5, 9])
                .style(tab_button_style(
                    review.sort == ReviewSort::NameAsc,
                    palette::ACCENT
                ))
                .on_press(Message::SetReviewSort(section, ReviewSort::NameAsc)),
            button(text("Count").size(11).font(FONT_MONO))
                .padding([5, 9])
                .style(tab_button_style(
                    review.sort == ReviewSort::CountDesc,
                    palette::ACCENT
                ))
                .on_press(Message::SetReviewSort(section, ReviewSort::CountDesc)),
            button(text("Select Safe Only").size(11))
                .padding([5, 9])
                .style(secondary_button_style)
                .on_press(Message::SelectSafeOnly(section)),
            button(text("Clear").size(11))
                .padding([5, 9])
                .style(secondary_button_style)
                .on_press(Message::ClearSelection(section)),
            button(text("Expand All").size(11))
                .padding([5, 9])
                .style(secondary_button_style)
                .on_press(Message::ExpandAllGroups(section)),
            button(text("Collapse All").size(11))
                .padding([5, 9])
                .style(secondary_button_style)
                .on_press(Message::CollapseAllGroups(section)),
        ]
        .spacing(6)
        .align_y(Alignment::Center);

        let groups = build_review_groups(&review.candidates, &review.filter, review.sort);

        let mut list = column![].spacing(8).padding(SCROLL_CONTENT_PAD);
        for err in &review.section_errors {
            list = list.push(
                container(
                    text(format!("▲ Section error: {err}"))
                        .size(12)
                        .font(FONT_MONO)
                        .color(palette::RISK_HIGH),
                )
                .padding(10)
                .width(Length::Fill)
                .style(card_style),
            );
        }

        if groups.is_empty() {
            let empty_msg = if review.filter.trim().is_empty() {
                "No cleanable items found in this scan."
            } else {
                "No items match your current filter."
            };
            list = list.push(
                container(text(empty_msg).size(14).color(palette::TEXT_SECONDARY))
                    .padding(24)
                    .width(Length::Fill)
                    .style(card_style),
            );
        }

        for group in groups {
            let actionable: Vec<&Candidate> = group
                .items
                .iter()
                .copied()
                .filter(|c| !c.report_only)
                .collect();
            let selected_in_group = actionable
                .iter()
                .filter(|c| review.selected.contains(&c.id))
                .count();
            let all_selected = !actionable.is_empty() && selected_in_group == actionable.len();
            let is_expanded = review.expanded_groups.contains(&group.rule_id);
            let chevron = if is_expanded { "▾" } else { "▸" };

            let count_badge = if selected_in_group == 0 {
                format!("0 / {}", group.items.len())
            } else if all_selected {
                format!("{} / {} all", selected_in_group, group.items.len())
            } else {
                format!("{} / {} partial", selected_in_group, group.items.len())
            };

            let rid_for_expand = group.rule_id.clone();
            let rid_for_toggle = group.rule_id.clone();

            let header = row![
                button(text(chevron).size(13).font(FONT_MONO))
                    .padding([3, 7])
                    .style(ghost_button_style)
                    .on_press(Message::ToggleGroupExpanded(section, rid_for_expand)),
                checkbox(all_selected).on_toggle(move |checked| {
                    Message::ToggleGroup(section, rid_for_toggle.clone(), checked)
                }),
                button(
                    row![
                        text(group.display_name)
                            .size(14)
                            .color(palette::TEXT_PRIMARY),
                        container(text(group.rule_id.clone()).size(11).font(FONT_MONO))
                            .padding([2, 6])
                            .style(mono_chip_style),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center)
                )
                .padding([2, 4])
                .style(ghost_button_style)
                .on_press(Message::ToggleGroupExpanded(section, group.rule_id.clone())),
                container(text("")).width(Length::Fill),
                container(text(count_badge).size(11).font(FONT_MONO))
                    .padding([2, 7])
                    .style(mono_chip_style),
                text(ByteSize::b(group.total_allocated).to_string())
                    .size(13)
                    .font(FONT_MONO)
                    .color(palette::TEXT_PRIMARY),
            ]
            .align_y(Alignment::Center)
            .spacing(8);

            let mut group_col = column![header].spacing(6);

            if is_expanded {
                group_col = group_col.push(divider());
                // Cap visible rows per group at 200 to keep layout snappy on huge caches.
                for c in group.items.iter().take(200) {
                    let checked = review.selected.contains(&c.id);
                    let id = c.id;
                    let short_path = format_compact_path(&c.path, 68);
                    let cb = if c.report_only {
                        path_tooltip(checkbox(false).label(short_path).font(FONT_MONO), &c.path)
                    } else {
                        path_tooltip(
                            checkbox(checked)
                                .label(short_path)
                                .font(FONT_MONO)
                                .on_toggle(move |v| Message::ToggleCandidate(section, id, v)),
                            &c.path,
                        )
                    };
                    group_col = group_col.push(
                        row![
                            container(cb).width(Length::Fill),
                            risk_badge(c.risk, c.report_only),
                            confidence_badge(c.confidence),
                            text(ByteSize::b(c.sizes.allocated).to_string())
                                .size(12)
                                .font(FONT_MONO)
                                .color(palette::TEXT_PRIMARY),
                        ]
                        .spacing(8)
                        .align_y(Alignment::Center),
                    );
                }
                if group.items.len() > 200 {
                    group_col = group_col.push(
                        text(format!(
                            "… and {} more items in {}",
                            group.items.len() - 200,
                            group.rule_id
                        ))
                        .size(11)
                        .font(FONT_MONO)
                        .color(palette::TEXT_SECONDARY),
                    );
                }
            }

            list = list.push(
                container(group_col)
                    .padding([10, 12])
                    .width(Length::Fill)
                    .style(card_style),
            );
        }

        column![
            summary_bar,
            quick_bar,
            scrollable(list).height(Length::Fill)
        ]
        .spacing(10)
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
    }

    fn view_done<'a>(
        &'a self,
        section: NavSection,
        accent: iced::Color,
        report: &'a ExecReport,
        guard_rejected: usize,
    ) -> Element<'a, Message> {
        let heading = if report.dry_run {
            "Dry-Run Simulation Complete"
        } else {
            "Cleanup Complete"
        };

        let done_progress = self
            .done_anim_start
            .map(|s| ease_out_cubic(s.elapsed().as_secs_f32() / 0.32))
            .unwrap_or(1.0);
        let completion_ring = canvas(CompletionRing {
            progress: done_progress,
        })
        .width(88)
        .height(88);

        let mut col = column![
            completion_ring,
            container(text("✓ COMPLETE").size(11).font(FONT_MONO))
                .padding([3, 10])
                .style(badge_style(palette::RISK_SAFE)),
            text(heading).size(22).color(palette::TEXT_PRIMARY),
            text(format!(
                "Session {} • {} succeeded, {} skipped, {} failed, {} guard-rejected • {}",
                report.session_id,
                report.succeeded,
                report.skipped,
                report.failed,
                guard_rejected,
                ByteSize::b(report.bytes_allocated),
            ))
            .size(13)
            .font(FONT_MONO)
            .color(palette::TEXT_SECONDARY),
        ]
        .spacing(10)
        .align_x(Alignment::Center);

        let mut actions = row![
            button(text("Done").size(14))
                .padding([8, 20])
                .style(primary_button_style(accent))
                .on_press(Message::ResetModule(section)),
        ]
        .spacing(10);

        if !report.dry_run && report.succeeded > 0 {
            actions = actions.push(
                button(text("View in Audit Log").size(14))
                    .padding([8, 16])
                    .style(secondary_button_style)
                    .on_press(Message::SelectNav(NavSection::AuditLog)),
            );
        }

        col = col.push(actions);

        container(container(col).padding(28).style(card_style))
            .width(Length::Fill)
            .height(Length::Fill)
            .center_x(Length::Fill)
            .center_y(Length::Fill)
            .into()
    }

    fn view_audit_log(&self) -> Element<'_, Message> {
        let header = row![
            column![
                text("Audit Log").size(26).color(palette::TEXT_PRIMARY),
                text("Append-only JSONL history of cleanup sessions with one-click Trash restore.")
                    .size(14)
                    .color(palette::TEXT_MUTED),
            ]
            .spacing(4)
            .width(Length::Fill),
            button(text("Refresh").size(13))
                .padding([8, 14])
                .style(secondary_button_style)
                .on_press(Message::RefreshAudit),
        ]
        .align_y(Alignment::Center);

        let mut list = column![].spacing(10).padding(SCROLL_CONTENT_PAD);
        if let Some(status) = &self.audit_status {
            list = list.push(
                container(text(status).size(13).color(palette::ACCENT_SMART))
                    .padding(10)
                    .width(Length::Fill)
                    .style(card_style),
            );
        }

        if self.audit_sessions.is_empty() {
            list = list.push(
                container(
                    text("No recorded cleanup sessions yet.")
                        .size(14)
                        .color(palette::TEXT_MUTED),
                )
                .padding(20)
                .width(Length::Fill)
                .style(card_style),
            );
        }

        for s in &self.audit_sessions {
            let sid = s.session_id.clone();
            let mut r = row![
                column![
                    text(format!("Session {}", s.session_id))
                        .size(13)
                        .font(FONT_MONO)
                        .color(palette::TEXT_PRIMARY),
                    text(format!(
                        "{} • {} items ({} succeeded, {} restorable) • {}",
                        s.latest_ts,
                        s.total_items,
                        s.succeeded,
                        s.restorable,
                        ByteSize::b(s.bytes_allocated),
                    ))
                    .size(12)
                    .font(FONT_MONO)
                    .color(palette::TEXT_SECONDARY),
                ]
                .spacing(4)
                .width(Length::Fill),
            ]
            .spacing(10)
            .align_y(Alignment::Center);

            if s.restorable > 0 {
                r = r.push(
                    button(text("Restore Session").size(13))
                        .padding([6, 12])
                        .style(primary_button_style(palette::ACCENT_SMART))
                        .on_press(Message::RestoreSession(sid)),
                );
            }

            list = list.push(
                container(r)
                    .padding(14)
                    .width(Length::Fill)
                    .style(card_style),
            );
        }

        column![header, scrollable(list).height(Length::Fill)]
            .spacing(16)
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    }

    fn view_settings(&self) -> Element<'_, Message> {
        let card = container(
            column![
                text("Deletion Safety Protocol")
                    .size(18)
                    .color(palette::TEXT_PRIMARY),
                divider(),
                row![
                    column![
                        text(if cfg!(target_os = "windows") {
                            "Default Action: Move to Windows Recycle Bin"
                        } else {
                            "Default Action: Move to macOS Trash"
                        })
                            .size(14)
                            .color(palette::TEXT_PRIMARY),
                        text("All Trash actions record their resultingItemURL in the audit log so sessions can be restored.")
                            .size(12)
                            .color(palette::TEXT_MUTED),
                    ]
                    .spacing(3)
                    .width(Length::Fill),
                    container(text("✓ Active").size(12))
                        .padding([3, 8])
                        .style(theme::badge_style(palette::RISK_SAFE)),
                ]
                .align_y(Alignment::Center),
                divider(),
                checkbox(self.allow_permanent_session)
                    .label("Allow permanent deletion for `delete`-action rules (this session only)")
                    .on_toggle(Message::TogglePermanentOptIn),
                text("Off by default every launch. When off, permanent-delete rules (such as Emptying Trash) are skipped safely.")
                    .size(12)
                    .color(palette::TEXT_MUTED),
                divider(),
                checkbox(self.dry_run_default)
                    .label("Dry-Run Default Mode (Clean buttons simulate without touching disk)")
                    .on_toggle(Message::ToggleDryRunDefault),
                text("You can also run a one-off simulation from any Review screen using Simulate (Dry-Run).")
                    .size(12)
                    .color(palette::TEXT_MUTED),
            ]
            .spacing(12),
        )
        .padding(20)
        .width(Length::Fill)
        .style(card_style);

        #[allow(unused_mut)]
        let mut cards = column![card].spacing(14).padding(SCROLL_CONTENT_PAD);

        #[cfg(target_os = "macos")]
        {
            let sound_card = container(
                column![
                    text("Feedback & Native Sound Effects")
                        .size(18)
                        .color(palette::TEXT_PRIMARY),
                    divider(),
                    row![
                        checkbox(self.settings.sound_effects)
                            .label("Play native macOS sound effects on scan/clean completion and errors")
                            .on_toggle(Message::ToggleSoundEffects),
                        container(text("")).width(Length::Fill),
                        button(text("Test Sound").size(12))
                            .padding([6, 12])
                            .style(secondary_button_style)
                            .on_press(Message::TestSound),
                    ]
                    .spacing(10)
                    .align_y(Alignment::Center),
                    text("Uses built-in AppKit NSSound cues (Glass, Hero, Basso) — zero bundled audio assets, persisted to settings.json.")
                        .size(12)
                        .font(FONT_MONO)
                        .color(palette::TEXT_SECONDARY),
                ]
                .spacing(12),
            )
            .padding(20)
            .width(Length::Fill)
            .style(card_style);

            let (login_label, login_color) = match self.login_item_state {
                LoginItemStatus::Enabled => ("✓ Enabled", palette::RISK_SAFE),
                LoginItemStatus::RequiresApproval => ("! Needs Approval", palette::RISK_REVIEW),
                LoginItemStatus::NotFound => ("Not Installed", palette::TEXT_SECONDARY),
                LoginItemStatus::NotRegistered => ("Not Registered", palette::TEXT_SECONDARY),
            };
            let mut menubar_col = column![
                row![
                    text("Menu Bar Monitor")
                        .size(18)
                        .color(palette::TEXT_PRIMARY)
                        .width(Length::Fill),
                    container(text(login_label).size(11).font(FONT_MONO))
                        .padding([2, 8])
                        .style(badge_style(login_color)),
                ]
                .align_y(Alignment::Center),
                divider(),
                row![
                    checkbox(self.settings.show_menubar)
                        .label("Show Menu Bar Monitor (auto-launch when RustyClean starts)")
                        .on_toggle(Message::ToggleShowMenubar),
                    container(text("")).width(Length::Fill),
                    button(text("Re-launch Menu Bar").size(12))
                        .padding([6, 12])
                        .style(secondary_button_style)
                        .on_press(Message::RelaunchMenubar),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
                checkbox(self.settings.launch_menubar_at_login)
                    .label("Launch Menu Bar at Login (SMAppService Login Item)")
                    .on_toggle(Message::ToggleLoginItem),
                text("Launches Contents/Library/LoginItems/RustyClean Menu.app automatically. Install RustyClean.app in /Applications for Login Item registration.")
                    .size(12)
                    .font(FONT_MONO)
                    .color(palette::TEXT_SECONDARY),
            ]
            .spacing(12);
            if let Some(note) = &self.menubar_note {
                menubar_col = menubar_col.push(
                    text(note)
                        .size(12)
                        .font(FONT_MONO)
                        .color(palette::ACCENT_HOVER),
                );
            }
            let menubar_card = container(menubar_col)
                .padding(20)
                .width(Length::Fill)
                .style(card_style);

            cards = cards.push(sound_card).push(menubar_card);
        }

        #[cfg(target_os = "windows")]
        {
            let tray_card = container(
                column![
                    row![
                        text("Windows System Tray")
                            .size(18)
                            .color(palette::TEXT_PRIMARY)
                            .width(Length::Fill),
                        container(text("✓ Active").size(11).font(FONT_MONO))
                            .padding([2, 8])
                            .style(badge_style(palette::RISK_SAFE)),
                    ]
                    .align_y(Alignment::Center),
                    divider(),
                    text("RustyClean Tray runs in the Windows notification area alongside the GUI for quick CPU/RAM status, Smart Care launch, and clean exit.")
                        .size(12)
                        .color(palette::TEXT_SECONDARY),
                ]
                .spacing(12),
            )
            .padding(20)
            .width(Length::Fill)
            .style(card_style);

            cards = cards.push(tray_card);
        }

        column![
            text("Settings").size(26).color(palette::TEXT_PRIMARY),
            text("100% offline, zero telemetry, safety-first defaults.")
                .size(14)
                .color(palette::TEXT_MUTED),
            scrollable(cards).height(Length::Fill),
        ]
        .spacing(14)
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
    }

    fn view_confirm_modal(&self, modal: &ConfirmModal) -> Element<'_, Message> {
        if modal.module == NavSection::Applications
            && let Some((app_name, cmd)) = &self.pending_win_uninstall
        {
            let card = container(
                column![
                    text("Confirm Application Uninstall")
                        .size(20)
                        .color(palette::TEXT_PRIMARY),
                    text(format!(
                        "Launch the registered Windows uninstaller for {app_name}?"
                    ))
                    .size(14)
                    .color(palette::TEXT_PRIMARY),
                    container(
                        text(cmd)
                            .size(11)
                            .font(FONT_MONO)
                            .color(palette::TEXT_SECONDARY)
                    )
                    .padding([6, 10])
                    .width(Length::Fill)
                    .style(mono_chip_style),
                    text("This opens the application's own interactive uninstaller so you can review and confirm every step.")
                        .size(12)
                        .color(palette::TEXT_MUTED),
                    row![
                        button(text("Cancel").size(14))
                            .padding([8, 18])
                            .style(secondary_button_style)
                            .on_press(Message::DismissConfirm),
                        button(text("Launch Uninstaller").size(14))
                            .padding([8, 18])
                            .style(danger_button_style)
                            .on_press(Message::ConfirmClean),
                    ]
                    .spacing(12),
                ]
                .spacing(12)
                .max_width(500),
            )
            .width(Length::Fixed(480.0))
            .padding(24)
            .style(modal_card_style);

            return container(card)
                .width(Length::Fill)
                .height(Length::Fill)
                .center_x(Length::Fill)
                .center_y(Length::Fill)
                .style(|_theme| container::Style {
                    background: Some(iced::Background::Color(iced::Color::from_rgba(
                        0.0, 0.0, 0.0, 0.60,
                    ))),
                    ..container::Style::default()
                })
                .into();
        }

        let supports_bypass = matches!(
            modal.module,
            NavSection::SmartCare | NavSection::Cleanup | NavSection::SpaceLens
        );
        let bypass = supports_bypass && self.modal_bypass_trash;

        let trash_full = if cfg!(target_os = "windows") {
            "Windows Recycle Bin"
        } else {
            "macOS Trash"
        };
        let trash_short = if cfg!(target_os = "windows") {
            "Recycle Bin"
        } else {
            "Trash"
        };
        let deleter_note = if cfg!(target_os = "windows") {
            "Selected items will be permanently removed via SafePermanentDeleter (never following symlinks or junctions) and logged as `delete`."
        } else {
            "Selected items will be permanently removed via SafePermanentDeleter (openat/unlinkat, never following symlinks) and logged as `delete`."
        };

        let mode_note = if bypass {
            deleter_note.to_string()
        } else if modal.permanent_enabled {
            format!(
                "Items with Trash action move to {trash_full}; `delete`-action items will be permanently removed."
            )
        } else {
            format!(
                "Selected items will be moved to {trash_full} and recorded in the Audit Log for restore."
            )
        };

        let mut col = column![
            text(if bypass {
                "Confirm Permanent Deletion"
            } else {
                "Confirm Cleanup"
            })
            .size(20)
            .color(if bypass {
                palette::RISK_HIGH
            } else {
                palette::TEXT_PRIMARY
            }),
            text(format!(
                "Proceed with {} selected items ({} allocated)?",
                modal.item_count,
                ByteSize::b(modal.allocated_bytes)
            ))
            .size(14)
            .font(FONT_MONO)
            .color(palette::TEXT_PRIMARY),
            text(mode_note).size(13).color(palette::TEXT_SECONDARY),
        ]
        .spacing(12)
        .max_width(500);

        if supports_bypass {
            col = col.push(divider()).push(
                checkbox(self.modal_bypass_trash)
                    .label(format!("Delete permanently (bypass {trash_short})"))
                    .on_toggle(Message::ToggleModalPermanent),
            );
            if bypass {
                col = col.push(
                    container(
                        text(format!(
                            "▲ Permanent deletion cannot be undone and cannot be restored from {trash_short} or the Audit Log."
                        ))
                        .size(12)
                        .color(palette::RISK_HIGH),
                    )
                    .padding(10)
                    .width(Length::Fill)
                    .style(|_theme| container::Style {
                        background: Some(iced::Background::Color(iced::Color {
                            a: 0.14,
                            ..palette::RISK_HIGH
                        })),
                        border: iced::Border {
                            color: palette::RISK_HIGH,
                            width: 1.0,
                            radius: 5.0.into(),
                        },
                        ..container::Style::default()
                    }),
                );
            }
        }

        let confirm_btn = if bypass {
            button(text("Delete Permanently").size(14))
                .padding([8, 18])
                .style(danger_button_style)
                .on_press(Message::ConfirmClean)
        } else {
            button(text(format!("Confirm & Move to {trash_short}")).size(14))
                .padding([8, 18])
                .style(primary_button_style(palette::RISK_SAFE))
                .on_press(Message::ConfirmClean)
        };

        col = col.push(
            row![
                button(text("Cancel").size(14))
                    .padding([8, 18])
                    .style(secondary_button_style)
                    .on_press(Message::DismissConfirm),
                confirm_btn,
            ]
            .spacing(12),
        );

        let card = container(col)
            .width(Length::Fixed(480.0))
            .padding(24)
            .style(modal_card_style);

        container(card)
            .width(Length::Fill)
            .height(Length::Fill)
            .center_x(Length::Fill)
            .center_y(Length::Fill)
            .style(|_theme| container::Style {
                background: Some(iced::Background::Color(iced::Color::from_rgba(
                    0.0, 0.0, 0.0, 0.60,
                ))),
                ..container::Style::default()
            })
            .into()
    }
}

/// Crisp 16×16 monochrome vector SVG icons for every sidebar navigation item.
fn nav_icon_svg(section: NavSection) -> &'static [u8] {
    match section {
        NavSection::SmartCare => br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="3"/><path d="M12 3v3M12 18v3M3 12h3M18 12h3"/></svg>"##,
        NavSection::Cleanup => br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 6h18"/><path d="M8 6V4h8v2"/><path d="M6 6l1 14h10l1-14"/><path d="M10 11v6M14 11v6"/></svg>"##,
        NavSection::SpaceLens => br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="9" cy="10" r="5"/><circle cx="17" cy="14" r="4"/><circle cx="10" cy="18" r="2.5"/></svg>"##,
        NavSection::Applications => br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg>"##,
        NavSection::MyClutter => br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="8" y="8" width="12" height="12" rx="1.5"/><path d="M16 8V5.5A1.5 1.5 0 0 0 14.5 4h-9A1.5 1.5 0 0 0 4 5.5v9A1.5 1.5 0 0 0 5.5 16H8"/></svg>"##,
        NavSection::Performance => br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M13 2L4 14h7l-1 8 9-12h-7z"/></svg>"##,
        NavSection::CloudPrivacy => br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M18 10h-1.26A8 8 0 1 0 9 20h9a5 5 0 0 0 0-10z"/></svg>"##,
        NavSection::Protection => br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9 12l2 2 4-4"/></svg>"##,
        NavSection::AuditLog => br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/><path d="M8 13h8M8 17h6"/></svg>"##,
        NavSection::Settings => br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>"##,
    }
}
