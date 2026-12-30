//! Applications GUI view: Uninstaller (with leftover confidence chips & graceful quit),
//! Orphans (aged ≥ 30d), and Updater (Homebrew + MAS badges + opt-in Sparkle feeds).

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use bytesize::ByteSize;
use cleaner_core::apps::AppEntry;
use cleaner_core::apps::leftovers::{LeftoverItem, OrphanItem};
use cleaner_core::apps::updater::{
    BrewOutdatedReport, SparkleUpdate, UpgradeStage, UpgradeStreamEvent,
};
use cleaner_core::model::Confidence;
use iced::widget::{button, checkbox, column, container, row, scrollable, text, text_input};
use iced::{Alignment, Element, Length};

use crate::theme::{
    FONT_MONO, SCROLL_CONTENT_PAD, badge_style, banner_warn_style, card_style, danger_button_style,
    elevated_card_style, mono_chip_style, nav_button_style, palette, primary_button_style,
    search_input_style, secondary_button_style, tab_button_style,
};
use crate::widgets::{
    confidence_badge, divider, format_compact_path, looks_like_error, path_tooltip, status_banner,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AppsTab {
    #[default]
    Uninstaller,
    Orphans,
    Updater,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AppsFilter {
    #[default]
    All,
    UserApps,
    System,
    Running,
}

#[derive(Debug, Clone)]
pub enum AppsMsg {
    SelectTab(AppsTab),
    SetSearch(String),
    SetFilter(AppsFilter),
    ScanApps,
    AppsLoaded(Vec<AppEntry>),
    SelectApp(usize),
    LeftoversLoaded(usize, Vec<LeftoverItem>),
    ToggleIncludeBundle(bool),
    ToggleLeftover(PathBuf, bool),
    QuitRunningApp(String),
    RequestUninstall,
    RequestWinUninstall(String, String),
    WinUninstallFinished(Result<String, String>),
    ScanOrphans,
    OrphansLoaded(Vec<OrphanItem>),
    ToggleOrphan(PathBuf, bool),
    RequestTrashOrphans,
    CheckBrewOutdated,
    ToggleGreedy(bool),
    BrewLoaded(Result<BrewOutdatedReport, String>),
    UpgradeBrew(Vec<String>),
    UpgradeStream(UpgradeStreamEvent),
    ToggleUpgradeLog,
    CancelUpgradeQueue,
    CheckSparkleOptIn,
    SparkleLoaded(Vec<SparkleUpdate>),
    OpenUrl(String),
    RevealPath(PathBuf),
}

#[derive(Debug, Default)]
pub struct AppsState {
    pub tab: AppsTab,
    pub loading: bool,
    pub apps: Vec<AppEntry>,
    pub search_query: String,
    pub filter: AppsFilter,
    pub selected_app: Option<usize>,
    pub leftovers: Vec<LeftoverItem>,
    pub include_bundle: bool,
    pub selected_leftovers: HashSet<PathBuf>,
    pub orphans: Vec<OrphanItem>,
    pub selected_orphans: HashSet<PathBuf>,
    pub brew_greedy: bool,
    pub brew_outdated: Option<BrewOutdatedReport>,
    pub updater_checking: bool,
    pub upgrade_active: bool,
    pub upgrade_current: Option<String>,
    pub upgrade_completed_count: usize,
    pub upgrade_total_count: usize,
    pub upgrade_stages: HashMap<String, UpgradeStage>,
    pub upgrade_log_lines: VecDeque<String>,
    pub upgrade_log_expanded: bool,
    pub upgrade_cancel: Option<Arc<AtomicBool>>,
    pub sparkle_updates: Vec<SparkleUpdate>,
    pub status_note: Option<String>,
}

impl AppsState {
    pub fn selected_app_entry(&self) -> Option<&AppEntry> {
        self.selected_app.and_then(|i| self.apps.get(i))
    }

    pub fn uninstall_selection_summary(&self) -> (usize, u64) {
        let mut count = 0usize;
        let mut bytes = 0u64;
        if self.include_bundle
            && let Some(app) = self.selected_app_entry()
            && !app.is_system
        {
            count += 1;
            bytes = bytes.saturating_add(app.size_allocated);
        }
        for l in &self.leftovers {
            if self.selected_leftovers.contains(&l.path) {
                count += 1;
                bytes = bytes.saturating_add(l.sizes.allocated);
            }
        }
        (count, bytes)
    }

    pub fn orphan_selection_summary(&self) -> (usize, u64) {
        let mut count = 0usize;
        let mut bytes = 0u64;
        for o in &self.orphans {
            if self.selected_orphans.contains(&o.path) {
                count += 1;
                bytes = bytes.saturating_add(o.sizes.allocated);
            }
        }
        (count, bytes)
    }

    pub fn view<'a, M: 'a + Clone>(
        &'a self,
        map_msg: impl Fn(AppsMsg) -> M + Copy + 'a,
    ) -> Element<'a, M> {
        let subtitle = if cfg!(target_os = "windows") {
            "Installed Windows applications (Registry & Microsoft Store) with version, publisher, uninstaller, and winget updates."
        } else {
            "Safe uninstaller with confidence-scored leftovers, orphan cleanup, and Homebrew / opt-in Sparkle updater."
        };
        let header = row![
            column![
                text("Applications").size(26).color(palette::TEXT_PRIMARY),
                text(subtitle).size(13).color(palette::TEXT_MUTED),
            ]
            .spacing(4)
            .width(Length::Fill),
            button(text("Uninstaller").size(13))
                .padding([6, 12])
                .style(tab_button_style(
                    self.tab == AppsTab::Uninstaller,
                    palette::ACCENT_SMART,
                ))
                .on_press(map_msg(AppsMsg::SelectTab(AppsTab::Uninstaller))),
            button(text("Orphans").size(13))
                .padding([6, 12])
                .style(tab_button_style(
                    self.tab == AppsTab::Orphans,
                    palette::ACCENT_SMART,
                ))
                .on_press(map_msg(AppsMsg::SelectTab(AppsTab::Orphans))),
            button(text("Updater").size(13))
                .padding([6, 12])
                .style(tab_button_style(
                    self.tab == AppsTab::Updater,
                    palette::ACCENT_SMART,
                ))
                .on_press(map_msg(AppsMsg::SelectTab(AppsTab::Updater))),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        let mut col = column![header]
            .spacing(12)
            .width(Length::Fill)
            .height(Length::Fill);

        if let Some(note) = &self.status_note {
            col = col.push(status_banner(note, looks_like_error(note)));
        }

        let body: Element<'a, M> = match self.tab {
            AppsTab::Uninstaller => self.view_uninstaller(map_msg),
            AppsTab::Orphans => self.view_orphans(map_msg),
            AppsTab::Updater => self.view_updater(map_msg),
        };

        col.push(body).into()
    }

    fn view_uninstaller<'a, M: 'a + Clone>(
        &'a self,
        map_msg: impl Fn(AppsMsg) -> M + Copy + 'a,
    ) -> Element<'a, M> {
        let needle = self.search_query.trim().to_ascii_lowercase();
        let filtered_apps: Vec<(usize, &AppEntry)> = self
            .apps
            .iter()
            .enumerate()
            .filter(|(_, app)| match self.filter {
                AppsFilter::All => true,
                AppsFilter::UserApps => !app.is_system,
                AppsFilter::System => app.is_system,
                AppsFilter::Running => app.running,
            })
            .filter(|(_, app)| {
                needle.is_empty()
                    || app.name.to_ascii_lowercase().contains(&needle)
                    || app.bundle_id.to_ascii_lowercase().contains(&needle)
            })
            .collect();

        let filter_pills = row![
            button(text("All").size(11))
                .padding([4, 8])
                .style(tab_button_style(
                    self.filter == AppsFilter::All,
                    palette::ACCENT
                ))
                .on_press(map_msg(AppsMsg::SetFilter(AppsFilter::All))),
            button(text("User Apps").size(11))
                .padding([4, 8])
                .style(tab_button_style(
                    self.filter == AppsFilter::UserApps,
                    palette::ACCENT
                ))
                .on_press(map_msg(AppsMsg::SetFilter(AppsFilter::UserApps))),
            button(text("System").size(11))
                .padding([4, 8])
                .style(tab_button_style(
                    self.filter == AppsFilter::System,
                    palette::ACCENT
                ))
                .on_press(map_msg(AppsMsg::SetFilter(AppsFilter::System))),
            button(text("Running").size(11))
                .padding([4, 8])
                .style(tab_button_style(
                    self.filter == AppsFilter::Running,
                    palette::ACCENT
                ))
                .on_press(map_msg(AppsMsg::SetFilter(AppsFilter::Running))),
        ]
        .spacing(5)
        .align_y(Alignment::Center);

        let search_placeholder = if cfg!(target_os = "windows") {
            "Search by name or publisher…"
        } else {
            "Search by name or bundle ID…"
        };

        let mut left = column![
            row![
                text(format!(
                    "Installed Apps ({}/{})",
                    filtered_apps.len(),
                    self.apps.len()
                ))
                .size(13)
                .font(FONT_MONO)
                .color(palette::TEXT_PRIMARY)
                .width(Length::Fill),
                button(
                    text(if self.loading {
                        "Scanning…"
                    } else {
                        "Scan Apps"
                    })
                    .size(12)
                )
                .padding([5, 10])
                .style(primary_button_style(palette::ACCENT_SMART))
                .on_press(map_msg(AppsMsg::ScanApps)),
            ]
            .align_y(Alignment::Center),
            text_input(search_placeholder, &self.search_query)
                .on_input(move |s| map_msg(AppsMsg::SetSearch(s)))
                .padding([6, 10])
                .size(12)
                .font(FONT_MONO)
                .style(search_input_style)
                .width(Length::Fill),
            filter_pills,
            divider(),
        ]
        .spacing(8);

        let mut list = column![].spacing(5).padding(SCROLL_CONTENT_PAD);
        for (idx, app) in filtered_apps {
            let active = self.selected_app == Some(idx);
            let sub = if cfg!(target_os = "windows") {
                format!(
                    "{} • {}",
                    truncate_name(&app.bundle_id, 22),
                    app.version.as_deref().unwrap_or("?")
                )
            } else {
                format!(
                    "{} • {}",
                    app.slices.label(),
                    app.version.as_deref().unwrap_or("?")
                )
            };
            let badge_count = usize::from(app.is_system || app.is_mas) + usize::from(app.running);
            let max_name_chars = match badge_count {
                0 => 26,
                1 => 18,
                _ => 13,
            };
            let display_name = truncate_name(&app.name, max_name_chars);
            let mut title_row = row![
                text(display_name)
                    .size(12)
                    .color(palette::TEXT_PRIMARY)
                    .width(Length::Fill),
            ]
            .spacing(5)
            .align_y(Alignment::Center);

            if app.is_system {
                title_row = title_row.push(
                    container(text("System").size(9))
                        .padding([2, 5])
                        .style(badge_style(palette::TEXT_SECONDARY)),
                );
            } else if app.is_mas {
                let store_label = if cfg!(target_os = "windows") {
                    "Store"
                } else {
                    "MAS"
                };
                title_row = title_row.push(
                    container(text(store_label).size(9))
                        .padding([2, 5])
                        .style(badge_style(palette::ACCENT_HOVER)),
                );
            }
            if app.running {
                title_row = title_row.push(
                    container(text("Running").size(9))
                        .padding([2, 5])
                        .style(badge_style(palette::RISK_REVIEW)),
                );
            }

            list = list.push(
                button(
                    column![title_row, text(sub).size(10).color(palette::TEXT_SECONDARY)]
                        .spacing(2)
                        .width(Length::Fill),
                )
                .width(Length::Fill)
                .padding([6, 8])
                .style(nav_button_style(active, palette::ACCENT_SMART))
                .on_press(map_msg(AppsMsg::SelectApp(idx))),
            );
        }
        left = left.push(scrollable(list).height(Length::Fill));

        let left_pane = container(left)
            .width(320)
            .height(Length::Fill)
            .padding(12)
            .style(card_style);

        let right_pane = self.view_app_detail(map_msg);

        row![left_pane, right_pane]
            .spacing(12)
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    }

    fn view_app_detail<'a, M: 'a + Clone>(
        &'a self,
        map_msg: impl Fn(AppsMsg) -> M + Copy + 'a,
    ) -> Element<'a, M> {
        let Some(app) = self.selected_app_entry() else {
            let empty_msg = if cfg!(target_os = "windows") {
                "Select an application to inspect its version, publisher, and install location."
            } else {
                "Select an application to inspect its Mach-O slices, Team ID, and Library leftovers."
            };
            return container(text(empty_msg).size(14).color(palette::TEXT_MUTED))
                .width(Length::Fill)
                .height(Length::Fill)
                .center_x(Length::Fill)
                .center_y(Length::Fill)
                .style(card_style)
                .into();
        };

        if cfg!(target_os = "windows") {
            return self.view_windows_app_detail(app, map_msg);
        }

        let (sel_count, sel_bytes) = self.uninstall_selection_summary();
        let origin_badge = if app.is_system {
            container(text("Protected System").size(11).font(FONT_MONO))
                .padding([2, 8])
                .style(badge_style(palette::TEXT_SECONDARY))
        } else if app.is_mas {
            container(text("App Store").size(11).font(FONT_MONO))
                .padding([2, 8])
                .style(badge_style(palette::ACCENT_HOVER))
        } else {
            container(text("User App").size(11).font(FONT_MONO))
                .padding([2, 8])
                .style(badge_style(palette::RISK_SAFE))
        };

        let mut actions = row![].spacing(8).align_y(Alignment::Center);
        if app.running && !app.is_system {
            actions = actions.push(
                button(text("Quit App").size(12))
                    .padding([6, 12])
                    .style(primary_button_style(palette::RISK_REVIEW))
                    .on_press(map_msg(AppsMsg::QuitRunningApp(app.bundle_id.clone()))),
            );
        }
        if !app.is_system && sel_count > 0 {
            actions = actions.push(
                button(
                    text(format!(
                        "Uninstall ({sel_count} • {})",
                        ByteSize::b(sel_bytes)
                    ))
                    .size(12),
                )
                .padding([6, 14])
                .style(danger_button_style)
                .on_press(map_msg(AppsMsg::RequestUninstall)),
            );
        }

        let header_card = container(
            column![
                row![
                    column![
                        row![
                            text(&app.name).size(20).color(palette::TEXT_PRIMARY),
                            container(
                                text(format!("v{}", app.version.as_deref().unwrap_or("?")))
                                    .size(11)
                                    .font(FONT_MONO)
                            )
                            .padding([2, 7])
                            .style(mono_chip_style),
                            origin_badge,
                        ]
                        .spacing(8)
                        .align_y(Alignment::Center),
                        text(&app.bundle_id)
                            .size(12)
                            .font(FONT_MONO)
                            .color(palette::TEXT_SECONDARY),
                    ]
                    .spacing(4)
                    .width(Length::Fill),
                    actions,
                ]
                .spacing(10)
                .align_y(Alignment::Center),
                divider(),
                row![
                    container(
                        text(format!("Arch: {}", app.slices.label()))
                            .size(11)
                            .font(FONT_MONO)
                    )
                    .padding([3, 8])
                    .style(mono_chip_style),
                    container(
                        text(format!(
                            "Team ID: {}",
                            app.team_id.as_deref().unwrap_or("None")
                        ))
                        .size(11)
                        .font(FONT_MONO)
                    )
                    .padding([3, 8])
                    .style(mono_chip_style),
                    container(
                        text(format!("Bundle: {}", ByteSize::b(app.size_allocated)))
                            .size(11)
                            .font(FONT_MONO)
                    )
                    .padding([3, 8])
                    .style(mono_chip_style),
                    container(
                        text(format!("Leftovers: {}", self.leftovers.len()))
                            .size(11)
                            .font(FONT_MONO)
                    )
                    .padding([3, 8])
                    .style(mono_chip_style),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            ]
            .spacing(10),
        )
        .padding(14)
        .width(Length::Fill)
        .style(elevated_card_style);

        let mut items = column![].spacing(8).padding(SCROLL_CONTENT_PAD);
        if app.is_system {
            items = items.push(
                container(
                    column![
                        text("🔒 Protected macOS System Application (Read-Only)")
                            .size(13)
                            .color(palette::RISK_REVIEW),
                        text("Uninstall is disabled by RustyClean's SafetyGuard because this bundle is part of macOS and protected by System Integrity Protection (SIP).")
                            .size(12)
                            .color(palette::TEXT_PRIMARY),
                    ]
                    .spacing(4),
                )
                .padding(12)
                .width(Length::Fill)
                .style(banner_warn_style),
            );
        } else {
            let compact_bundle = format_compact_path(&app.path, 44);
            items = items.push(
                container(
                    row![
                        checkbox(self.include_bundle)
                            .on_toggle(move |v| map_msg(AppsMsg::ToggleIncludeBundle(v))),
                        container(path_tooltip(
                            text(format!("App Bundle: {compact_bundle}"))
                                .size(12)
                                .font(FONT_MONO)
                                .color(palette::TEXT_PRIMARY),
                            &app.path,
                        ))
                        .width(Length::Fill),
                        confidence_badge(Confidence::High),
                        text(ByteSize::b(app.size_allocated).to_string())
                            .size(12)
                            .font(FONT_MONO)
                            .color(palette::TEXT_PRIMARY),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                )
                .padding([6, 10])
                .width(Length::Fill)
                .style(elevated_card_style),
            );
        }

        if !self.leftovers.is_empty() {
            items = items.push(divider()).push(
                text(format!(
                    "Discovered Library Leftovers ({})",
                    self.leftovers.len()
                ))
                .size(12)
                .font(FONT_MONO)
                .color(palette::TEXT_SECONDARY),
            );
        } else if !app.is_system {
            items = items.push(divider()).push(
                text("No additional Library leftovers discovered for this application.")
                    .size(12)
                    .color(palette::TEXT_SECONDARY),
            );
        }

        for l in &self.leftovers {
            let p = l.path.clone();
            let checked = self.selected_leftovers.contains(&l.path);
            let compact = format_compact_path(&l.path, 44);
            items = items.push(
                container(
                    row![
                        checkbox(checked)
                            .on_toggle(move |v| map_msg(AppsMsg::ToggleLeftover(p.clone(), v))),
                        container(path_tooltip(
                            text(compact)
                                .size(11)
                                .font(FONT_MONO)
                                .color(palette::TEXT_PRIMARY),
                            &l.path,
                        ))
                        .width(Length::Fill),
                        container(text(&l.category).size(10).font(FONT_MONO))
                            .padding([2, 6])
                            .style(mono_chip_style),
                        confidence_badge(l.confidence),
                        text(ByteSize::b(l.sizes.allocated).to_string())
                            .size(11)
                            .font(FONT_MONO)
                            .color(palette::TEXT_PRIMARY),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                )
                .padding([6, 10])
                .width(Length::Fill)
                .style(card_style),
            );
        }

        container(
            column![
                header_card,
                divider(),
                scrollable(items).height(Length::Fill)
            ]
            .spacing(10)
            .height(Length::Fill),
        )
        .width(Length::Fill)
        .height(Length::Fill)
        .padding(14)
        .style(card_style)
        .into()
    }

    fn view_windows_app_detail<'a, M: 'a + Clone>(
        &'a self,
        app: &'a AppEntry,
        map_msg: impl Fn(AppsMsg) -> M + Copy + 'a,
    ) -> Element<'a, M> {
        let origin_badge = if app.is_system {
            container(text("System").size(11).font(FONT_MONO))
                .padding([2, 8])
                .style(badge_style(palette::TEXT_SECONDARY))
        } else if app.is_mas {
            container(text("Microsoft Store").size(11).font(FONT_MONO))
                .padding([2, 8])
                .style(badge_style(palette::ACCENT_HOVER))
        } else {
            container(text("User App").size(11).font(FONT_MONO))
                .padding([2, 8])
                .style(badge_style(palette::RISK_SAFE))
        };

        let mut actions = row![].spacing(8).align_y(Alignment::Center);
        let has_location = !app.path.as_os_str().is_empty() && app.path.exists();
        if has_location {
            actions = actions.push(
                button(text("Reveal in Explorer").size(12))
                    .padding([6, 12])
                    .style(secondary_button_style)
                    .on_press(map_msg(AppsMsg::RevealPath(app.path.clone()))),
            );
        }
        if !app.is_system
            && let Some(cmd) = &app.uninstall_command
        {
            actions = actions.push(
                button(text("Uninstall").size(12))
                    .padding([6, 14])
                    .style(danger_button_style)
                    .on_press(map_msg(AppsMsg::RequestWinUninstall(
                        app.name.clone(),
                        cmd.clone(),
                    ))),
            );
        }

        let scope = app.build_version.as_deref().unwrap_or("Registry");
        let publisher = app.team_id.as_deref().unwrap_or("Unknown");
        let status_label = if app.running { "Running" } else { "Idle" };

        let header_card = container(
            column![
                row![
                    column![
                        row![
                            text(&app.name).size(20).color(palette::TEXT_PRIMARY),
                            container(
                                text(format!("v{}", app.version.as_deref().unwrap_or("?")))
                                    .size(11)
                                    .font(FONT_MONO)
                            )
                            .padding([2, 7])
                            .style(mono_chip_style),
                            origin_badge,
                        ]
                        .spacing(8)
                        .align_y(Alignment::Center),
                        text(publisher)
                            .size(12)
                            .font(FONT_MONO)
                            .color(palette::TEXT_SECONDARY),
                    ]
                    .spacing(4)
                    .width(Length::Fill),
                    actions,
                ]
                .spacing(10)
                .align_y(Alignment::Center),
                divider(),
                row![
                    container(text(format!("Source: {scope}")).size(11).font(FONT_MONO))
                        .padding([3, 8])
                        .style(mono_chip_style),
                    container(
                        text(format!("Status: {status_label}"))
                            .size(11)
                            .font(FONT_MONO)
                    )
                    .padding([3, 8])
                    .style(mono_chip_style),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            ]
            .spacing(10),
        )
        .padding(14)
        .width(Length::Fill)
        .style(elevated_card_style);

        let location_card = if !app.path.as_os_str().is_empty() {
            let path_display = app.path.display().to_string();
            container(
                column![
                    text("Install Location")
                        .size(12)
                        .color(palette::TEXT_SECONDARY),
                    text(path_display)
                        .size(12)
                        .font(FONT_MONO)
                        .color(palette::TEXT_PRIMARY),
                ]
                .spacing(4),
            )
            .padding(12)
            .width(Length::Fill)
            .style(elevated_card_style)
        } else {
            container(
                text("Install location is not recorded for this application.")
                    .size(12)
                    .color(palette::TEXT_MUTED),
            )
            .padding(12)
            .width(Length::Fill)
            .style(elevated_card_style)
        };

        let mut body = column![header_card, location_card].spacing(12);

        if app.is_system {
            body = body.push(
                container(
                    column![
                        text("Protected System Component (Read-Only)")
                            .size(13)
                            .color(palette::RISK_REVIEW),
                        text("Uninstall is disabled in RustyClean for Windows system components and shared runtimes. Manage these via Windows Settings → Apps → Installed Apps.")
                            .size(12)
                            .color(palette::TEXT_PRIMARY),
                    ]
                    .spacing(4),
                )
                .padding(12)
                .width(Length::Fill)
                .style(banner_warn_style),
            );
        } else if app.is_mas && app.uninstall_command.is_none() {
            body = body.push(
                container(
                    text("Microsoft Store / MSIX package — uninstall or reset via Windows Settings → Apps → Installed Apps.")
                        .size(12)
                        .color(palette::TEXT_MUTED),
                )
                .padding(12)
                .width(Length::Fill)
                .style(elevated_card_style),
            );
        } else if let Some(cmd) = &app.uninstall_command {
            body = body.push(
                container(
                    column![
                        text("Registered Uninstaller")
                            .size(12)
                            .color(palette::TEXT_SECONDARY),
                        text(cmd)
                            .size(11)
                            .font(FONT_MONO)
                            .color(palette::TEXT_MUTED),
                    ]
                    .spacing(4),
                )
                .padding(12)
                .width(Length::Fill)
                .style(elevated_card_style),
            );
        }

        container(body)
            .width(Length::Fill)
            .height(Length::Fill)
            .padding(14)
            .style(card_style)
            .into()
    }

    fn view_orphans<'a, M: 'a + Clone>(
        &'a self,
        map_msg: impl Fn(AppsMsg) -> M + Copy + 'a,
    ) -> Element<'a, M> {
        if cfg!(target_os = "windows") {
            return container(
                column![
                    text("Orphaned Leftovers").size(16).color(palette::TEXT_PRIMARY),
                    divider(),
                    container(
                        column![
                            text("Windows leftover scanning is not enabled yet.")
                                .size(14)
                                .color(palette::TEXT_PRIMARY),
                            text("Use Smart Care or Space Lens to inspect and clean AppData, Temp, and developer caches safely on Windows.")
                                .size(12)
                                .color(palette::TEXT_MUTED),
                        ]
                        .spacing(6),
                    )
                    .padding(16)
                    .width(Length::Fill)
                    .style(elevated_card_style),
                ]
                .spacing(12)
                .width(Length::Fill),
            )
            .width(Length::Fill)
            .height(Length::Fill)
            .padding(14)
            .style(card_style)
            .into();
        }
        let (sel_count, sel_bytes) = self.orphan_selection_summary();
        let mut bar = row![
            text(format!(
                "Orphaned Leftovers (aged ≥ 30d): {} found",
                self.orphans.len()
            ))
            .size(14)
            .color(palette::TEXT_PRIMARY)
            .width(Length::Fill),
            button(text("Scan Orphans").size(12))
                .padding([6, 12])
                .style(primary_button_style(palette::ACCENT_SMART))
                .on_press(map_msg(AppsMsg::ScanOrphans)),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        if sel_count > 0 {
            bar = bar.push(
                button(
                    text(format!(
                        "Trash Selected ({sel_count} • {})",
                        ByteSize::b(sel_bytes)
                    ))
                    .size(12),
                )
                .padding([6, 14])
                .style(danger_button_style)
                .on_press(map_msg(AppsMsg::RequestTrashOrphans)),
            );
        }

        let mut list = column![].spacing(6).padding(SCROLL_CONTENT_PAD);
        for o in &self.orphans {
            let p = o.path.clone();
            let checked = self.selected_orphans.contains(&o.path);
            let compact = format_compact_path(&o.path, 50);
            list = list.push(
                container(
                    row![
                        checkbox(checked)
                            .on_toggle(move |v| map_msg(AppsMsg::ToggleOrphan(p.clone(), v))),
                        column![
                            text(&o.bundle_id)
                                .size(12)
                                .font(FONT_MONO)
                                .color(palette::TEXT_PRIMARY),
                            path_tooltip(
                                text(compact)
                                    .size(11)
                                    .font(FONT_MONO)
                                    .color(palette::TEXT_SECONDARY),
                                &o.path,
                            ),
                        ]
                        .spacing(2)
                        .width(Length::Fill),
                        container(
                            text(format!("{}d old", o.age_days))
                                .size(10)
                                .font(FONT_MONO)
                        )
                        .padding([2, 6])
                        .style(mono_chip_style),
                        confidence_badge(o.confidence),
                        text(ByteSize::b(o.sizes.allocated).to_string())
                            .size(11)
                            .font(FONT_MONO)
                            .color(palette::TEXT_PRIMARY),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                )
                .padding([6, 10])
                .width(Length::Fill)
                .style(card_style),
            );
        }

        container(
            column![bar, divider(), scrollable(list).height(Length::Fill)]
                .spacing(10)
                .height(Length::Fill),
        )
        .width(Length::Fill)
        .height(Length::Fill)
        .padding(14)
        .style(card_style)
        .into()
    }

    fn view_upgrade_banner<'a, M: 'a + Clone>(
        &'a self,
        map_msg: impl Fn(AppsMsg) -> M + Copy + 'a,
    ) -> Option<Element<'a, M>> {
        if !self.upgrade_active && self.upgrade_log_lines.is_empty() {
            return None;
        }

        let log_btn_label = if self.upgrade_log_expanded {
            "Hide Log"
        } else {
            "Show Log"
        };

        let mut col = column![].spacing(8);

        if self.upgrade_active {
            let total = self.upgrade_total_count.max(1);
            let current_idx = (self.upgrade_completed_count + 1).min(total);
            let cur_name = self.upgrade_current.as_deref().unwrap_or("Preparing…");
            let cur_stage = self
                .upgrade_current
                .as_ref()
                .and_then(|id| self.upgrade_stages.get(id))
                .cloned()
                .unwrap_or(UpgradeStage::Downloading);
            let stage_frac = match cur_stage {
                UpgradeStage::Queued => 0.08,
                UpgradeStage::Downloading => 0.30,
                UpgradeStage::Installing => 0.65,
                UpgradeStage::Verifying => 0.90,
                UpgradeStage::Completed | UpgradeStage::Failed(_) => 1.0,
            };
            let pct = (((self.upgrade_completed_count as f32) + stage_frac) / (total as f32)
                * 100.0)
                .clamp(5.0, 100.0);

            let stage_color = match cur_stage {
                UpgradeStage::Queued => palette::TEXT_SECONDARY,
                UpgradeStage::Downloading => palette::ACCENT_HOVER,
                UpgradeStage::Installing => palette::RISK_REVIEW,
                UpgradeStage::Verifying | UpgradeStage::Completed => palette::RISK_SAFE,
                UpgradeStage::Failed(_) => palette::RISK_HIGH,
            };

            let hdr = row![
                container(text(cur_stage.label()).size(11).font(FONT_MONO))
                    .padding([2, 8])
                    .style(badge_style(stage_color)),
                text(format!("Upgrading {current_idx} / {total} — {cur_name}"))
                    .size(12)
                    .font(FONT_MONO)
                    .color(palette::TEXT_PRIMARY)
                    .width(Length::Fill),
                button(text(log_btn_label).size(11))
                    .padding([4, 10])
                    .style(secondary_button_style)
                    .on_press(map_msg(AppsMsg::ToggleUpgradeLog)),
                button(text("Cancel Queue").size(11))
                    .padding([4, 10])
                    .style(danger_button_style)
                    .on_press(map_msg(AppsMsg::CancelUpgradeQueue)),
            ]
            .spacing(8)
            .align_y(Alignment::Center);

            let bar = iced::widget::progress_bar(0.0..=100.0, pct)
                .girth(6)
                .length(Length::Fill);

            col = col.push(hdr).push(bar);
        } else {
            let hdr = row![
                text(format!(
                    "Last upgrade output ({} lines)",
                    self.upgrade_log_lines.len()
                ))
                .size(12)
                .color(palette::TEXT_SECONDARY)
                .width(Length::Fill),
                button(text(log_btn_label).size(11))
                    .padding([4, 10])
                    .style(secondary_button_style)
                    .on_press(map_msg(AppsMsg::ToggleUpgradeLog)),
            ]
            .spacing(8)
            .align_y(Alignment::Center);
            col = col.push(hdr);
        }

        if self.upgrade_log_expanded && !self.upgrade_log_lines.is_empty() {
            let log_text: String = self
                .upgrade_log_lines
                .iter()
                .cloned()
                .collect::<Vec<_>>()
                .join("\n");
            col = col.push(
                container(
                    scrollable(
                        text(log_text)
                            .size(10)
                            .font(FONT_MONO)
                            .color(palette::TEXT_SECONDARY),
                    )
                    .height(Length::Fixed(130.0)),
                )
                .padding(8)
                .width(Length::Fill)
                .style(card_style),
            );
        }

        Some(
            container(col)
                .padding(12)
                .width(Length::Fill)
                .style(elevated_card_style)
                .into(),
        )
    }

    fn stage_badge<'a, M: 'a>(&'a self, pkg_id: &str) -> Option<Element<'a, M>> {
        let stage = self.upgrade_stages.get(pkg_id)?;
        let color = match stage {
            UpgradeStage::Queued => palette::TEXT_SECONDARY,
            UpgradeStage::Downloading => palette::ACCENT_HOVER,
            UpgradeStage::Installing => palette::RISK_REVIEW,
            UpgradeStage::Verifying | UpgradeStage::Completed => palette::RISK_SAFE,
            UpgradeStage::Failed(_) => palette::RISK_HIGH,
        };
        Some(
            container(text(stage.label()).size(10).font(FONT_MONO))
                .padding([2, 7])
                .style(badge_style(color))
                .into(),
        )
    }

    fn view_updater<'a, M: 'a + Clone>(
        &'a self,
        map_msg: impl Fn(AppsMsg) -> M + Copy + 'a,
    ) -> Element<'a, M> {
        let busy = self.upgrade_active || self.updater_checking;

        if cfg!(target_os = "windows") {
            let check_btn = button(
                text(if self.updater_checking {
                    "Checking…"
                } else {
                    "Check winget Updates"
                })
                .size(12),
            )
            .padding([6, 12])
            .style(primary_button_style(palette::ACCENT_SMART));
            let check_btn = if busy {
                check_btn
            } else {
                check_btn.on_press(map_msg(AppsMsg::CheckBrewOutdated))
            };

            let controls = row![
                check_btn,
                text("Read-only check via Windows Package Manager (winget upgrade).")
                    .size(12)
                    .color(palette::TEXT_MUTED)
                    .width(Length::Fill),
            ]
            .spacing(10)
            .align_y(Alignment::Center);

            let mut list = column![].spacing(10).padding(SCROLL_CONTENT_PAD);
            if let Some(banner) = self.view_upgrade_banner(map_msg) {
                list = list.push(banner);
            }
            if let Some(rep) = &self.brew_outdated {
                let ids: Vec<String> = rep.formulae.iter().map(|f| f.name.clone()).collect();
                let mut hdr = row![
                    text(format!("winget Outdated Packages: {}", rep.formulae.len()))
                        .size(14)
                        .color(palette::TEXT_PRIMARY)
                        .width(Length::Fill),
                ]
                .align_y(Alignment::Center);

                if !ids.is_empty() {
                    let all_btn = button(text("Upgrade All").size(12))
                        .padding([5, 12])
                        .style(primary_button_style(palette::RISK_SAFE));
                    let all_btn = if busy {
                        all_btn
                    } else {
                        all_btn.on_press(map_msg(AppsMsg::UpgradeBrew(ids)))
                    };
                    hdr = hdr.push(all_btn);
                }
                list = list.push(hdr);

                if rep.formulae.is_empty() {
                    list = list.push(
                        text("All winget-managed packages are up to date.")
                            .size(12)
                            .color(palette::TEXT_MUTED),
                    );
                }

                for pkg in &rep.formulae {
                    let is_active = self.upgrade_current.as_deref() == Some(pkg.name.as_str());
                    let mut r = row![
                        text(&pkg.name)
                            .size(12)
                            .font(FONT_MONO)
                            .color(palette::TEXT_PRIMARY)
                            .width(Length::Fill),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center);

                    if let Some(badge) = self.stage_badge(&pkg.name) {
                        r = r.push(badge);
                    }

                    let upg_btn = button(text("Upgrade").size(11))
                        .padding([4, 10])
                        .style(secondary_button_style);
                    let upg_btn = if busy {
                        upg_btn
                    } else {
                        upg_btn.on_press(map_msg(AppsMsg::UpgradeBrew(vec![pkg.name.clone()])))
                    };

                    r = r
                        .push(
                            text(format!(
                                "{} → {}",
                                pkg.installed_versions.join(", "),
                                pkg.current_version
                            ))
                            .size(12)
                            .font(FONT_MONO)
                            .color(palette::TEXT_MUTED),
                        )
                        .push(upg_btn);

                    list = list.push(container(r).padding([8, 10]).width(Length::Fill).style(
                        if is_active {
                            elevated_card_style
                        } else {
                            card_style
                        },
                    ));
                }
            } else {
                list = list.push(
                    text("Click \"Check winget Updates\" to scan installed packages for newer versions.")
                        .size(12)
                        .color(palette::TEXT_MUTED),
                );
            }

            return container(
                column![controls, divider(), scrollable(list).height(Length::Fill)]
                    .spacing(10)
                    .height(Length::Fill),
            )
            .width(Length::Fill)
            .height(Length::Fill)
            .padding(14)
            .style(card_style)
            .into();
        }

        let check_btn = button(
            text(if self.updater_checking {
                "Checking…"
            } else {
                "Check Homebrew Outdated"
            })
            .size(12),
        )
        .padding([6, 12])
        .style(primary_button_style(palette::ACCENT_SMART));
        let check_btn = if busy {
            check_btn
        } else {
            check_btn.on_press(map_msg(AppsMsg::CheckBrewOutdated))
        };

        let controls = row![
            check_btn,
            checkbox(self.brew_greedy)
                .label("Include auto-updating casks (--greedy)")
                .on_toggle(move |v| map_msg(AppsMsg::ToggleGreedy(v))),
            container(text("")).width(Length::Fill),
            button(text("Check Sparkle Feeds (Opt-in Network)").size(12))
                .padding([6, 12])
                .style(secondary_button_style)
                .on_press(map_msg(AppsMsg::CheckSparkleOptIn)),
        ]
        .spacing(10)
        .align_y(Alignment::Center);

        let mut list = column![].spacing(10).padding(SCROLL_CONTENT_PAD);
        if let Some(banner) = self.view_upgrade_banner(map_msg) {
            list = list.push(banner);
        }
        if let Some(brew) = &self.brew_outdated {
            let mut names: Vec<String> = brew.formulae.iter().map(|f| f.name.clone()).collect();
            names.extend(brew.casks.iter().map(|c| c.name.clone()));

            let mut brew_hdr = row![
                text(format!(
                    "Homebrew Outdated: {} formulae, {} casks",
                    brew.formulae.len(),
                    brew.casks.len()
                ))
                .size(14)
                .color(palette::TEXT_PRIMARY)
                .width(Length::Fill),
            ]
            .align_y(Alignment::Center);

            if !names.is_empty() {
                let all_btn = button(text("Upgrade All").size(12))
                    .padding([5, 12])
                    .style(primary_button_style(palette::RISK_SAFE));
                let all_btn = if busy {
                    all_btn
                } else {
                    all_btn.on_press(map_msg(AppsMsg::UpgradeBrew(names)))
                };
                brew_hdr = brew_hdr.push(all_btn);
            }
            list = list.push(brew_hdr);

            for f in &brew.formulae {
                let is_active = self.upgrade_current.as_deref() == Some(f.name.as_str());
                let mut r = row![
                    text(format!("[formula] {}", f.name))
                        .size(13)
                        .color(palette::TEXT_PRIMARY)
                        .width(Length::Fill),
                ]
                .spacing(8)
                .align_y(Alignment::Center);
                if let Some(badge) = self.stage_badge(&f.name) {
                    r = r.push(badge);
                }
                let upg_btn = button(text("Upgrade").size(11))
                    .padding([4, 8])
                    .style(secondary_button_style);
                let upg_btn = if busy {
                    upg_btn
                } else {
                    upg_btn.on_press(map_msg(AppsMsg::UpgradeBrew(vec![f.name.clone()])))
                };
                r = r
                    .push(
                        text(format!(
                            "{} → {}",
                            f.installed_versions.join(", "),
                            f.current_version
                        ))
                        .size(12)
                        .color(palette::TEXT_MUTED),
                    )
                    .push(upg_btn);
                list = list.push(container(r).padding([6, 8]).width(Length::Fill).style(
                    if is_active {
                        elevated_card_style
                    } else {
                        card_style
                    },
                ));
            }
            for c in &brew.casks {
                let is_active = self.upgrade_current.as_deref() == Some(c.name.as_str());
                let mut r = row![
                    text(format!("[cask] {}", c.name))
                        .size(13)
                        .color(palette::TEXT_PRIMARY)
                        .width(Length::Fill),
                ]
                .spacing(8)
                .align_y(Alignment::Center);
                if let Some(badge) = self.stage_badge(&c.name) {
                    r = r.push(badge);
                }
                let upg_btn = button(text("Upgrade").size(11))
                    .padding([4, 8])
                    .style(secondary_button_style);
                let upg_btn = if busy {
                    upg_btn
                } else {
                    upg_btn.on_press(map_msg(AppsMsg::UpgradeBrew(vec![c.name.clone()])))
                };
                r = r
                    .push(
                        text(format!(
                            "{} → {}",
                            c.installed_versions.join(", "),
                            c.current_version
                        ))
                        .size(12)
                        .color(palette::TEXT_MUTED),
                    )
                    .push(upg_btn);
                list = list.push(container(r).padding([6, 8]).width(Length::Fill).style(
                    if is_active {
                        elevated_card_style
                    } else {
                        card_style
                    },
                ));
            }
        }

        if !self.sparkle_updates.is_empty() {
            list = list.push(divider());
            list = list.push(
                text(format!("Sparkle Updates ({})", self.sparkle_updates.len()))
                    .size(14)
                    .color(palette::TEXT_PRIMARY),
            );
            for s in &self.sparkle_updates {
                list = list.push(
                    row![
                        text(format!(
                            "{} ({} → {})",
                            s.app_name, s.current_version, s.latest_version
                        ))
                        .size(13)
                        .color(palette::TEXT_PRIMARY)
                        .width(Length::Fill),
                        button(text("Open Download URL").size(11))
                            .padding([4, 10])
                            .style(primary_button_style(palette::ACCENT_SMART))
                            .on_press(map_msg(AppsMsg::OpenUrl(s.download_url.clone()))),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                );
            }
        }

        let mas_apps: Vec<&AppEntry> = self.apps.iter().filter(|a| a.is_mas).collect();
        if !mas_apps.is_empty() {
            list = list.push(divider());
            list = list.push(
                text(format!(
                    "Mac App Store Apps ({} — Managed by App Store)",
                    mas_apps.len()
                ))
                .size(13)
                .color(palette::TEXT_MUTED),
            );
        }

        container(
            column![controls, divider(), scrollable(list).height(Length::Fill)]
                .spacing(10)
                .height(Length::Fill),
        )
        .width(Length::Fill)
        .height(Length::Fill)
        .padding(14)
        .style(card_style)
        .into()
    }
}

fn truncate_name(s: &str, max_chars: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max_chars || max_chars < 4 {
        s.to_string()
    } else {
        let head: String = chars[..max_chars - 1].iter().collect();
        format!("{head}…")
    }
}
