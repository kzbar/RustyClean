//! Protection GUI view: offline YARA-X Malware Scan, Persistence & Browser Extension Audit,
//! and safe `0700` Quarantine with one-click Restore. Zero telemetry or cloud uploads.

use std::collections::HashSet;
use std::path::PathBuf;

use bytesize::ByteSize;
use cleaner_protect::audit::{FindingSeverity, PersistenceAuditReport};
use cleaner_protect::quarantine::QuarantineSession;
use cleaner_protect::yara_scan::YaraScanReport;
use iced::widget::{button, checkbox, column, container, row, scrollable, text};
use iced::{Alignment, Element, Length};
use tokio_util::sync::CancellationToken;

use crate::theme::{
    FONT_MONO, SCROLL_CONTENT_PAD, badge_style, card_style, danger_button_style, palette,
    primary_button_style, secondary_button_style, tab_button_style,
};
use crate::widgets::{divider, format_compact_path, looks_like_error, path_tooltip, status_banner};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProtectTab {
    #[default]
    YaraScan,
    PersistenceAudit,
    Quarantine,
}

#[derive(Debug, Clone)]
pub enum ProtectMsg {
    SelectTab(ProtectTab),
    ScanYara(PathBuf),
    CancelScan,
    ScanProgress {
        items: u64,
        bytes: u64,
        current: Option<PathBuf>,
    },
    YaraLoaded(Result<YaraScanReport, String>),
    ToggleMatch(PathBuf, bool),
    RequestQuarantineSelected,
    QuarantineFinished(Result<String, String>),
    RunAudit,
    AuditLoaded(PersistenceAuditReport),
    LoadQuarantine,
    QuarantineListLoaded(Result<Vec<QuarantineSession>, String>),
    RestoreSession(String),
    RestoreFinished(Result<String, String>),
}

pub struct ProtectState {
    pub home: PathBuf,
    pub tab: ProtectTab,
    pub scanning: bool,
    pub scan_root: PathBuf,
    pub cancel: Option<CancellationToken>,
    pub progress_items: u64,
    pub progress_bytes: u64,
    pub progress_current: Option<PathBuf>,
    pub yara_report: Option<YaraScanReport>,
    pub selected_matches: HashSet<PathBuf>,
    pub audit_loading: bool,
    pub audit_report: Option<PersistenceAuditReport>,
    pub quarantine_sessions: Vec<QuarantineSession>,
    pub status_note: Option<String>,
}

impl ProtectState {
    pub fn new(home: PathBuf) -> Self {
        Self {
            scan_root: home.join("Downloads"),
            home,
            tab: ProtectTab::YaraScan,
            scanning: false,
            cancel: None,
            progress_items: 0,
            progress_bytes: 0,
            progress_current: None,
            yara_report: None,
            selected_matches: HashSet::new(),
            audit_loading: false,
            audit_report: None,
            quarantine_sessions: Vec::new(),
            status_note: None,
        }
    }

    pub fn selected_match_summary(&self) -> (usize, u64) {
        let mut count = 0usize;
        let mut bytes = 0u64;
        if let Some(rep) = &self.yara_report {
            for m in &rep.matches {
                if self.selected_matches.contains(&m.path) {
                    count += 1;
                    bytes = bytes.saturating_add(m.size_bytes);
                }
            }
        }
        (count, bytes)
    }

    pub fn view<'a, M: 'a + Clone>(
        &'a self,
        map_msg: impl Fn(ProtectMsg) -> M + Copy + 'a,
    ) -> Element<'a, M> {
        let subtitle = if cfg!(target_os = "windows") {
            "100% offline local YARA-X threat scan, persistence audit, and reversible isolated quarantine."
        } else {
            "100% offline local YARA-X threat scan, persistence & code-signing audit, and reversible 0700 quarantine."
        };
        let header = row![
            column![
                text("Protection").size(26).color(palette::TEXT_PRIMARY),
                text(subtitle).size(13).color(palette::TEXT_MUTED),
            ]
            .spacing(4)
            .width(Length::Fill),
            button(text("Malware / YARA").size(13))
                .padding([6, 12])
                .style(tab_button_style(
                    self.tab == ProtectTab::YaraScan,
                    palette::ACCENT_SMART,
                ))
                .on_press(map_msg(ProtectMsg::SelectTab(ProtectTab::YaraScan))),
            button(text("Persistence Audit").size(13))
                .padding([6, 12])
                .style(tab_button_style(
                    self.tab == ProtectTab::PersistenceAudit,
                    palette::ACCENT_SMART,
                ))
                .on_press(map_msg(ProtectMsg::SelectTab(ProtectTab::PersistenceAudit))),
            button(text("Quarantine").size(13))
                .padding([6, 12])
                .style(tab_button_style(
                    self.tab == ProtectTab::Quarantine,
                    palette::ACCENT_SMART,
                ))
                .on_press(map_msg(ProtectMsg::SelectTab(ProtectTab::Quarantine))),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        let rules_hint = if cfg!(target_os = "windows") {
            "Zero cloud uploads or telemetry • Custom rules: %LOCALAPPDATA%\\RustyClean\\yara.d\\"
        } else {
            "Zero cloud uploads or telemetry • Custom rules: ~/Library/Application Support/RustyClean/yara.d/"
        };
        let offline_badge = container(
            row![
                container(text("OFFLINE ONLY").size(11))
                    .padding([2, 8])
                    .style(badge_style(palette::RISK_SAFE)),
                text(rules_hint).size(12).color(palette::TEXT_MUTED),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
        )
        .padding([8, 12])
        .width(Length::Fill)
        .style(card_style);

        let mut col = column![header, offline_badge]
            .spacing(12)
            .width(Length::Fill)
            .height(Length::Fill);

        if let Some(note) = &self.status_note {
            col = col.push(status_banner(note, looks_like_error(note)));
        }

        let body: Element<'a, M> = match self.tab {
            ProtectTab::YaraScan => self.view_yara(map_msg),
            ProtectTab::PersistenceAudit => self.view_audit(map_msg),
            ProtectTab::Quarantine => self.view_quarantine(map_msg),
        };

        col.push(body).into()
    }

    fn view_yara<'a, M: 'a + Clone>(
        &'a self,
        map_msg: impl Fn(ProtectMsg) -> M + Copy + 'a,
    ) -> Element<'a, M> {
        let (sel_count, sel_bytes) = self.selected_match_summary();
        let downloads = self.home.join("Downloads");
        let desktop = self.home.join("Desktop");
        let documents = self.home.join("Documents");

        let mut bar = row![].spacing(8).align_y(Alignment::Center);
        if self.scanning {
            bar = bar
                .push(
                    button(text("Cancel Scan").size(12))
                        .padding([6, 12])
                        .style(danger_button_style)
                        .on_press(map_msg(ProtectMsg::CancelScan)),
                )
                .push(
                    text(format!(
                        "Scanning {}… ({} items • {})",
                        self.scan_root.display(),
                        self.progress_items,
                        ByteSize::b(self.progress_bytes),
                    ))
                    .size(12)
                    .color(palette::ACCENT_SMART),
                );
        } else {
            bar = bar
                .push(
                    button(text("Scan ~/Downloads").size(12))
                        .padding([6, 12])
                        .style(primary_button_style(palette::ACCENT_SMART))
                        .on_press(map_msg(ProtectMsg::ScanYara(downloads))),
                )
                .push(
                    button(text("Scan ~/Desktop").size(12))
                        .padding([6, 10])
                        .style(secondary_button_style)
                        .on_press(map_msg(ProtectMsg::ScanYara(desktop))),
                )
                .push(
                    button(text("Scan ~/Documents").size(12))
                        .padding([6, 10])
                        .style(secondary_button_style)
                        .on_press(map_msg(ProtectMsg::ScanYara(documents))),
                );
        }

        bar = bar.push(container(text("")).width(Length::Fill));

        if sel_count > 0 {
            bar = bar.push(
                button(
                    text(format!(
                        "Quarantine Selected ({sel_count} • {})",
                        ByteSize::b(sel_bytes)
                    ))
                    .size(12),
                )
                .padding([6, 14])
                .style(danger_button_style)
                .on_press(map_msg(ProtectMsg::RequestQuarantineSelected)),
            );
        }

        let mut list = column![].spacing(10).padding(SCROLL_CONTENT_PAD);
        if self.scanning {
            let cur_line = self
                .progress_current
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default();
            list = list.push(
                container(
                    column![
                        text(format!("YARA-X Scanning {}…", self.scan_root.display()))
                            .size(16)
                            .color(palette::TEXT_PRIMARY),
                        text(format!(
                            "{} items examined • {}",
                            self.progress_items,
                            ByteSize::b(self.progress_bytes)
                        ))
                        .size(13)
                        .color(palette::TEXT_PRIMARY),
                        text(cur_line).size(11).color(palette::TEXT_MUTED),
                        button(text("Cancel Scan").size(12))
                            .padding([6, 16])
                            .style(danger_button_style)
                            .on_press(map_msg(ProtectMsg::CancelScan)),
                    ]
                    .spacing(8)
                    .align_x(Alignment::Center),
                )
                .padding(24)
                .width(Length::Fill)
                .align_x(Alignment::Center)
                .style(card_style),
            );
        } else if let Some(rep) = &self.yara_report {
            list = list.push(
                text(format!(
                    "{} rule source(s) • {} files scanned • {} skipped • {} match(es)",
                    rep.rule_sources_loaded,
                    rep.files_scanned,
                    rep.files_skipped,
                    rep.matches.len()
                ))
                .size(12)
                .color(palette::TEXT_MUTED),
            );
            if rep.matches.is_empty() {
                list = list.push(
                    container(
                        column![
                            text(if rep.cancelled {
                                "Scan cancelled before completion"
                            } else {
                                "No YARA threats detected"
                            })
                            .size(16)
                            .color(palette::RISK_SAFE),
                            text(format!(
                                "Scanned {} files in {} with {} offline rule source(s).",
                                rep.files_scanned,
                                rep.root.display(),
                                rep.rule_sources_loaded
                            ))
                            .size(12)
                            .color(palette::TEXT_MUTED),
                        ]
                        .spacing(6)
                        .align_x(Alignment::Center),
                    )
                    .padding(24)
                    .width(Length::Fill)
                    .align_x(Alignment::Center)
                    .style(card_style),
                );
            }
            for m in &rep.matches {
                let checked = self.selected_matches.contains(&m.path);
                let p = m.path.clone();
                let sev_color = if m.severity.eq_ignore_ascii_case("high") {
                    palette::RISK_HIGH
                } else {
                    palette::RISK_REVIEW
                };
                let compact = format_compact_path(&m.path, 62);
                let cb = path_tooltip(
                    checkbox(checked)
                        .label(compact)
                        .font(FONT_MONO)
                        .on_toggle(move |v| map_msg(ProtectMsg::ToggleMatch(p.clone(), v))),
                    &m.path,
                );
                list = list.push(
                    container(
                        row![
                            container(cb).width(Length::Fill),
                            container(text(m.severity.to_uppercase()).size(11))
                                .padding([2, 6])
                                .style(badge_style(sev_color)),
                            text(m.rules.join(", "))
                                .size(12)
                                .color(palette::TEXT_PRIMARY),
                            text(ByteSize::b(m.size_bytes).to_string())
                                .size(12)
                                .color(palette::TEXT_MUTED),
                        ]
                        .spacing(8)
                        .align_y(Alignment::Center),
                    )
                    .padding(10)
                    .width(Length::Fill)
                    .style(card_style),
                );
            }
        } else {
            list = list.push(
                container(
                    column![
                        text("Ready for offline YARA-X scan")
                            .size(16)
                            .color(palette::TEXT_PRIMARY),
                        text(if cfg!(target_os = "windows") {
                            "Select a folder above to scan with embedded offline rules + any custom .yar/.yara files in yara.d\\."
                        } else {
                            "Select a folder above to scan with embedded macOS rules + any custom .yar/.yara files in yara.d/."
                        })
                            .size(12)
                            .color(palette::TEXT_MUTED),
                    ]
                    .spacing(6)
                    .align_x(Alignment::Center),
                )
                .padding(24)
                .width(Length::Fill)
                .align_x(Alignment::Center)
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

    fn view_audit<'a, M: 'a + Clone>(
        &'a self,
        map_msg: impl Fn(ProtectMsg) -> M + Copy + 'a,
    ) -> Element<'a, M> {
        let audit_btn = button(
            text(if self.audit_loading {
                "Auditing…"
            } else {
                "Run Persistence Audit"
            })
            .size(12),
        )
        .padding([6, 12])
        .style(primary_button_style(palette::ACCENT_SMART));
        let audit_btn = if self.audit_loading {
            audit_btn
        } else {
            audit_btn.on_press(map_msg(ProtectMsg::RunAudit))
        };

        let bar = row![audit_btn, container(text("")).width(Length::Fill),]
            .spacing(8)
            .align_y(Alignment::Center);

        let mut list = column![].spacing(10).padding(SCROLL_CONTENT_PAD);
        if let Some(rep) = &self.audit_report {
            let summary = if cfg!(target_os = "windows") || rep.tcc_skipped == 0 {
                format!(
                    "{} launch items • {} shell files • {} cron entries • {} finding(s) • {} browser extension(s)",
                    rep.launch_items_checked,
                    rep.shell_files_checked,
                    rep.cron_entries_checked,
                    rep.findings.len(),
                    rep.browser_extensions.len(),
                )
            } else {
                format!(
                    "{} launch items • {} shell files • {} cron entries • {} finding(s) • {} browser extension(s) ({} TCC skipped)",
                    rep.launch_items_checked,
                    rep.shell_files_checked,
                    rep.cron_entries_checked,
                    rep.findings.len(),
                    rep.browser_extensions.len(),
                    rep.tcc_skipped,
                )
            };
            list = list.push(text(summary).size(12).color(palette::TEXT_MUTED));

            if rep.findings.is_empty() {
                list = list.push(
                    container(
                        text("No suspicious persistence items detected.")
                            .size(14)
                            .color(palette::RISK_SAFE),
                    )
                    .padding(16)
                    .width(Length::Fill)
                    .style(card_style),
                );
            } else {
                for f in &rep.findings {
                    let color = match f.severity {
                        FindingSeverity::High => palette::RISK_HIGH,
                        FindingSeverity::Medium => palette::RISK_REVIEW,
                        FindingSeverity::Low => palette::ACCENT_CLEANUP,
                    };
                    list = list.push(
                        container(
                            column![
                                row![
                                    container(text(f.severity.label()).size(11))
                                        .padding([2, 6])
                                        .style(badge_style(color)),
                                    container(text(f.category.label()).size(11))
                                        .padding([2, 6])
                                        .style(badge_style(palette::TEXT_MUTED)),
                                    text(&f.title).size(13).color(palette::TEXT_PRIMARY),
                                ]
                                .spacing(8)
                                .align_y(Alignment::Center),
                                text(&f.reason).size(12).color(palette::TEXT_PRIMARY),
                                path_tooltip(
                                    text(format_compact_path(&f.path, 72))
                                        .size(11)
                                        .font(FONT_MONO)
                                        .color(palette::TEXT_SECONDARY),
                                    &f.path,
                                ),
                            ]
                            .spacing(4),
                        )
                        .padding(10)
                        .width(Length::Fill)
                        .style(card_style),
                    );
                }
            }

            if !rep.browser_extensions.is_empty() {
                list = list.push(divider());
                list = list.push(
                    text(format!(
                        "Installed Browser Extensions ({} — read-only inventory)",
                        rep.browser_extensions.len()
                    ))
                    .size(14)
                    .color(palette::TEXT_PRIMARY),
                );
                for ext in rep.browser_extensions.iter().take(60) {
                    let perms = if ext.broad_permissions.is_empty() {
                        "Standard permissions".to_string()
                    } else {
                        format!("Broad: {}", ext.broad_permissions.join(", "))
                    };
                    list = list.push(
                        row![
                            text(format!("{} ({})", ext.name, ext.version))
                                .size(12)
                                .color(palette::TEXT_PRIMARY)
                                .width(Length::Fill),
                            text(format!("{} • {}", ext.browser, ext.profile))
                                .size(11)
                                .color(palette::TEXT_MUTED),
                            container(text(perms).size(11))
                                .padding([2, 6])
                                .style(badge_style(if ext.broad_permissions.is_empty() {
                                    palette::RISK_SAFE
                                } else {
                                    palette::RISK_REVIEW
                                })),
                        ]
                        .spacing(8)
                        .align_y(Alignment::Center),
                    );
                }
            }
        } else {
            list = list.push(
                container(
                    text("Click \"Run Persistence Audit\" to inspect LaunchAgents, LaunchDaemons, cron, shell startup files, and browser extensions.")
                        .size(12)
                        .color(palette::TEXT_MUTED),
                )
                .padding(18)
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

    fn view_quarantine<'a, M: 'a + Clone>(
        &'a self,
        map_msg: impl Fn(ProtectMsg) -> M + Copy + 'a,
    ) -> Element<'a, M> {
        let bar = row![
            button(text("Refresh Quarantine").size(12))
                .padding([6, 12])
                .style(secondary_button_style)
                .on_press(map_msg(ProtectMsg::LoadQuarantine)),
            text(if cfg!(target_os = "windows") {
                "Isolated quarantine storage — items are never executed and can be restored in one click."
            } else {
                "0700 isolated storage — items are never executed and can be restored in one click."
            })
            .size(12)
            .color(palette::TEXT_MUTED),
            container(text("")).width(Length::Fill),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        let mut list = column![].spacing(10).padding(SCROLL_CONTENT_PAD);
        if self.quarantine_sessions.is_empty() {
            list = list.push(
                container(
                    text("Quarantine is empty.")
                        .size(14)
                        .color(palette::TEXT_MUTED),
                )
                .padding(18)
                .width(Length::Fill)
                .style(card_style),
            );
        } else {
            for s in &self.quarantine_sessions {
                let sid = s.session_id.clone();
                let mut scol = column![
                    row![
                        text(format!("Session {} ({})", s.session_id, s.created_at))
                            .size(13)
                            .color(palette::TEXT_PRIMARY)
                            .width(Length::Fill),
                        button(text("Restore Session").size(12))
                            .padding([4, 12])
                            .style(primary_button_style(palette::RISK_SAFE))
                            .on_press(map_msg(ProtectMsg::RestoreSession(sid))),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                    divider(),
                ]
                .spacing(6);

                for it in &s.items {
                    scol = scol.push(
                        row![
                            text(it.original_path.display().to_string())
                                .size(12)
                                .color(palette::TEXT_PRIMARY)
                                .width(Length::Fill),
                            text(&it.reason).size(11).color(palette::TEXT_MUTED),
                            text(ByteSize::b(it.size_bytes).to_string())
                                .size(12)
                                .color(palette::TEXT_PRIMARY),
                        ]
                        .spacing(8)
                        .align_y(Alignment::Center),
                    );
                }

                list = list.push(
                    container(scol)
                        .padding(12)
                        .width(Length::Fill)
                        .style(card_style),
                );
            }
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
}
