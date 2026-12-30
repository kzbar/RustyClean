//! Cloud & Privacy GUI view: Cloud Storage (evict-only protocol, Local/Cloud-only/Not Uploaded
//! badges, client cache cleanup when closed) and Browser Privacy (file-level cleanup with
//! running-browser guard banners and Safe/Review risk chips).

use std::collections::HashSet;
use std::path::PathBuf;

use bytesize::ByteSize;
use cleaner_core::cloud_privacy::cloud::{CloudReport, CloudSyncStatus};
use cleaner_core::cloud_privacy::privacy::BrowserPrivacyReport;
use iced::widget::{button, checkbox, column, container, row, scrollable, text};
use iced::{Alignment, Element, Length};

use crate::theme::{
    FONT_MONO, SCROLL_CONTENT_PAD, badge_style, banner_warn_style, card_style, danger_button_style,
    mono_chip_style, palette, primary_button_style, secondary_button_style, tab_button_style,
};
use crate::widgets::{
    divider, format_compact_path, looks_like_error, path_tooltip, risk_badge, status_banner,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CloudPrivacyTab {
    #[default]
    CloudStorage,
    BrowserPrivacy,
}

#[derive(Debug, Clone)]
pub enum CloudPrivacyMsg {
    SelectTab(CloudPrivacyTab),
    ScanCloud,
    CloudLoaded(CloudReport),
    RequestEvict(PathBuf, PathBuf), // (path, root)
    EvictFinished(Result<String, String>),
    RevealInFinder(PathBuf),
    ScanPrivacy,
    PrivacyLoaded(BrowserPrivacyReport),
    TogglePrivacyItem(PathBuf, bool),
    RequestCleanPrivacy,
}

#[derive(Debug, Default)]
pub struct CloudPrivacyState {
    pub tab: CloudPrivacyTab,
    pub scanning: bool,
    pub cloud: Option<CloudReport>,
    pub privacy: Option<BrowserPrivacyReport>,
    pub selected_privacy: HashSet<PathBuf>,
    pub status_note: Option<String>,
}

impl CloudPrivacyState {
    pub fn privacy_selection_summary(&self) -> (usize, u64) {
        let mut count = 0usize;
        let mut bytes = 0u64;
        if let Some(rep) = &self.privacy {
            for item in &rep.items {
                if !item.browser_running && self.selected_privacy.contains(&item.path) {
                    count += 1;
                    bytes = bytes.saturating_add(item.sizes.allocated);
                }
            }
        }
        (count, bytes)
    }

    pub fn view<'a, M: 'a + Clone>(
        &'a self,
        map_msg: impl Fn(CloudPrivacyMsg) -> M + Copy + 'a,
    ) -> Element<'a, M> {
        let header = row![
            column![
                text("Cloud & Privacy").size(26).color(palette::TEXT_PRIMARY),
                text("Evict synced local cloud copies safely (never deletes unsynced files) and clean file-level browser artifacts.")
                    .size(13)
                    .color(palette::TEXT_MUTED),
            ]
            .spacing(4)
            .width(Length::Fill),
            button(text("Cloud Storage").size(13))
                .padding([6, 12])
                .style(tab_button_style(
                    self.tab == CloudPrivacyTab::CloudStorage,
                    palette::ACCENT_SMART,
                ))
                .on_press(map_msg(CloudPrivacyMsg::SelectTab(
                    CloudPrivacyTab::CloudStorage
                ))),
            button(text("Browser Privacy").size(13))
                .padding([6, 12])
                .style(tab_button_style(
                    self.tab == CloudPrivacyTab::BrowserPrivacy,
                    palette::ACCENT_SMART,
                ))
                .on_press(map_msg(CloudPrivacyMsg::SelectTab(
                    CloudPrivacyTab::BrowserPrivacy
                ))),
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
            CloudPrivacyTab::CloudStorage => self.view_cloud(map_msg),
            CloudPrivacyTab::BrowserPrivacy => self.view_privacy(map_msg),
        };

        col.push(body).into()
    }

    fn view_cloud<'a, M: 'a + Clone>(
        &'a self,
        map_msg: impl Fn(CloudPrivacyMsg) -> M + Copy + 'a,
    ) -> Element<'a, M> {
        let scan_cloud_btn = button(
            text(if self.scanning {
                "Scanning…"
            } else {
                "Scan Cloud Roots"
            })
            .size(12),
        )
        .padding([6, 12])
        .style(primary_button_style(palette::ACCENT_SMART));
        let scan_cloud_btn = if self.scanning {
            scan_cloud_btn
        } else {
            scan_cloud_btn.on_press(map_msg(CloudPrivacyMsg::ScanCloud))
        };

        let bar = row![
            text("Cloud Storage (Evict-Only — unsynced items are strictly locked)")
                .size(13)
                .color(palette::TEXT_PRIMARY)
                .width(Length::Fill),
            scan_cloud_btn,
        ]
        .align_y(Alignment::Center);

        let mut list = column![].spacing(8).padding(SCROLL_CONTENT_PAD);
        if let Some(rep) = &self.cloud {
            let cloud_summary = if cfg!(target_os = "windows") || rep.skipped_tcc == 0 {
                format!(
                    "{} cloud root(s) • {} evictable • {} locked unsynced",
                    rep.roots.len(),
                    ByteSize::b(rep.evictable_bytes),
                    rep.locked_unsynced_count,
                )
            } else {
                format!(
                    "{} cloud root(s) • {} evictable • {} locked unsynced • {} TCC skipped",
                    rep.roots.len(),
                    ByteSize::b(rep.evictable_bytes),
                    rep.locked_unsynced_count,
                    rep.skipped_tcc,
                )
            };
            list = list.push(text(cloud_summary).size(12).color(palette::TEXT_MUTED));

            for item in rep.items.iter().take(120) {
                let status_color = match item.status {
                    CloudSyncStatus::LocalSynced => palette::RISK_SAFE,
                    CloudSyncStatus::CloudOnly => palette::ACCENT_SMART,
                    CloudSyncStatus::NotUploaded | CloudSyncStatus::UploadError => {
                        palette::RISK_REVIEW
                    }
                };
                let mut r = row![
                    column![
                        text(item.path.display().to_string())
                            .size(12)
                            .color(palette::TEXT_PRIMARY),
                        text(format!(
                            "{} • {} local",
                            item.provider.label(),
                            ByteSize::b(item.sizes.allocated)
                        ))
                        .size(11)
                        .color(palette::TEXT_MUTED),
                    ]
                    .spacing(2)
                    .width(Length::Fill),
                    container(text(item.status.label()).size(11))
                        .padding([2, 8])
                        .style(badge_style(status_color)),
                ]
                .spacing(8)
                .align_y(Alignment::Center);

                if item.actionable_evict {
                    r = r.push(
                        button(text("Evict Local Copy").size(11))
                            .padding([4, 10])
                            .style(primary_button_style(palette::ACCENT_SMART))
                            .on_press(map_msg(CloudPrivacyMsg::RequestEvict(
                                item.path.clone(),
                                item.root.clone(),
                            ))),
                    );
                } else {
                    let fm = if cfg!(target_os = "windows") {
                        "Explorer"
                    } else {
                        "Finder"
                    };
                    r = r.push(
                        button(text(fm).size(11))
                            .padding([4, 8])
                            .style(secondary_button_style)
                            .on_press(map_msg(CloudPrivacyMsg::RevealInFinder(item.path.clone()))),
                    );
                }
                list = list.push(
                    container(r)
                        .padding(10)
                        .width(Length::Fill)
                        .style(card_style),
                );
            }

            if !rep.client_caches.is_empty() {
                list = list.push(divider());
                list = list.push(
                    text("Cloud Client Caches")
                        .size(14)
                        .color(palette::TEXT_PRIMARY),
                );
                for c in &rep.client_caches {
                    let note = if c.client_running {
                        format!("Quit {} to clean cache", c.client_name)
                    } else {
                        "Client closed — cleanable via Cleanup".to_string()
                    };
                    list = list.push(
                        container(
                            row![
                                column![
                                    text(format!("{} — {}", c.client_name, c.path.display()))
                                        .size(12)
                                        .color(palette::TEXT_PRIMARY),
                                    text(note).size(11).color(palette::TEXT_MUTED),
                                ]
                                .spacing(2)
                                .width(Length::Fill),
                                text(ByteSize::b(c.sizes.allocated).to_string())
                                    .size(12)
                                    .color(palette::TEXT_PRIMARY),
                            ]
                            .align_y(Alignment::Center),
                        )
                        .padding(10)
                        .width(Length::Fill)
                        .style(card_style),
                    );
                }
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

    fn view_privacy<'a, M: 'a + Clone>(
        &'a self,
        map_msg: impl Fn(CloudPrivacyMsg) -> M + Copy + 'a,
    ) -> Element<'a, M> {
        let (sel_count, sel_bytes) = self.privacy_selection_summary();
        let scan_privacy_btn = button(
            text(if self.scanning {
                "Scanning…"
            } else {
                "Scan Browsers"
            })
            .size(12),
        )
        .padding([6, 12])
        .style(primary_button_style(palette::ACCENT_SMART));
        let scan_privacy_btn = if self.scanning {
            scan_privacy_btn
        } else {
            scan_privacy_btn.on_press(map_msg(CloudPrivacyMsg::ScanPrivacy))
        };

        let mut bar = row![
            text("Browser Privacy (File-Level, 100% Pure Rust)")
                .size(13)
                .color(palette::TEXT_PRIMARY)
                .width(Length::Fill),
            scan_privacy_btn,
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        if sel_count > 0 {
            let clean_verb = if cfg!(target_os = "windows") {
                "Recycle Selected"
            } else {
                "Trash Selected"
            };
            bar = bar.push(
                button(
                    text(format!(
                        "{clean_verb} ({sel_count} • {})",
                        ByteSize::b(sel_bytes)
                    ))
                    .size(12),
                )
                .padding([6, 14])
                .style(danger_button_style)
                .on_press(map_msg(CloudPrivacyMsg::RequestCleanPrivacy)),
            );
        }

        let mut list = column![].spacing(8).padding(SCROLL_CONTENT_PAD);
        if let Some(rep) = &self.privacy {
            for b in &rep.running_browsers {
                list = list.push(
                    container(
                        text(format!(
                            "! {} is currently running — quit {} to clean its items (RustyClean never force-kills browsers).",
                            b.display_name(),
                            b.display_name()
                        ))
                        .size(12)
                        .color(palette::RISK_REVIEW),
                    )
                    .padding(10)
                    .width(Length::Fill)
                    .style(banner_warn_style),
                );
            }

            let priv_summary = if cfg!(target_os = "windows") || rep.skipped_tcc == 0 {
                format!(
                    "{} items across {} browser(s) • {} allocated",
                    rep.items.len(),
                    rep.browsers_found.len(),
                    ByteSize::b(rep.total_allocated),
                )
            } else {
                format!(
                    "{} items across {} browser(s) • {} allocated • {} TCC skipped",
                    rep.items.len(),
                    rep.browsers_found.len(),
                    ByteSize::b(rep.total_allocated),
                    rep.skipped_tcc,
                )
            };
            list = list.push(text(priv_summary).size(12).color(palette::TEXT_MUTED));

            for item in &rep.items {
                let checked = !item.browser_running && self.selected_privacy.contains(&item.path);
                let p = item.path.clone();
                let header_label = format!(
                    "{} — {}",
                    item.browser.display_name(),
                    item.category.label()
                );
                let cb = if item.browser_running {
                    checkbox(false).label(header_label)
                } else {
                    checkbox(checked).label(header_label).on_toggle(move |v| {
                        map_msg(CloudPrivacyMsg::TogglePrivacyItem(p.clone(), v))
                    })
                };

                let mut top_row = row![
                    cb,
                    container(text(&item.profile).size(10).font(FONT_MONO))
                        .padding([2, 6])
                        .style(mono_chip_style),
                    container(text("")).width(Length::Fill),
                ]
                .spacing(8)
                .align_y(Alignment::Center);

                if item.browser_running {
                    top_row = top_row.push(
                        container(text("🔒 Locked").size(10).font(FONT_MONO))
                            .padding([2, 6])
                            .style(badge_style(palette::TEXT_SECONDARY)),
                    );
                }

                top_row = top_row.push(risk_badge(item.risk, false)).push(
                    text(ByteSize::b(item.sizes.allocated).to_string())
                        .size(12)
                        .font(FONT_MONO)
                        .color(palette::TEXT_PRIMARY),
                );

                let compact = format_compact_path(&item.path, 76);
                let path_line = path_tooltip(
                    text(compact)
                        .size(11)
                        .font(FONT_MONO)
                        .color(palette::TEXT_SECONDARY),
                    &item.path,
                );

                list = list.push(
                    container(column![top_row, path_line].spacing(4))
                        .padding([8, 12])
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
