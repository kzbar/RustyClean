//! My Clutter GUI view: Duplicates (3-stage blake3, keep-at-least-one invariant, APFS clone
//! badges), Similar Photos (BK-tree, Best Shot badge, Photos.app safety banner), and Large & Old.

use std::collections::HashSet;
use std::path::PathBuf;

use bytesize::ByteSize;
use cleaner_core::clutter::duplicates::{DuplicateReport, KeepStrategy};
use cleaner_core::clutter::large_old::{DEFAULT_LARGE_MIN_SIZE, LargeOldReport};
use cleaner_core::clutter::photos::{DEFAULT_MAX_HAMMING_DISTANCE, SimilarPhotosReport};
use iced::widget::{button, checkbox, column, container, row, scrollable, text};
use iced::{Alignment, Element, Length};
use tokio_util::sync::CancellationToken;

use crate::theme::{
    FONT_MONO, SCROLL_CONTENT_PAD, badge_style, banner_warn_style, card_style, danger_button_style,
    palette, primary_button_style, secondary_button_style, tab_button_style,
};
use crate::widgets::{divider, format_compact_path, path_tooltip};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ClutterTab {
    #[default]
    Duplicates,
    SimilarPhotos,
    LargeOld,
}

#[derive(Debug, Clone)]
pub enum ClutterMsg {
    SelectTab(ClutterTab),
    CancelScan,
    ScanProgress {
        stage: String,
        items: u64,
        bytes: u64,
        current: Option<PathBuf>,
    },
    ScanDuplicates(PathBuf),
    DuplicatesLoaded(DuplicateReport),
    SetKeepStrategy(KeepStrategy),
    ToggleDuplicate(usize, PathBuf, bool),
    ScanPhotos(PathBuf),
    SetPhotoDistance(u32),
    PhotosLoaded(SimilarPhotosReport),
    TogglePhoto(PathBuf, bool),
    ScanLargeOld(PathBuf),
    SetLargeMinSize(u64),
    LargeOldLoaded(LargeOldReport),
    ToggleLargeOld(PathBuf, bool),
    RequestTrashSelected,
}

pub struct ClutterState {
    pub home: PathBuf,
    pub root: PathBuf,
    pub tab: ClutterTab,
    pub scanning: bool,
    pub cancel: Option<CancellationToken>,
    pub progress_stage: String,
    pub progress_items: u64,
    pub progress_bytes: u64,
    pub progress_current: Option<PathBuf>,
    pub keep_strategy: KeepStrategy,
    pub duplicates: Option<DuplicateReport>,
    pub selected_dups: HashSet<PathBuf>,
    pub photo_distance: u32,
    pub photos: Option<SimilarPhotosReport>,
    pub selected_photos: HashSet<PathBuf>,
    pub large_min_size: u64,
    pub large_old: Option<LargeOldReport>,
    pub selected_large: HashSet<PathBuf>,
    pub status_note: Option<String>,
}

impl ClutterState {
    pub fn new(home: PathBuf) -> Self {
        Self {
            root: home.clone(),
            home,
            tab: ClutterTab::Duplicates,
            scanning: false,
            cancel: None,
            progress_stage: String::new(),
            progress_items: 0,
            progress_bytes: 0,
            progress_current: None,
            keep_strategy: KeepStrategy::Newest,
            duplicates: None,
            selected_dups: HashSet::new(),
            photo_distance: DEFAULT_MAX_HAMMING_DISTANCE,
            photos: None,
            selected_photos: HashSet::new(),
            large_min_size: DEFAULT_LARGE_MIN_SIZE,
            large_old: None,
            selected_large: HashSet::new(),
            status_note: None,
        }
    }

    pub fn apply_keep_strategy(&mut self) {
        self.selected_dups.clear();
        if let Some(rep) = &self.duplicates {
            for g in &rep.groups {
                self.selected_dups
                    .extend(g.auto_select(&self.keep_strategy));
            }
        }
    }

    pub fn toggle_duplicate(&mut self, group_idx: usize, path: PathBuf, checked: bool) {
        if !checked {
            self.selected_dups.remove(&path);
            self.status_note = None;
            return;
        }
        let Some(group) = self
            .duplicates
            .as_ref()
            .and_then(|r| r.groups.get(group_idx))
        else {
            return;
        };
        let mut trial = self.selected_dups.clone();
        trial.insert(path.clone());
        if !group.keeps_at_least_one(&trial) {
            self.status_note = Some(
                "Safety invariant: at least one file in each duplicate group must remain kept."
                    .into(),
            );
            return;
        }
        self.selected_dups = trial;
        self.status_note = None;
    }

    pub fn current_selection_summary(&self) -> (usize, u64) {
        match self.tab {
            ClutterTab::Duplicates => {
                let mut count = 0usize;
                let mut bytes = 0u64;
                if let Some(rep) = &self.duplicates {
                    for g in &rep.groups {
                        for f in &g.files {
                            if self.selected_dups.contains(&f.path) {
                                count += 1;
                                bytes = bytes.saturating_add(f.allocated);
                            }
                        }
                    }
                }
                (count, bytes)
            }
            ClutterTab::SimilarPhotos => {
                let mut count = 0usize;
                let mut bytes = 0u64;
                if let Some(rep) = &self.photos {
                    for c in &rep.clusters {
                        for p in &c.photos {
                            if self.selected_photos.contains(&p.path) {
                                count += 1;
                                bytes = bytes.saturating_add(p.allocated);
                            }
                        }
                    }
                }
                (count, bytes)
            }
            ClutterTab::LargeOld => {
                let mut count = 0usize;
                let mut bytes = 0u64;
                if let Some(rep) = &self.large_old {
                    for f in &rep.items {
                        if self.selected_large.contains(&f.path) {
                            count += 1;
                            bytes = bytes.saturating_add(f.allocated);
                        }
                    }
                }
                (count, bytes)
            }
        }
    }

    pub fn view<'a, M: 'a + Clone>(
        &'a self,
        map_msg: impl Fn(ClutterMsg) -> M + Copy + 'a,
    ) -> Element<'a, M> {
        let subtitle = if cfg!(target_os = "windows") {
            "Exact duplicates (3-stage blake3), similar photos (perceptual hash + BK-tree), and large/old files."
        } else {
            "Exact duplicates (3-stage blake3), similar photos (ImageIO + BK-tree), and large/old files."
        };
        let header = row![
            column![
                text("My Clutter").size(26).color(palette::TEXT_PRIMARY),
                text(subtitle).size(13).color(palette::TEXT_MUTED),
            ]
            .spacing(4)
            .width(Length::Fill),
            button(text("Duplicates").size(13))
                .padding([6, 12])
                .style(tab_button_style(
                    self.tab == ClutterTab::Duplicates,
                    palette::ACCENT_SMART,
                ))
                .on_press(map_msg(ClutterMsg::SelectTab(ClutterTab::Duplicates))),
            button(text("Similar Photos").size(13))
                .padding([6, 12])
                .style(tab_button_style(
                    self.tab == ClutterTab::SimilarPhotos,
                    palette::ACCENT_SMART,
                ))
                .on_press(map_msg(ClutterMsg::SelectTab(ClutterTab::SimilarPhotos))),
            button(text("Large & Old").size(13))
                .padding([6, 12])
                .style(tab_button_style(
                    self.tab == ClutterTab::LargeOld,
                    palette::ACCENT_SMART,
                ))
                .on_press(map_msg(ClutterMsg::SelectTab(ClutterTab::LargeOld))),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        let mut col = column![header]
            .spacing(12)
            .width(Length::Fill)
            .height(Length::Fill);

        if let Some(note) = &self.status_note {
            col = col.push(
                container(text(note).size(12).color(palette::RISK_REVIEW))
                    .padding([6, 10])
                    .width(Length::Fill)
                    .style(card_style),
            );
        }

        let body: Element<'a, M> = match self.tab {
            ClutterTab::Duplicates => self.view_duplicates(map_msg),
            ClutterTab::SimilarPhotos => self.view_photos(map_msg),
            ClutterTab::LargeOld => self.view_large_old(map_msg),
        };

        col.push(body).into()
    }

    fn view_scanning_card<'a, M: 'a + Clone>(
        &'a self,
        map_msg: impl Fn(ClutterMsg) -> M + Copy + 'a,
    ) -> Element<'a, M> {
        let stage = if self.progress_stage.is_empty() {
            "Scanning…"
        } else {
            self.progress_stage.as_str()
        };
        let mut inner = column![
            text(format!("Scanning {}…", self.root.display()))
                .size(16)
                .color(palette::TEXT_PRIMARY),
            container(text(stage).size(12))
                .padding([3, 10])
                .style(badge_style(palette::ACCENT_SMART)),
            text(format!(
                "{} items examined • {}",
                self.progress_items,
                ByteSize::b(self.progress_bytes),
            ))
            .size(13)
            .color(palette::TEXT_PRIMARY),
        ]
        .spacing(10)
        .align_x(Alignment::Center);

        if let Some(cur) = &self.progress_current {
            let s = cur.display().to_string();
            let short = if s.len() > 80 {
                format!("…{}", &s[s.len() - 79..])
            } else {
                s
            };
            inner = inner.push(text(short).size(11).color(palette::TEXT_MUTED));
        }

        inner = inner.push(
            button(text("Cancel Scan").size(13))
                .padding([8, 18])
                .style(danger_button_style)
                .on_press(map_msg(ClutterMsg::CancelScan)),
        );

        container(inner)
            .padding(24)
            .width(Length::Fill)
            .align_x(Alignment::Center)
            .style(card_style)
            .into()
    }

    fn view_empty_card<'a, M: 'a>(title: &'a str, detail: String) -> Element<'a, M> {
        container(
            column![
                text(title).size(16).color(palette::TEXT_PRIMARY),
                text(detail).size(12).color(palette::TEXT_MUTED),
            ]
            .spacing(6)
            .align_x(Alignment::Center),
        )
        .padding(24)
        .width(Length::Fill)
        .align_x(Alignment::Center)
        .style(card_style)
        .into()
    }

    fn view_duplicates<'a, M: 'a + Clone>(
        &'a self,
        map_msg: impl Fn(ClutterMsg) -> M + Copy + 'a,
    ) -> Element<'a, M> {
        let (sel_count, sel_bytes) = self.current_selection_summary();
        let downloads = self.home.join("Downloads");
        let documents = self.home.join("Documents");
        let desktop = self.home.join("Desktop");
        let home = self.home.clone();

        let mut bar = row![].spacing(8).align_y(Alignment::Center);
        if self.scanning {
            bar = bar
                .push(
                    button(text("Cancel Scan").size(12))
                        .padding([6, 12])
                        .style(danger_button_style)
                        .on_press(map_msg(ClutterMsg::CancelScan)),
                )
                .push(
                    text(if self.progress_stage.is_empty() {
                        "Scanning…"
                    } else {
                        self.progress_stage.as_str()
                    })
                    .size(12)
                    .color(palette::ACCENT_SMART),
                );
        } else {
            bar = bar
                .push(
                    button(text("Scan ~/Downloads").size(12))
                        .padding([6, 10])
                        .style(primary_button_style(palette::ACCENT_SMART))
                        .on_press(map_msg(ClutterMsg::ScanDuplicates(downloads))),
                )
                .push(
                    button(text("Scan ~/Documents").size(12))
                        .padding([6, 10])
                        .style(secondary_button_style)
                        .on_press(map_msg(ClutterMsg::ScanDuplicates(documents))),
                )
                .push(
                    button(text("Scan ~/Desktop").size(12))
                        .padding([6, 10])
                        .style(secondary_button_style)
                        .on_press(map_msg(ClutterMsg::ScanDuplicates(desktop))),
                )
                .push(
                    button(text("Scan ~").size(12))
                        .padding([6, 10])
                        .style(secondary_button_style)
                        .on_press(map_msg(ClutterMsg::ScanDuplicates(home))),
                );
        }

        bar = bar
            .push(text("Auto-keep:").size(12).color(palette::TEXT_MUTED))
            .push(
                button(text("Newest").size(11))
                    .padding([4, 8])
                    .style(secondary_button_style)
                    .on_press(map_msg(ClutterMsg::SetKeepStrategy(KeepStrategy::Newest))),
            )
            .push(
                button(text("Oldest").size(11))
                    .padding([4, 8])
                    .style(secondary_button_style)
                    .on_press(map_msg(ClutterMsg::SetKeepStrategy(KeepStrategy::Oldest))),
            )
            .push(
                button(text("Shortest Path").size(11))
                    .padding([4, 8])
                    .style(secondary_button_style)
                    .on_press(map_msg(ClutterMsg::SetKeepStrategy(
                        KeepStrategy::ShortestPath,
                    ))),
            )
            .push(container(text("")).width(Length::Fill));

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
                .on_press(map_msg(ClutterMsg::RequestTrashSelected)),
            );
        }

        let mut list = column![].spacing(10).padding(SCROLL_CONTENT_PAD);
        if self.scanning {
            list = list.push(self.view_scanning_card(map_msg));
        } else if let Some(rep) = &self.duplicates {
            let skip_summary = if rep.skipped_tcc > 0 {
                format!(
                    "{} locations skipped ({} TCC)",
                    rep.skipped_total, rep.skipped_tcc
                )
            } else {
                format!("{} locations skipped", rep.skipped_total)
            };
            list = list.push(
                text(format!(
                    "{} duplicate groups • {} redundant ({} reclaimable) • {} files scanned • {} hardlinks collapsed • {skip_summary}",
                    rep.groups.len(),
                    ByteSize::b(rep.redundant_allocated_bytes),
                    ByteSize::b(rep.redundant_reclaimable_bytes),
                    rep.files_scanned,
                    rep.hardlinks_collapsed,
                ))
                .size(12)
                .color(palette::TEXT_MUTED),
            );
            if rep.groups.is_empty() {
                let title = if rep.cancelled {
                    "Scan cancelled before completion"
                } else {
                    "No duplicates found"
                };
                list = list.push(Self::view_empty_card(
                    title,
                    format!(
                        "Examined {} files in {} • {skip_summary}",
                        rep.files_scanned,
                        rep.root.display()
                    ),
                ));
            }
            for (gi, g) in rep.groups.iter().take(100).enumerate() {
                let mut gcol = column![
                    text(format!(
                        "Group #{} — {} files × {}",
                        gi + 1,
                        g.files.len(),
                        ByteSize::b(g.file_size)
                    ))
                    .size(13)
                    .color(palette::TEXT_PRIMARY),
                    divider(),
                ]
                .spacing(6);

                for f in &g.files {
                    let checked = self.selected_dups.contains(&f.path);
                    let p = f.path.clone();
                    let label = format_compact_path(&f.path, 68);
                    let cb = path_tooltip(
                        checkbox(checked)
                            .label(label)
                            .font(FONT_MONO)
                            .on_toggle(move |v| {
                                map_msg(ClutterMsg::ToggleDuplicate(gi, p.clone(), v))
                            }),
                        &f.path,
                    );
                    let mut r = row![container(cb).width(Length::Fill)]
                        .spacing(8)
                        .align_y(Alignment::Center);

                    if let Some(note) = &f.clone_note {
                        r = r.push(
                            container(text(note).size(11).font(FONT_MONO))
                                .padding([2, 6])
                                .style(badge_style(palette::RISK_REVIEW)),
                        );
                    }
                    r = r.push(
                        text(ByteSize::b(f.allocated).to_string())
                            .size(12)
                            .font(FONT_MONO)
                            .color(palette::TEXT_PRIMARY),
                    );
                    gcol = gcol.push(r);
                }

                list = list.push(
                    container(gcol)
                        .padding(12)
                        .width(Length::Fill)
                        .style(card_style),
                );
            }
        } else {
            list = list.push(Self::view_empty_card(
                "Ready to scan for exact duplicates",
                "Select a folder above (Downloads, Documents, Desktop, or ~) to run the 3-stage blake3 duplicate pipeline.".into(),
            ));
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

    fn view_photos<'a, M: 'a + Clone>(
        &'a self,
        map_msg: impl Fn(ClutterMsg) -> M + Copy + 'a,
    ) -> Element<'a, M> {
        let (sel_count, sel_bytes) = self.current_selection_summary();
        let pics = self.home.join("Pictures");
        let mut bar = row![
            button(
                text(if self.scanning {
                    "Scanning…"
                } else {
                    "Scan ~/Pictures"
                })
                .size(12)
            )
            .padding([6, 12])
            .style(primary_button_style(palette::ACCENT_SMART))
            .on_press(map_msg(ClutterMsg::ScanPhotos(pics))),
            text(format!("Max Hamming distance: {}", self.photo_distance))
                .size(12)
                .color(palette::TEXT_MUTED),
            button(text("4").size(11))
                .padding([4, 8])
                .style(secondary_button_style)
                .on_press(map_msg(ClutterMsg::SetPhotoDistance(4))),
            button(text("8").size(11))
                .padding([4, 8])
                .style(secondary_button_style)
                .on_press(map_msg(ClutterMsg::SetPhotoDistance(8))),
            button(text("12").size(11))
                .padding([4, 8])
                .style(secondary_button_style)
                .on_press(map_msg(ClutterMsg::SetPhotoDistance(12))),
            container(text("")).width(Length::Fill),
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
                .on_press(map_msg(ClutterMsg::RequestTrashSelected)),
            );
        }

        let mut list = column![].spacing(10).padding(SCROLL_CONTENT_PAD);
        // Show Apple Photos.app safety notice on macOS.
        if !cfg!(target_os = "windows") {
            list = list.push(
                container(
                    text("! Apple Photos Libraries (*.photoslibrary) are excluded by default and protected from deletion. Manage Photos Library duplicates inside Photos.app.")
                        .size(12)
                        .color(palette::RISK_REVIEW),
                )
                .padding(10)
                .width(Length::Fill)
                .style(banner_warn_style),
            );
        }

        if self.scanning {
            list = list.push(self.view_scanning_card(map_msg));
        } else if let Some(rep) = &self.photos {
            list = list.push(
                text(format!(
                    "Hashed {} photos → {} similar cluster(s) ({} Photos libraries safely skipped)",
                    rep.photos_scanned,
                    rep.clusters.len(),
                    rep.photos_libraries_skipped.len(),
                ))
                .size(12)
                .color(palette::TEXT_MUTED),
            );
            if rep.clusters.is_empty() {
                let title = if rep.cancelled {
                    "Scan cancelled before completion"
                } else {
                    "No similar photos found"
                };
                list = list.push(Self::view_empty_card(
                    title,
                    format!(
                        "Hashed {} photos in {} (max Hamming distance {}) • {} Photos libraries safely skipped.",
                        rep.photos_scanned,
                        rep.root.display(),
                        self.photo_distance,
                        rep.photos_libraries_skipped.len(),
                    ),
                ));
            }
            for (ci, c) in rep.clusters.iter().take(60).enumerate() {
                let mut ccol = column![
                    text(format!(
                        "Cluster #{} ({} similar photos)",
                        ci + 1,
                        c.photos.len()
                    ))
                    .size(13)
                    .color(palette::TEXT_PRIMARY),
                    divider(),
                ]
                .spacing(6);

                for p in &c.photos {
                    let checked = self.selected_photos.contains(&p.path);
                    let path = p.path.clone();
                    let label = format!(
                        "{} ({}×{})",
                        format_compact_path(&p.path, 58),
                        p.width,
                        p.height
                    );
                    let cb = path_tooltip(
                        checkbox(checked)
                            .label(label)
                            .font(FONT_MONO)
                            .on_toggle(move |v| map_msg(ClutterMsg::TogglePhoto(path.clone(), v))),
                        &p.path,
                    );
                    let mut r = row![container(cb).width(Length::Fill)]
                        .spacing(8)
                        .align_y(Alignment::Center);

                    if p.is_best_shot {
                        r = r.push(
                            container(text("★ Best Shot").size(11))
                                .padding([2, 6])
                                .style(badge_style(palette::RISK_SAFE)),
                        );
                    }
                    r = r.push(
                        text(ByteSize::b(p.allocated).to_string())
                            .size(12)
                            .font(FONT_MONO)
                            .color(palette::TEXT_PRIMARY),
                    );
                    ccol = ccol.push(r);
                }
                list = list.push(
                    container(ccol)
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

    fn view_large_old<'a, M: 'a + Clone>(
        &'a self,
        map_msg: impl Fn(ClutterMsg) -> M + Copy + 'a,
    ) -> Element<'a, M> {
        let (sel_count, sel_bytes) = self.current_selection_summary();
        let home = self.home.clone();
        let mut bar = row![
            button(
                text(if self.scanning {
                    "Scanning…"
                } else {
                    "Scan ~"
                })
                .size(12)
            )
            .padding([6, 12])
            .style(primary_button_style(palette::ACCENT_SMART))
            .on_press(map_msg(ClutterMsg::ScanLargeOld(home))),
            text(format!("Min size: {}", ByteSize::b(self.large_min_size)))
                .size(12)
                .color(palette::TEXT_MUTED),
            button(text("50 MiB").size(11))
                .padding([4, 8])
                .style(secondary_button_style)
                .on_press(map_msg(ClutterMsg::SetLargeMinSize(50 * 1024 * 1024))),
            button(text("100 MiB").size(11))
                .padding([4, 8])
                .style(secondary_button_style)
                .on_press(map_msg(ClutterMsg::SetLargeMinSize(100 * 1024 * 1024))),
            button(text("500 MiB").size(11))
                .padding([4, 8])
                .style(secondary_button_style)
                .on_press(map_msg(ClutterMsg::SetLargeMinSize(500 * 1024 * 1024))),
            container(text("")).width(Length::Fill),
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
                .on_press(map_msg(ClutterMsg::RequestTrashSelected)),
            );
        }

        let mut list = column![].spacing(8).padding(SCROLL_CONTENT_PAD);
        if self.scanning {
            list = list.push(self.view_scanning_card(map_msg));
        } else if let Some(rep) = &self.large_old {
            list = list.push(
                text(format!(
                    "{} large files • {} total allocated",
                    rep.items.len(),
                    ByteSize::b(rep.total_allocated)
                ))
                .size(12)
                .color(palette::TEXT_MUTED),
            );
            if rep.items.is_empty() {
                let title = if rep.cancelled {
                    "Scan cancelled before completion"
                } else {
                    "No large files found"
                };
                list = list.push(Self::view_empty_card(
                    title,
                    format!(
                        "No files ≥ {} found in {}.",
                        ByteSize::b(self.large_min_size),
                        rep.root.display()
                    ),
                ));
            }
            for f in rep.items.iter().take(200) {
                let checked = self.selected_large.contains(&f.path);
                let path = f.path.clone();
                let label = format_compact_path(&f.path, 62);
                let cb = path_tooltip(
                    checkbox(checked)
                        .label(label)
                        .font(FONT_MONO)
                        .on_toggle(move |v| map_msg(ClutterMsg::ToggleLargeOld(path.clone(), v))),
                    &f.path,
                );
                list = list.push(
                    row![
                        container(cb).width(Length::Fill),
                        container(text(f.bucket.label()).size(11).font(FONT_MONO))
                            .padding([2, 6])
                            .style(badge_style(palette::ACCENT_CLEANUP)),
                        container(text(format!("{:?}", f.category)).size(11).font(FONT_MONO))
                            .padding([2, 6])
                            .style(badge_style(palette::TEXT_MUTED)),
                        text(ByteSize::b(f.allocated).to_string())
                            .size(12)
                            .font(FONT_MONO)
                            .color(palette::TEXT_PRIMARY),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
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
