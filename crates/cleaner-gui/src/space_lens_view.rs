//! Space Lens interactive storage map UI: two-layer Iced canvas (cached static geometry +
//! dynamic hover/selection/zoom overlay), breadcrumb navigation, sortable side panel, and
//! Removal Basket routed through the standard `ApprovedPlan` flow.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytesize::ByteSize;
use cleaner_core::model::{
    ActionKind, Candidate, Confidence, Fingerprint, ModuleId, Risk, RuleId, Sizes,
};
use cleaner_core::platform_types::VolumeCapacity;
use cleaner_core::space_lens::layout::{
    BubbleLayout, LayoutMode, OTHERS_NODE_ID, TreemapLayout, compute_bubble_layout_opts,
    compute_treemap_layout_opts,
};
use cleaner_core::space_lens::{DEFAULT_TOP_K, NONE_IDX, NodeKind, SpaceTree};
use iced::alignment::{Horizontal, Vertical};
use iced::mouse;
use iced::widget::canvas::{self, Cache, Geometry, Path, Stroke, Text};
use iced::widget::{button, column, container, row, scrollable, text};
use iced::{Alignment, Color, Element, Length, Point, Rectangle, Renderer, Size, Theme};
use tokio_util::sync::CancellationToken;

use crate::theme::{
    FONT_MONO, SCROLL_CONTENT_PAD, card_style, danger_button_style, elevated_card_style,
    mono_chip_style, palette, primary_button_style, secondary_button_style, tab_button_style,
};
use crate::widgets::divider;

/// Zoom transition duration (~300 ms ease-out).
const ZOOM_DURATION: Duration = Duration::from_millis(300);

/// Default canvas logical viewport used to compute layouts.
pub const CHART_WIDTH: f32 = 640.0;
pub const CHART_HEIGHT: f32 = 520.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpaceSort {
    Allocated,
    Reclaimable,
    Name,
}

#[derive(Debug, Clone)]
pub enum SpaceMsg {
    ScanPath(PathBuf),
    CancelScan,
    Progress {
        scan_id: u64,
        items: u64,
        bytes: u64,
    },
    ScanFinished(u64, Arc<SpaceTree>, Option<VolumeCapacity>),
    VolumeRefreshed(Option<VolumeCapacity>),
    FocusNode(u32),
    HoverNode(Option<u32>),
    PanBy(f32, f32),
    ZoomAt {
        factor: f32,
        anchor_x: f32,
        anchor_y: f32,
    },
    ZoomStep(f32),
    ResetView,
    ToggleExpandOthers,
    SetLayout(LayoutMode),
    SetSort(SpaceSort),
    RevealInFinder(PathBuf),
    AddToBasket(u32),
    ClearBasket,
    ReviewBasket,
}

pub struct SpaceLensState {
    pub home: PathBuf,
    pub root: PathBuf,
    pub tree: Option<Arc<SpaceTree>>,
    pub volume: Option<VolumeCapacity>,
    pub focus_node: u32,
    pub layout_mode: LayoutMode,
    pub bubble_layout: Option<BubbleLayout>,
    pub treemap_layout: Option<TreemapLayout>,
    pub static_cache: Cache,
    pub hovered: Option<u32>,
    pub selected: Option<u32>,
    pub sort: SpaceSort,
    pub zoom_start: Option<Instant>,
    /// Interactive pan offset in canvas pixels.
    pub pan: iced::Vector,
    /// Interactive zoom factor (`0.6..=8.0`).
    pub view_zoom: f32,
    /// Live chart canvas dimensions (updated on window resize/maximize).
    pub canvas_size: Size,
    /// When `true`, expands tiny remainder items instead of folding them into `"Others"`.
    pub expand_others: bool,
    pub basket: BTreeMap<PathBuf, Candidate>,
    pub scanning: bool,
    pub scan_id: u64,
    pub progress_items: u64,
    pub progress_bytes: u64,
    pub cancel: Option<CancellationToken>,
    pub cleaning: bool,
    pub clean_permanent: bool,
    pub clean_completed: u64,
    pub clean_total: u64,
    pub clean_phase: String,
    pub clean_current_path: Option<PathBuf>,
    pub status_note: Option<String>,
    pub status_is_error: bool,
}

impl SpaceLensState {
    pub fn new(home: PathBuf) -> Self {
        Self {
            root: home.clone(),
            home,
            tree: None,
            volume: None,
            focus_node: 0,
            layout_mode: LayoutMode::Bubbles,
            bubble_layout: None,
            treemap_layout: None,
            static_cache: Cache::new(),
            hovered: None,
            selected: None,
            sort: SpaceSort::Allocated,
            zoom_start: None,
            pan: iced::Vector::new(0.0, 0.0),
            view_zoom: 1.0,
            canvas_size: Size::new(CHART_WIDTH, CHART_HEIGHT),
            expand_others: false,
            basket: BTreeMap::new(),
            scanning: false,
            scan_id: 0,
            progress_items: 0,
            progress_bytes: 0,
            cancel: None,
            cleaning: false,
            clean_permanent: false,
            clean_completed: 0,
            clean_total: 0,
            clean_phase: String::new(),
            clean_current_path: None,
            status_note: None,
            status_is_error: false,
        }
    }

    pub fn reset_viewport(&mut self) {
        self.pan = iced::Vector::new(0.0, 0.0);
        self.view_zoom = 1.0;
        self.static_cache.clear();
    }

    pub fn pan_by(&mut self, dx: f32, dy: f32) {
        self.pan.x += dx;
        self.pan.y += dy;
        self.static_cache.clear();
    }

    pub fn zoom_at(&mut self, factor: f32, anchor_x: f32, anchor_y: f32) {
        let old_zoom = self.view_zoom;
        let new_zoom = (old_zoom * factor).clamp(0.6, 8.0);
        if (new_zoom - old_zoom).abs() < 1e-4 {
            return;
        }
        let world_x = (anchor_x - self.pan.x) / old_zoom;
        let world_y = (anchor_y - self.pan.y) / old_zoom;
        self.view_zoom = new_zoom;
        self.pan.x = anchor_x - world_x * new_zoom;
        self.pan.y = anchor_y - world_y * new_zoom;
        self.static_cache.clear();
    }

    pub fn is_animating(&self) -> bool {
        self.zoom_start
            .is_some_and(|start| start.elapsed() < ZOOM_DURATION)
    }

    /// Cubic ease-out zoom progress in `[0.0, 1.0]`.
    pub fn zoom_progress(&self) -> f32 {
        match self.zoom_start {
            None => 1.0,
            Some(start) => {
                let t =
                    (start.elapsed().as_secs_f32() / ZOOM_DURATION.as_secs_f32()).clamp(0.0, 1.0);
                1.0 - (1.0 - t).powi(3)
            }
        }
    }

    pub fn set_viewport_size(&mut self, size: Size) {
        let clamped = Size::new(size.width.max(360.0), size.height.max(280.0));
        if (clamped.width - self.canvas_size.width).abs() < 6.0
            && (clamped.height - self.canvas_size.height).abs() < 6.0
        {
            return;
        }
        self.canvas_size = clamped;
        self.recompute_layouts_inner(false);
    }

    pub fn recompute_layouts(&mut self) {
        self.recompute_layouts_inner(true);
    }

    fn recompute_layouts_inner(&mut self, animate: bool) {
        let Some(tree) = &self.tree else {
            return;
        };
        let w = self.canvas_size.width.max(360.0);
        let h = self.canvas_size.height.max(280.0);
        self.bubble_layout = Some(compute_bubble_layout_opts(
            tree,
            self.focus_node,
            w,
            h,
            self.expand_others,
        ));
        self.treemap_layout = Some(compute_treemap_layout_opts(
            tree,
            self.focus_node,
            w,
            h,
            self.expand_others,
        ));
        self.static_cache.clear();
        if animate {
            self.zoom_start = Some(Instant::now());
        }
    }

    pub fn focus(&mut self, node_id: u32) {
        if node_id == OTHERS_NODE_ID {
            self.expand_others = !self.expand_others;
            self.recompute_layouts();
            return;
        }
        let Some(tree) = &self.tree else {
            return;
        };
        let Some(node) = tree.nodes.get(node_id as usize) else {
            return;
        };
        if node.kind == NodeKind::Dir {
            self.focus_node = node_id;
            self.hovered = None;
            self.selected = None;
            self.expand_others = false;
            self.pan = iced::Vector::new(0.0, 0.0);
            self.view_zoom = 1.0;
            self.recompute_layouts();
        } else {
            self.selected = Some(node_id);
        }
    }

    pub fn add_node_to_basket(&mut self, node_id: u32) {
        let Some(tree) = &self.tree else {
            return;
        };
        let Some(node) = tree.nodes.get(node_id as usize) else {
            return;
        };
        if matches!(
            node.kind,
            NodeKind::Collapsed | NodeKind::Locked | NodeKind::CloudPlaceholder
        ) {
            self.status_note = Some(
                "Locked, collapsed, or cloud-only items cannot be added to the removal basket."
                    .into(),
            );
            return;
        }
        let path = tree.path_of(node_id);
        let Ok(fp) = Fingerprint::capture(&path) else {
            self.status_note = Some(format!("Cannot inspect {}", path.display()));
            return;
        };
        let next_id = (self.basket.len() as u64) + 1;
        let cand = Candidate {
            id: next_id,
            module: ModuleId("space_lens".into()),
            rule_id: RuleId("space_lens.basket".into()),
            path: path.clone(),
            fingerprint: fp,
            sizes: Sizes {
                logical: node.logical,
                allocated: node.allocated,
            },
            risk: Risk::Review,
            confidence: Confidence::High,
            action: ActionKind::Trash,
            reason: "Added from Space Lens removal basket".into(),
            requires_closed: Vec::new(),
            report_only: false,
        };
        self.basket.insert(path, cand);
        self.status_note = None;
    }

    pub fn basket_allocated(&self) -> u64 {
        self.basket.values().map(|c| c.sizes.allocated).sum()
    }

    /// Prune deleted/trashed paths from the in-memory Space Lens tree and
    /// immediately recompute layouts so both the list and Bubbles/Treemap
    /// canvas reflect the removal without a full rescan.
    pub fn prune_deleted_paths(&mut self, removed: &[PathBuf]) -> usize {
        if removed.is_empty() {
            return 0;
        }
        let Some(tree_arc) = self.tree.as_mut() else {
            return 0;
        };
        let tree = Arc::make_mut(tree_arc);

        // Capture focus_node -> root ancestor chain before pruning so we can
        // step up to the nearest surviving parent if the focused folder itself
        // was deleted.
        let mut focus_chain = Vec::new();
        let mut cur = self.focus_node;
        while cur != NONE_IDX {
            focus_chain.push(cur);
            if cur == 0 {
                break;
            }
            cur = tree
                .nodes
                .get(cur as usize)
                .map(|n| n.parent)
                .unwrap_or(NONE_IDX);
        }

        let pruned = tree.prune_paths(removed);
        if pruned == 0 {
            return 0;
        }

        let next_focus = focus_chain
            .into_iter()
            .find(|&id| {
                id == 0
                    || tree
                        .nodes
                        .get(id as usize)
                        .is_some_and(|n| n.parent != NONE_IDX)
            })
            .unwrap_or(0);
        self.focus_node = next_focus;
        self.hovered = None;
        self.selected = None;
        self.recompute_layouts();
        pruned
    }

    pub fn view<'a, M: 'a + Clone>(
        &'a self,
        map_msg: impl Fn(SpaceMsg) -> M + Copy + 'a,
    ) -> Element<'a, M> {
        let mut top_bar = row![
            column![
                text("Space Lens").size(26).color(palette::TEXT_PRIMARY),
                text(format!("Root: {}", self.root.display()))
                    .size(13)
                    .color(palette::TEXT_MUTED),
            ]
            .spacing(2)
            .width(Length::Fill),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        if self.scanning {
            top_bar = top_bar.push(
                button(text("Cancel").size(13))
                    .padding([6, 14])
                    .style(danger_button_style)
                    .on_press(map_msg(SpaceMsg::CancelScan)),
            );
        } else {
            let h = self.home.clone();
            top_bar = top_bar.push(
                button(text("Scan ~").size(13))
                    .padding([6, 12])
                    .style(primary_button_style(palette::ACCENT_SMART))
                    .on_press(map_msg(SpaceMsg::ScanPath(h))),
            );
            #[cfg(target_os = "macos")]
            {
                top_bar = top_bar.push(
                    button(text("Applications").size(13))
                        .padding([6, 12])
                        .style(secondary_button_style)
                        .on_press(map_msg(SpaceMsg::ScanPath(PathBuf::from("/Applications")))),
                );
            }
            #[cfg(target_os = "windows")]
            {
                top_bar = top_bar.push(
                    button(text("Program Files").size(13))
                        .padding([6, 12])
                        .style(secondary_button_style)
                        .on_press(map_msg(SpaceMsg::ScanPath(PathBuf::from(
                            r"C:\Program Files",
                        )))),
                );
            }
            top_bar = top_bar
                .push(
                    button(text("Bubbles").size(13))
                        .padding([6, 12])
                        .style(tab_button_style(
                            self.layout_mode == LayoutMode::Bubbles,
                            palette::ACCENT_CLEANUP,
                        ))
                        .on_press(map_msg(SpaceMsg::SetLayout(LayoutMode::Bubbles))),
                )
                .push(
                    button(text("Treemap").size(13))
                        .padding([6, 12])
                        .style(tab_button_style(
                            self.layout_mode == LayoutMode::Treemap,
                            palette::ACCENT_CLEANUP,
                        ))
                        .on_press(map_msg(SpaceMsg::SetLayout(LayoutMode::Treemap))),
                );
        }

        let mut col = column![top_bar]
            .spacing(12)
            .width(Length::Fill)
            .height(Length::Fill);

        // Volume purgeable & local snapshots summary header.
        if let Some(vol) = &self.volume {
            col = col.push(
                container(
                    row![
                        text(format!(
                            "Volume: {} total • {} free • {} purgeable • {} local snapshot(s)",
                            ByteSize::b(vol.total_bytes),
                            ByteSize::b(vol.available_bytes),
                            ByteSize::b(vol.purgeable_bytes),
                            vol.local_snapshots.len(),
                        ))
                        .size(12)
                        .color(palette::TEXT_MUTED),
                    ]
                    .spacing(12),
                )
                .padding([8, 12])
                .width(Length::Fill)
                .style(card_style),
            );
        }

        if self.cleaning {
            let total = self.clean_total.max(1);
            let current_idx = (self.clean_completed + 1).min(total);
            let pct = if self.clean_completed == 0 {
                // Visible activity fill while the first (potentially multi-GiB) item is processing.
                18.0_f32
            } else {
                ((self.clean_completed as f32 / total as f32) * 100.0).clamp(5.0, 100.0)
            };
            let current_label = self
                .clean_current_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "Preparing…".to_string());
            let accent = if self.clean_permanent {
                palette::RISK_HIGH
            } else {
                palette::ACCENT_SMART
            };
            let progress_bar = iced::widget::progress_bar(0.0..=100.0, pct)
                .girth(6)
                .length(Length::Fill);

            col = col.push(
                container(
                    column![
                        row![
                            text(&self.clean_phase).size(13).color(accent),
                            container(
                                text(format!("{current_idx} / {total} item(s)"))
                                    .size(11)
                                    .font(FONT_MONO)
                                    .color(palette::TEXT_PRIMARY),
                            )
                            .padding([2, 7])
                            .style(mono_chip_style),
                        ]
                        .spacing(10)
                        .align_y(Alignment::Center),
                        progress_bar,
                        text(current_label)
                            .size(11)
                            .font(FONT_MONO)
                            .color(palette::TEXT_SECONDARY),
                    ]
                    .spacing(6),
                )
                .padding([10, 12])
                .width(Length::Fill)
                .style(elevated_card_style),
            );
        }

        if let Some(note) = &self.status_note {
            let note_color = if self.status_is_error {
                palette::RISK_HIGH
            } else {
                palette::RISK_REVIEW
            };
            col = col.push(
                container(text(note).size(12).color(note_color))
                    .padding([8, 12])
                    .width(Length::Fill)
                    .style(card_style),
            );
        }

        if self.scanning {
            col = col.push(
                container(
                    column![
                        text("Mapping storage hierarchy…")
                            .size(18)
                            .color(palette::TEXT_PRIMARY),
                        text(format!(
                            "{} entries • {} allocated (Top-K = {DEFAULT_TOP_K})",
                            self.progress_items,
                            ByteSize::b(self.progress_bytes),
                        ))
                        .size(13)
                        .color(palette::TEXT_MUTED),
                    ]
                    .spacing(8)
                    .align_x(Alignment::Center),
                )
                .width(Length::Fill)
                .height(Length::Fill)
                .center_x(Length::Fill)
                .center_y(Length::Fill),
            );
            return col.into();
        }

        let Some(tree) = &self.tree else {
            col = col.push(
                container(
                    column![
                        text("Interactive Storage Map").size(20).color(palette::TEXT_PRIMARY),
                        text(if cfg!(target_os = "windows") {
                            "Click 'Scan ~' or 'Program Files' to inspect folder sizes and large directories."
                        } else {
                            "Click 'Scan ~' or 'Applications' to inspect folder sizes, APFS clone reclaimable space, and cloud placeholders."
                        })
                            .size(13)
                            .color(palette::TEXT_MUTED),
                    ]
                    .spacing(8)
                    .align_x(Alignment::Center),
                )
                .width(Length::Fill)
                .height(Length::Fill)
                .center_x(Length::Fill)
                .center_y(Length::Fill),
            );
            return col.into();
        };

        // Breadcrumb bar.
        let mut crumbs = row![].spacing(6).align_y(Alignment::Center);
        for (i, (nid, label)) in tree.breadcrumbs(self.focus_node).into_iter().enumerate() {
            if i > 0 {
                crumbs = crumbs.push(text("›").size(13).color(palette::TEXT_MUTED));
            }
            crumbs = crumbs.push(
                button(text(label).size(13))
                    .padding([4, 8])
                    .style(secondary_button_style)
                    .on_press(map_msg(SpaceMsg::FocusNode(nid))),
            );
        }
        col = col.push(crumbs);

        // Two-pane body: Interactive Canvas (with pan/zoom controls) on left, sortable child list + Removal Basket on right.
        let zoom_pct = (self.view_zoom * 100.0).round() as u32;
        let mut chart_toolbar = row![
            text("Drag to pan • Scroll to zoom • Click to open")
                .size(10)
                .color(palette::TEXT_DIM)
                .width(Length::Fill),
        ]
        .spacing(6)
        .align_y(Alignment::Center);

        if self.expand_others {
            chart_toolbar = chart_toolbar.push(
                button(text("Group Others").size(10))
                    .padding([3, 7])
                    .style(secondary_button_style)
                    .on_press(map_msg(SpaceMsg::ToggleExpandOthers)),
            );
        }
        chart_toolbar = chart_toolbar
            .push(
                button(text("−").size(11))
                    .padding([2, 8])
                    .style(secondary_button_style)
                    .on_press(map_msg(SpaceMsg::ZoomStep(1.0 / 1.25))),
            )
            .push(
                container(text(format!("{zoom_pct}%")).size(10).font(FONT_MONO))
                    .padding([3, 7])
                    .style(mono_chip_style),
            )
            .push(
                button(text("+").size(11))
                    .padding([2, 8])
                    .style(secondary_button_style)
                    .on_press(map_msg(SpaceMsg::ZoomStep(1.25))),
            )
            .push(
                button(text("Reset View").size(10))
                    .padding([3, 8])
                    .style(secondary_button_style)
                    .on_press(map_msg(SpaceMsg::ResetView)),
            );

        let canvas_widget: Element<'a, SpaceMsg> = iced::widget::canvas(SpaceLensCanvas {
            tree,
            layout_mode: self.layout_mode,
            bubbles: self.bubble_layout.as_ref(),
            treemap: self.treemap_layout.as_ref(),
            static_cache: &self.static_cache,
            hovered: self.hovered,
            selected: self.selected,
            zoom_scale: 0.85 + 0.15 * self.zoom_progress(),
            pan: self.pan,
            view_zoom: self.view_zoom,
        })
        .width(Length::Fill)
        .height(Length::Fill)
        .into();

        let chart_mapped = container(
            column![
                chart_toolbar,
                divider(),
                container(canvas_widget.map(map_msg))
                    .width(Length::Fill)
                    .height(Length::Fill),
            ]
            .spacing(8)
            .height(Length::Fill),
        )
        .width(Length::Fill)
        .height(Length::Fill)
        .padding(10)
        .style(card_style);

        let side_panel = self.view_side_panel(tree, map_msg);

        col = col.push(
            row![chart_mapped, side_panel]
                .spacing(14)
                .width(Length::Fill)
                .height(Length::Fill),
        );

        col.into()
    }

    fn view_side_panel<'a, M: 'a + Clone>(
        &'a self,
        tree: &'a SpaceTree,
        map_msg: impl Fn(SpaceMsg) -> M + Copy + 'a,
    ) -> Element<'a, M> {
        let sort_bar = row![
            text("Sort:").size(12).color(palette::TEXT_MUTED),
            button(text("Size").size(12))
                .padding([3, 8])
                .style(secondary_button_style)
                .on_press(map_msg(SpaceMsg::SetSort(SpaceSort::Allocated))),
            button(text("Reclaimable").size(12))
                .padding([3, 8])
                .style(secondary_button_style)
                .on_press(map_msg(SpaceMsg::SetSort(SpaceSort::Reclaimable))),
            button(text("Name").size(12))
                .padding([3, 8])
                .style(secondary_button_style)
                .on_press(map_msg(SpaceMsg::SetSort(SpaceSort::Name))),
        ]
        .spacing(6)
        .align_y(Alignment::Center);

        let mut children = tree.children_of(self.focus_node);
        match self.sort {
            SpaceSort::Allocated => {
                children.sort_by_key(|&id| std::cmp::Reverse(tree.nodes[id as usize].allocated));
            }
            SpaceSort::Reclaimable => {
                children.sort_by_key(|&id| std::cmp::Reverse(tree.nodes[id as usize].reclaimable));
            }
            SpaceSort::Name => {
                children.sort_by(|&a, &b| tree.name_of(a).cmp(tree.name_of(b)));
            }
        }

        let mut rows_col = column![].spacing(6).padding(SCROLL_CONTENT_PAD);
        for &cid in children.iter().take(120) {
            let n = &tree.nodes[cid as usize];
            let prefix = match n.kind {
                NodeKind::Dir => "📁 ",
                NodeKind::PackageBundle => "📦 ",
                NodeKind::Locked => "🔒 ",
                NodeKind::CloudPlaceholder => "☁ ",
                NodeKind::Collapsed => "⋯ ",
                _ => "",
            };
            let name = truncate_label(&format!("{prefix}{}", tree.name_of(cid)), 22);
            let path = tree.path_of(cid);
            let size_line = ByteSize::b(n.allocated).to_string();
            let reclaim_chip = if n.allocated > 0 && n.reclaimable < n.allocated {
                Some(
                    container(
                        text(format!("reclaim {}", ByteSize::b(n.reclaimable)))
                            .size(10)
                            .font(FONT_MONO)
                            .color(palette::RISK_REVIEW),
                    )
                    .padding([2, 6])
                    .style(mono_chip_style),
                )
            } else {
                None
            };

            let is_highlighted = self.hovered == Some(cid) || self.selected == Some(cid);
            let top_row = button(
                row![
                    text(name)
                        .size(12)
                        .color(palette::TEXT_PRIMARY)
                        .width(Length::Fill),
                    text(size_line)
                        .size(11)
                        .font(FONT_MONO)
                        .color(palette::TEXT_SECONDARY),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            )
            .width(Length::Fill)
            .padding([3, 4])
            .style(crate::theme::ghost_button_style)
            .on_press(map_msg(SpaceMsg::FocusNode(cid)));

            let mut bottom_row = row![].spacing(6).align_y(Alignment::Center);
            if let Some(chip) = reclaim_chip {
                bottom_row = bottom_row.push(chip);
            }
            bottom_row = bottom_row.push(container(text("")).width(Length::Fill));

            if !matches!(n.kind, NodeKind::Collapsed) {
                let reveal_label = if cfg!(target_os = "windows") {
                    "Explorer"
                } else {
                    "Finder"
                };
                bottom_row = bottom_row.push(
                    button(text(reveal_label).size(11))
                        .padding([4, 10])
                        .style(secondary_button_style)
                        .on_press(map_msg(SpaceMsg::RevealInFinder(path))),
                );
            }
            if !matches!(
                n.kind,
                NodeKind::Collapsed | NodeKind::Locked | NodeKind::CloudPlaceholder
            ) {
                bottom_row = bottom_row.push(
                    button(text("+ Basket").size(11))
                        .padding([4, 10])
                        .style(primary_button_style(palette::RISK_REVIEW))
                        .on_press(map_msg(SpaceMsg::AddToBasket(cid))),
                );
            }

            let card = container(column![top_row, bottom_row].spacing(6))
                .padding([7, 9])
                .width(Length::Fill)
                .style(if is_highlighted {
                    elevated_card_style
                } else {
                    card_style
                });

            rows_col = rows_col.push(card);
        }

        let basket_busy = self.cleaning;
        let basket_empty = self.basket.is_empty();
        let clear_btn = button(text("Clear").size(12))
            .padding([6, 14])
            .style(secondary_button_style);
        let clear_btn = if !basket_busy && !basket_empty {
            clear_btn.on_press(map_msg(SpaceMsg::ClearBasket))
        } else {
            clear_btn
        };

        let review_label = if basket_busy {
            "Cleaning…"
        } else if cfg!(target_os = "windows") {
            "Review & Clean"
        } else {
            "Review & Trash"
        };
        let review_btn = button(text(review_label).size(12))
            .width(Length::Fill)
            .padding([6, 12])
            .style(primary_button_style(palette::RISK_SAFE));
        let review_btn = if !basket_busy && !basket_empty {
            review_btn.on_press(map_msg(SpaceMsg::ReviewBasket))
        } else {
            review_btn
        };

        // Removal basket footer (always routed to Review → ApprovedPlan).
        let basket_box = container(
            column![
                row![
                    text("Removal Basket")
                        .size(12)
                        .color(palette::TEXT_SECONDARY)
                        .width(Length::Fill),
                    container(
                        text(format!(
                            "{} item(s) • {}",
                            self.basket.len(),
                            ByteSize::b(self.basket_allocated())
                        ))
                        .size(11)
                        .font(FONT_MONO)
                    )
                    .padding([2, 7])
                    .style(mono_chip_style),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
                row![clear_btn, review_btn]
                    .spacing(8)
                    .align_y(Alignment::Center),
            ]
            .spacing(8),
        )
        .padding(10)
        .width(Length::Fill)
        .style(elevated_card_style);

        container(
            column![
                sort_bar,
                divider(),
                scrollable(rows_col).height(Length::Fill),
                basket_box,
            ]
            .spacing(8)
            .height(Length::Fill),
        )
        .width(Length::Fixed(356.0))
        .height(Length::Fill)
        .padding(12)
        .style(card_style)
        .into()
    }
}

#[derive(Debug, Default)]
struct CanvasDragState {
    dragging: bool,
    moved: bool,
    press_pos: Point,
    last_pos: Point,
}

struct SpaceLensCanvas<'a> {
    tree: &'a SpaceTree,
    layout_mode: LayoutMode,
    bubbles: Option<&'a BubbleLayout>,
    treemap: Option<&'a TreemapLayout>,
    static_cache: &'a Cache,
    hovered: Option<u32>,
    selected: Option<u32>,
    zoom_scale: f32,
    pan: iced::Vector,
    view_zoom: f32,
}

impl SpaceLensCanvas<'_> {
    fn screen_to_world(&self, pos: Point) -> (f32, f32) {
        let z = self.view_zoom.max(0.01);
        ((pos.x - self.pan.x) / z, (pos.y - self.pan.y) / z)
    }

    fn hit_test_screen(&self, pos: Point) -> Option<u32> {
        let (wx, wy) = self.screen_to_world(pos);
        match self.layout_mode {
            LayoutMode::Bubbles => self.bubbles.and_then(|b| b.hit_test(wx, wy)),
            LayoutMode::Treemap => self.treemap.and_then(|t| t.hit_test(wx, wy)),
        }
    }
}

impl canvas::Program<SpaceMsg> for SpaceLensCanvas<'_> {
    type State = CanvasDragState;

    fn update(
        &self,
        state: &mut Self::State,
        event: &canvas::Event,
        bounds: Rectangle,
        cursor: mouse::Cursor,
    ) -> Option<canvas::Action<SpaceMsg>> {
        match event {
            canvas::Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)) => {
                let pos = cursor.position_in(bounds)?;
                state.dragging = true;
                state.moved = false;
                state.press_pos = pos;
                state.last_pos = pos;
                return Some(canvas::Action::capture());
            }
            canvas::Event::Mouse(mouse::Event::CursorMoved { .. }) => {
                if state.dragging {
                    if let Some(pos) = cursor.position_in(bounds) {
                        let dx = pos.x - state.last_pos.x;
                        let dy = pos.y - state.last_pos.y;
                        state.last_pos = pos;
                        let dist_sq = (pos.x - state.press_pos.x).powi(2)
                            + (pos.y - state.press_pos.y).powi(2);
                        if dist_sq > 16.0 {
                            state.moved = true;
                        }
                        if state.moved {
                            return Some(canvas::Action::publish(SpaceMsg::PanBy(dx, dy)));
                        }
                    }
                    return None;
                }
                let hit = cursor
                    .position_in(bounds)
                    .and_then(|pos| self.hit_test_screen(pos));
                if hit != self.hovered {
                    return Some(canvas::Action::publish(SpaceMsg::HoverNode(hit)));
                }
            }
            canvas::Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)) => {
                if state.dragging {
                    let was_drag = state.moved;
                    state.dragging = false;
                    state.moved = false;
                    if !was_drag
                        && let Some(pos) = cursor.position_in(bounds)
                        && let Some(nid) = self.hit_test_screen(pos)
                    {
                        return Some(canvas::Action::publish(SpaceMsg::FocusNode(nid)));
                    }
                }
            }
            canvas::Event::Mouse(mouse::Event::WheelScrolled { delta }) => {
                let pos = cursor.position_in(bounds)?;
                let dy = match *delta {
                    mouse::ScrollDelta::Lines { y, .. } => y * 24.0,
                    mouse::ScrollDelta::Pixels { y, .. } => y,
                };
                if dy.abs() > 0.1 {
                    let factor = (1.0 + dy * 0.0045).clamp(0.75, 1.35);
                    return Some(canvas::Action::publish(SpaceMsg::ZoomAt {
                        factor,
                        anchor_x: pos.x,
                        anchor_y: pos.y,
                    }));
                }
            }
            canvas::Event::Mouse(mouse::Event::CursorLeft) => {
                state.dragging = false;
                if self.hovered.is_some() {
                    return Some(canvas::Action::publish(SpaceMsg::HoverNode(None)));
                }
            }
            _ => {}
        }
        None
    }

    fn draw(
        &self,
        _state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let z = self.view_zoom;
        let pan = self.pan;

        // Layer 1: Cached static geometry (rebuilt only on layout/pan/zoom change).
        let static_geom = self.static_cache.draw(renderer, bounds.size(), |frame| {
            match self.layout_mode {
                LayoutMode::Bubbles => {
                    if let Some(layout) = self.bubbles {
                        for (idx, b) in layout.items.iter().enumerate() {
                            let sx = pan.x + b.x * z;
                            let sy = pan.y + b.y * z;
                            let sr = b.r * z;
                            // Viewport & LOD culling.
                            if sr < 2.0
                                || sx + sr < 0.0
                                || sx - sr > bounds.width
                                || sy + sr < 0.0
                                || sy - sr > bounds.height
                            {
                                continue;
                            }
                            let color = node_color(b.kind, b.rel_depth, idx);
                            let circle = Path::circle(Point::new(sx, sy), sr);
                            frame.fill(
                                &circle,
                                Color {
                                    a: if b.rel_depth == 1 { 0.22 } else { 0.14 },
                                    ..color
                                },
                            );
                            frame.stroke(
                                &circle,
                                Stroke::default()
                                    .with_color(Color { a: 0.80, ..color })
                                    .with_width(1.2),
                            );

                            // Hatched overlay for TCC-denied / Locked directories.
                            if b.kind == NodeKind::Locked && sr >= 8.0 {
                                let step = 6.0f32;
                                let mut d = -sr;
                                while d <= sr {
                                    let p = Path::line(
                                        Point::new(sx + d * 0.6, sy - sr * 0.6),
                                        Point::new(sx + d * 0.6 + sr * 0.4, sy + sr * 0.6),
                                    );
                                    frame.stroke(
                                        &p,
                                        Stroke::default()
                                            .with_color(Color {
                                                a: 0.45,
                                                ..palette::RISK_REVIEW
                                            })
                                            .with_width(1.0),
                                    );
                                    d += step;
                                }
                            }

                            // Dynamic label fitting based on zoomed screen radius.
                            if b.rel_depth == 1 && sr > 34.0 {
                                let max_chars = ((sr * 1.45) / 6.8).clamp(5.0, 20.0) as usize;
                                let (raw_name, bytes) = if b.node_id == OTHERS_NODE_ID {
                                    let o = layout.others.unwrap_or_default();
                                    (format!("Others ({})", o.count), o.allocated)
                                } else {
                                    (
                                        self.tree.name_of(b.node_id).to_string(),
                                        self.tree.nodes[b.node_id as usize].allocated,
                                    )
                                };
                                let label = truncate_label(&raw_name, max_chars);
                                let sz = ByteSize::b(bytes);
                                frame.fill_text(Text {
                                    content: label,
                                    position: Point::new(sx, sy - 7.0),
                                    color: palette::TEXT_PRIMARY,
                                    size: 10.5.into(),
                                    font: FONT_MONO,
                                    align_x: Horizontal::Center.into(),
                                    align_y: Vertical::Center,
                                    ..Text::default()
                                });
                                frame.fill_text(Text {
                                    content: sz.to_string(),
                                    position: Point::new(sx, sy + 8.0),
                                    color: palette::TEXT_SECONDARY,
                                    size: 9.5.into(),
                                    font: FONT_MONO,
                                    align_x: Horizontal::Center.into(),
                                    align_y: Vertical::Center,
                                    ..Text::default()
                                });
                            }
                        }
                    }
                }
                LayoutMode::Treemap => {
                    if let Some(layout) = self.treemap {
                        for (idx, r) in layout.items.iter().enumerate() {
                            let sx = pan.x + r.x * z;
                            let sy = pan.y + r.y * z;
                            let sw = r.w * z;
                            let sh = r.h * z;
                            if sw < 2.0
                                || sh < 2.0
                                || sx + sw < 0.0
                                || sx > bounds.width
                                || sy + sh < 0.0
                                || sy > bounds.height
                            {
                                continue;
                            }
                            let color = node_color(r.kind, 1, idx);
                            let rect = Path::rectangle(Point::new(sx, sy), Size::new(sw, sh));
                            frame.fill(&rect, Color { a: 0.28, ..color });
                            frame
                                .stroke(&rect, Stroke::default().with_color(color).with_width(1.0));

                            // Strict inner-width fitting so text never bleeds outside its tile border.
                            let inner_w = sw - 12.0;
                            let max_chars = (inner_w / 6.8).floor() as usize;
                            if max_chars >= 4 && sh >= 22.0 {
                                let (raw_name, bytes) = if r.node_id == OTHERS_NODE_ID {
                                    let o = layout.others.unwrap_or_default();
                                    (format!("Others ({})", o.count), o.allocated)
                                } else {
                                    (
                                        self.tree.name_of(r.node_id).to_string(),
                                        self.tree.nodes[r.node_id as usize].allocated,
                                    )
                                };
                                let label = truncate_label(&raw_name, max_chars);
                                frame.fill_text(Text {
                                    content: label,
                                    position: Point::new(sx + 6.0, sy + 5.0),
                                    color: palette::TEXT_PRIMARY,
                                    size: 10.5.into(),
                                    font: FONT_MONO,
                                    ..Text::default()
                                });
                                if sh >= 36.0 {
                                    let sz =
                                        truncate_label(&ByteSize::b(bytes).to_string(), max_chars);
                                    frame.fill_text(Text {
                                        content: sz,
                                        position: Point::new(sx + 6.0, sy + 19.0),
                                        color: palette::TEXT_SECONDARY,
                                        size: 9.5.into(),
                                        font: FONT_MONO,
                                        ..Text::default()
                                    });
                                }
                            }
                        }
                    }
                }
            }
        });

        // Layer 2: Dynamic hover / selection highlight + floating tooltip HUD.
        let mut overlay = canvas::Frame::new(renderer, bounds.size());
        if (self.zoom_scale - 1.0).abs() > 0.001 {
            let cx = bounds.width * 0.5;
            let cy = bounds.height * 0.5;
            overlay.translate(iced::Vector::new(cx, cy));
            overlay.scale(self.zoom_scale);
            overlay.translate(iced::Vector::new(-cx, -cy));
        }
        let highlight = self.hovered.or(self.selected);
        if let Some(nid) = highlight {
            match self.layout_mode {
                LayoutMode::Bubbles => {
                    if let Some(b) = self
                        .bubbles
                        .and_then(|l| l.items.iter().find(|i| i.node_id == nid))
                    {
                        let ring = Path::circle(
                            Point::new(pan.x + b.x * z, pan.y + b.y * z),
                            b.r * z + 2.0,
                        );
                        overlay.stroke(
                            &ring,
                            Stroke::default()
                                .with_color(palette::TEXT_PRIMARY)
                                .with_width(2.0),
                        );
                    }
                }
                LayoutMode::Treemap => {
                    if let Some(r) = self
                        .treemap
                        .and_then(|l| l.items.iter().find(|i| i.node_id == nid))
                    {
                        let outline = Path::rectangle(
                            Point::new(pan.x + r.x * z, pan.y + r.y * z),
                            Size::new(r.w * z, r.h * z),
                        );
                        overlay.stroke(
                            &outline,
                            Stroke::default()
                                .with_color(palette::TEXT_PRIMARY)
                                .with_width(2.0),
                        );
                    }
                }
            }
        }

        // Layer 3: Dedicated unscaled floating hover tooltip HUD (opaque card + shadow + 4-quadrant flip).
        let mut tooltip_frame = canvas::Frame::new(renderer, bounds.size());
        if let Some(nid) = self.hovered
            && let Some(pos) = cursor.position_in(bounds)
        {
            let (raw_title, raw_path, raw_meta) = if nid == OTHERS_NODE_ID {
                let o = match self.layout_mode {
                    LayoutMode::Bubbles => self.bubbles.and_then(|l| l.others),
                    LayoutMode::Treemap => self.treemap.and_then(|l| l.others),
                }
                .unwrap_or_default();
                (
                    format!("Others ({} smaller items)", o.count),
                    "Click to expand grouped remainder items".to_string(),
                    format!("{} allocated", ByteSize::b(o.allocated)),
                )
            } else if let Some(node) = self.tree.nodes.get(nid as usize) {
                let name = self.tree.name_of(nid).to_string();
                let full_path = self.tree.path_of(nid).display().to_string();
                let meta = if node.allocated > 0 && node.reclaimable < node.allocated {
                    format!(
                        "{} • reclaimable {} • {} file(s)",
                        ByteSize::b(node.allocated),
                        ByteSize::b(node.reclaimable),
                        node.files
                    )
                } else {
                    format!("{} • {} file(s)", ByteSize::b(node.allocated), node.files)
                };
                (name, full_path, meta)
            } else {
                (String::new(), String::new(), String::new())
            };

            if !raw_title.is_empty() {
                let max_chars_raw = raw_title
                    .chars()
                    .count()
                    .max(raw_path.chars().count())
                    .max(raw_meta.chars().count());
                let max_tip_w = (bounds.width - 16.0).clamp(180.0, 460.0);
                let tip_w = ((max_chars_raw as f32) * 7.2 + 24.0).clamp(190.0, max_tip_w);
                let tip_h = 58.0f32;

                let max_fit_chars = ((tip_w - 20.0) / 7.1).floor().max(14.0) as usize;
                let line1 = truncate_label(&raw_title, max_fit_chars);
                let line2 = truncate_middle(&raw_path, max_fit_chars);
                let line3 = truncate_label(&raw_meta, max_fit_chars);

                // 4-quadrant edge flipping so tooltip never overlaps neighbors or clips off-canvas.
                let tx = if pos.x + 16.0 + tip_w <= bounds.width - 8.0 {
                    pos.x + 16.0
                } else {
                    (pos.x - tip_w - 16.0).max(8.0)
                };
                let ty = if pos.y + 16.0 + tip_h <= bounds.height - 8.0 {
                    pos.y + 16.0
                } else {
                    (pos.y - tip_h - 14.0).max(8.0)
                };

                // Soft drop-shadow behind opaque card.
                let shadow_rect =
                    Path::rectangle(Point::new(tx + 2.0, ty + 3.0), Size::new(tip_w, tip_h));
                tooltip_frame.fill(&shadow_rect, Color::from_rgba(0.0, 0.0, 0.0, 0.45));

                // Opaque dark card (`#0D1117`) with crisp `#334155` border.
                let tip_rect = Path::rectangle(Point::new(tx, ty), Size::new(tip_w, tip_h));
                tooltip_frame.fill(
                    &tip_rect,
                    Color::from_rgb(
                        0x0D as f32 / 255.0,
                        0x11 as f32 / 255.0,
                        0x17 as f32 / 255.0,
                    ),
                );
                tooltip_frame.stroke(
                    &tip_rect,
                    Stroke::default()
                        .with_color(Color::from_rgb(
                            0x33 as f32 / 255.0,
                            0x41 as f32 / 255.0,
                            0x55 as f32 / 255.0,
                        ))
                        .with_width(1.5),
                );

                tooltip_frame.fill_text(Text {
                    content: line1,
                    position: Point::new(tx + 10.0, ty + 7.0),
                    color: palette::TEXT_PRIMARY,
                    size: 11.0.into(),
                    font: FONT_MONO,
                    ..Text::default()
                });
                tooltip_frame.fill_text(Text {
                    content: line2,
                    position: Point::new(tx + 10.0, ty + 24.0),
                    color: palette::TEXT_SECONDARY,
                    size: 9.5.into(),
                    font: FONT_MONO,
                    ..Text::default()
                });
                tooltip_frame.fill_text(Text {
                    content: line3,
                    position: Point::new(tx + 10.0, ty + 40.0),
                    color: palette::ACCENT_HOVER,
                    size: 9.5.into(),
                    font: FONT_MONO,
                    ..Text::default()
                });
            }
        }

        vec![
            static_geom,
            overlay.into_geometry(),
            tooltip_frame.into_geometry(),
        ]
    }
}

fn node_color(kind: NodeKind, depth: u8, rank: usize) -> Color {
    // Tiered muted engineering palette (blue / steel-cyan / teal / indigo-slate / slate)
    // so bubbles and treemap tiles differentiate cleanly without harsh neon clutter.
    const TIERS: [Color; 5] = [
        Color::from_rgb(
            0x25 as f32 / 255.0,
            0x63 as f32 / 255.0,
            0xEB as f32 / 255.0,
        ), // Royal Blue
        Color::from_rgb(
            0x0E as f32 / 255.0,
            0xA5 as f32 / 255.0,
            0xE9 as f32 / 255.0,
        ), // Steel Cyan
        Color::from_rgb(
            0x14 as f32 / 255.0,
            0xB8 as f32 / 255.0,
            0xA6 as f32 / 255.0,
        ), // Muted Teal
        Color::from_rgb(
            0x63 as f32 / 255.0,
            0x66 as f32 / 255.0,
            0xF1 as f32 / 255.0,
        ), // Indigo Slate
        Color::from_rgb(
            0x64 as f32 / 255.0,
            0x74 as f32 / 255.0,
            0x8B as f32 / 255.0,
        ), // Slate
    ];
    match kind {
        NodeKind::Locked => palette::RISK_REVIEW,
        NodeKind::CloudPlaceholder => palette::TEXT_SECONDARY,
        NodeKind::Collapsed => palette::BORDER,
        NodeKind::PackageBundle => TIERS[(rank + 1) % TIERS.len()],
        NodeKind::Dir => {
            if depth == 1 {
                TIERS[rank % TIERS.len()]
            } else {
                TIERS[(rank + 3) % TIERS.len()]
            }
        }
        _ => TIERS[(rank + 2) % TIERS.len()],
    }
}

fn truncate_label(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

fn truncate_middle(s: &str, max_chars: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max_chars || max_chars < 10 {
        return s.to_string();
    }
    let head_len = (max_chars - 1) * 42 / 100;
    let tail_len = (max_chars - 1) - head_len;
    let head: String = chars[..head_len].iter().collect();
    let tail: String = chars[chars.len() - tail_len..].iter().collect();
    format!("{head}…{tail}")
}
