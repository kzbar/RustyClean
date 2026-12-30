//! Performance & Startup GUI view: Maintenance tasks (with memory pressure badge,
//! `--dry-run` preview, and explicit confirmation before privileged actions) and
//! Startup & Background Manager (LaunchAgents/Daemons reversible toggles + BTM Login Items).

use cleaner_core::maintenance::startup::{BtmLoginItem, LaunchItem};
use cleaner_core::maintenance::{MaintenanceTaskId, MaintenanceTaskSpec, MemoryPressure};
use iced::widget::{button, column, container, row, scrollable, text};
use iced::{Alignment, Element, Length};

use crate::theme::{
    SCROLL_CONTENT_PAD, badge_style, card_style, palette, primary_button_style,
    secondary_button_style, tab_button_style,
};
use crate::widgets::{divider, looks_like_error, status_banner};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PerfTab {
    #[default]
    Maintenance,
    Startup,
}

#[derive(Debug, Clone)]
pub enum PerfMsg {
    SelectTab(PerfTab),
    Refresh,
    PreviewTask(MaintenanceTaskId),
    RequestRunTask(MaintenanceTaskId),
    TaskFinished(Result<String, String>),
    LoadStartup,
    StartupLoaded(Vec<LaunchItem>, Vec<BtmLoginItem>),
    ToggleLaunchItem(usize, bool),
    ToggleFinished(Result<String, String>),
    OpenLoginItemsSettings,
}

#[derive(Debug, Default)]
pub struct PerformanceState {
    pub tab: PerfTab,
    pub pressure: Option<MemoryPressure>,
    pub tasks: Vec<MaintenanceTaskSpec>,
    pub launch_items: Vec<LaunchItem>,
    pub btm_items: Vec<BtmLoginItem>,
    pub busy: bool,
    pub output_log: Option<String>,
}

impl PerformanceState {
    pub fn view<'a, M: 'a + Clone>(
        &'a self,
        map_msg: impl Fn(PerfMsg) -> M + Copy + 'a,
    ) -> Element<'a, M> {
        let pressure = self.pressure.unwrap_or(MemoryPressure::Unknown);
        let pressure_color = match pressure {
            MemoryPressure::Normal => palette::RISK_SAFE,
            MemoryPressure::Warn => palette::RISK_REVIEW,
            MemoryPressure::Critical => palette::RISK_HIGH,
            MemoryPressure::Unknown => palette::TEXT_MUTED,
        };

        let subtitle = if cfg!(target_os = "windows") {
            "Safe Windows maintenance tasks and Startup items overview."
        } else {
            "Safe macOS maintenance tasks and reversible LaunchAgent/LaunchDaemon management."
        };

        let header = row![
            column![
                text("Performance & Startup")
                    .size(26)
                    .color(palette::TEXT_PRIMARY),
                text(subtitle).size(13).color(palette::TEXT_MUTED),
            ]
            .spacing(4)
            .width(Length::Fill),
            container(text(format!("Memory Pressure: {}", pressure.label())).size(12))
                .padding([4, 10])
                .style(badge_style(pressure_color)),
            button(text("Maintenance").size(13))
                .padding([6, 12])
                .style(tab_button_style(
                    self.tab == PerfTab::Maintenance,
                    palette::ACCENT_SMART,
                ))
                .on_press(map_msg(PerfMsg::SelectTab(PerfTab::Maintenance))),
            button(text("Startup & Background").size(13))
                .padding([6, 12])
                .style(tab_button_style(
                    self.tab == PerfTab::Startup,
                    palette::ACCENT_SMART,
                ))
                .on_press(map_msg(PerfMsg::SelectTab(PerfTab::Startup))),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        let mut col = column![header]
            .spacing(12)
            .width(Length::Fill)
            .height(Length::Fill);

        if let Some(log) = &self.output_log {
            col = col.push(status_banner(log, looks_like_error(log)));
        }

        let body: Element<'a, M> = match self.tab {
            PerfTab::Maintenance => self.view_maintenance(map_msg),
            PerfTab::Startup => self.view_startup(map_msg),
        };

        col.push(body).into()
    }

    fn view_maintenance<'a, M: 'a + Clone>(
        &'a self,
        map_msg: impl Fn(PerfMsg) -> M + Copy + 'a,
    ) -> Element<'a, M> {
        let mut list = column![].spacing(10).padding(SCROLL_CONTENT_PAD);

        for task in &self.tasks {
            let mut top = row![
                column![
                    text(&task.title).size(15).color(palette::TEXT_PRIMARY),
                    text(&task.description).size(12).color(palette::TEXT_MUTED),
                ]
                .spacing(3)
                .width(Length::Fill),
                container(
                    text(if task.requires_admin {
                        "Admin Required"
                    } else {
                        "User Privilege"
                    })
                    .size(11),
                )
                .padding([3, 8])
                .style(badge_style(if task.requires_admin {
                    palette::RISK_REVIEW
                } else {
                    palette::RISK_SAFE
                })),
            ]
            .spacing(8)
            .align_y(Alignment::Center);

            if task.available {
                let id = task.id;
                let preview_btn = button(text("Preview (Dry-Run)").size(12))
                    .padding([5, 10])
                    .style(secondary_button_style);
                let preview_btn = if self.busy {
                    preview_btn
                } else {
                    preview_btn.on_press(map_msg(PerfMsg::PreviewTask(id)))
                };
                let run_btn = button(text(if self.busy { "Running…" } else { "Run" }).size(12))
                    .padding([5, 14])
                    .style(primary_button_style(palette::ACCENT_SMART));
                let run_btn = if self.busy {
                    run_btn
                } else {
                    run_btn.on_press(map_msg(PerfMsg::RequestRunTask(id)))
                };
                top = top.push(preview_btn).push(run_btn);
            } else {
                top = top.push(
                    container(text("Unavailable on this OS").size(11))
                        .padding([3, 8])
                        .style(badge_style(palette::TEXT_MUTED)),
                );
            }

            let mut card_col = column![top].spacing(6);
            if let Some(note) = &task.note {
                card_col = card_col.push(text(note).size(11).color(palette::TEXT_MUTED));
            }
            list = list.push(
                container(card_col)
                    .padding(14)
                    .width(Length::Fill)
                    .style(card_style),
            );
        }

        let info_line = if cfg!(target_os = "windows") {
            "All maintenance tasks run fixed, safe built-in Windows utilities (no arbitrary shell commands)."
        } else {
            "All privileged actions use closed PrivilegedOp commands with POSIX escaping."
        };

        let bar = row![
            text(info_line)
                .size(12)
                .color(palette::TEXT_MUTED)
                .width(Length::Fill),
            button(text("Refresh").size(12))
                .padding([5, 12])
                .style(secondary_button_style)
                .on_press(map_msg(PerfMsg::Refresh)),
        ]
        .align_y(Alignment::Center);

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

    fn view_startup<'a, M: 'a + Clone>(
        &'a self,
        map_msg: impl Fn(PerfMsg) -> M + Copy + 'a,
    ) -> Element<'a, M> {
        let startup_heading = if cfg!(target_os = "windows") {
            "Startup Items (Windows Registry & Startup Folder — read-only)".to_string()
        } else {
            format!(
                "LaunchAgents & LaunchDaemons ({} found • com.apple.* protected)",
                self.launch_items.len()
            )
        };
        let settings_btn_label = if cfg!(target_os = "windows") {
            "Open Startup Apps Settings"
        } else {
            "Open Login Items Settings"
        };

        let bar = row![
            text(startup_heading)
                .size(13)
                .color(palette::TEXT_PRIMARY)
                .width(Length::Fill),
            button(text("Refresh").size(12))
                .padding([5, 12])
                .style(secondary_button_style)
                .on_press(map_msg(PerfMsg::LoadStartup)),
            button(text(settings_btn_label).size(12))
                .padding([5, 12])
                .style(primary_button_style(palette::ACCENT_SMART))
                .on_press(map_msg(PerfMsg::OpenLoginItemsSettings)),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        let mut list = column![].spacing(8).padding(SCROLL_CONTENT_PAD);
        for (idx, item) in self.launch_items.iter().enumerate() {
            let status_text = if item.disabled {
                "Disabled"
            } else if item.running {
                "Running"
            } else if item.loaded {
                "Loaded"
            } else {
                "Idle"
            };
            let status_color = if item.disabled {
                palette::TEXT_MUTED
            } else if item.running {
                palette::RISK_SAFE
            } else {
                palette::ACCENT_SMART
            };

            let sub = format!(
                "{} • Team: {} • {}",
                item.domain.label(),
                item.team_id.as_deref().unwrap_or("Unsigned/None"),
                item.program.as_deref().unwrap_or("-")
            );

            let mut r = row![
                column![
                    text(&item.label).size(13).color(palette::TEXT_PRIMARY),
                    text(sub).size(11).color(palette::TEXT_MUTED),
                ]
                .spacing(2)
                .width(Length::Fill),
                container(text(status_text).size(11))
                    .padding([2, 8])
                    .style(badge_style(status_color)),
            ]
            .spacing(8)
            .align_y(Alignment::Center);

            if item.toggleable {
                let target_disable = !item.disabled;
                r = r.push(
                    button(text(if item.disabled { "Enable" } else { "Disable" }).size(12))
                        .padding([4, 10])
                        .style(primary_button_style(if item.disabled {
                            palette::RISK_SAFE
                        } else {
                            palette::RISK_HIGH
                        }))
                        .on_press(map_msg(PerfMsg::ToggleLaunchItem(idx, target_disable))),
                );
            } else {
                r = r.push(
                    container(text("Locked (Apple)").size(11))
                        .padding([2, 8])
                        .style(badge_style(palette::TEXT_MUTED)),
                );
            }

            list = list.push(
                container(r)
                    .padding(10)
                    .width(Length::Fill)
                    .style(card_style),
            );
        }

        if !self.btm_items.is_empty() {
            if !self.launch_items.is_empty() {
                list = list.push(divider());
            }
            let btm_heading = if cfg!(target_os = "windows") {
                format!(
                    "Registry Run Keys & Startup Folder ({} items; manage in Windows Settings → Startup)",
                    self.btm_items.len()
                )
            } else {
                format!(
                    "Login Items & Extensions (BTM Read-Only — {} items; manage in System Settings)",
                    self.btm_items.len()
                )
            };
            list = list.push(text(btm_heading).size(13).color(palette::TEXT_MUTED));
            for b in self.btm_items.iter().take(40) {
                list = list.push(
                    row![
                        text(&b.name)
                            .size(12)
                            .color(palette::TEXT_PRIMARY)
                            .width(Length::Fill),
                        text(format!("{} • {}", b.kind, b.disposition))
                            .size(11)
                            .color(palette::TEXT_MUTED),
                    ]
                    .spacing(8),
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
