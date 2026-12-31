//! AA4C 桌面版 egui 主界面（四页主导航、拖放遮罩、设备档位与远程访问快捷入口）。
//!
//! 严格遵守 `book/src/product/experience.md` 与 `book/src/surfaces/desktop.md`：
//! - 界面面向普通人，不出现底层网络/密码学黑话；
//! - 所有可点击业务动作一律经 `DesktopController::invoke` 走引擎命令注册表；
//! - 窗口关闭默认最小化常驻，提供明确的「接收模式」与「退出」操作。

use std::path::PathBuf;
use std::time::{Duration, Instant};

use egui::{
    Align, Button, CentralPanel, Color32, Context, CornerRadius, Frame, Layout, Margin, RichText,
    ScrollArea, Sense, SidePanel, Stroke, TopBottomPanel, Ui, Vec2, Visuals,
};
use serde_json::json;

use crate::actions::DesktopAction;
use crate::fonts::install_cjk_fonts;
use crate::model::{
    BannerKind, DesktopController, NavPage, SendTarget, format_bytes_human, receive_mode_label_zh,
    relation_label_zh,
};

// 克制清透的现代工具色板
const BG_CANVAS: Color32 = Color32::from_rgb(245, 247, 250);
const BG_SIDEBAR: Color32 = Color32::from_rgb(255, 255, 255);
const BG_CARD: Color32 = Color32::from_rgb(255, 255, 255);
const BORDER_SUBTLE: Color32 = Color32::from_rgb(226, 232, 240);
const TEXT_PRIMARY: Color32 = Color32::from_rgb(15, 23, 42);
const TEXT_MUTED: Color32 = Color32::from_rgb(100, 116, 139);
const ACCENT_BLUE: Color32 = Color32::from_rgb(37, 99, 235);
const ACCENT_BLUE_SOFT: Color32 = Color32::from_rgb(239, 246, 255);
const BADGE_GREEN_BG: Color32 = Color32::from_rgb(220, 252, 231);
const BADGE_GREEN_FG: Color32 = Color32::from_rgb(21, 128, 61);
const BADGE_AMBER_BG: Color32 = Color32::from_rgb(254, 243, 199);
const BADGE_AMBER_FG: Color32 = Color32::from_rgb(180, 83, 9);
const BADGE_RED_BG: Color32 = Color32::from_rgb(254, 226, 226);
const BADGE_RED_FG: Color32 = Color32::from_rgb(185, 28, 28);
const BADGE_GRAY_BG: Color32 = Color32::from_rgb(241, 245, 249);
const BADGE_GRAY_FG: Color32 = Color32::from_rgb(71, 85, 105);

/// 应用 AA4C 桌面主题样式与系统 CJK 字体。
pub fn configure_style_and_fonts(ctx: &Context) -> Option<String> {
    let loaded = install_cjk_fonts(ctx);
    let mut visuals = Visuals::light();
    visuals.panel_fill = BG_CANVAS;
    visuals.window_fill = BG_CARD;
    visuals.extreme_bg_color = Color32::from_rgb(248, 250, 252);
    visuals.selection.bg_fill = ACCENT_BLUE_SOFT;
    visuals.selection.stroke = Stroke::new(1.0_f32, ACCENT_BLUE);
    visuals.widgets.noninteractive.bg_fill = BG_CARD;
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals.widgets.inactive.bg_fill = Color32::from_rgb(248, 250, 252);
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(8);
    visuals.widgets.hovered.bg_fill = ACCENT_BLUE_SOFT;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, ACCENT_BLUE);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(8);
    visuals.widgets.active.bg_fill = ACCENT_BLUE;
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);
    visuals.widgets.active.corner_radius = CornerRadius::same(8);
    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = Vec2::new(10.0, 10.0);
    style.spacing.button_padding = Vec2::new(12.0, 7.0);
    ctx.set_style(style);
    loaded
}

/// 桌面主应用外壳，实现 `eframe::App` 同时支持无头测试直接调 [`Self::render`]。
pub struct DesktopApp {
    pub controller: DesktopController,
    last_poll: Instant,
    allow_quit: bool,
}

impl std::fmt::Debug for DesktopApp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DesktopApp")
            .field("controller", &self.controller)
            .field("allow_quit", &self.allow_quit)
            .finish_non_exhaustive()
    }
}

impl DesktopApp {
    pub fn new(mut controller: DesktopController, ctx: &Context) -> Self {
        let loaded = configure_style_and_fonts(ctx);
        controller.vm.loaded_cjk_font = loaded;
        Self {
            controller,
            last_poll: Instant::now(),
            allow_quit: false,
        }
    }

    /// 渲染完整一帧界面（`eframe::App::update` 与无头离屏测试共用同一条路径）。
    pub fn render(&mut self, ctx: &Context) {
        if self.last_poll.elapsed() >= Duration::from_millis(250) {
            self.controller.poll_events();
            self.last_poll = Instant::now();
        }

        // 处理系统拖放文件事件。
        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .filter_map(|f| f.path.clone())
                .collect()
        });
        if !dropped.is_empty() {
            self.controller.stage_dropped_files(dropped);
        }

        // 关闭窗口不退出，最小化驻留托盘（book/src/surfaces/desktop.md）。
        if ctx.input(|i| i.viewport().close_requested())
            && self.controller.vm.close_to_tray
            && !self.allow_quit
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
        }

        self.render_sidebar(ctx);
        self.render_top_bar(ctx);

        CentralPanel::default()
            .frame(
                Frame::new()
                    .fill(BG_CANVAS)
                    .inner_margin(Margin::symmetric(24, 18)),
            )
            .show(ctx, |ui| {
                ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        self.render_feedback_banner(ui);
                        match self.controller.vm.active_page {
                            NavPage::Home => self.render_home_page(ui),
                            NavPage::Inbox => self.render_inbox_page(ui),
                            NavPage::Spaces => self.render_spaces_page(ui),
                            NavPage::Settings => self.render_settings_page(ui),
                        }
                    });
            });

        // 文件悬浮在窗口上方时显示温柔拖放提示遮罩。
        let is_hovering_files = ctx.input(|i| !i.raw.hovered_files.is_empty());
        if is_hovering_files {
            egui::Area::new(egui::Id::new("drop_overlay"))
                .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ctx, |ui| {
                    Frame::new()
                        .fill(Color32::from_rgba_unmultiplied(37, 99, 235, 235))
                        .corner_radius(CornerRadius::same(14))
                        .inner_margin(Margin::symmetric(32, 24))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new("松开文件，选择要发送的人或设备")
                                    .size(18.0)
                                    .strong()
                                    .color(Color32::WHITE),
                            );
                        });
                });
        }
    }

    fn render_sidebar(&mut self, ctx: &Context) {
        SidePanel::left("aa4c_sidebar")
            .resizable(false)
            .exact_width(216.0)
            .frame(
                Frame::new()
                    .fill(BG_SIDEBAR)
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .inner_margin(Margin::symmetric(14, 18)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    Frame::new()
                        .fill(ACCENT_BLUE)
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::symmetric(8, 5))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new("AA")
                                    .strong()
                                    .size(14.0)
                                    .color(Color32::WHITE),
                            );
                        });
                    ui.vertical(|ui| {
                        ui.label(
                            RichText::new("AA4C")
                                .size(17.0)
                                .strong()
                                .color(TEXT_PRIMARY),
                        );
                        ui.label(
                            RichText::new("直连传文件与设备互联")
                                .size(11.0)
                                .color(TEXT_MUTED),
                        );
                    });
                });

                ui.add_space(18.0);
                let pending_count = self.controller.vm.pending_inbox.len()
                    + self.controller.vm.pending_contact_requests.len()
                    + self.controller.vm.pending_device_joins.len();
                for page in [
                    NavPage::Home,
                    NavPage::Inbox,
                    NavPage::Spaces,
                    NavPage::Settings,
                ] {
                    let selected = self.controller.vm.active_page == page;
                    let label = if page == NavPage::Inbox && pending_count > 0 {
                        format!("{}  ({pending_count})", page.title_zh())
                    } else {
                        page.title_zh().to_string()
                    };
                    let fill = if selected {
                        ACCENT_BLUE_SOFT
                    } else {
                        Color32::TRANSPARENT
                    };
                    let text_color = if selected { ACCENT_BLUE } else { TEXT_PRIMARY };
                    let btn =
                        Button::new(RichText::new(label).size(14.0).strong().color(text_color))
                            .fill(fill)
                            .stroke(if selected {
                                Stroke::new(1.0_f32, Color32::from_rgb(191, 219, 254))
                            } else {
                                Stroke::NONE
                            })
                            .corner_radius(CornerRadius::same(9))
                            .min_size(Vec2::new(ui.available_width(), 38.0));
                    if ui.add(btn).clicked() {
                        self.controller.vm.active_page = page;
                        self.controller.refresh_all();
                    }
                }

                ui.with_layout(Layout::bottom_up(Align::LEFT), |ui| {
                    if ui
                        .add(
                            Button::new(RichText::new("退出 AA4C").size(12.5).color(TEXT_MUTED))
                                .min_size(Vec2::new(ui.available_width(), 32.0)),
                        )
                        .clicked()
                    {
                        self.allow_quit = true;
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                    ui.add_space(6.0);
                    Frame::new()
                        .fill(BG_CANVAS)
                        .corner_radius(CornerRadius::same(10))
                        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                        .inner_margin(Margin::symmetric(10, 10))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.allocate_ui_with_layout(
                                Vec2::new(ui.available_width(), 62.0),
                                Layout::top_down(Align::LEFT),
                                |ui| {
                                    ui.label(
                                        RichText::new(&self.controller.vm.device_name)
                                            .size(13.0)
                                            .strong()
                                            .color(TEXT_PRIMARY),
                                    );
                                    ui.add_space(2.0);
                                    ui.label(
                                        RichText::new(format!(
                                            "接收：{}",
                                            receive_mode_label_zh(&self.controller.vm.receive_mode)
                                        ))
                                        .size(11.5)
                                        .color(TEXT_MUTED),
                                    );
                                    let relay_text = if self.controller.vm.relay.enabled {
                                        "中转站：已开启"
                                    } else {
                                        "中转站：未开启"
                                    };
                                    ui.label(
                                        RichText::new(relay_text).size(11.5).color(TEXT_MUTED),
                                    );
                                },
                            );
                        });
                });
            });
    }

    fn render_top_bar(&mut self, ctx: &Context) {
        TopBottomPanel::top("aa4c_top_bar")
            .frame(
                Frame::new()
                    .fill(BG_CARD)
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .inner_margin(Margin::symmetric(24, 12)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(
                            RichText::new(self.controller.vm.active_page.title_zh())
                                .size(19.0)
                                .strong()
                                .color(TEXT_PRIMARY),
                        );
                        ui.label(
                            RichText::new(self.controller.vm.active_page.subtitle_zh())
                                .size(12.0)
                                .color(TEXT_MUTED),
                        );
                    });

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.button("刷新状态").clicked() {
                            self.controller.refresh_all();
                        }
                        let is_everyone = self.controller.vm.receive_mode == "everyone";
                        let mode_btn_label = if is_everyone {
                            "所有人模式中（点此恢复仅联系人）"
                        } else {
                            "临时允许附近所有人（10 分钟）"
                        };
                        if ui.button(mode_btn_label).clicked() {
                            let next = if is_everyone {
                                "contacts_only"
                            } else {
                                "everyone"
                            };
                            self.controller.set_receive_mode(next);
                        }
                    });
                });
            });
    }

    fn render_feedback_banner(&mut self, ui: &mut Ui) {
        let Some(banner) = self.controller.vm.banner.clone() else {
            return;
        };
        let (bg, fg) = match banner.kind {
            BannerKind::Info => (ACCENT_BLUE_SOFT, ACCENT_BLUE),
            BannerKind::Success => (BADGE_GREEN_BG, BADGE_GREEN_FG),
            BannerKind::Warning => (BADGE_AMBER_BG, BADGE_AMBER_FG),
            BannerKind::Error => (BADGE_RED_BG, BADGE_RED_FG),
        };
        Frame::new()
            .fill(bg)
            .corner_radius(CornerRadius::same(10))
            .stroke(Stroke::new(1.0_f32, fg.linear_multiply(0.3)))
            .inner_margin(Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(RichText::new(&banner.title).strong().size(13.5).color(fg));
                        ui.label(RichText::new(&banner.detail).size(12.5).color(TEXT_PRIMARY));
                        if let Some(hint) = &banner.suggestion {
                            ui.label(
                                RichText::new(format!("建议：{hint}"))
                                    .size(12.0)
                                    .color(TEXT_MUTED),
                            );
                        }
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.small_button("关闭提示").clicked() {
                            self.controller.vm.banner = None;
                        }
                    });
                });
            });
        ui.add_space(12.0);
    }

    fn render_home_page(&mut self, ui: &mut Ui) {
        // 1. 发送动作区（发送是动作，不是独立页面，见 desktop.md）
        card_frame(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("快捷发送")
                        .size(15.0)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.label(
                    RichText::new("拖入文件到窗口，或输入文字后选下方的人或设备发送")
                        .size(12.0)
                        .color(TEXT_MUTED),
                );
            });
            ui.add_space(8.0);

            ui.horizontal(|ui| {
                ui.label(RichText::new("发送给：").size(13.0).color(TEXT_MUTED));
                if let Some(target) = self.controller.vm.selected_target.clone() {
                    badge(
                        ui,
                        &format!("{} · {}", target.category_zh, target.display_name),
                        ACCENT_BLUE_SOFT,
                        ACCENT_BLUE,
                    );
                    if ui.small_button("清除对象").clicked() {
                        self.controller.vm.selected_target = None;
                    }
                } else {
                    ui.label(
                        RichText::new("尚未选择（点击下方卡片中的「选为接收人」）")
                            .size(13.0)
                            .color(TEXT_MUTED),
                    );
                }
            });

            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.controller.vm.draft_file_input)
                        .desired_width(340.0)
                        .hint_text("输入要发送的本机文件路径，或直接拖放文件进窗口…"),
                );
                if ui.button("添加文件").clicked() {
                    let raw = self.controller.vm.draft_file_input.trim().to_string();
                    if !raw.is_empty() {
                        self.controller
                            .stage_dropped_files(vec![PathBuf::from(raw)]);
                        self.controller.vm.draft_file_input.clear();
                    }
                }
                if !self.controller.vm.staged_files.is_empty() && ui.button("清空文件").clicked()
                {
                    self.controller.vm.staged_files.clear();
                }
            });

            if !self.controller.vm.staged_files.is_empty() {
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    for file in &self.controller.vm.staged_files {
                        let name = file.file_name().and_then(|s| s.to_str()).unwrap_or("文件");
                        badge(ui, name, BADGE_GRAY_BG, BADGE_GRAY_FG);
                    }
                });
            }

            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.controller.vm.draft_text)
                        .desired_width(420.0)
                        .hint_text("或者输入一段文字直接发送…"),
                );
                let send_btn = Button::new(
                    RichText::new("立即发送")
                        .size(13.5)
                        .strong()
                        .color(Color32::WHITE),
                )
                .fill(ACCENT_BLUE)
                .corner_radius(CornerRadius::same(8));
                if ui.add(send_btn).clicked() {
                    self.controller.trigger_send();
                }
                if ui.button("生成一次性链接").clicked() {
                    let paths: Vec<String> = self
                        .controller
                        .vm
                        .staged_files
                        .iter()
                        .map(|p| p.to_string_lossy().into_owned())
                        .collect();
                    let text = if self.controller.vm.draft_text.trim().is_empty() {
                        None
                    } else {
                        Some(self.controller.vm.draft_text.clone())
                    };
                    if let Ok(val) = self.controller.invoke(
                        DesktopAction::CreateShareLink,
                        json!({
                            "paths": paths,
                            "text": text,
                        }),
                    ) {
                        let link = val
                            .get("link")
                            .and_then(serde_json::Value::as_str)
                            .map(str::to_string);
                        self.controller.vm.last_generated_share = link.clone();
                        self.controller.vm.banner = Some(crate::model::FeedbackBanner {
                            kind: BannerKind::Success,
                            title: "已生成一次性发送链接（7 天有效，取件一次后失效）".to_string(),
                            detail: link.unwrap_or_default(),
                            suggestion: Some(
                                "发送期间请保持这台设备在线；勿公开转发该链接".to_string(),
                            ),
                        });
                    }
                }
            });
        });

        ui.add_space(14.0);

        // 2. 我的设备（显示连接状态、档位与远程访问快捷入口 SSH / 远程桌面）
        section_header(ui, "我的设备", "你的所有设备自动互联，无需重复确认");
        let devices = self.controller.vm.devices.clone();
        if devices.is_empty() {
            empty_hint_card(
                ui,
                "当前只有本机一台设备。可以在「设置」中加入你的电脑、手机或家里 NAS。",
            );
        } else {
            for dev in devices {
                if dev.revoked {
                    continue;
                }
                card_frame(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(&dev.name)
                                        .size(14.5)
                                        .strong()
                                        .color(TEXT_PRIMARY),
                                );
                                let role_lbl = if dev.role == "primary" {
                                    "主设备"
                                } else {
                                    "普通设备"
                                };
                                badge(ui, role_lbl, BADGE_GRAY_BG, BADGE_GRAY_FG);
                                let (bg, fg) = match dev.connection_tier.as_deref() {
                                    Some("relayed") => (BADGE_AMBER_BG, BADGE_AMBER_FG),
                                    Some(_) => (BADGE_GREEN_BG, BADGE_GREEN_FG),
                                    None if dev.is_self || dev.has_addr => {
                                        (BADGE_GREEN_BG, BADGE_GREEN_FG)
                                    }
                                    None => (BADGE_GRAY_BG, BADGE_GRAY_FG),
                                };
                                badge(ui, &dev.connection_label, bg, fg);
                            });
                            ui.label(
                                RichText::new(format!(
                                    "系统：{}  ·  编号：{}",
                                    dev.platform, dev.short_id
                                ))
                                .size(12.0)
                                .color(TEXT_MUTED),
                            );
                        });

                        if !dev.is_self {
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui.button("选为接收人").clicked() {
                                    self.controller.select_my_device(&dev);
                                }
                                if ui.button("远程桌面").clicked() {
                                    self.controller.open_service_shortcut(
                                        &dev.device_hex,
                                        &dev.name,
                                        "desktop",
                                    );
                                }
                                if ui.button("SSH").clicked() {
                                    self.controller.open_service_shortcut(
                                        &dev.device_hex,
                                        &dev.name,
                                        "ssh",
                                    );
                                }
                            });
                        }
                    });
                });
                ui.add_space(8.0);
            }
        }

        ui.add_space(10.0);

        // 3. 联系人与附近的人（双栏卡片布局）
        ui.columns(2, |cols| {
            let [left_col, right_col] = cols else {
                return;
            };
            // 左栏：联系人
            left_col.vertical(|ui| {
                section_header(ui, "联系人", "互相认识的人，支持跨网络直接发送");
                let contacts = self.controller.vm.contacts.clone();
                if contacts.is_empty() {
                    empty_hint_card(ui, "还没有联系人。去「设置」生成邀请链接发给好友即可添加。");
                } else {
                    for c in contacts {
                        card_frame(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.vertical(|ui| {
                                    ui.label(
                                        RichText::new(&c.remark)
                                            .size(14.0)
                                            .strong()
                                            .color(TEXT_PRIMARY),
                                    );
                                    let mut tags = vec![format!("编号：{}", c.short_id)];
                                    if c.auto_accept {
                                        tags.push("免确认接收".to_string());
                                    }
                                    if c.allow_social_relay {
                                        tags.push("已开启社交中转".to_string());
                                    }
                                    ui.label(
                                        RichText::new(tags.join(" · "))
                                            .size(11.5)
                                            .color(TEXT_MUTED),
                                    );
                                });
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if ui.button("选为接收人").clicked() {
                                        // 始终以稳定身份编号（person_fingerprint）作为发送目标，备注仅用于展示（P0-03）。
                                        self.controller.vm.selected_target = Some(SendTarget {
                                            target_id: c.short_id.clone(),
                                            display_name: c.remark.clone(),
                                            category_zh: "联系人".to_string(),
                                        });
                                    }
                                });
                            });
                        });
                        ui.add_space(6.0);
                    }
                }
            });

            // 右栏：附近的人
            right_col.vertical(|ui| {
                section_header(ui, "附近的人", "同一局域网内打开接收的设备");
                let nearby = self.controller.vm.nearby.clone();
                if nearby.is_empty() {
                    empty_hint_card(
                        ui,
                        "附近暂未发现其他设备。对方开启「所有人」或已是联系人后会自动出现。",
                    );
                } else {
                    for n in nearby {
                        card_frame(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.vertical(|ui| {
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            RichText::new(&n.display_name)
                                                .size(14.0)
                                                .strong()
                                                .color(TEXT_PRIMARY),
                                        );
                                        badge(
                                            ui,
                                            relation_label_zh(&n.relation),
                                            BADGE_GRAY_BG,
                                            BADGE_GRAY_FG,
                                        );
                                    });
                                    ui.label(
                                        RichText::new(format!("本地直连 · {}", n.short_id))
                                            .size(11.5)
                                            .color(TEXT_MUTED),
                                    );
                                });
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if ui.button("选为接收人").clicked() {
                                        self.controller.vm.selected_target = Some(SendTarget {
                                            target_id: n.device_hex.clone(),
                                            display_name: n.display_name.clone(),
                                            category_zh: relation_label_zh(&n.relation).to_string(),
                                        });
                                    }
                                });
                            });
                        });
                        ui.add_space(6.0);
                    }
                }
            });
        });

        // 4. 活跃远程访问通道与最近传输
        let tunnels = self.controller.vm.tunnels.clone();
        if !tunnels.is_empty() {
            ui.add_space(12.0);
            section_header(ui, "正在运行的远程访问入口", "以下入口仅限本机访问");
            for tun in tunnels {
                card_frame(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "{} · {}  ->  {}",
                                tun.device, tun.service, tun.local_addr
                            ))
                            .size(13.0)
                            .color(TEXT_PRIMARY),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.button("关闭入口").clicked()
                                && self
                                    .controller
                                    .invoke(DesktopAction::CloseTunnel, json!({ "id": tun.id }))
                                    .is_ok()
                            {
                                self.controller.refresh_all();
                            }
                        });
                    });
                });
                ui.add_space(6.0);
            }
        }

        let transfers = self.controller.vm.transfers.clone();
        if !transfers.is_empty() {
            ui.add_space(12.0);
            section_header(ui, "最近传输", "支持断点续传与完整性校验");
            for tx in transfers {
                card_frame(ui, |ui| {
                    ui.horizontal(|ui| {
                        let dir = if tx.direction == "send" {
                            "发出"
                        } else {
                            "收到"
                        };
                        let title = if !tx.files.is_empty() {
                            tx.files.join(", ")
                        } else {
                            tx.text.clone().unwrap_or_else(|| "文字内容".to_string())
                        };
                        ui.vertical(|ui| {
                            ui.label(
                                RichText::new(format!("[{dir}] {title}"))
                                    .size(13.5)
                                    .strong()
                                    .color(TEXT_PRIMARY),
                            );
                            let summary = format!(
                                "状态：{} · 进度：{} / {}",
                                tx.status,
                                format_bytes_human(tx.bytes_done),
                                format_bytes_human(tx.bytes_total)
                            );
                            ui.label(RichText::new(summary).size(12.0).color(TEXT_MUTED));
                            if let Some(err) = &tx.error {
                                ui.label(RichText::new(err).size(12.0).color(BADGE_RED_FG));
                            }
                        });
                        if tx.status == "running" {
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui.button("取消").clicked()
                                    && self
                                        .controller
                                        .invoke(
                                            DesktopAction::CancelTransfer,
                                            json!({ "transfer": tx.id }),
                                        )
                                        .is_ok()
                                {
                                    self.controller.refresh_all();
                                }
                            });
                        }
                    });
                });
                ui.add_space(6.0);
            }
        }
    }

    fn render_inbox_page(&mut self, ui: &mut Ui) {
        let pending_joins = self.controller.vm.pending_device_joins.clone();
        if !pending_joins.is_empty() {
            section_header(
                ui,
                "待确认的设备入组请求",
                "请核对对方主设备名与 6 位核对码完全一致后再同意加入",
            );
            for req in pending_joins {
                card_frame(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(format!(
                                        "主设备「{}」（{}）邀请本机加入我的设备",
                                        req.inviter_name, req.inviter_device_fingerprint
                                    ))
                                    .size(14.5)
                                    .strong()
                                    .color(TEXT_PRIMARY),
                                );
                                badge(ui, "需核对确认", BADGE_AMBER_BG, BADGE_AMBER_FG);
                            });
                            ui.label(
                                RichText::new(format!(
                                    "核对码：{}   {}",
                                    req.safety_digits, req.safety_symbols
                                ))
                                .size(13.0)
                                .strong()
                                .color(ACCENT_BLUE),
                            );
                            ui.label(
                                RichText::new(format!(
                                    "对方身份指纹：{} · 同意后将切换为同一身份并签发独立设备证书。",
                                    req.inviter_person_fingerprint
                                ))
                                .size(11.5)
                                .color(TEXT_MUTED),
                            );
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.button("拒绝").clicked() {
                                let _ = self
                                    .controller
                                    .confirm_device_join_request(&req.approval_id, false);
                            }
                            let ok_btn = Button::new(
                                RichText::new("同意加入").strong().color(Color32::WHITE),
                            )
                            .fill(ACCENT_BLUE);
                            if ui.add(ok_btn).clicked() {
                                let _ = self
                                    .controller
                                    .confirm_device_join_request(&req.approval_id, true);
                            }
                        });
                    });
                });
                ui.add_space(8.0);
            }
            ui.add_space(10.0);
        }

        let pending_contacts = self.controller.vm.pending_contact_requests.clone();
        if !pending_contacts.is_empty() {
            section_header(
                ui,
                "待确认的联系人邀请",
                "有人使用了你生成的邀请链接，请核对对方身份与核对码后再决定是否添加",
            );
            for req in pending_contacts {
                card_frame(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(format!(
                                        "{}（{}）申请加你为联系人",
                                        req.peer_name, req.peer_person_fingerprint
                                    ))
                                    .size(14.5)
                                    .strong()
                                    .color(TEXT_PRIMARY),
                                );
                                badge(ui, "待你审批", BADGE_AMBER_BG, BADGE_AMBER_FG);
                            });
                            ui.label(
                                RichText::new(format!(
                                    "核对码：{}   {}",
                                    req.safety_digits, req.safety_symbols
                                ))
                                .size(13.0)
                                .strong()
                                .color(ACCENT_BLUE),
                            );
                            ui.label(
                                RichText::new(
                                    "仅在你确认对方身份无误后再点同意；拒绝不会添加联系人。",
                                )
                                .size(11.5)
                                .color(TEXT_MUTED),
                            );
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.button("拒绝").clicked() {
                                let _ = self
                                    .controller
                                    .approve_contact_request(&req.approval_id, false);
                            }
                            let ok_btn = Button::new(
                                RichText::new("同意添加").strong().color(Color32::WHITE),
                            )
                            .fill(ACCENT_BLUE);
                            if ui.add(ok_btn).clicked() {
                                let _ = self
                                    .controller
                                    .approve_contact_request(&req.approval_id, true);
                            }
                        });
                    });
                });
                ui.add_space(8.0);
            }
            ui.add_space(10.0);
        }

        section_header(
            ui,
            "待确认的请求",
            "陌生人与未设免确认的联系人发来的内容需要你亲自确认",
        );
        let pending = self.controller.vm.pending_inbox.clone();
        if pending.is_empty() {
            empty_hint_card(ui, "目前没有等待你确认的接收请求。");
        } else {
            for item in pending {
                card_frame(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(format!("来自 {}", item.from_device))
                                        .size(14.5)
                                        .strong()
                                        .color(TEXT_PRIMARY),
                                );
                                let is_stranger = item.relation == "stranger";
                                badge(
                                    ui,
                                    relation_label_zh(&item.relation),
                                    if is_stranger {
                                        BADGE_AMBER_BG
                                    } else {
                                        ACCENT_BLUE_SOFT
                                    },
                                    if is_stranger {
                                        BADGE_AMBER_FG
                                    } else {
                                        ACCENT_BLUE
                                    },
                                );
                            });
                            if !item.files.is_empty() {
                                ui.label(
                                    RichText::new(format!("文件：{}", item.files.join("、")))
                                        .size(13.0)
                                        .color(TEXT_PRIMARY),
                                );
                            }
                            if let Some(text) = &item.text {
                                ui.label(
                                    RichText::new(format!("文字：{text}"))
                                        .size(13.0)
                                        .color(TEXT_PRIMARY),
                                );
                            }
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.button("拒绝").clicked()
                                && self
                                    .controller
                                    .invoke(
                                        DesktopAction::RejectInbox,
                                        json!({ "transfer": item.transfer_id }),
                                    )
                                    .is_ok()
                            {
                                self.controller.refresh_all();
                            }
                            let accept_action =
                                if matches!(item.relation.as_str(), "stranger" | "web_drop") {
                                    DesktopAction::AcceptStrangerInbox
                                } else {
                                    DesktopAction::AcceptInbox
                                };
                            let accept_btn = Button::new(
                                RichText::new("确认接收").strong().color(Color32::WHITE),
                            )
                            .fill(ACCENT_BLUE);
                            if ui.add(accept_btn).clicked()
                                && self
                                    .controller
                                    .invoke(accept_action, json!({ "transfer": item.transfer_id }))
                                    .is_ok()
                            {
                                self.controller.refresh_all();
                            }
                        });
                    });
                });
                ui.add_space(8.0);
            }
        }

        ui.add_space(14.0);
        section_header(
            ui,
            "已收到的内容",
            &format!("保存位置：{}", self.controller.vm.save_to),
        );
        let received = self.controller.vm.received_inbox.clone();
        if received.is_empty() {
            empty_hint_card(ui, "还没有收到的文件或文字。");
        } else {
            for item in received {
                card_frame(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!("来自 {}", item.from_device))
                                .strong()
                                .size(13.5)
                                .color(TEXT_PRIMARY),
                        );
                        badge(
                            ui,
                            relation_label_zh(&item.relation),
                            BADGE_GRAY_BG,
                            BADGE_GRAY_FG,
                        );
                        badge(ui, "已完成", BADGE_GREEN_BG, BADGE_GREEN_FG);
                    });
                    if !item.files.is_empty() {
                        ui.label(
                            RichText::new(format!("文件：{}", item.files.join("、")))
                                .size(13.0)
                                .color(TEXT_PRIMARY),
                        );
                    }
                    if let Some(text) = &item.text {
                        ui.label(
                            RichText::new(format!("文字：{text}"))
                                .size(13.0)
                                .color(TEXT_PRIMARY),
                        );
                    }
                });
                ui.add_space(6.0);
            }
        }
    }

    fn render_spaces_page(&mut self, ui: &mut Ui) {
        // 1. 新建共享空间
        card_frame(ui, |ui| {
            ui.label(
                RichText::new("共享空间与常开设备备份")
                    .size(16.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new(
                    "建一个空间（如「我们家」「项目组」），在成员设备间同步共享文件夹；每台设备可独立选「完整副本」或「按需取回」。",
                )
                .size(12.5)
                .color(TEXT_MUTED),
            );
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.controller.vm.draft_space_name)
                        .desired_width(240.0)
                        .hint_text("输入空间名称，例如：我们家…"),
                );
                let create_btn =
                    Button::new(RichText::new("创建空间").strong().color(Color32::WHITE))
                        .fill(ACCENT_BLUE);
                if ui.add(create_btn).clicked() {
                    let name = self.controller.vm.draft_space_name.trim().to_string();
                    if !name.is_empty()
                        && self
                            .controller
                            .invoke(DesktopAction::CreateSpace, json!({ "name": name }))
                            .is_ok()
                    {
                        self.controller.vm.draft_space_name.clear();
                        self.controller.refresh_all();
                    }
                }
            });
        });

        // 2. 待接受的空间邀请
        let pending_invites = self.controller.vm.pending_space_invites.clone();
        if !pending_invites.is_empty() {
            ui.add_space(12.0);
            section_header(
                ui,
                "待确认的空间邀请",
                "确认加入后才会同步该空间的共享文件夹",
            );
            for inv in pending_invites {
                card_frame(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "「{}」邀请你加入空间「{}」",
                                inv.inviter_name, inv.space_name
                            ))
                            .strong()
                            .color(TEXT_PRIMARY),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.button("确认加入").clicked()
                                && self
                                    .controller
                                    .invoke(
                                        DesktopAction::AcceptSpaceInvite,
                                        json!({ "space_id": inv.space_id }),
                                    )
                                    .is_ok()
                            {
                                self.controller.refresh_all();
                            }
                        });
                    });
                });
                ui.add_space(6.0);
            }
        }

        // 3. 已加入的空间与共享文件夹
        ui.add_space(14.0);
        section_header(
            ui,
            "我的空间",
            "成员链由唯一所有者签名防分叉；删除同步进 30 天回收站",
        );
        let spaces = self.controller.vm.spaces.clone();
        let all_folders = self.controller.vm.folders.clone();
        if spaces.is_empty() {
            empty_hint_card(
                ui,
                "还没有加入任何空间。输入名称创建一个空间，或等待联系人邀请你加入。",
            );
        } else {
            for sp in spaces {
                let sp_folders: Vec<_> = all_folders
                    .iter()
                    .filter(|f| f.space_id == sp.space_id)
                    .cloned()
                    .collect();
                card_frame(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(&sp.name)
                                .size(15.0)
                                .strong()
                                .color(TEXT_PRIMARY),
                        );
                        badge(
                            ui,
                            match sp.my_role.as_str() {
                                "owner" => "所有者",
                                "editor" => "可编辑",
                                _ => "只读",
                            },
                            ACCENT_BLUE_SOFT,
                            ACCENT_BLUE,
                        );
                        badge(
                            ui,
                            &format!("成员链 v{}", sp.epoch),
                            BADGE_GRAY_BG,
                            BADGE_GRAY_FG,
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.button("立即同步").clicked()
                                && self
                                    .controller
                                    .invoke(
                                        DesktopAction::SyncFolder,
                                        json!({ "space_id": sp.space_id }),
                                    )
                                    .is_ok()
                            {
                                self.controller.refresh_all();
                            }
                        });
                    });
                    ui.add_space(4.0);
                    let member_text = sp
                        .members
                        .iter()
                        .map(|m| {
                            let r = match m.role.as_str() {
                                "owner" => "所有者",
                                "editor" => "可编辑",
                                _ => "只读",
                            };
                            format!("{}（{r}）", m.display_name)
                        })
                        .collect::<Vec<_>>()
                        .join("、");
                    ui.label(
                        RichText::new(format!("成员：{member_text}"))
                            .size(12.5)
                            .color(TEXT_MUTED),
                    );
                    ui.add_space(6.0);

                    if sp_folders.is_empty() {
                        ui.label(
                            RichText::new("该空间下还没有共享文件夹。")
                                .size(12.5)
                                .color(TEXT_MUTED),
                        );
                    } else {
                        for fld in sp_folders {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(format!("📁 {}", fld.name))
                                        .strong()
                                        .size(13.0)
                                        .color(TEXT_PRIMARY),
                                );
                                badge(
                                    ui,
                                    if fld.sync_mode == "full" {
                                        "完整副本"
                                    } else {
                                        "按需取回"
                                    },
                                    BADGE_GREEN_BG,
                                    BADGE_GREEN_FG,
                                );
                                ui.label(
                                    RichText::new(format!(
                                        "{} 个文件 · 回收站 {} 项",
                                        fld.file_count, fld.trash_count
                                    ))
                                    .size(12.0)
                                    .color(TEXT_MUTED),
                                );
                            });
                        }
                    }

                    if sp.my_role == "owner" || sp.my_role == "editor" {
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(
                                    &mut self.controller.vm.draft_folder_name,
                                )
                                .desired_width(180.0)
                                .hint_text("新建共享文件夹名…"),
                            );
                            ui.checkbox(
                                &mut self.controller.vm.draft_folder_full_copy,
                                "本机存完整副本",
                            );
                            if ui.button("添加文件夹").clicked() {
                                let fname = self.controller.vm.draft_folder_name.trim().to_string();
                                if !fname.is_empty() {
                                    let mode = if self.controller.vm.draft_folder_full_copy {
                                        "full"
                                    } else {
                                        "on_demand"
                                    };
                                    if self
                                        .controller
                                        .invoke(
                                            DesktopAction::CreateFolder,
                                            json!({
                                                "space_id": sp.space_id,
                                                "name": fname,
                                                "sync_mode": mode,
                                            }),
                                        )
                                        .is_ok()
                                    {
                                        self.controller.vm.draft_folder_name.clear();
                                        self.controller.refresh_all();
                                    }
                                }
                            }
                        });
                    }
                });
                ui.add_space(8.0);
            }
        }
    }

    fn render_settings_page(&mut self, ui: &mut Ui) {
        // 1. 基本资料与接收模式
        card_frame(ui, |ui| {
            ui.label(
                RichText::new("我的名字与接收模式")
                    .size(15.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label("设备名字：");
                ui.add(
                    egui::TextEdit::singleline(&mut self.controller.vm.draft_device_name)
                        .desired_width(240.0),
                );
                if ui.button("保存名字").clicked() {
                    self.controller.save_device_name();
                }
            });
            ui.add_space(8.0);
            ui.label(
                RichText::new("谁可以给这台设备发文件：")
                    .size(13.0)
                    .color(TEXT_MUTED),
            );
            ui.horizontal(|ui| {
                for (mode, label) in [
                    ("contacts_only", "仅联系人（默认安全）"),
                    ("everyone", "所有人 · 最多 10 分钟"),
                    ("off", "关闭接收"),
                ] {
                    let selected = self.controller.vm.receive_mode == mode;
                    if ui.selectable_label(selected, label).clicked() && !selected {
                        self.controller.set_receive_mode(mode);
                    }
                }
            });
            ui.label(
                RichText::new("安全提示：「所有人」模式最长持续 10 分钟，陌生人能看到你的设备名字并发送请求，每笔都必须由你亲自确认。")
                    .size(11.5)
                    .color(TEXT_MUTED),
            );
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.checkbox(
                    &mut self.controller.vm.close_to_tray,
                    "关闭窗口时最小化常驻后台",
                );
                ui.checkbox(&mut self.controller.vm.launch_at_login, "开机自动启动");
            });
            ui.label(
                RichText::new(format!("保存位置：{}", self.controller.vm.save_to))
                    .size(12.0)
                    .color(TEXT_MUTED),
            );
        });

        ui.add_space(12.0);

        // 2. 自建中转站
        card_frame(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("本机中转站（跨网兜底）")
                        .size(15.0)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                if self.controller.vm.relay.enabled {
                    badge(ui, "已开启", BADGE_GREEN_BG, BADGE_GREEN_FG);
                } else {
                    badge(ui, "未开启", BADGE_GRAY_BG, BADGE_GRAY_FG);
                }
            });
            ui.add_space(4.0);
            ui.label(
                RichText::new(
                    "开启后，你的其他设备在跨网络无法直连时可经这台设备转发密文。中转站看不到文件名与内容，但能看到连接时间与流量大小。",
                )
                .size(12.0)
                .color(TEXT_MUTED),
            );
            ui.add_space(6.0);
            ui.label(
                RichText::new(format!(
                    "状态：{}  ·  在线登记设备 {} 台  ·  已转发 {}",
                    self.controller.vm.relay.reachability_note,
                    self.controller.vm.relay.registered_peers,
                    format_bytes_human(self.controller.vm.relay.total_bytes_forwarded)
                ))
                .size(12.5)
                .color(TEXT_PRIMARY),
            );
            ui.add_space(6.0);
            if self.controller.vm.relay.enabled {
                if ui.button("关闭本机中转站").clicked() {
                    self.controller.toggle_relay(false);
                }
            } else if ui.button("开启本机中转站").clicked() {
                self.controller.toggle_relay(true);
            }
        });

        ui.add_space(12.0);

        // 3. 邀请联系人与一次性链接取件
        card_frame(ui, |ui| {
            ui.label(
                RichText::new("邀请远方联系人 / 粘贴链接")
                    .size(15.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui.button("生成一次性邀请链接（7 天有效）").clicked()
                    && let Ok(val) = self
                        .controller
                        .invoke(DesktopAction::CreateInviteLink, json!({}))
                {
                    let link = val
                        .get("link")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_string);
                    self.controller.vm.last_generated_invite = link.clone();
                    self.controller.vm.banner = Some(crate::model::FeedbackBanner {
                        kind: BannerKind::Success,
                        title: "邀请链接已生成".to_string(),
                        detail: link.unwrap_or_default(),
                        suggestion: Some(
                            "发给对方在 AA4C 中粘贴即可添加为联系人；用过一次自动失效".to_string(),
                        ),
                    });
                }
            });
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.controller.vm.draft_invite_link_input)
                        .desired_width(360.0)
                        .hint_text("粘贴好友发来的邀请链接 https://aa4c.com/i/#…"),
                );
                if ui
                    .add_enabled(
                        !self.controller.vm.async_link_busy,
                        Button::new("离线预览邀请"),
                    )
                    .clicked()
                {
                    let link = self.controller.vm.draft_invite_link_input.clone();
                    let _ = self.controller.preview_invite_link(&link);
                }
            });
            if let Some(preview) = self.controller.vm.invite_preview.clone() {
                ui.add_space(6.0);
                Frame::new()
                    .fill(BG_CANVAS)
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(12, 10))
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new(format!(
                                "邀请人：{}（指纹 {}）",
                                preview.inviter_name, preview.inviter_fingerprint
                            ))
                            .size(13.0)
                            .strong()
                            .color(TEXT_PRIMARY),
                        );
                        ui.label(
                            RichText::new(format!(
                                "核对码：{}   {}",
                                preview.safety_digits, preview.safety_symbols
                            ))
                            .size(12.5)
                            .strong()
                            .color(ACCENT_BLUE),
                        );
                        let status_line = if preview.expired {
                            "状态：已过期（无法提交）"
                        } else if preview.has_relay_voucher {
                            "状态：有效 · 含自建中转担保"
                        } else {
                            "状态：有效 · 仅直连"
                        };
                        ui.label(RichText::new(status_line).size(11.5).color(TEXT_MUTED));
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            let send_btn = Button::new(
                                RichText::new(if self.controller.vm.async_link_busy {
                                    "等待对方确认中…"
                                } else {
                                    "申请添加（需对方同意）"
                                })
                                .strong()
                                .color(Color32::WHITE),
                            )
                            .fill(ACCENT_BLUE);
                            if ui
                                .add_enabled(
                                    !preview.expired && !self.controller.vm.async_link_busy,
                                    send_btn,
                                )
                                .clicked()
                            {
                                self.controller.submit_previewed_invite_async();
                            }
                            if ui
                                .add_enabled(
                                    !self.controller.vm.async_link_busy,
                                    Button::new("取消"),
                                )
                                .clicked()
                            {
                                self.controller.clear_invite_preview();
                            }
                        });
                    });
            }
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.controller.vm.draft_share_link_input)
                        .desired_width(360.0)
                        .hint_text("粘贴一次性取件链接 https://aa4c.com/s/#…"),
                );
                if ui
                    .add_enabled(
                        !self.controller.vm.async_link_busy,
                        Button::new("离线预览取件"),
                    )
                    .clicked()
                {
                    let link = self.controller.vm.draft_share_link_input.clone();
                    let _ = self.controller.preview_share_link(&link);
                }
            });
            if let Some(preview) = self.controller.vm.share_preview.clone() {
                ui.add_space(6.0);
                Frame::new()
                    .fill(BG_CANVAS)
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(12, 10))
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new(format!(
                                "发送设备：{}（指纹 {}）",
                                preview.sender_name, preview.sender_device_fingerprint
                            ))
                            .size(13.0)
                            .strong()
                            .color(TEXT_PRIMARY),
                        );
                        ui.label(
                            RichText::new(format!(
                                "预计内容：{} 个文件 · 共 {}（{}）",
                                preview.entries_count,
                                format_bytes_human(preview.total_bytes),
                                if preview.expired {
                                    "已过期"
                                } else {
                                    "未过期"
                                }
                            ))
                            .size(12.5)
                            .color(TEXT_PRIMARY),
                        );
                        ui.label(RichText::new(&preview.notice).size(11.5).color(TEXT_MUTED));
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            let take_btn = Button::new(
                                RichText::new(if self.controller.vm.async_link_busy {
                                    "正在加密取回…"
                                } else {
                                    "确认加密取回"
                                })
                                .strong()
                                .color(Color32::WHITE),
                            )
                            .fill(ACCENT_BLUE);
                            if ui
                                .add_enabled(
                                    !preview.expired && !self.controller.vm.async_link_busy,
                                    take_btn,
                                )
                                .clicked()
                            {
                                self.controller.submit_previewed_share_async();
                            }
                            if ui
                                .add_enabled(
                                    !self.controller.vm.async_link_busy,
                                    Button::new("取消"),
                                )
                                .clicked()
                            {
                                self.controller.clear_share_preview();
                            }
                        });
                    });
            }
        });

        ui.add_space(12.0);

        // 3.5 加入我的其他设备（双端核对码，不复制私钥）
        card_frame(ui, |ui| {
            ui.label(
                RichText::new("加入我的其他设备（不复制私钥）")
                    .size(15.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new(
                    "新设备点「生成 5 分钟加入码」，在已有主设备粘贴预览并核对 6 位核对码，双端确认后即可免确认互传。",
                )
                .size(12.0)
                .color(TEXT_MUTED),
            );
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui.button("我是新设备：生成 5 分钟加入码").clicked() {
                    let _ = self.controller.generate_device_join_code();
                }
                if let Some(short) = &self.controller.vm.last_generated_join_short_code {
                    badge(
                        ui,
                        &format!("核对短码 {short}"),
                        ACCENT_BLUE_SOFT,
                        ACCENT_BLUE,
                    );
                }
            });
            if let Some(mut code_copy) = self.controller.vm.last_generated_join_code.clone() {
                ui.add_space(4.0);
                ui.add(
                    egui::TextEdit::singleline(&mut code_copy)
                        .desired_width(480.0)
                        .interactive(true),
                );
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(
                        &mut self.controller.vm.draft_device_join_code_input,
                    )
                    .desired_width(360.0)
                    .hint_text("主设备在此粘贴新设备加入码 aa4c://join#…"),
                );
                if ui
                    .add_enabled(
                        !self.controller.vm.async_link_busy,
                        Button::new("离线预览加入码"),
                    )
                    .clicked()
                {
                    let code = self.controller.vm.draft_device_join_code_input.clone();
                    let _ = self.controller.preview_device_join_code(&code);
                }
            });
            if let Some(preview) = self.controller.vm.device_join_preview.clone() {
                ui.add_space(6.0);
                Frame::new()
                    .fill(BG_CANVAS)
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(12, 10))
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new(format!(
                                "新设备：{}（{} · 指纹 {}）",
                                preview.new_device_name,
                                preview.new_device_platform,
                                preview.new_device_fingerprint
                            ))
                            .size(13.0)
                            .strong()
                            .color(TEXT_PRIMARY),
                        );
                        ui.label(
                            RichText::new(format!(
                                "核对码：{}   {}",
                                preview.safety_digits, preview.safety_symbols
                            ))
                            .size(12.5)
                            .strong()
                            .color(ACCENT_BLUE),
                        );
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            let ok_btn = Button::new(
                                RichText::new(if self.controller.vm.async_link_busy {
                                    "等待新设备确认中…"
                                } else {
                                    "确认加入我的设备"
                                })
                                .strong()
                                .color(Color32::WHITE),
                            )
                            .fill(ACCENT_BLUE);
                            if ui
                                .add_enabled(
                                    !preview.expired
                                        && !preview.is_self
                                        && !self.controller.vm.async_link_busy,
                                    ok_btn,
                                )
                                .clicked()
                            {
                                self.controller.submit_previewed_device_join_async();
                            }
                            if ui
                                .add_enabled(
                                    !self.controller.vm.async_link_busy,
                                    Button::new("取消"),
                                )
                                .clicked()
                            {
                                self.controller.clear_device_join_preview();
                            }
                        });
                    });
            }
        });

        ui.add_space(12.0);

        // 4. 开放本机服务给我的其他设备（远程访问）与身份恢复码
        card_frame(ui, |ui| {
            ui.label(
                RichText::new("开放本机服务（仅限我的设备）与恢复码")
                    .size(15.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label("服务名：");
                ui.add(
                    egui::TextEdit::singleline(&mut self.controller.vm.draft_service_name)
                        .desired_width(110.0),
                );
                ui.label("本机地址：");
                ui.add(
                    egui::TextEdit::singleline(&mut self.controller.vm.draft_service_addr)
                        .desired_width(160.0),
                );
                if ui.button("开放服务").clicked() {
                    let name = self.controller.vm.draft_service_name.trim().to_string();
                    let addr = self.controller.vm.draft_service_addr.trim().to_string();
                    if self
                        .controller
                        .invoke(
                            DesktopAction::PublishService,
                            json!({ "name": name, "target_addr": addr }),
                        )
                        .is_ok()
                    {
                        self.controller.refresh_all();
                    }
                }
            });
            let services = self.controller.vm.services.clone();
            for svc in services {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!(
                            "已开放：{}  ->  {}（最多 {} 路连接）",
                            svc.name, svc.target_addr, svc.max_connections
                        ))
                        .size(12.5)
                        .color(TEXT_PRIMARY),
                    );
                    if ui.small_button("取消开放").clicked()
                        && self
                            .controller
                            .invoke(DesktopAction::UnpublishService, json!({ "name": svc.name }))
                            .is_ok()
                    {
                        self.controller.refresh_all();
                    }
                });
            }

            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui.button("查看身份恢复码").clicked()
                    && let Ok(val) = self.controller.invoke(
                        DesktopAction::ExportRecoveryCode,
                        json!({ "go_offline": false }),
                    )
                {
                    let code = val
                        .get("recovery_code")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_string);
                    self.controller.vm.last_recovery_code = code;
                    self.controller.vm.banner = Some(crate::model::FeedbackBanner {
                        kind: BannerKind::Warning,
                        title: "请妥善抄写并离线保管恢复码".to_string(),
                        detail: "恢复码可在所有主设备同时丢失时找回你的身份，切勿截图上传云端。"
                            .to_string(),
                        suggestion: None,
                    });
                }
                if let Some(code) = &self.controller.vm.last_recovery_code {
                    ui.label(
                        RichText::new(code)
                            .monospace()
                            .size(12.0)
                            .color(BADGE_AMBER_FG),
                    );
                }
            });
        });
    }
}

impl eframe::App for DesktopApp {
    fn update(&mut self, ctx: &Context, _frame: &mut eframe::Frame) {
        self.render(ctx);
        ctx.request_repaint_after(Duration::from_millis(250));
    }
}

fn card_frame(ui: &mut Ui, add_contents: impl FnOnce(&mut Ui)) {
    Frame::new()
        .fill(BG_CARD)
        .corner_radius(CornerRadius::same(12))
        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
        .inner_margin(Margin::symmetric(16, 14))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add_contents(ui);
        });
}

fn section_header(ui: &mut Ui, title: &str, subtitle: &str) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(title).size(15.0).strong().color(TEXT_PRIMARY));
        ui.label(RichText::new(subtitle).size(12.0).color(TEXT_MUTED));
    });
    ui.add_space(6.0);
}

fn empty_hint_card(ui: &mut Ui, message: &str) {
    Frame::new()
        .fill(BG_CARD)
        .corner_radius(CornerRadius::same(10))
        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
        .inner_margin(Margin::symmetric(16, 14))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.add(
                egui::Label::new(RichText::new(message).size(12.5).color(TEXT_MUTED))
                    .wrap()
                    .sense(Sense::hover()),
            );
        });
}

fn badge(ui: &mut Ui, text: &str, fill: Color32, fg: Color32) {
    Frame::new()
        .fill(fill)
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(11.5).strong().color(fg));
        });
}
