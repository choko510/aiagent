use crate::ime_clipboard::attach_accesskit_label;
use client_core::{Action, AppState, PrimarySection, RightPanel};
use client_render_egui::to_color32;
use client_theme::ThemeSnapshot;
use client_transport::{ActivityResponseDto, StudioStateDto};
use egui::{Color32, CornerRadius, Frame, Margin, RichText, ScrollArea, Stroke, Vec2};
use std::fmt::Write as _;

fn subtle_border_color(theme: &ThemeSnapshot) -> Color32 {
    match theme.base {
        client_theme::ThemeBase::Light => Color32::from_rgba_unmultiplied(30, 32, 40, 36),
        client_theme::ThemeBase::HighContrast => to_color32(theme.palette.border),
        _ => Color32::from_rgba_unmultiplied(255, 255, 255, 26),
    }
}

fn modern_secondary_btn(label: &str, theme: &ThemeSnapshot, min_size: Vec2) -> egui::Button<'static> {
    let pal = &theme.palette;
    egui::Button::new(RichText::new(label.to_string()).size(12.5).color(to_color32(pal.text)))
        .fill(to_color32(pal.elevated))
        .stroke(Stroke::new(1.0, subtle_border_color(theme)))
        .corner_radius(CornerRadius::same(8))
        .min_size(min_size)
}

fn modern_primary_btn(label: &str, theme: &ThemeSnapshot, min_size: Vec2) -> egui::Button<'static> {
    let pal = &theme.palette;
    egui::Button::new(
        RichText::new(label.to_string())
            .size(13.0)
            .strong()
            .color(to_color32(pal.on_accent)),
    )
    .fill(to_color32(pal.accent_solid))
    .stroke(Stroke::NONE)
    .corner_radius(CornerRadius::same(8))
    .min_size(min_size)
}

#[derive(Debug, Clone)]
pub enum NavUiIntent {
    CoreAction(Action),
    SwitchCenterToMessages,
    SwitchCenterToDevice,
    SwitchCenterToSurfacePreview,
    ToggleRightPanelVisibility(bool),
    RequestThemeSwitch(String),
    CreateSpace {
        name: String,
    },
    CreateChannel {
        space_id: String,
        name: String,
    },
    UpdateChat {
        chat_id: String,
        title: Option<String>,
        pinned: Option<bool>,
        archived: Option<bool>,
    },
    DeleteChat {
        chat_id: String,
    },
    UpdateSpace {
        space_id: String,
        name: Option<String>,
        pinned: Option<bool>,
        archived: Option<bool>,
    },
    DeleteSpace {
        space_id: String,
    },
    UpdateChannel {
        space_id: String,
        channel_id: String,
        pinned: Option<bool>,
        archived: Option<bool>,
    },
    DeleteChannel {
        space_id: String,
        channel_id: String,
    },
    LoadThreads {
        channel_id: String,
    },
    CreateThread {
        channel_id: String,
        title: String,
        root_message_id: Option<String>,
    },
    SelectThread {
        thread_id: Option<String>,
    },
    LoadNotes {
        scope_kind: String,
        scope_id: String,
    },
    CreateNote {
        scope_kind: String,
        scope_id: String,
        title: String,
        body: String,
    },
}

#[derive(Debug, Clone, Default)]
pub struct NavigationUiDrafts {
    pub new_space_name: String,
    pub new_channel_name: String,
    pub new_thread_title: String,
    pub new_note_title: String,
    pub new_note_body: String,
    pub rename_chat_id: Option<String>,
    pub rename_chat_draft: String,
    pub show_archived: bool,
}

#[allow(clippy::too_many_arguments)]
pub fn render_left_navigation_sidebar(
    ui: &mut egui::Ui,
    core: &mut AppState,
    theme: &ThemeSnapshot,
    safe_start_label: &str,
    is_surface_preview: bool,
    show_right_panel: &mut bool,
    drafts: &mut NavigationUiDrafts,
    now_ms: u64,
    is_live_mode: bool,
) -> Vec<NavUiIntent> {
    let mut intents = Vec::new();
    let pal = &theme.palette;
    let border_col = subtle_border_color(theme);

    ui.label(
        RichText::new(if is_live_mode {
            "Spaces V8"
        } else {
            "Spaces V8（閲覧専用）"
        })
        .strong()
        .size(16.0)
        .color(to_color32(pal.text)),
    );
    ui.add_space(6.0);

    // Modern full-width vertical navigation buttons (Web Spaces V8 style)
    let nav_w = ui.available_width();
    let home_selected = core.navigation.section == PrimarySection::Home && !is_surface_preview;
    let home_btn = ui.add_sized(
        [nav_w, 36.0],
        egui::Button::new(
            RichText::new("ホーム")
                .size(13.5)
                .strong()
                .color(if home_selected {
                    to_color32(pal.on_accent)
                } else {
                    to_color32(pal.text)
                }),
        )
        .fill(if home_selected {
            to_color32(pal.accent_solid)
        } else {
            Color32::TRANSPARENT
        })
        .stroke(Stroke::NONE)
        .corner_radius(CornerRadius::same(8)),
    );
    attach_accesskit_label(&home_btn, egui::Role::Button, true, "ホーム 新しいチャット");
    if home_btn.clicked() {
        intents.push(NavUiIntent::SwitchCenterToMessages);
        intents.push(NavUiIntent::CoreAction(Action::OpenHome));
    }

    let hist_open = core.navigation.history_overlay.is_open;
    let hist_btn = ui.add_sized(
        [nav_w, 34.0],
        egui::Button::new(
            RichText::new("過去ログ")
                .size(13.5)
                .color(if hist_open {
                    to_color32(pal.on_accent)
                } else {
                    to_color32(pal.text)
                }),
        )
        .fill(if hist_open {
            to_color32(pal.accent_solid)
        } else {
            Color32::TRANSPARENT
        })
        .stroke(Stroke::NONE)
        .corner_radius(CornerRadius::same(8)),
    );
    attach_accesskit_label(&hist_btn, egui::Role::Button, true, "過去ログを開く");
    if hist_btn.hovered() {
        if core.navigation.history_overlay.hover_started_ms.is_none()
            && !core.navigation.history_overlay.is_open
        {
            intents.push(NavUiIntent::CoreAction(Action::HistoryHoverStart {
                now_ms,
            }));
        } else {
            intents.push(NavUiIntent::CoreAction(Action::HistoryHoverTick { now_ms }));
        }
        if !core.navigation.history_overlay.is_open {
            let remaining_ms =
                core.navigation
                    .history_overlay
                    .hover_started_ms
                    .map_or(50, |started| {
                        200u64
                            .saturating_sub(now_ms.saturating_sub(started))
                            .max(16)
                    });
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_millis(remaining_ms));
        }
    } else if core.navigation.history_overlay.hover_started_ms.is_some() {
        intents.push(NavUiIntent::CoreAction(Action::HistoryHoverCancel));
    }
    if hist_btn.clicked() {
        intents.push(NavUiIntent::CoreAction(Action::HistoryTapToggle));
    }

    let dev_btn = ui.add_sized(
        [nav_w, 34.0],
        egui::Button::new(
            RichText::new("デバイス")
                .size(13.5)
                .color(to_color32(pal.text)),
        )
        .fill(Color32::TRANSPARENT)
        .stroke(Stroke::NONE)
        .corner_radius(CornerRadius::same(8)),
    );
    attach_accesskit_label(&dev_btn, egui::Role::Button, true, "デバイスパネルを開く");
    if dev_btn.clicked() {
        intents.push(NavUiIntent::SwitchCenterToDevice);
    }

    // Modern flat toggle button replacing default egui checkbox
    let right_toggle = ui.add_sized(
        [nav_w, 32.0],
        egui::Button::new(
            RichText::new(if *show_right_panel {
                "右パネル: 表示中"
            } else {
                "右パネルを表示"
            })
            .size(12.5)
            .color(if *show_right_panel {
                to_color32(pal.text)
            } else {
                to_color32(pal.muted)
            }),
        )
        .fill(if *show_right_panel {
            to_color32(pal.selected)
        } else {
            Color32::TRANSPARENT
        })
        .stroke(Stroke::new(1.0, border_col))
        .corner_radius(CornerRadius::same(8)),
    );
    if right_toggle.clicked() {
        *show_right_panel = !*show_right_panel;
        intents.push(NavUiIntent::ToggleRightPanelVisibility(*show_right_panel));
    }

    ui.add_space(4.0);
    ui.separator();
    ui.add_space(4.0);

    ScrollArea::vertical()
        .id_salt("nav_sidebar_scroll")
        .max_height((ui.available_height() - 108.0).max(120.0))
        .show(ui, |ui| {
            let mut label_buf = String::with_capacity(64);
            let inner_w = ui.available_width();

            ui.label(
                RichText::new("パーソナルチャット")
                    .size(11.5)
                    .strong()
                    .color(to_color32(pal.muted)),
            );
            for chat in &core.navigation.personal_chats {
                if chat.archived && !drafts.show_archived {
                    continue;
                }
                let selected = matches!(
                    &core.navigation.section,
                    PrimarySection::PersonalChat { chat_id, .. } if chat_id == &chat.chat_id
                );
                label_buf.clear();
                label_buf.push_str(if chat.pinned { "[固定] " } else { "• " });
                label_buf.push_str(&chat.title);
                let resp = ui.add_sized(
                    [inner_w, 30.0],
                    egui::Button::new(
                        RichText::new(label_buf.as_str()).size(13.0).color(if selected {
                            to_color32(pal.on_accent)
                        } else {
                            to_color32(pal.text)
                        }),
                    )
                    .fill(if selected {
                        to_color32(pal.accent_solid)
                    } else {
                        Color32::TRANSPARENT
                    })
                    .stroke(Stroke::NONE)
                    .corner_radius(CornerRadius::same(6)),
                );
                label_buf.clear();
                label_buf.push_str("チャット ");
                label_buf.push_str(&chat.title);
                attach_accesskit_label(&resp, egui::Role::ListItem, true, &label_buf);
                if resp.clicked() {
                    intents.push(NavUiIntent::SwitchCenterToMessages);
                    intents.push(NavUiIntent::CoreAction(Action::SelectPersonalChat {
                        chat_id: chat.chat_id.clone(),
                        channel_id: chat.channel_id.clone(),
                    }));
                }
            }

            ui.add_space(10.0);
            ui.label(
                RichText::new("スペース・チャンネル")
                    .size(11.5)
                    .strong()
                    .color(to_color32(pal.muted)),
            );
            for sp in &core.navigation.spaces {
                if sp.archived && !drafts.show_archived {
                    continue;
                }
                let selected = matches!(
                    &core.navigation.section,
                    PrimarySection::Space { space_id, .. } if space_id == &sp.space_id
                );
                label_buf.clear();
                label_buf.push_str(if sp.pinned { "[固定] " } else { "# " });
                label_buf.push_str(&sp.name);
                let resp = ui.add_sized(
                    [inner_w, 30.0],
                    egui::Button::new(
                        RichText::new(label_buf.as_str()).size(13.0).color(if selected {
                            to_color32(pal.on_accent)
                        } else {
                            to_color32(pal.text)
                        }),
                    )
                    .fill(if selected {
                        to_color32(pal.accent_solid)
                    } else {
                        Color32::TRANSPARENT
                    })
                    .stroke(Stroke::NONE)
                    .corner_radius(CornerRadius::same(6)),
                );
                label_buf.clear();
                label_buf.push_str("スペース ");
                label_buf.push_str(&sp.name);
                attach_accesskit_label(&resp, egui::Role::ListItem, true, &label_buf);
                if resp.clicked() {
                    intents.push(NavUiIntent::SwitchCenterToMessages);
                    intents.push(NavUiIntent::CoreAction(Action::SelectSpace {
                        space_id: sp.space_id.clone(),
                    }));
                }
            }

            if is_live_mode {
                ui.add_space(4.0);
                ui.add_sized(
                    [inner_w, 34.0],
                    egui::TextEdit::singleline(&mut drafts.new_space_name)
                        .hint_text("新しいスペース名")
                        .margin(Margin::symmetric(10, 7)),
                );
                if ui
                    .add_sized(
                        [inner_w, 34.0],
                        modern_primary_btn("スペース作成", theme, Vec2::new(inner_w, 34.0)),
                    )
                    .clicked()
                    && !drafts.new_space_name.trim().is_empty()
                {
                    intents.push(NavUiIntent::CreateSpace {
                        name: drafts.new_space_name.trim().to_string(),
                    });
                    drafts.new_space_name.clear();
                }
            }

            // Discord-style channel list for the active space
            let active_space_id: Option<&str> = match &core.navigation.section {
                PrimarySection::Space { space_id, .. } => Some(space_id.as_str()),
                _ => core.navigation.spaces.first().map(|s| s.space_id.as_str()),
            };
            if let Some(space_id) = active_space_id {
                ui.add_space(10.0);
                ui.label(
                    RichText::new("チャンネル")
                        .size(11.5)
                        .strong()
                        .color(to_color32(pal.muted)),
                );
                if let Some(channels) = core.navigation.channels_by_space.get(space_id) {
                    for ch in channels {
                        if ch.archived && !drafts.show_archived {
                            continue;
                        }
                        let selected =
                            core.chat.channel_id.as_deref() == Some(ch.channel_id.as_str());
                        label_buf.clear();
                        if ch.pinned {
                            label_buf.push_str("[固定] ");
                        }
                        label_buf.push_str("# ");
                        label_buf.push_str(&ch.name);
                        if ch.unread_count > 0 {
                            let _ = write!(label_buf, " ({})", ch.unread_count);
                        }
                        let resp = ui.add_sized(
                            [inner_w, 30.0],
                            egui::Button::new(
                                RichText::new(label_buf.as_str()).size(13.0).color(if selected {
                                    to_color32(pal.on_accent)
                                } else {
                                    to_color32(pal.text)
                                }),
                            )
                            .fill(if selected {
                                to_color32(pal.accent_solid)
                            } else {
                                Color32::TRANSPARENT
                            })
                            .stroke(Stroke::NONE)
                            .corner_radius(CornerRadius::same(6)),
                        );
                        label_buf.clear();
                        label_buf.push_str("チャンネル ");
                        label_buf.push_str(&ch.name);
                        attach_accesskit_label(&resp, egui::Role::ListItem, true, &label_buf);
                        if resp.clicked() {
                            intents.push(NavUiIntent::SwitchCenterToMessages);
                            intents.push(NavUiIntent::CoreAction(Action::SelectChannel {
                                space_id: space_id.to_string(),
                                channel_id: ch.channel_id.clone(),
                            }));
                        }
                    }
                }
                if is_live_mode {
                    ui.add_space(4.0);
                    ui.add_sized(
                        [inner_w, 34.0],
                        egui::TextEdit::singleline(&mut drafts.new_channel_name)
                            .hint_text("新しいチャンネル名")
                            .margin(Margin::symmetric(10, 7)),
                    );
                    if ui
                        .add_sized(
                            [inner_w, 34.0],
                            modern_secondary_btn("チャンネル作成", theme, Vec2::new(inner_w, 34.0)),
                        )
                        .clicked()
                        && !drafts.new_channel_name.trim().is_empty()
                    {
                        intents.push(NavUiIntent::CreateChannel {
                            space_id: space_id.to_string(),
                            name: drafts.new_channel_name.trim().to_string(),
                        });
                        drafts.new_channel_name.clear();
                    }
                }
            }
        });

    ui.separator();
    ui.add_space(4.0);
    let _ = safe_start_label;
    ui.label(
        RichText::new("テーマ")
            .size(11.5)
            .strong()
            .color(to_color32(pal.muted)),
    );
    // Clean 2x2 rectangular theme selector matching Web Spaces V8
    let btn_w = ((ui.available_width() - 6.0) / 2.0).max(70.0);
    let theme_rows = [
        [("builtin.dark", "ダーク"), ("builtin.light", "ライト")],
        [("builtin.oled", "OLED"), ("builtin.high_contrast", "高コントラスト")],
    ];
    for row in theme_rows {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            for (id, label) in row {
                let active = theme.id == id;
                let btn = egui::Button::new(
                    RichText::new(label)
                        .size(12.0)
                        .color(if active {
                            to_color32(pal.on_accent)
                        } else {
                            to_color32(pal.text)
                        }),
                )
                .fill(if active {
                    to_color32(pal.accent_solid)
                } else {
                    to_color32(pal.elevated)
                })
                .stroke(if active {
                    Stroke::NONE
                } else {
                    Stroke::new(1.0, border_col)
                })
                .corner_radius(CornerRadius::same(6))
                .min_size(Vec2::new(btn_w, 30.0));
                if ui.add_sized([btn_w, 30.0], btn).clicked() {
                    intents.push(NavUiIntent::RequestThemeSwitch(id.to_string()));
                }
            }
        });
    }

    intents
}

pub fn render_history_overlay(
    ctx: &egui::Context,
    core: &mut AppState,
    theme: &ThemeSnapshot,
    drafts: &mut NavigationUiDrafts,
    is_live_mode: bool,
) -> Vec<NavUiIntent> {
    let mut intents = Vec::new();
    if !core.navigation.history_overlay.is_open {
        return intents;
    }

    let pal = &theme.palette;
    egui::Window::new("過去ログ・管理")
        .collapsible(false)
        .resizable(true)
        .default_width(420.0)
        .default_height(440.0)
        .frame(
            Frame::new()
                .fill(to_color32(pal.elevated))
                .stroke(Stroke::new(1.0, subtle_border_color(theme)))
                .corner_radius(CornerRadius::same(12))
                .inner_margin(Margin::same(14)),
        )
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.add_sized(
                    [220.0, 32.0],
                    egui::TextEdit::singleline(&mut core.navigation.history_overlay.search_query)
                        .hint_text("チャット・スペースを検索...")
                        .margin(Margin::symmetric(10, 6)),
                );
                ui.checkbox(&mut drafts.show_archived, "アーカイブ");
                if ui
                    .add(modern_secondary_btn("閉じる", theme, Vec2::new(64.0, 30.0)))
                    .clicked()
                {
                    intents.push(NavUiIntent::CoreAction(Action::CloseHistoryOverlay));
                }
            });
            ui.separator();

            let q = core
                .navigation
                .history_overlay
                .search_query
                .trim()
                .to_lowercase();

            ScrollArea::vertical().max_height(330.0).show(ui, |ui| {
                ui.label(
                    RichText::new("チャット")
                        .strong()
                        .size(12.5)
                        .color(to_color32(pal.muted)),
                );
                for chat in &core.navigation.personal_chats {
                    if chat.archived && !drafts.show_archived {
                        continue;
                    }
                    if !q.is_empty() && !chat.title.to_lowercase().contains(&q) {
                        continue;
                    }
                    ui.horizontal(|ui| {
                        if drafts.rename_chat_id.as_deref() == Some(chat.chat_id.as_str()) {
                            ui.add(
                                egui::TextEdit::singleline(&mut drafts.rename_chat_draft)
                                    .desired_width(140.0),
                            );
                            if ui
                                .add(modern_primary_btn("保存", theme, Vec2::new(52.0, 28.0)))
                                .clicked()
                            {
                                intents.push(NavUiIntent::UpdateChat {
                                    chat_id: chat.chat_id.clone(),
                                    title: Some(drafts.rename_chat_draft.trim().to_string()),
                                    pinned: None,
                                    archived: None,
                                });
                                drafts.rename_chat_id = None;
                            }
                        } else if ui
                            .selectable_label(false, format!("• {}", chat.title))
                            .clicked()
                        {
                            intents.push(NavUiIntent::SwitchCenterToMessages);
                            intents.push(NavUiIntent::CoreAction(Action::SelectPersonalChat {
                                chat_id: chat.chat_id.clone(),
                                channel_id: chat.channel_id.clone(),
                            }));
                        }

                        if is_live_mode {
                            let pin_lbl = if chat.pinned { "解除" } else { "固定" };
                            if ui
                                .add(modern_secondary_btn(pin_lbl, theme, Vec2::new(48.0, 26.0)))
                                .clicked()
                            {
                                intents.push(NavUiIntent::UpdateChat {
                                    chat_id: chat.chat_id.clone(),
                                    title: None,
                                    pinned: Some(!chat.pinned),
                                    archived: None,
                                });
                            }
                            if ui
                                .add(modern_secondary_btn("名前", theme, Vec2::new(48.0, 26.0)))
                                .clicked()
                            {
                                drafts.rename_chat_id = Some(chat.chat_id.clone());
                                drafts.rename_chat_draft = chat.title.clone();
                            }
                            let arch_lbl = if chat.archived { "復元" } else { "保管" };
                            if ui
                                .add(modern_secondary_btn(arch_lbl, theme, Vec2::new(48.0, 26.0)))
                                .clicked()
                            {
                                intents.push(NavUiIntent::UpdateChat {
                                    chat_id: chat.chat_id.clone(),
                                    title: None,
                                    pinned: None,
                                    archived: Some(!chat.archived),
                                });
                            }
                            if ui
                                .add(modern_secondary_btn("削除", theme, Vec2::new(48.0, 26.0)))
                                .clicked()
                            {
                                intents.push(NavUiIntent::DeleteChat {
                                    chat_id: chat.chat_id.clone(),
                                });
                            }
                        }
                    });
                }

                ui.add_space(8.0);
                ui.label(
                    RichText::new("スペース")
                        .strong()
                        .size(12.5)
                        .color(to_color32(pal.muted)),
                );
                for sp in &core.navigation.spaces {
                    if sp.archived && !drafts.show_archived {
                        continue;
                    }
                    if !q.is_empty() && !sp.name.to_lowercase().contains(&q) {
                        continue;
                    }
                    ui.horizontal(|ui| {
                        if ui
                            .selectable_label(false, format!("# {}", sp.name))
                            .clicked()
                        {
                            intents.push(NavUiIntent::SwitchCenterToMessages);
                            intents.push(NavUiIntent::CoreAction(Action::SelectSpace {
                                space_id: sp.space_id.clone(),
                            }));
                        }
                        if is_live_mode {
                            let pin_lbl = if sp.pinned { "解除" } else { "固定" };
                            if ui
                                .add(modern_secondary_btn(pin_lbl, theme, Vec2::new(48.0, 26.0)))
                                .clicked()
                            {
                                intents.push(NavUiIntent::UpdateSpace {
                                    space_id: sp.space_id.clone(),
                                    name: None,
                                    pinned: Some(!sp.pinned),
                                    archived: None,
                                });
                            }
                            let arch_lbl = if sp.archived { "復元" } else { "保管" };
                            if ui
                                .add(modern_secondary_btn(arch_lbl, theme, Vec2::new(48.0, 26.0)))
                                .clicked()
                            {
                                intents.push(NavUiIntent::UpdateSpace {
                                    space_id: sp.space_id.clone(),
                                    name: None,
                                    pinned: None,
                                    archived: Some(!sp.archived),
                                });
                            }
                            if ui
                                .add(modern_secondary_btn("削除", theme, Vec2::new(48.0, 26.0)))
                                .clicked()
                            {
                                intents.push(NavUiIntent::DeleteSpace {
                                    space_id: sp.space_id.clone(),
                                });
                            }
                        }
                    });
                }
            });
        });

    intents
}

#[allow(clippy::too_many_arguments)]
pub fn render_right_contextual_panel(
    ui: &mut egui::Ui,
    core: &mut AppState,
    theme: &ThemeSnapshot,
    activity: &ActivityResponseDto,
    studio: &StudioStateDto,
    quarantined_count: usize,
    drafts: &mut NavigationUiDrafts,
    is_live_mode: bool,
) -> Vec<NavUiIntent> {
    let mut intents = Vec::new();
    let pal = &theme.palette;

    ui.horizontal(|ui| {
        let act_active = matches!(
            core.navigation.right_panel,
            RightPanel::RunsApprovals | RightPanel::Closed
        );
        let th_active = matches!(core.navigation.right_panel, RightPanel::Thread { .. });
        let note_active = matches!(core.navigation.right_panel, RightPanel::Notes { .. });

        for (label, active, idx) in [
            ("アクティビティ", act_active, 0),
            ("スレッド", th_active, 1),
            ("メモ", note_active, 2),
        ] {
            let btn = egui::Button::new(
                RichText::new(label)
                    .size(12.5)
                    .color(if active {
                        to_color32(pal.on_accent)
                    } else {
                        to_color32(pal.muted)
                    }),
            )
            .fill(if active {
                to_color32(pal.accent_solid)
            } else {
                Color32::TRANSPARENT
            })
            .stroke(Stroke::NONE)
            .corner_radius(CornerRadius::same(6))
            .min_size(Vec2::new(64.0, 30.0));

            if ui.add(btn).clicked() {
                match idx {
                    0 => {
                        intents.push(NavUiIntent::CoreAction(Action::OpenRightPanel {
                            panel: RightPanel::RunsApprovals,
                        }));
                    }
                    1 => {
                        if let Some(ch_id) = core.chat.channel_id.clone() {
                            intents.push(NavUiIntent::LoadThreads { channel_id: ch_id });
                        }
                        intents.push(NavUiIntent::CoreAction(Action::OpenRightPanel {
                            panel: RightPanel::Thread {
                                thread_id: core.chat.thread_id.clone().unwrap_or_default(),
                            },
                        }));
                    }
                    _ => {
                        let scope_id = core
                            .chat
                            .channel_id
                            .clone()
                            .unwrap_or_else(|| "global".to_string());
                        intents.push(NavUiIntent::LoadNotes {
                            scope_kind: "channel".to_string(),
                            scope_id: scope_id.clone(),
                        });
                        intents.push(NavUiIntent::CoreAction(Action::OpenRightPanel {
                            panel: RightPanel::Notes {
                                scope_kind: "channel".to_string(),
                                scope_id,
                            },
                        }));
                    }
                }
            }
        }
    });
    ui.separator();

    match &core.navigation.right_panel {
        RightPanel::Thread { .. } => {
            ui.label(
                RichText::new("チャンネルスレッド")
                    .strong()
                    .size(14.0)
                    .color(to_color32(pal.text)),
            );
            if core.chat.thread_id.is_some()
                && ui
                    .add(modern_secondary_btn("← メインに戻る", theme, Vec2::new(110.0, 28.0)))
                    .clicked()
            {
                intents.push(NavUiIntent::SelectThread { thread_id: None });
            }
            if let Some(ch_id) = core.chat.channel_id.clone() {
                if let Some(threads) = core.navigation.threads_by_channel.get(&ch_id) {
                    for th in threads {
                        let active = core.chat.thread_id.as_deref() == Some(th.thread_id.as_str());
                        if ui
                            .selectable_label(
                                active,
                                format!("• {} ({})", th.title, th.reply_count),
                            )
                            .clicked()
                        {
                            intents.push(NavUiIntent::SelectThread {
                                thread_id: Some(th.thread_id.clone()),
                            });
                        }
                    }
                }
                if is_live_mode {
                    ui.add_space(6.0);
                    let w = ui.available_width();
                    ui.add_sized(
                        [w, 32.0],
                        egui::TextEdit::singleline(&mut drafts.new_thread_title)
                            .hint_text("スレッド名...")
                            .margin(Margin::symmetric(10, 6)),
                    );
                    if ui
                        .add_sized(
                            [w, 32.0],
                            modern_primary_btn("スレッド作成", theme, Vec2::new(w, 32.0)),
                        )
                        .clicked()
                        && !drafts.new_thread_title.trim().is_empty()
                    {
                        intents.push(NavUiIntent::CreateThread {
                            channel_id: ch_id,
                            title: drafts.new_thread_title.trim().to_string(),
                            root_message_id: None,
                        });
                        drafts.new_thread_title.clear();
                    }
                }
            } else {
                ui.label(
                    RichText::new("チャンネルを選択するとスレッドを表示できます。")
                        .size(12.0)
                        .color(to_color32(pal.muted)),
                );
            }
        }
        RightPanel::Notes {
            scope_kind,
            scope_id,
        } => {
            ui.label(
                RichText::new("チャンネルメモ")
                    .strong()
                    .size(14.0)
                    .color(to_color32(pal.text)),
            );
            ScrollArea::vertical().max_height(260.0).show(ui, |ui| {
                for note in &core.navigation.notes {
                    Frame::new()
                        .fill(to_color32(pal.elevated))
                        .stroke(Stroke::new(1.0, subtle_border_color(theme)))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::same(10))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(&note.title)
                                    .strong()
                                    .color(to_color32(pal.text)),
                            );
                            ui.label(
                                RichText::new(&note.content)
                                    .size(12.0)
                                    .color(to_color32(pal.muted)),
                            );
                        });
                    ui.add_space(6.0);
                }
            });
            if is_live_mode {
                ui.separator();
                let w = ui.available_width();
                ui.add_sized(
                    [w, 32.0],
                    egui::TextEdit::singleline(&mut drafts.new_note_title)
                        .hint_text("メモのタイトル...")
                        .margin(Margin::symmetric(10, 6)),
                );
                ui.add(
                    egui::TextEdit::multiline(&mut drafts.new_note_body)
                        .hint_text("メモの内容...")
                        .desired_rows(3)
                        .desired_width(w),
                );
                if ui
                    .add_sized(
                        [w, 34.0],
                        modern_primary_btn("メモを保存", theme, Vec2::new(w, 34.0)),
                    )
                    .clicked()
                    && !drafts.new_note_title.trim().is_empty()
                {
                    intents.push(NavUiIntent::CreateNote {
                        scope_kind: scope_kind.clone(),
                        scope_id: scope_id.clone(),
                        title: drafts.new_note_title.trim().to_string(),
                        body: drafts.new_note_body.trim().to_string(),
                    });
                    drafts.new_note_title.clear();
                    drafts.new_note_body.clear();
                }
            }
        }
        _ => {
            ui.label(
                RichText::new("アクティビティ")
                    .strong()
                    .size(14.0)
                    .color(to_color32(pal.text)),
            );
            let bc = &activity.badge_counts;
            ui.label(
                RichText::new(format!(
                    "承認待ち: {}  |  実行中: {}  |  監視: {}",
                    bc.pending_approvals, bc.running_runs, bc.active_watches
                ))
                .size(12.0)
                .color(to_color32(pal.info)),
            );
            ui.add_space(6.0);
            for item in activity.items.iter().take(10) {
                Frame::new()
                    .fill(to_color32(pal.elevated))
                    .stroke(Stroke::new(1.0, subtle_border_color(theme)))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::same(8))
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new(format!("[{}] {}", item.kind, item.title))
                                .size(12.5)
                                .strong()
                                .color(to_color32(pal.text)),
                        );
                        ui.label(
                            RichText::new(format!("状態: {}", item.status))
                                .size(11.5)
                                .color(to_color32(pal.muted)),
                        );
                    });
                ui.add_space(6.0);
            }

            let _ = studio;
            if quarantined_count > 0 {
                ui.separator();
                ui.label(
                    RichText::new(format!("隔離済みテーマ: {quarantined_count}"))
                        .size(11.5)
                        .color(to_color32(pal.warning)),
                );
            }
        }
    }

    intents
}
