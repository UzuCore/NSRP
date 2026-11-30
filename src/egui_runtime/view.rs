use super::*;
use egui::{
    Align, Align2, Button, Color32, Id, Label, Layout, Rect, RichText, ScrollArea, Sense, Stroke,
    StrokeKind, TextEdit, Ui, UiBuilder, pos2, vec2,
};

// Sampled from the original installed NSRP primary action button.
const BLUE: Color32 = Color32::from_rgb(31, 111, 235);
const BG: Color32 = Color32::from_gray(240);
const PANEL: Color32 = Color32::from_gray(249);
const BORDER: Color32 = Color32::from_gray(205);
const CONTROL_BORDER: Color32 = Color32::from_rgb(208, 212, 217);
const FIELD_DISABLED: Color32 = Color32::from_gray(237);
const FOREGROUND: Color32 = Color32::from_rgb(32, 33, 36);
const TABLE_GRID: Color32 = Color32::from_gray(190);
const TRACK: Color32 = Color32::from_gray(137);
const ROW_SELECT: Color32 = Color32::from_rgb(221, 236, 253);
const RED: Color32 = Color32::from_rgb(198, 46, 52);
const TAB_NAMES: [&str; 9] = [
    "패치",
    "타이틀",
    "분해",
    "분석",
    "변환",
    "압축",
    "압축 해제",
    "병합",
    "분할",
];
const TAB_WIDTHS: [f32; 9] = [48., 60., 48., 48., 48., 48., 76., 48., 48.];

// Keep the main form's existing coordinates at every DPI. A narrower
// log column is preferable to shrinking both panes to tiny text.
const FORM_WIDTH: f32 = 850.;
const SPLIT_MIN_WIDTH: f32 = 1130.;
const DESIGN_HEIGHT: f32 = 760.;
const TAB_X: f32 = 10.;
const TAB_Y: f32 = 32.;
const TAB_HEIGHT: f32 = 24.;
const TAB_BOTTOM: f32 = TAB_Y + TAB_HEIGHT;
const PANEL_BOTTOM: f32 = 729.;
const MENU_INSET: f32 = 10.;
const FILE_FORM_RIGHT: f32 = 809.;
const FILE_BUTTON_GAP: f32 = 6.;
const MULTI_FILE_BUTTON_WIDTH: f32 = 96.;
const SINGLE_FILE_BUTTON_WIDTH: f32 = 80.;

fn file_row_geometry(single: bool) -> (f32, f32, f32) {
    let button_width = if single {
        SINGLE_FILE_BUTTON_WIDTH
    } else {
        MULTI_FILE_BUTTON_WIDTH
    };
    let button_x = FILE_FORM_RIGHT - button_width;
    let list_width = button_x - FILE_BUTTON_GAP - 20.;
    (list_width, button_x, button_width)
}

fn fit_zoom(native_size: egui::Vec2) -> f32 {
    let height_fit = (native_size.y / DESIGN_HEIGHT).clamp(0.5, 1.);
    (native_size.x / FORM_WIDTH).min(height_fit).clamp(0.5, 1.)
}

fn compact_layout(logical_width: f32) -> bool {
    logical_width + 0.5 < SPLIT_MIN_WIDTH
}

pub(super) struct View {
    app: AppWindow,
    language: i32,
    last_input: String,
    compact_logs: bool,
    #[cfg(windows)]
    shell: Option<win::ShellBridge>,
}
impl View {
    pub(super) fn new(app: AppWindow, ctx: &egui::Context) -> Self {
        super::fonts::install(ctx);
        let mut style = (*ctx.global_style()).clone();
        style.spacing.item_spacing = vec2(5., 4.);
        style.spacing.button_padding = vec2(8., 2.);
        style.spacing.interact_size = vec2(40., 22.);
        style.spacing.icon_width = 13.;
        style.spacing.icon_width_inner = 9.;
        style.spacing.icon_spacing = 5.;
        style.spacing.slider_rail_height = 4.;
        style.spacing.scroll.bar_width = 9.;
        style.spacing.scroll.dormant_handle_opacity = 0.65;
        style.spacing.scroll.active_handle_opacity = 0.85;
        style.visuals = egui::Visuals::light();
        style.visuals.selection.bg_fill = ROW_SELECT;
        style.visuals.selection.stroke = Stroke::new(1., BLUE);
        style.visuals.panel_fill = BG;
        style.visuals.window_fill = Color32::WHITE;
        style.visuals.extreme_bg_color = Color32::WHITE;
        style.visuals.override_text_color = Some(FOREGROUND);
        // Buttons paint weak_bg_fill; tracks and selection controls use bg_fill.
        for (widget, fill, border) in [
            (
                &mut style.visuals.widgets.inactive,
                Color32::WHITE,
                CONTROL_BORDER,
            ),
            (
                &mut style.visuals.widgets.hovered,
                Color32::from_rgb(239, 246, 255),
                BLUE,
            ),
            (
                &mut style.visuals.widgets.active,
                Color32::from_rgb(222, 236, 254),
                BLUE,
            ),
        ] {
            widget.corner_radius = 3.into();
            widget.weak_bg_fill = fill;
            widget.bg_fill = fill;
            widget.bg_stroke = Stroke::new(1., border);
            widget.fg_stroke = Stroke::new(1.5, Color32::from_rgb(49, 59, 70));
            widget.expansion = 0.;
        }
        style.visuals.widgets.open.weak_bg_fill = Color32::WHITE;
        style.visuals.widgets.open.bg_fill = Color32::WHITE;
        style.visuals.widgets.open.bg_stroke = Stroke::new(1., BLUE);
        style.visuals.widgets.noninteractive.bg_stroke = Stroke::new(1., BORDER);
        for font in style.text_styles.values_mut() {
            font.size = 12.;
        }
        if let Some(font) = style.text_styles.get_mut(&egui::TextStyle::Small) {
            font.size = 11.;
        }
        if let Some(font) = style.text_styles.get_mut(&egui::TextStyle::Button) {
            font.size = 12.;
        }
        if let Some(font) = style.text_styles.get_mut(&egui::TextStyle::Heading) {
            font.size = 14.;
            font.family = super::fonts::bold_family();
        }
        ctx.set_global_style(style);
        Self {
            app,
            language: 0,
            last_input: String::new(),
            compact_logs: false,
            #[cfg(windows)]
            shell: None,
        }
    }
    fn draw(&mut self, ui: &mut Ui) {
        let root = ui.max_rect();
        let o = root.min;
        ui.painter().rect_filled(root, 0., BG);
        let app = AppWindow(self.app.0.clone());
        let modal_open = app.get_popup_open() || app.get_about_open() || app.get_recovery_open();
        let width = root.width().max(FORM_WIDTH);
        let compact = compact_layout(width);
        if !compact {
            self.compact_logs = false;
        }
        let mut background = child(ui, root, "main");
        if modal_open {
            background.disable();
        }
        self.menu(&mut background, o, width);
        if compact {
            let label = if self.compact_logs {
                "작업 화면"
            } else {
                "작업 로그"
            };
            if btn(&mut background, o, width - 110., 1., 100., 24., label) {
                self.compact_logs = !self.compact_logs;
                #[cfg(windows)]
                crate::DROP_CONTEXT_GENERATION.fetch_add(1, Ordering::SeqCst);
            }
        }
        #[cfg(windows)]
        if let Some(shell) = &self.shell {
            shell.set_form_visible(!self.compact_logs);
        }
        if self.compact_logs {
            self.logs(&mut background, o, &app, 10., width - 20.);
            self.footer(&mut background, o, &app, width);
            self.dialogs(ui.ctx(), &app);
            return;
        }
        let tab = app.get_selected_tab().clamp(0, 8);
        let locked = app.get_busy() || crate::ui_has_background_analysis(&app);
        // The area after the last tab belongs to the window background,
        // not the tab page. Draw the page from the bottom of the strip.
        let main = rect(o, TAB_X, TAB_BOTTOM, 835., PANEL_BOTTOM - TAB_BOTTOM);
        tab_page_frame(&background, main, tab_rect(o, tab as usize));
        for (index, name) in TAB_NAMES.iter().enumerate() {
            let r = pixel_rect(&background, tab_rect(o, index));
            let mut tab_ui = child(&mut background, r, ("tab", index));
            if locked {
                tab_ui.disable();
            }
            if tab_button(
                &mut tab_ui,
                r,
                name,
                index as i32 == tab,
                index + 1 == TAB_NAMES.len(),
            )
            .clicked()
            {
                app.invoke_select_tab(index as i32);
            }
        }
        let tab = app.get_selected_tab().clamp(0, 8);
        let locked = app.get_busy() || crate::ui_has_background_analysis(&app);
        let base = pos2(o.x + 12., o.y + 57.);
        {
            let state = app.0.state.borrow();
            if self.last_input != state.input_paths {
                self.language = 0;
                self.last_input.clone_from(&state.input_paths);
            }
        }
        let mut form = child(
            &mut background,
            rect(base, 0., 0., 829., 617.),
            ("form", tab),
        );
        if locked {
            form.disable();
        }
        match tab {
            0 => self.patch(&mut form, base, &app),
            1 => self.title(&mut form, base, &app),
            2 => self.extract(&mut form, base, &app),
            3 => self.analyze(&mut form, base, &app),
            _ => self.batch(&mut form, base, &app, tab),
        }
        if tab != 3 {
            self.output(&mut form, base, &app);
        }
        self.options(&mut form, base, &app, tab);
        self.actions(&mut background, base, &app, tab, locked);
        if !compact {
            self.logs(&mut background, o, &app, 850., width - 860.);
        }
        self.footer(&mut background, o, &app, width);
        self.dialogs(ui.ctx(), &app);
    }
    fn menu(&self, ui: &mut Ui, o: egui::Pos2, width: f32) {
        let app = &self.app;
        let r = rect(o, MENU_INSET, 0., width - 120. - MENU_INSET, 26.);
        let mut menu = child(ui, r, "menu");
        egui::MenuBar::new().ui(&mut menu, |ui| {
            ui.menu_button("파일", |ui| {
                if ui.button("종료").clicked() {
                    ui.close();
                    app.invoke_exit_app();
                }
            });
            ui.menu_button("도움말", |ui| {
                if ui.button("업데이트 확인").clicked() {
                    ui.close();
                    app.invoke_open_updates();
                }
                if ui.button("NSRP 정보").clicked() {
                    ui.close();
                    app.invoke_show_about();
                }
            });
        });
    }
    fn input(&self, ui: &mut Ui, b: egui::Pos2, app: &AppWindow, tab: i32, h: f32) {
        let label = match tab {
            1..=3 => "NSP / XCI / NSZ / XCZ 파일",
            5 => "NSP/XCI 파일 또는 폴더",
            6 => "NSZ/XCZ 파일 또는 폴더",
            _ => "NSP / XCI / NSZ / XCZ 파일 또는 폴더",
        };
        text(ui, b, 20., 10., 789., label, false);
        let single = (1..=3).contains(&tab);
        let (w, x, bw) = file_row_geometry(single);
        let r = rect(b, 20., 32., w, h);
        let mut selected = app.get_input_current();
        path_list(ui, r, "input-list", &app.get_input_items(), &mut selected);
        app.set_input_current(selected);
        if btn(
            ui,
            b,
            x,
            32.,
            bw,
            30.,
            if single {
                "파일 찾기"
            } else {
                "+ 파일 추가"
            },
        ) {
            app.invoke_choose_input();
        }
        if !single {
            if btn(ui, b, x, 68., bw, 30., "+ 폴더 추가") {
                app.invoke_choose_input_folder();
            }
            if btn(ui, b, x, 104., bw, 30., "- 선택 삭제") {
                app.invoke_remove_input(app.get_input_current());
            }
            if tab != 0 && btn(ui, b, x, 140., bw, 30., "- 모두 삭제") {
                app.invoke_clear_input();
            }
        }
    }
    fn patch(&self, ui: &mut Ui, b: egui::Pos2, app: &AppWindow) {
        self.input(ui, b, app, 0, 136.);
        let header = rect(b, 20., 184., 789., 22.);
        ui.painter().text(
            header.center(),
            Align2::CENTER_CENTER,
            "패치 파일 (ZIP·7z·폴더)",
            egui::FontId::proportional(12.),
            FOREGROUND,
        );
        let (w, x, bw) = file_row_geometry(false);
        let mut selected = app.get_patch_current();
        path_list(
            ui,
            rect(b, 20., 206., w, 136.),
            "patch-list",
            &app.get_patch_items(),
            &mut selected,
        );
        app.set_patch_current(selected);
        if btn(ui, b, x, 206., bw, 30., "+ 파일 추가") {
            app.invoke_choose_patches();
        }
        if btn(ui, b, x, 242., bw, 30., "+ 폴더 추가") {
            app.invoke_choose_patch_folder();
        }
        if btn(ui, b, x, 278., bw, 30., "- 선택 삭제") {
            app.invoke_remove_patch(app.get_patch_current());
        }
        text(ui, b, 20., 358., 789., "NCA 감지", true);
        scroll_text(
            ui,
            rect(b, 20., 384., 789., 100.),
            "patch-analysis",
            &app.get_patch_analysis_text(),
        );
        text(ui, b, 20., 490., 196., "ZIP·7z 암호", false);
        let mut password = app.get_zip_password();
        field(
            ui,
            rect(b, 224., 490., 230., 24.),
            "password",
            &mut password,
            true,
        );
        app.set_zip_password(password);
        text(
            ui,
            b,
            20.,
            518.,
            196.,
            "필요 펌웨어 버전 (버전 무시)",
            false,
        );
        let mut combo = child(ui, rect(b, 224., 518., 230., 24.), "firmware");
        if !app.get_patch_version_enabled() {
            combo.visuals_mut().widgets.inactive.weak_bg_fill = FIELD_DISABLED;
            combo.visuals_mut().widgets.inactive.bg_fill = FIELD_DISABLED;
            combo.disable();
        }
        let choices = app.get_firmware_choices();
        egui::ComboBox::from_id_salt("firmware-choices")
            .width(230.)
            .selected_text(app.get_required_system_version_display())
            .show_ui(&mut combo, |ui| {
                for i in 0..choices.row_count() {
                    if let Some(choice) = choices.row_data(i)
                        && ui
                            .selectable_label(
                                choice.value == app.get_required_system_version(),
                                &choice.label,
                            )
                            .clicked()
                    {
                        app.set_required_system_version(choice.value);
                        app.set_required_system_version_display(choice.label);
                    }
                }
            });
    }
    fn title(&self, ui: &mut Ui, b: egui::Pos2, app: &AppWindow) {
        self.input(ui, b, app, 1, 35.);
        text(ui, b, 20., 98., 789., "언어별 타이틀 및 로고 수정", true);
        let mut editable = child(ui, rect(b, 20., 120., 789., 390.), "title-fields");
        let fields_enabled = app.get_input_items().row_count() != 0;
        for (idx, (label, mut value)) in [
            ("영어", app.get_title_english()),
            ("일본어", app.get_title_japanese()),
            ("한국어", app.get_title_korean()),
        ]
        .into_iter()
        .enumerate()
        {
            let y = 124. + idx as f32 * 28.;
            text(&mut editable, b, 20., y, 100., label, false);
            let r = rect(b, 126., y, 683., 22.);
            let mut field_ui = child(&mut editable, r, ("title-edit", idx));
            if !fields_enabled {
                field_ui.disable();
            }
            field(&mut field_ui, r, ("title", idx), &mut value, false);
            match idx {
                0 => app.set_title_english(value),
                1 => app.set_title_japanese(value),
                _ => app.set_title_korean(value),
            }
        }
        let old = rect(b, 20., 218., 175., 175.);
        let placeholder = if app.get_title_analyzing() {
            "분석 중..."
        } else if app.get_title_analysis_done() {
            "로고 없음"
        } else {
            "원본 로고\n(파일 대기)"
        };
        if picture(
            &mut editable,
            old,
            "current-title",
            app.get_title_current_image(),
            placeholder,
        )
        .clicked()
            && fields_enabled
            && !app.get_title_analyzing()
        {
            app.invoke_choose_title_icon();
        }
        if app.get_title_has_new_image() {
            editable.painter().text(
                rect(b, 215., 268., 38., 75.).center(),
                Align2::CENTER_CENTER,
                ">",
                egui::FontId::monospace(32.),
                Color32::from_gray(139),
            );
            if picture(
                &mut editable,
                rect(b, 273., 218., 175., 175.),
                "new-title",
                app.get_title_new_image(),
                "변경할 로고",
            )
            .clicked()
            {
                app.invoke_choose_title_icon();
            }
        }
        if app.get_input_items().row_count() > 0 {
            text(
                &mut editable,
                b,
                20.,
                399.,
                175.,
                "클릭 시 로고 수정",
                false,
            );
        }
    }
    fn extract(&self, ui: &mut Ui, b: egui::Pos2, app: &AppWindow) {
        self.input(ui, b, app, 2, 35.);
        text(ui, b, 20., 93., 789., "내부 구조 (파일 리스트)", true);
        tree(
            ui,
            rect(b, 20., 119., 789., 385.),
            "extract",
            &app.get_extract_rows(),
            true,
            |i| app.invoke_toggle_extract_row(i),
        );
        let mut v = app.get_unpack_nca();
        check(ui, b, 20., 510., 789., "NCA 파일 내부까지 분해", &mut v);
        app.set_unpack_nca(v);
    }
    fn analyze(&mut self, ui: &mut Ui, b: egui::Pos2, app: &AppWindow) {
        self.input(ui, b, app, 3, 35.);
        let ready = app.get_analyze_result_ready();
        let counts = if ready {
            [
                1,
                1,
                app.get_analyze_base_rows().row_count(),
                app.get_analyze_update_rows().row_count(),
                app.get_analyze_dlc_rows().row_count(),
            ]
        } else {
            [1, 1, 0, 0, 0]
        };
        if !ready && app.get_analyze_inner_tab() > 1 {
            app.set_analyze_inner_tab(0);
        }
        let dlc = if counts[4] >= 2 {
            format!("DLC ({})", counts[4])
        } else {
            "DLC".into()
        };
        let labels = ["기본 정보", "파일 목록", "Base", "Update", dlc.as_str()];
        let widths = [72., 72., 52., 66., if counts[4] >= 2 { 68. } else { 48. }];
        let inner = app.get_analyze_inner_tab().clamp(0, 4);
        let inner_tab = inner as usize;
        let selected_x = 20. + widths[..inner_tab].iter().sum::<f32>();
        tab_page_frame(
            ui,
            rect(b, 20., 109., 789., 469.),
            rect(b, selected_x, 85., widths[inner_tab], 24.),
        );
        let mut x = 20.;
        for i in 0..5 {
            let r = pixel_rect(ui, rect(b, x, 85., widths[i], 24.));
            let mut c = child(ui, r, ("analyze-tab", i));
            if counts[i] == 0 {
                c.disable();
            }
            if tab_button(&mut c, r, labels[i], inner == i as i32, i == 4).clicked() {
                app.set_analyze_inner_tab(i as i32);
            }
            x += widths[i];
        }
        let inner = app.get_analyze_inner_tab().clamp(0, 4);
        let empty = |value: String| if ready { value } else { String::new() };
        match inner {
            0 => {
                let _ = picture(
                    ui,
                    rect(b, 38., 126., 175., 175.),
                    "analyze-icon",
                    if ready {
                        app.get_analyze_icon()
                    } else {
                        Image::default()
                    },
                    if app.get_analyze_analyzing() {
                        "분석 중..."
                    } else {
                        "원본 로고\n(파일 대기)"
                    },
                );
                analysis_field(
                    ui,
                    rect(b, 229., 122., 560., 22.),
                    "analysis-title",
                    &empty(app.get_analyze_game_title()),
                );
                for (i, (label, value)) in [
                    ("타이틀 ID", app.get_analyze_title_id()),
                    ("파일 타입", app.get_analyze_package_type()),
                    ("제작사", app.get_analyze_publisher()),
                    ("표시", app.get_analyze_display_version()),
                    ("연령 등급", app.get_analyze_age_rating()),
                    ("빌드 종류", app.get_analyze_build_kind()),
                ]
                .into_iter()
                .enumerate()
                {
                    let y = 150. + i as f32 * 28.;
                    text(ui, b, 229., y, 72., label, false);
                    analysis_field(
                        ui,
                        rect(b, 307., y, 482., 22.),
                        ("analysis", i),
                        &empty(value),
                    );
                }
                let languages = if ready {
                    app.get_analyze_languages()
                } else {
                    ModelRc::new(VecModel::from(Vec::<StandardListViewItem>::new()))
                };
                let mut idx = self.language;
                text(ui, b, 229., 322., 72., "언어", false);
                path_list(
                    ui,
                    rect(b, 311., 322., 478., 192.),
                    "languages",
                    &languages,
                    &mut idx,
                );
                if ready && idx != self.language {
                    self.language = idx;
                    if idx >= 0 {
                        if let Some(v) = app.get_analyze_language_titles().row_data(idx as usize) {
                            app.set_analyze_game_title(v);
                        }
                        if let Some(v) =
                            app.get_analyze_language_publishers().row_data(idx as usize)
                        {
                            app.set_analyze_publisher(v);
                        }
                    }
                }
            }
            1 => {
                let rows = if ready {
                    app.get_analyze_file_rows()
                } else {
                    ModelRc::new(VecModel::from(Vec::<TreeRow>::new()))
                };
                tree(
                    ui,
                    rect(b, 38., 122., 751., 440.),
                    "analysis-files",
                    &rows,
                    false,
                    |_| {},
                );
            }
            _ => {
                let rows = match inner {
                    2 => app.get_analyze_base_rows(),
                    3 => app.get_analyze_update_rows(),
                    _ => app.get_analyze_dlc_rows(),
                };
                if rows.row_count() == 1 || inner == 3 {
                    if let Some(row) = rows.row_data(0) {
                        content_fields(ui, b, &row, inner == 4);
                    }
                } else {
                    content_table(ui, rect(b, 38., 122., 751., 440.), &rows, inner == 4);
                }
            }
        }
    }
    fn batch(&self, ui: &mut Ui, b: egui::Pos2, app: &AppWindow, tab: i32) {
        let h = match tab {
            5 => 438.,
            6 => 462.,
            7 => 426.,
            8 => 500.,
            _ => 464.,
        };
        self.input(ui, b, app, tab, h);
        if tab == 4 || tab == 7 {
            let y = 512.;
            text(
                ui,
                b,
                20.,
                y,
                72.,
                if tab == 4 {
                    "변환할 포맷:"
                } else {
                    "출력 포맷:"
                },
                false,
            );
            let mut format = app.get_target_format();
            if radio(ui, rect(b, 93., y, 46., 22.), "NSP", format == "NSP") {
                format = "NSP".to_owned();
            }
            if radio(ui, rect(b, 145., y, 44., 22.), "XCI", format == "XCI") {
                format = "XCI".to_owned();
            }
            app.set_target_format(format.clone());
            let mut compressed = app.get_compress_after();
            check(ui, b, 212., y, 130., "출력 후 압축", &mut compressed);
            app.set_compress_after(compressed);
            colored_text(
                ui,
                rect(b, 347., y, 250., 22.),
                &format!(
                    "최종 결과: {}",
                    match (format.as_str(), compressed) {
                        ("NSP", true) => "NSZ",
                        ("XCI", true) => "XCZ",
                        ("XCI", false) => "XCI",
                        _ => "NSP",
                    }
                ),
                false,
                Color32::from_rgb(41, 91, 145),
            );
        }
        if tab == 5 {
            let mut level = app.get_compression_level();
            text(ui, b, 20., 482., 42., "압축률", false);
            slider(ui, b, 62., 482., &mut level, 23.);
            app.set_compression_level(level);
            colored_text(
                ui,
                rect(b, 268., 482., 145., 22.),
                &format!(
                    "{} ({})",
                    level.round() as i32,
                    compression_description(level)
                ),
                true,
                FOREGROUND,
            );
        }
        if matches!(tab, 5..=7) {
            let (label, x, y, w) = if tab == 7 {
                ("압축 해제 스레드", 118., 474., 92.)
            } else {
                ("스레드", 62., 510., 42.)
            };
            let mut threads = app.get_thread_count();
            text(ui, b, 20., y, w, label, false);
            let max = app.get_core_count().saturating_add(1).max(1) as f32;
            slider(ui, b, x, y, &mut threads, max);
            app.set_thread_count(threads);
            colored_text(
                ui,
                rect(b, x + 206., y, 150., 22.),
                &thread_description(threads, app.get_core_count()),
                true,
                FOREGROUND,
            );
        }
    }
    fn output(&self, ui: &mut Ui, b: egui::Pos2, app: &AppWindow) {
        colored_text(
            ui,
            rect(b, 20., 552., 74., 22.),
            "출력 폴더",
            true,
            FOREGROUND,
        );
        read_only(
            ui,
            rect(b, 98., 552., 613., 24.),
            "output",
            &app.get_output_dir(),
        );
        if btn(ui, b, 719., 552., 90., 24., "폴더 선택") {
            app.invoke_choose_output();
        }
    }
    fn options(&self, ui: &mut Ui, b: egui::Pos2, app: &AppWindow, tab: i32) {
        let mut notify = app.get_notify_done();
        let x = match tab {
            5 => 432.,
            0 | 6 => 513.,
            7 | 8 => 521.,
            _ => 638.,
        };
        check(
            ui,
            b,
            x,
            594.,
            171.,
            "작업 완료 시 알림창 띄우기",
            &mut notify,
        );
        app.set_notify_done(notify);
        match tab {
            0 => {
                let mut v = app.get_save_log();
                check(ui, b, 690., 594., 119., "작업 후 로그 저장", &mut v);
                app.set_save_log(v);
            }
            5 | 6 => {
                let mut v = app.get_remove_source();
                check(
                    ui,
                    b,
                    if tab == 5 { 609. } else { 690. },
                    594.,
                    119.,
                    if tab == 5 {
                        "압축 후 원본 삭제"
                    } else {
                        "해제 후 원본 삭제"
                    },
                    &mut v,
                );
                app.set_remove_source(v);
                if tab == 5 {
                    let mut v = app.get_block_mode();
                    check(ui, b, 734., 594., 75., "블록 모드", &mut v);
                    app.set_block_mode(v);
                }
            }
            7 | 8 => {
                let mut v = app.get_use_game_title();
                check(ui, b, 698., 594., 111., "타이틀 가져오기", &mut v);
                app.set_use_game_title(v);
            }
            _ => {}
        }
    }
    fn actions(&self, ui: &mut Ui, b: egui::Pos2, app: &AppWindow, tab: i32, locked: bool) {
        let split = tab <= 3;
        if split {
            let r = rect(b, 20., 620., 392., 38.);
            let mut c = child(ui, r, "reset");
            if locked {
                c.disable();
            }
            if c.put(r, Button::new("초기화").min_size(r.size())).clicked() {
                app.invoke_reset_current();
            }
        }
        let busy = app.get_busy();
        let analyzing = tab == 3 && app.get_analyze_analyzing();
        let enabled = if busy {
            !app.get_stop_requested()
        } else if analyzing {
            !app.get_analyze_stop_requested()
        } else if locked {
            false
        } else {
            match tab {
                0 => app.get_patch_analysis_ready(),
                1 => app.get_input_items().row_count() > 0 && !app.get_title_analyzing(),
                2 => app.get_extract_rows().row_count() > 0,
                3 => app.get_analyze_result_ready(),
                _ => true,
            }
        };
        let label = if busy || analyzing {
            "중지"
        } else {
            [
                "빌드하기",
                "빌드하기",
                "선택 항목 분해",
                "헤더 검사",
                "변환 시작",
                "압축 시작",
                "압축 해제 시작",
                "병합 시작",
                "분할 시작",
            ][tab as usize]
        };
        let r = rect(
            b,
            if split { 418. } else { 20. },
            621.,
            if split { 391. } else { 789. },
            36.,
        );
        let mut c = child(ui, r, "action");
        if !enabled {
            c.disable();
        }
        if c.put(
            r,
            Button::new(
                RichText::new(label)
                    .color(if enabled {
                        Color32::WHITE
                    } else {
                        Color32::from_gray(120)
                    })
                    .family(super::fonts::bold_family()),
            )
            .fill(if !enabled {
                Color32::from_gray(215)
            } else if busy || analyzing {
                RED
            } else {
                BLUE
            })
            .stroke(Stroke::new(
                1.,
                if enabled {
                    Color32::TRANSPARENT
                } else {
                    Color32::from_gray(205)
                },
            ))
            .min_size(r.size()),
        )
        .clicked()
        {
            if busy {
                app.invoke_stop_operation();
            } else if analyzing {
                app.invoke_stop_analyze();
            } else {
                app.invoke_start_operation(tab);
            }
        }
    }
    fn logs(&self, ui: &mut Ui, o: egui::Pos2, app: &AppWindow, x: f32, width: f32) {
        let header = log_header(o, x, width);
        let p = rect(o, x, TAB_BOTTOM, width, PANEL_BOTTOM - TAB_BOTTOM);
        pixel_frame(ui, p, PANEL);
        ui.painter()
            .rect_filled(pixel_rect(ui, header.title), 0., PANEL);
        colored_text(
            ui,
            header.title.shrink2(vec2(8., 1.)),
            "작업 로그",
            true,
            FOREGROUND,
        );
        if button_in_rect(ui, header.copy, "log-copy", "로그 복사").clicked() {
            ui.ctx().copy_text(crate::log_snapshot());
        }
        if button_in_rect(ui, header.clear, "log-clear", "로그 지우기").clicked() {
            app.invoke_clear_log();
        }
        let r = rect(
            o,
            x + 3.,
            TAB_BOTTOM + 3.,
            width - 6.,
            PANEL_BOTTOM - TAB_BOTTOM - 6.,
        );
        panel(ui, r, Color32::WHITE);
        let mut c = child(ui, r.shrink(5.), "logs");
        c.spacing_mut().item_spacing.y = 0.;
        let rows = app.get_log_rows();
        ScrollArea::vertical()
            .id_salt("log-scroll")
            .auto_shrink([false, false])
            .stick_to_bottom(true)
            .show_rows(&mut c, 19., rows.row_count(), |ui, range| {
                for i in range {
                    if let Some(row) = rows.row_data(i) {
                        let color = match row.tone {
                            1 => Color32::from_rgb(45, 164, 78),
                            2 => Color32::from_rgb(176, 125, 0),
                            3 => RED,
                            4 => Color32::from_gray(36),
                            _ => Color32::from_gray(87),
                        };
                        let mut t = RichText::new(&row.text).color(color);
                        if row.tone == 1 || row.tone == 4 {
                            t = t.family(super::fonts::bold_family());
                        }
                        ui.add(Label::new(t).truncate()).on_hover_text(row.text);
                    }
                }
            });
    }
    fn footer(&self, ui: &mut Ui, o: egui::Pos2, app: &AppWindow, width: f32) {
        let bar_x = width - 416.;
        text(ui, o, 12., 737., bar_x - 24., &app.get_status_text(), false);
        let bar = rect(o, bar_x, 741., 180., 14.);
        let raw = app.get_progress();
        let progress = if raw.is_finite() {
            raw.clamp(0., 1.)
        } else {
            0.
        };
        panel(ui, bar, Color32::from_gray(226));
        if progress > 0. {
            let fill = Rect::from_min_size(
                bar.min + vec2(1., 1.),
                vec2((bar.width() - 2.) * progress, bar.height() - 2.),
            );
            ui.painter()
                .rect_filled(fill, 0., Color32::from_rgb(10, 130, 204));
        }
        ui.painter().text(
            bar.center(),
            Align2::CENTER_CENTER,
            format!("{:.0}%", progress * 100.),
            egui::FontId::proportional(11.),
            if progress >= 0.6 {
                Color32::WHITE
            } else {
                Color32::from_gray(48)
            },
        );
        ui.interact(
            bar,
            ui.scope_id().with("progress-indicator"),
            Sense::hover(),
        )
        .on_hover_text(format!("{:.1}%", progress * 100.));
        text(
            ui,
            o,
            width - 226.,
            737.,
            214.,
            &app.get_resource_text(),
            false,
        );
    }
    fn dialogs(&self, ctx: &egui::Context, app: &AppWindow) {
        if !(app.get_popup_open() || app.get_about_open() || app.get_recovery_open()) {
            return;
        }
        let escape = ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape));
        // Only the topmost dialog receives Escape or a response. A confirmation
        // may immediately enqueue another; no outside click implies consent.
        if app.get_popup_open() {
            let confirm = app.get_popup_confirm();
            let mut answer = None;
            egui::Modal::new(Id::unique("message")).show(ctx, |ui| {
                ui.set_width(dialog_width(ctx, 580.));
                if dialog_title(ui, &app.get_popup_title()) {
                    answer = Some(false);
                }
                ui.separator();
                ScrollArea::vertical()
                    .max_height(242.)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.add(Label::new(app.get_popup_message()).wrap().selectable(true));
                    });
                ui.separator();
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .add_sized([96., 32.], Button::new(if confirm { "예" } else { "확인" }))
                        .clicked()
                    {
                        answer = Some(true);
                    }
                    if confirm && ui.add_sized([96., 32.], Button::new("아니요")).clicked() {
                        answer = Some(false);
                    }
                });
            });
            if escape {
                answer = Some(false);
            }
            if let Some(a) = answer {
                app.invoke_popup_response(a);
            }
        } else if app.get_about_open() {
            let mut close = escape;
            egui::Modal::new(Id::unique("about")).show(ctx, |ui| {
                ui.set_width(dialog_width(ctx, 580.));
                close |= dialog_title(ui, "NSRP 정보");
                ui.separator();
                ScrollArea::vertical().max_height(210.).show(ui, |ui| {
                    ui.add(Label::new(app.get_about_details()).wrap().selectable(true));
                });
                ui.label("UI 프레임워크 · egui / eframe (MIT 또는 Apache-2.0)");
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add_sized([96., 32.], Button::new("확인")).clicked() {
                        close = true;
                    }
                });
            });
            if close {
                app.set_about_open(false);
            }
        } else if app.get_recovery_open() {
            let mut close = escape;
            egui::Modal::new(Id::unique("recovery")).show(ctx,|ui|{
                ui.set_width(dialog_width(ctx,1000.));
                close |= dialog_title(ui,"Program 복구 이력 (읽기 전용)");
                ui.colored_label(RED,"원본/백업/임시 폴더를 직접 대조하기 전에는 이동·삭제·자동 복원을 수행하지 마세요.");
                ui.horizontal(|ui|{
                    ui.label("검사 위치:");
                    ui.add(Label::new(app.get_recovery_root()).truncate()).on_hover_text(app.get_recovery_root());
                });
                ui.horizontal(|ui|{
                    if ui.add_enabled(!app.get_recovery_loading(),Button::new("폴더 선택")).clicked(){app.invoke_choose_recovery_root();}
                    if ui.add_enabled(!app.get_recovery_loading(),Button::new("새로고침")).clicked(){app.invoke_refresh_recovery();}
                    ui.label(if app.get_recovery_loading(){"검사 중...".to_owned()}else{format!("발견된 복구 기록: {}개",app.get_recovery_count())});
                });
                ScrollArea::vertical().max_height(380.).auto_shrink([false,false]).show(ui,|ui|{
                    let rows=app.get_recovery_lines();
                    for i in 0..rows.row_count(){if let Some(row)=rows.row_data(i){ui.add(Label::new(row).wrap().selectable(true));}}
                });
                ui.colored_label(RED,"안전 주의: 기록은 실제 파일 변경의 최종 상태를 증명하지 않습니다.");
            });
            if close {
                app.set_recovery_open(false);
            }
        }
    }
    #[cfg(windows)]
    pub(super) fn attach_windows(&mut self, cc: &eframe::CreationContext<'_>) {
        self.shell = win::ShellBridge::attach(cc, &cc.egui_ctx);
        if !self
            .shell
            .as_ref()
            .is_some_and(|bridge| bridge.ole_available())
        {
            crate::append_log_direct_with_tone(
                &self.app,
                "[경고] Explorer OLE 드롭 등록 실패: Shell 보조 경로만 사용합니다",
                2,
            );
        }
    }
    #[cfg(windows)]
    fn drop_payload(&self, payload: crate::NativeDropPayload) {
        if self.compact_logs
            || self.app.get_popup_open()
            || self.app.get_about_open()
            || self.app.get_recovery_open()
        {
            return;
        }
        crate::apply_native_drop(&self.app, payload);
    }
    #[cfg(windows)]
    fn drops(&mut self, ctx: &egui::Context, frame: &eframe::Frame) {
        if self.shell.is_none() {
            self.shell = win::ShellBridge::attach(frame, ctx);
        }
        if let Some(shell) = &self.shell {
            let (payloads, rejected) = shell.drain(ctx.pixels_per_point());
            if rejected {
                self.app
                    .set_status_text("드롭 위치 또는 목록을 확인할 수 없습니다.".into());
            }
            for payload in payloads {
                self.drop_payload(payload);
            }
        }
    }
}
impl eframe::App for View {
    fn logic(&mut self, ctx: &egui::Context, frame: &mut eframe::Frame) {
        // Never hold the receiver or callback borrows while invoking a task.
        // Bound per-frame work so a large log burst cannot starve input.
        self.app.drain_events(ctx, 512, Duration::from_millis(5));
        pump_timers(ctx);
        #[cfg(windows)]
        self.drops(ctx, frame);
        if self.app.0.hidden.get() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }
        if ctx.input(|i| i.viewport().close_requested()) && !self.app.close_requested() {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
        }
        let size = ctx.content_rect().size();
        let current = ctx.zoom_factor();
        let target = fit_zoom(size * current);
        if (current - target).abs() > 0.001 {
            ctx.set_zoom_factor(target);
        }
    }
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        self.draw(ui);
        if self.app.0.hidden.get() {
            ui.ctx().request_repaint();
        }
    }
}

fn dialog_width(ctx: &egui::Context, preferred: f32) -> f32 {
    preferred.min((ctx.content_rect().width() - 48.).max(240.))
}

fn dialog_title(ui: &mut Ui, title: &str) -> bool {
    let (r, _) = ui.allocate_exact_size(vec2(ui.available_width(), 32.), Sense::hover());
    let close_rect = dialog_close_rect(r);
    let label_rect = Rect::from_min_max(r.min, pos2(close_rect.left() - 8., r.bottom()));
    let mut label = child(ui, label_rect, "dialog-heading");
    label.with_layout(Layout::left_to_right(Align::Center), |ui| {
        ui.add(Label::new(RichText::new(title).heading()).truncate())
            .on_hover_text(title);
    });
    // The close mark must not depend on a fallback font's baseline.
    let response = ui.interact(
        close_rect,
        ui.make_persistent_id("dialog-close"),
        Sense::click(),
    );
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, ui.is_enabled(), "닫기"));
    let visuals = ui.style().interact(&response);
    ui.painter()
        .rect_filled(close_rect, 3., visuals.weak_bg_fill);
    ui.painter()
        .rect_stroke(close_rect, 3., visuals.bg_stroke, StrokeKind::Inside);
    let center = close_rect.center();
    let stroke = Stroke::new(1.5, visuals.fg_stroke.color);
    let arm = 4.5;
    for (a, b) in [
        (vec2(-arm, -arm), vec2(arm, arm)),
        (vec2(-arm, arm), vec2(arm, -arm)),
    ] {
        ui.painter().line_segment([center + a, center + b], stroke);
    }
    response.on_hover_text("닫기").clicked()
}

fn dialog_close_rect(r: Rect) -> Rect {
    Rect::from_center_size(pos2(r.right() - 16., r.center().y), vec2(26., 26.))
}

fn tab_rect(o: egui::Pos2, index: usize) -> Rect {
    rect(
        o,
        TAB_X + TAB_WIDTHS[..index].iter().sum::<f32>(),
        TAB_Y,
        TAB_WIDTHS[index],
        TAB_HEIGHT,
    )
}

fn pixel_rect(ui: &Ui, r: Rect) -> Rect {
    snap_rect_to_pixels(r, ui.ctx().pixels_per_point())
}

fn snap_rect_to_pixels(r: Rect, scale: f32) -> Rect {
    let snap = |value: f32| (value * scale).round() / scale;
    Rect::from_min_max(
        pos2(snap(r.left()), snap(r.top())),
        pos2(snap(r.right()), snap(r.bottom())),
    )
}

// Filled, pixel-snapped bands avoid two adjacent centered strokes becoming
// a thicker divider at shared edges or fractional DPI.
fn pixel_frame(ui: &Ui, r: Rect, fill: Color32) -> Rect {
    let r = pixel_rect(ui, r);
    let px = 1. / ui.ctx().pixels_per_point();
    let p = ui.painter();
    p.rect_filled(r, 0., fill);
    for band in [
        rect(r.min, 0., 0., r.width(), px),
        rect(r.min, 0., r.height() - px, r.width(), px),
        rect(r.min, 0., 0., px, r.height()),
        rect(r.min, r.width() - px, 0., px, r.height()),
    ] {
        p.rect_filled(band, 0., BORDER);
    }
    r
}

fn tab_page_frame(ui: &Ui, body: Rect, selected_tab: Rect) {
    let body = pixel_frame(ui, body, PANEL);
    let selected = pixel_rect(ui, selected_tab);
    let px = 1. / ui.ctx().pixels_per_point();
    ui.painter().rect_filled(
        Rect::from_min_max(
            pos2(selected.left() + px, body.top()),
            pos2(selected.right() - px, body.top() + px),
        ),
        0.,
        PANEL,
    );
}

struct LogHeader {
    title: Rect,
    copy: Rect,
    clear: Rect,
}

fn log_header(o: egui::Pos2, x: f32, width: f32) -> LogHeader {
    const RIGHT_INSET: f32 = 6.;
    const GAP: f32 = 6.;
    const COPY_WIDTH: f32 = 84.;
    const CLEAR_WIDTH: f32 = 92.;
    let clear_x = x + width - RIGHT_INSET - CLEAR_WIDTH;
    let copy_x = clear_x - GAP - COPY_WIDTH;
    LogHeader {
        title: rect(o, x, TAB_Y, (copy_x - x - GAP).min(84.), TAB_HEIGHT),
        copy: rect(o, copy_x, TAB_Y + 2., COPY_WIDTH, TAB_HEIGHT - 4.),
        clear: rect(o, clear_x, TAB_Y + 2., CLEAR_WIDTH, TAB_HEIGHT - 4.),
    }
}

fn rect(o: egui::Pos2, x: f32, y: f32, w: f32, h: f32) -> Rect {
    Rect::from_min_size(pos2(o.x + x, o.y + y), vec2(w, h))
}
fn child(ui: &mut Ui, r: Rect, id: impl std::hash::Hash + std::fmt::Debug) -> Ui {
    let clip = ui.clip_rect().intersect(r);
    let mut c = ui.new_child(
        UiBuilder::new()
            .id_salt(id)
            .max_rect(r)
            .layout(Layout::top_down(Align::Min)),
    );
    c.set_clip_rect(clip);
    c
}
fn panel(ui: &Ui, r: Rect, fill: Color32) {
    ui.painter().rect_filled(r, 3., fill);
    ui.painter()
        .rect_stroke(r, 3., Stroke::new(1., BORDER), StrokeKind::Inside);
}
fn text(ui: &mut Ui, o: egui::Pos2, x: f32, y: f32, w: f32, s: &str, strong: bool) {
    let r = rect(o, x, y, w, 22.);
    let t = if strong {
        RichText::new(s)
            .size(14.)
            .family(super::fonts::bold_family())
            .color(FOREGROUND)
    } else {
        RichText::new(s)
    };
    let mut label_ui = ui.new_child(
        UiBuilder::new()
            .id_salt(("label", x.to_bits(), y.to_bits()))
            .max_rect(r)
            .layout(Layout::left_to_right(Align::Center)),
    );
    label_ui.set_clip_rect(ui.clip_rect().intersect(r));
    label_ui
        .add(Label::new(t).truncate().halign(Align::Min))
        .on_hover_text(s);
}
fn btn(ui: &mut Ui, o: egui::Pos2, x: f32, y: f32, w: f32, h: f32, s: &str) -> bool {
    let r = rect(o, x, y, w, h);
    button_in_rect(ui, r, ("button", x.to_bits(), y.to_bits()), s).clicked()
}
fn button_in_rect(
    ui: &mut Ui,
    r: Rect,
    id: impl std::hash::Hash + std::fmt::Debug,
    s: &str,
) -> egui::Response {
    let mut c = child(ui, r, id);
    let spacing = c.spacing_mut();
    spacing.button_padding = vec2(
        if r.width() < 70. { 6. } else { 8. },
        if r.height() < 22. { 1. } else { 2. },
    );
    spacing.interact_size = spacing.interact_size.min(r.size());
    c.put(r, Button::new(s).truncate().min_size(r.size()))
        .on_hover_text(s)
}
fn colored_text(ui: &mut Ui, r: Rect, s: &str, bold: bool, color: Color32) {
    let mut c = child(
        ui,
        r,
        ("colored-label", r.min.x.to_bits(), r.min.y.to_bits()),
    );
    let mut t = RichText::new(s).size(12.).color(color);
    if bold {
        t = t.family(super::fonts::bold_family());
    }
    c.with_layout(Layout::left_to_right(Align::Center), |ui| {
        ui.add(Label::new(t).truncate()).on_hover_text(s);
    });
}
fn check(ui: &mut Ui, o: egui::Pos2, x: f32, y: f32, w: f32, s: &str, v: &mut bool) {
    let r = rect(o, x, y, w, 22.);
    let mut c = child(ui, r, ("check", x.to_bits(), y.to_bits()));
    c.spacing_mut().icon_width = 12.;
    c.spacing_mut().icon_width_inner = 8.;
    c.spacing_mut().icon_spacing = 4.;
    let style = c.style_mut();
    let checked = *v;
    for widget in [
        &mut style.visuals.widgets.inactive,
        &mut style.visuals.widgets.hovered,
        &mut style.visuals.widgets.active,
        &mut style.visuals.widgets.noninteractive,
    ] {
        widget.bg_fill = if checked { BLUE } else { Color32::WHITE };
        widget.weak_bg_fill = widget.bg_fill;
        widget.bg_stroke = Stroke::new(
            1.,
            if checked {
                BLUE
            } else {
                Color32::from_gray(130)
            },
        );
        widget.fg_stroke = Stroke::new(1.4, if checked { Color32::WHITE } else { FOREGROUND });
        widget.corner_radius = 2.into();
        widget.expansion = 0.;
    }
    c.with_layout(Layout::left_to_right(Align::Center), |ui| {
        let response = ui
            .add(egui::Checkbox::new(
                v,
                RichText::new(s).size(12.).color(FOREGROUND),
            ))
            .on_hover_text(s);
        if response.changed() {
            ui.ctx().request_repaint();
        }
    });
}
fn radio(ui: &mut Ui, r: Rect, label: &str, selected: bool) -> bool {
    let mut c = child(ui, r, ("radio", label));
    let style = c.style_mut();
    style.spacing.icon_width = 14.;
    style.spacing.icon_width_inner = 9.;
    style.spacing.icon_spacing = 4.;
    for widget in [
        &mut style.visuals.widgets.inactive,
        &mut style.visuals.widgets.hovered,
        &mut style.visuals.widgets.active,
        &mut style.visuals.widgets.noninteractive,
    ] {
        widget.bg_fill = Color32::WHITE;
        widget.bg_stroke = Stroke::new(1., Color32::from_gray(120));
        widget.fg_stroke = Stroke::new(1.5, BLUE);
        widget.expansion = 0.;
    }
    c.put(
        r,
        egui::RadioButton::new(selected, RichText::new(label).color(FOREGROUND)),
    )
    .clicked()
}
fn tab_button(ui: &mut Ui, r: Rect, label: &str, selected: bool, last: bool) -> egui::Response {
    ui.spacing_mut().button_padding = vec2(5., 2.);
    let response = ui.put(
        r,
        Button::new(RichText::new(label).color(FOREGROUND))
            .fill(if selected {
                PANEL
            } else {
                Color32::from_gray(238)
            })
            .stroke(Stroke::NONE)
            .corner_radius(0)
            .truncate()
            .min_size(r.size()),
    );
    let px = 1. / ui.ctx().pixels_per_point();
    let p = ui.painter();
    p.rect_filled(rect(r.min, 0., 0., r.width(), px), 0., BORDER);
    p.rect_filled(rect(r.min, 0., 0., px, r.height()), 0., BORDER);
    if last {
        p.rect_filled(rect(r.min, r.width() - px, 0., px, r.height()), 0., BORDER);
    }
    response
}
fn thread_description(value: f32, cores: i32) -> String {
    let cores = cores.max(1);
    let selected = value.round() as i32;
    if selected > cores {
        format!("자동 ({cores})")
    } else {
        selected.max(1).to_string()
    }
}
fn compression_description(value: f32) -> &'static str {
    match value.round() as i32 {
        1..=5 => "빠른 압축",
        6..=15 => "일반 압축",
        16..=19 => "고압축",
        _ => "최대 압축",
    }
}
fn path_list(
    ui: &mut Ui,
    r: Rect,
    id: &str,
    rows: &ModelRc<StandardListViewItem>,
    selected: &mut i32,
) {
    panel(ui, r, Color32::WHITE);
    let mut c = child(ui, r.shrink(3.), id);
    c.spacing_mut().item_spacing.y = 0.;
    // Full-row interaction with left-aligned paths. A center-aligned
    // button hides the informative beginning of every long path.
    let count = rows.row_count().min(i32::MAX as usize);
    if *selected >= 0 && (*selected as usize) >= count {
        *selected = -1;
    }
    let focus_id = c.make_persistent_id("path-keyboard");
    let focused = c.interact(r.shrink(3.), focus_id, Sense::focusable_noninteractive());
    let mut scroll = ScrollArea::vertical()
        .auto_shrink([false, false])
        .id_salt(id);
    if focused.has_focus() && c.is_enabled() && count > 0 {
        c.memory_mut(|m| {
            m.set_focus_lock_filter(
                focus_id,
                egui::EventFilter {
                    vertical_arrows: true,
                    ..Default::default()
                },
            )
        });
        let page = (r.height() / 22.).floor().max(1.) as i32;
        let before = *selected;
        let next = c.input_mut(|input| {
            let mut next = before;
            for (key, value) in [
                (egui::Key::ArrowDown, before.saturating_add(1)),
                (egui::Key::ArrowUp, before.saturating_sub(1)),
                (egui::Key::Home, 0),
                (egui::Key::End, count as i32 - 1),
                (egui::Key::PageDown, before.max(0).saturating_add(page)),
                (egui::Key::PageUp, before.max(0).saturating_sub(page)),
            ] {
                if input.consume_key(egui::Modifiers::NONE, key) {
                    next = value.clamp(0, count as i32 - 1);
                }
            }
            next
        });
        if next != before {
            *selected = next;
            scroll = scroll.vertical_scroll_offset((next as f32 * 22. - r.height() / 2.).max(0.));
        }
        if c.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::C))
            && let Some(row) = usize::try_from(*selected)
                .ok()
                .and_then(|i| rows.row_data(i))
        {
            c.ctx().copy_text(row.text);
        }
    }
    if focused.has_focus() {
        ui.painter()
            .rect_stroke(r, 3., Stroke::new(1., BLUE), StrokeKind::Inside);
    }
    scroll.show_rows(&mut c, 22., count, |ui, range| {
        for i in range {
            if let Some(row) = rows.row_data(i) {
                ui.push_id(i, |ui| {
                    let (r, res) =
                        ui.allocate_exact_size(vec2(ui.available_width(), 22.), Sense::CLICK);
                    let chosen = *selected == i as i32;
                    let fill = if chosen {
                        ROW_SELECT
                    } else if res.hovered() {
                        Color32::from_rgb(239, 246, 255)
                    } else if i % 2 == 1 {
                        Color32::from_gray(249)
                    } else {
                        Color32::WHITE
                    };
                    ui.painter().rect_filled(r, 2., fill);
                    let mut label = child(
                        ui,
                        Rect::from_min_max(r.min + vec2(6., 0.), r.max - vec2(5., 0.)),
                        "path",
                    );
                    label.with_layout(Layout::left_to_right(Align::Center), |ui| {
                        ui.add(Label::new(&row.text).truncate().selectable(false));
                    });
                    res.widget_info(|| {
                        egui::WidgetInfo::selected(
                            egui::Role::Button,
                            ui.is_enabled(),
                            chosen,
                            &row.text,
                        )
                    });
                    if res.clicked() {
                        *selected = i as i32;
                        ui.memory_mut(|m| m.request_focus(focus_id));
                    }
                    res.context_menu(|ui| {
                        if ui.button("경로 복사").clicked() {
                            ui.ctx().copy_text(row.text.clone());
                            ui.close();
                        }
                    });
                    res.on_hover_text(row.text);
                });
            }
        }
    });
}

fn scroll_text(ui: &mut Ui, r: Rect, id: &str, s: &str) {
    panel(ui, r, Color32::WHITE);
    let mut c = child(ui, r.shrink(5.), id);
    ScrollArea::vertical()
        .auto_shrink([false, false])
        .show(&mut c, |ui| {
            ui.add(Label::new(s).wrap().selectable(true));
        });
}
fn picture(ui: &mut Ui, r: Rect, id: &str, img: Image, empty: &str) -> egui::Response {
    ui.painter().rect_filled(r, 5., PANEL);
    if let Some(tex) = img.texture(ui.ctx()) {
        ui.painter()
            .rect_stroke(r, 5., Stroke::new(1., BORDER), StrokeKind::Inside);
        let size = tex.size_vec2();
        let scale = (r.width() / size.x).min(r.height() / size.y);
        let target = Rect::from_center_size(r.center(), size * scale);
        ui.painter().image(
            tex.id(),
            target,
            Rect::from_min_max(pos2(0., 0.), pos2(1., 1.)),
            Color32::WHITE,
        );
    } else {
        let outline = r.shrink(1.);
        let corners = [
            outline.left_top(),
            outline.right_top(),
            outline.right_bottom(),
            outline.left_bottom(),
            outline.left_top(),
        ];
        ui.painter().extend(egui::Shape::dashed_line(
            &corners,
            Stroke::new(1., Color32::from_gray(225)),
            5.,
            4.,
        ));
        ui.painter().text(
            r.center(),
            Align2::CENTER_CENTER,
            empty,
            egui::FontId::proportional(12.),
            Color32::GRAY,
        );
    }
    ui.interact(r, Id::unique(id), Sense::click())
}
fn field(
    ui: &mut Ui,
    r: Rect,
    id: impl std::hash::Hash + std::fmt::Debug,
    value: &mut String,
    password: bool,
) {
    let mut c = child(ui, r, ("field", id));
    let fill = if c.is_enabled() {
        Color32::WHITE
    } else {
        FIELD_DISABLED
    };
    c.put(
        r,
        TextEdit::singleline(value)
            .desired_width(r.width())
            .background_color(fill)
            .margin(egui::Margin::symmetric(6, 2))
            .align(Align2::LEFT_CENTER)
            .password(password),
    );
}
fn read_only(ui: &mut Ui, r: Rect, id: impl std::hash::Hash + std::fmt::Debug, value: &str) {
    let mut value = value;
    let mut c = child(ui, r, ("readonly", id));
    c.put(
        r,
        TextEdit::singleline(&mut value)
            .desired_width(r.width())
            .margin(egui::Margin::symmetric(6, 3))
            .align(Align2::LEFT_CENTER),
    )
    .on_hover_text(value);
}
fn analysis_field(ui: &mut Ui, r: Rect, id: impl std::hash::Hash + std::fmt::Debug, value: &str) {
    let mut value = value;
    let mut c = child(ui, r, ("analysis-field", id));
    c.put(
        r,
        TextEdit::singleline(&mut value)
            .desired_width(r.width())
            .background_color(FIELD_DISABLED)
            .margin(egui::Margin::symmetric(6, 2))
            .align(Align2::LEFT_CENTER),
    )
    .on_hover_text(value);
}
fn slider(ui: &mut Ui, b: egui::Pos2, x: f32, y: f32, value: &mut f32, max: f32) {
    let r = rect(b, x, y, 200., 24.);
    let mut local = child(ui, r, ("slider", y.to_bits()));
    if max <= 1. {
        *value = 1.;
        local.disable();
    }
    local.spacing_mut().slider_width = r.width();
    local.spacing_mut().interact_size.y = 22.;
    local.spacing_mut().slider_rail_height = 4.;
    let visuals = &mut local.style_mut().visuals;
    visuals.selection.bg_fill = Color32::TRANSPARENT;
    for widget in [
        &mut visuals.widgets.inactive,
        &mut visuals.widgets.hovered,
        &mut visuals.widgets.active,
        &mut visuals.widgets.noninteractive,
    ] {
        widget.bg_fill = Color32::TRANSPARENT;
        widget.weak_bg_fill = Color32::TRANSPARENT;
        widget.bg_stroke = Stroke::NONE;
        widget.fg_stroke = Stroke::NONE;
        widget.expansion = 0.;
    }
    // Native egui slider still owns interaction and accessibility.
    let response = local.put(
        r,
        egui::Slider::new(value, 1.0..=max.max(1.))
            .integer()
            .handle_shape(egui::style::HandleShape::Circle)
            .trailing_fill(false)
            .show_value(false),
    );
    let enabled = local.is_enabled();
    let thumb = if enabled {
        BLUE
    } else {
        Color32::from_gray(175)
    };
    let p = local.painter();
    let center = r.center().y;
    let left = r.left() + 10.;
    let right = r.right() - 10.;
    let ratio = if max > 1. {
        ((*value - 1.) / (max - 1.)).clamp(0., 1.)
    } else {
        0.
    };
    let position = egui::lerp(left..=right, ratio);
    let rail = Rect::from_min_max(pos2(left, center - 2.), pos2(right, center + 2.));
    p.rect_filled(
        rail,
        2.,
        if enabled {
            TRACK
        } else {
            Color32::from_gray(195)
        },
    );
    p.rect_filled(
        Rect::from_min_max(rail.min, pos2(position, rail.bottom())),
        2.,
        thumb,
    );
    p.circle(
        pos2(position, center),
        8.,
        Color32::WHITE,
        Stroke::new(1., CONTROL_BORDER),
    );
    p.circle_filled(
        pos2(position, center),
        if response.is_pointer_button_down_on() {
            5.
        } else if response.hovered() {
            6.5
        } else {
            5.5
        },
        thumb,
    );
    if response.has_focus() && enabled {
        p.circle_stroke(pos2(position, center), 9., Stroke::new(1., BLUE));
    }
}
const TABLE_ROW_HEIGHT: f32 = 22.;
fn table_scroll(ui: &mut Ui) -> f32 {
    let mut style = egui::style::ScrollStyle::solid();
    style.bar_width = 9.;
    style.bar_inner_margin = 4.;
    style.bar_outer_margin = 0.;
    let gutter = style.bar_width + style.bar_inner_margin + style.bar_outer_margin;
    ui.spacing_mut().scroll = style;
    gutter
}
fn column(ui: &mut Ui, base: egui::Pos2, x: f32, w: f32, h: f32, value: &str) {
    let r = rect(base, x, 0., w, h);
    let mut c = child(ui, r, ("column", x.to_bits()));
    c.with_layout(Layout::left_to_right(Align::Center), |ui| {
        ui.add(
            Label::new(value)
                .truncate()
                .halign(Align::Min)
                .selectable(false),
        )
        .on_hover_text(value);
    });
}
fn header_rules(ui: &Ui, r: Rect, columns: &[f32], gutter: f32) {
    ui.painter()
        .rect_stroke(r, 0., Stroke::new(1., TABLE_GRID), StrokeKind::Inside);
    for x in columns
        .iter()
        .copied()
        .chain(std::iter::once(r.width() - gutter))
    {
        if x > 0. && x < r.width() {
            let x = r.left() + x;
            ui.painter().line_segment(
                [pos2(x, r.top()), pos2(x, r.bottom())],
                Stroke::new(1., TABLE_GRID),
            );
        }
    }
}
fn tree(
    ui: &mut Ui,
    r: Rect,
    id: &str,
    rows: &ModelRc<TreeRow>,
    selectable: bool,
    mut click: impl FnMut(i32),
) {
    ui.painter().rect_filled(r, 0., Color32::WHITE);
    ui.painter()
        .rect_stroke(r, 0., Stroke::new(1., TABLE_GRID), StrokeKind::Inside);
    let mut c = child(
        ui,
        rect(r.min, 1., 25., r.width() - 2., r.height() - 26.),
        id,
    );
    let gutter = table_scroll(&mut c);
    let header = rect(r.min, 1., 1., r.width() - 2., 24.);
    ui.painter().rect_filled(header, 0., Color32::WHITE);
    let mut h = child(
        ui,
        header.with_max_x(header.right() - gutter),
        ("header", id),
    );
    header_rules(ui, header, &[320., 410.], gutter);
    column(&mut h, header.min, 4., 312., 24., "파일명");
    column(&mut h, header.min, 324., 82., 24., "크기");
    column(
        &mut h,
        header.min,
        413.,
        (header.width() - gutter - 417.).max(1.),
        24.,
        "오프셋",
    );
    c.spacing_mut().item_spacing.y = 0.;
    ScrollArea::vertical()
        .id_salt(id)
        .auto_shrink([false, false])
        .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible)
        .show_rows(&mut c, TABLE_ROW_HEIGHT, rows.row_count(), |ui, range| {
            for i in range {
                if let Some(row) = rows.row_data(i) {
                    let (row_rect, _) = ui.allocate_exact_size(
                        vec2(ui.available_width(), TABLE_ROW_HEIGHT),
                        Sense::hover(),
                    );
                    ui.push_id(i, |ui| {
                        if selectable && row.selected {
                            ui.painter().rect_filled(row_rect, 0., ROW_SELECT);
                        } else if i % 2 == 1 {
                            ui.painter()
                                .rect_filled(row_rect, 0., Color32::from_gray(249));
                        }
                        let mut row_ui = child(ui, row_rect, ("row", i));
                        column(
                            &mut row_ui,
                            row_rect.min,
                            23.,
                            293.,
                            TABLE_ROW_HEIGHT,
                            &row.name,
                        );
                        column(
                            &mut row_ui,
                            row_rect.min,
                            324.,
                            82.,
                            TABLE_ROW_HEIGHT,
                            &row.size,
                        );
                        column(
                            &mut row_ui,
                            row_rect.min,
                            413.,
                            (row_rect.width() - 417.).max(1.),
                            TABLE_ROW_HEIGHT,
                            &row.offset,
                        );
                        if selectable
                            && ui
                                .interact(row_rect, ui.scope_id().with("select"), Sense::click())
                                .clicked()
                        {
                            click(i as i32);
                        }
                    });
                }
            }
        });
}
fn content_fields(ui: &mut Ui, b: egui::Pos2, row: &ContentRow, dlc: bool) {
    let fields = [
        ("타이틀 ID", &row.title_id),
        ("버전", &row.version),
        ("최소 시스템 버전", &row.system_version),
        ("빌드 ID", &row.build_id),
    ];
    let mut y = 122.;
    for (i, (label, value)) in fields.into_iter().enumerate() {
        if dlc && matches!(i, 1 | 2) {
            continue;
        }
        text(ui, b, 38., y, 110., label, false);
        read_only(ui, rect(b, 154., y, 635., 22.), ("content-field", i), value);
        y += 28.;
    }
}
fn content_columns(ui: &mut Ui, base: egui::Pos2, w: f32, h: f32, dlc: bool, fields: [&str; 5]) {
    column(ui, base, 8., 36., h, fields[0]);
    column(ui, base, 48., 165., h, fields[1]);
    if !dlc {
        column(ui, base, 218., 72., h, fields[2]);
        column(ui, base, 294., 130., h, fields[3]);
    }
    let x = if dlc { 218. } else { 430. };
    column(ui, base, x, (w - x - 4.).max(1.), h, fields[4]);
}
fn content_table(ui: &mut Ui, r: Rect, rows: &ModelRc<ContentRow>, dlc: bool) {
    ui.painter().rect_filled(r, 0., Color32::WHITE);
    ui.painter()
        .rect_stroke(r, 0., Stroke::new(1., TABLE_GRID), StrokeKind::Inside);
    let mut c = child(
        ui,
        rect(r.min, 1., 25., r.width() - 2., r.height() - 26.),
        ("content", dlc),
    );
    let gutter = table_scroll(&mut c);
    let header = rect(r.min, 1., 1., r.width() - 2., 24.);
    ui.painter().rect_filled(header, 0., Color32::WHITE);
    let mut h = child(
        ui,
        header.with_max_x(header.right() - gutter),
        ("content-header", dlc),
    );
    header_rules(
        ui,
        header,
        if dlc {
            &[44., 214.]
        } else {
            &[44., 214., 290., 426.]
        },
        gutter,
    );
    content_columns(
        &mut h,
        header.min,
        header.width() - gutter,
        24.,
        dlc,
        ["#", "타이틀 ID", "버전", "최소 시스템 버전", "빌드 ID"],
    );

    c.spacing_mut().item_spacing.y = 0.;
    ScrollArea::vertical()
        .auto_shrink([false, false])
        .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible)
        .show_rows(&mut c, TABLE_ROW_HEIGHT, rows.row_count(), |ui, range| {
            for i in range {
                if let Some(row) = rows.row_data(i) {
                    let (r, _) = ui.allocate_exact_size(
                        vec2(ui.available_width(), TABLE_ROW_HEIGHT),
                        Sense::hover(),
                    );
                    if i % 2 == 1 {
                        ui.painter().rect_filled(r, 0., Color32::from_gray(249));
                    }
                    let mut row_ui = child(ui, r, ("content-row", i));
                    let index = (i + 1).to_string();
                    content_columns(
                        &mut row_ui,
                        r.min,
                        r.width(),
                        TABLE_ROW_HEIGHT,
                        dlc,
                        [
                            &index,
                            &row.title_id,
                            &row.version,
                            &row.system_version,
                            &row.build_id,
                        ],
                    );
                }
            }
        });
}
#[cfg(test)]
mod tests {
    use super::*;
    use egui::{Event, Modifiers, PointerButton, RawInput};
    use std::cell::Cell;

    fn frame(ctx: &egui::Context, view: &mut View, events: Vec<Event>) {
        let input = RawInput {
            screen_rect: Some(Rect::from_min_size(pos2(0., 0.), vec2(1400., 760.))),
            events,
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ui| view.draw(ui));
        assert!(!output.shapes.is_empty());
        output.textures_delta.clear();
    }
    fn click(ctx: &egui::Context, view: &mut View, x: f32, y: f32) {
        let pos = pos2(x, y);
        frame(ctx, view, vec![Event::PointerMoved(pos)]);
        frame(
            ctx,
            view,
            vec![Event::PointerButton {
                pos,
                button: PointerButton::Primary,
                pressed: true,
                modifiers: Modifiers::NONE,
            }],
        );
        frame(
            ctx,
            view,
            vec![Event::PointerButton {
                pos,
                button: PointerButton::Primary,
                pressed: false,
                modifiers: Modifiers::NONE,
            }],
        );
        frame(ctx, view, vec![]);
    }
    fn escape(ctx: &egui::Context, view: &mut View) {
        frame(
            ctx,
            view,
            vec![Event::Key {
                key: egui::Key::Escape,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: Modifiers::NONE,
            }],
        );
        frame(
            ctx,
            view,
            vec![Event::Key {
                key: egui::Key::Escape,
                physical_key: None,
                pressed: false,
                repeat: false,
                modifiers: Modifiers::NONE,
            }],
        );
    }
    #[test]
    fn stage4205_chrome_geometry_at_fractional_scale() {
        let o = pos2(0., 0.);
        for scale in [0.65, 0.8, 1., 1.25, 1.5, 2.] {
            let tabs: Vec<_> = (0..TAB_NAMES.len())
                .map(|i| snap_rect_to_pixels(tab_rect(o, i), scale))
                .collect();
            for pair in tabs.windows(2) {
                assert_eq!(pair[0].right(), pair[1].left(), "shared edge");
            }
            for tab in &tabs {
                assert!((tab.left() * scale - (tab.left() * scale).round()).abs() < 0.001);
                assert!((tab.right() * scale - (tab.right() * scale).round()).abs() < 0.001);
                let band = rect(tab.min, 0., 0., 1. / scale, tab.height());
                assert!((band.width() * scale - 1.).abs() < 0.001);
                assert!(tab.contains_rect(band));
            }
            assert!(tabs.last().unwrap().right() < 835.);
        }
        for (x, width) in [(850., 270.), (850., 540.), (10., 830.), (10., 930.)] {
            let header = log_header(o, x, width);
            assert!(header.title.right() + 5.9 <= header.copy.left());
            assert!(header.copy.right() + 5.9 <= header.clear.left());
            assert_eq!(x + width - header.clear.right(), 6.);
            assert_eq!(header.copy.top() - TAB_Y, 2.);
            assert_eq!(TAB_BOTTOM - header.clear.bottom(), 2.);
            assert!(header.title.width() >= 64.);
            assert!(header.copy.width() >= 84.);
            assert!(header.clear.width() >= 92.);
        }
        for single in [false, true] {
            let (list, button_x, width) = file_row_geometry(single);
            assert_eq!(20. + list + FILE_BUTTON_GAP, button_x);
            assert_eq!(button_x + width, FILE_FORM_RIGHT);
        }
        let title = rect(o, 40., 40., 400., 32.);
        let close = dialog_close_rect(title);
        assert!(title.contains_rect(close.expand(2.)));
        assert_eq!(title.center().y, close.center().y);
        assert!(close.contains_rect(Rect::from_center_size(close.center(), vec2(11., 11.))));
    }

    #[test]
    fn stage4209_file_button_labels_fit_with_horizontal_padding() -> anyhow::Result<()> {
        let ctx = egui::Context::default();
        let app = AppWindow::new()?;
        let _view = View::new(AppWindow(app.0.clone()), &ctx);
        let mut output = ctx.run_ui(
            RawInput {
                screen_rect: Some(Rect::from_min_size(pos2(0., 0.), vec2(800., 600.))),
                ..Default::default()
            },
            |ui| {
                let font = egui::TextStyle::Button.resolve(ui.style());
                for (label, width) in [
                    ("+ 파일 추가", MULTI_FILE_BUTTON_WIDTH),
                    ("+ 폴더 추가", MULTI_FILE_BUTTON_WIDTH),
                    ("- 선택 삭제", MULTI_FILE_BUTTON_WIDTH),
                    ("- 모두 삭제", MULTI_FILE_BUTTON_WIDTH),
                    ("파일 찾기", SINGLE_FILE_BUTTON_WIDTH),
                    ("로그 복사", 84.),
                    ("로그 지우기", 92.),
                ] {
                    let galley =
                        ui.painter()
                            .layout_no_wrap(label.to_owned(), font.clone(), FOREGROUND);
                    assert!(
                        galley.size().x + 16. <= width,
                        "{label}: {} > {width}",
                        galley.size().x + 16.
                    );
                }
            },
        );
        output.textures_delta.clear();
        Ok(())
    }

    #[test]
    fn stage4206_log_buttons_and_close_have_bounded_hit_targets() -> anyhow::Result<()> {
        let ctx = egui::Context::default();
        let app = AppWindow::new()?;
        let _view = View::new(AppWindow(app.0.clone()), &ctx);
        let count = Cell::new(0);
        let button_rect = rect(pos2(0., 0.), 20., 20., 84., 20.);
        let title_rect = rect(pos2(0., 0.), 40., 60., 400., 32.);
        let press = |events: Vec<Event>| {
            let mut output = ctx.run_ui(
                RawInput {
                    screen_rect: Some(Rect::from_min_size(pos2(0., 0.), vec2(800., 600.))),
                    events,
                    ..Default::default()
                },
                |ui| {
                    let b = button_in_rect(ui, button_rect, "test-log", "로그 복사");
                    assert!(
                        button_rect.expand(0.1).contains_rect(b.rect),
                        "{:?}",
                        b.rect
                    );
                    if b.clicked() {
                        count.set(count.get() + 1);
                    }
                    let mut dialog = child(ui, title_rect, "test-dialog");
                    if dialog_title(&mut dialog, "NSRP 정보") {
                        count.set(count.get() + 10);
                    }
                },
            );
            output.textures_delta.clear();
        };
        press(vec![]);
        for (pos, expected) in [
            (button_rect.center(), 1),
            (dialog_close_rect(title_rect).center(), 11),
        ] {
            press(vec![Event::PointerMoved(pos)]);
            for pressed in [true, false] {
                press(vec![Event::PointerButton {
                    pos,
                    button: PointerButton::Primary,
                    pressed,
                    modifiers: Modifiers::NONE,
                }]);
            }
            assert_eq!(count.get(), expected);
        }
        assert!(!app.0.hidden.get());
        Ok(())
    }

    #[test]
    fn egui_render_and_pointer_regression_matrix() -> anyhow::Result<()> {
        let app = AppWindow::new()?;
        let weak = app.as_weak();
        app.on_select_tab(move |tab| {
            if let Some(ui) = weak.upgrade() {
                ui.set_selected_tab(tab);
            }
        });
        let operations = Rc::new(RefCell::new(Vec::new()));
        let ops = operations.clone();
        app.on_start_operation(move |tab| ops.borrow_mut().push(tab));
        let stops = Rc::new(Cell::new(0));
        let count = stops.clone();
        app.on_stop_operation(move || count.set(count.get() + 1));
        crate::popup_ui::wire(&app);
        app.set_input_items(ModelRc::new(VecModel::from(vec![
            StandardListViewItem::from("sample.nsp".to_owned()),
        ])));
        app.set_extract_rows(ModelRc::new(VecModel::from(vec![TreeRow {
            name: "test.nca".into(),
            size: "100".into(),
            offset: "0".into(),
            selected: true,
        }])));
        app.set_patch_analysis_ready(true);
        app.set_title_analysis_done(true);
        app.set_analyze_result_ready(true);
        app.set_core_count(8);
        app.set_analyze_base_rows(ModelRc::new(VecModel::from(vec![ContentRow::default()])));
        let ctx = egui::Context::default();
        let mut view = View::new(AppWindow(app.0.clone()), &ctx);
        frame(&ctx, &mut view, vec![]);
        let mut x = 10.;
        for (tab, w) in TAB_WIDTHS.iter().enumerate() {
            click(&ctx, &mut view, x + w / 2., 44.);
            assert_eq!(app.get_selected_tab(), tab as i32, "tab {tab}");
            click(&ctx, &mut view, if tab <= 3 { 625. } else { 400. }, 695.);
            assert_eq!(
                operations.borrow().last(),
                Some(&(tab as i32)),
                "operation {tab}"
            );
            x += w;
        }
        assert_eq!(*operations.borrow(), (0..9).collect::<Vec<i32>>());
        app.set_selected_tab(7);
        frame(&ctx, &mut view, vec![]);
        click(&ctx, &mut view, 175., 579.);
        assert_eq!(app.get_target_format(), "XCI");
        click(&ctx, &mut view, 238., 579.);
        assert!(app.get_compress_after());
        click(&ctx, &mut view, 120., 579.);
        assert_eq!(app.get_target_format(), "NSP");
        app.set_busy(true);
        frame(&ctx, &mut view, vec![]);
        click(&ctx, &mut view, 34., 44.);
        assert_eq!(app.get_selected_tab(), 7);
        click(&ctx, &mut view, 400., 695.);
        assert_eq!(stops.get(), 1);
        app.set_busy(false);
        let answer = Rc::new(Cell::new(None));
        let answer2 = answer.clone();
        crate::popup_ui::confirm(
            &app,
            "Confirm",
            "Never accept without explicit input",
            move |v| answer2.set(Some(v)),
        );
        crate::popup_ui::notice(&app, "Next", "Queued notice");
        frame(&ctx, &mut view, vec![]);
        escape(&ctx, &mut view);
        assert_eq!(answer.get(), Some(false));
        assert!(app.get_popup_open());
        assert_eq!(app.get_popup_title(), "Next");
        escape(&ctx, &mut view);
        assert!(!app.get_popup_open());
        app.set_about_open(true);
        frame(&ctx, &mut view, vec![]);
        escape(&ctx, &mut view);
        assert!(!app.get_about_open());
        app.set_recovery_open(true);
        frame(&ctx, &mut view, vec![]);
        escape(&ctx, &mut view);
        assert!(!app.get_recovery_open());
        assert!(!app.0.hidden.get());
        // Worker callback uses an ID-only weak handle and is delivered on the
        // owning thread, not directly to the non-Send UI model.
        let weak = app.as_weak();
        std::thread::spawn(move || {
            assert!(weak.upgrade().is_none());
            invoke_from_event_loop(weak.clone(), move || {
                if let Some(ui) = weak.upgrade() {
                    ui.set_status_text("worker-complete".into());
                }
            })
            .unwrap();
        })
        .join()
        .unwrap();
        let task = app.0.receiver.borrow().try_recv()?;
        task();
        assert_eq!(app.get_status_text(), "worker-complete");
        Ok(())
    }

    #[test]
    fn stage3180_keyboard_selection_tracks_virtualized_rows_and_busy_state() -> anyhow::Result<()> {
        let app = AppWindow::new()?;
        app.set_selected_tab(5);
        app.set_input_items(ModelRc::new(VecModel::from(
            (0..1000)
                .map(|i| StandardListViewItem::from(format!("D:/Library/Package {i:04}.nsp")))
                .collect::<Vec<_>>(),
        )));
        let ctx = egui::Context::default();
        super::super::fonts::install(&ctx);
        let mut view = View::new(AppWindow(app.0.clone()), &ctx);
        frame(&ctx, &mut view, vec![]);
        click(&ctx, &mut view, 690., 125.);
        assert_eq!(app.get_input_current(), 1);
        let key = |view: &mut View, key: egui::Key| {
            for pressed in [true, false] {
                frame(
                    &ctx,
                    view,
                    vec![Event::Key {
                        key,
                        physical_key: None,
                        pressed,
                        repeat: false,
                        modifiers: Modifiers::NONE,
                    }],
                );
            }
        };
        key(&mut view, egui::Key::ArrowDown);
        assert_eq!(app.get_input_current(), 2);
        key(&mut view, egui::Key::End);
        assert_eq!(app.get_input_current(), 999);
        key(&mut view, egui::Key::PageUp);
        assert!(app.get_input_current() < 999 && app.get_input_current() > 900);
        key(&mut view, egui::Key::Home);
        assert_eq!(app.get_input_current(), 0);
        app.set_busy(true);
        frame(&ctx, &mut view, vec![]);
        key(&mut view, egui::Key::End);
        assert_eq!(app.get_input_current(), 0);
        assert_eq!(app.get_input_items().row_count(), 1000);
        println!("STAGE3180 keyboard navigation, virtualized 1000-row list, busy input guard PASS");
        Ok(())
    }

    #[test]
    fn stage2840_adaptive_width_dpi_and_populated_rows() -> anyhow::Result<()> {
        // Physical pixels / native DPI / application zoom must all lead
        // to the same design coordinates. No system DPI settings are changed.
        for native in [
            vec2(1400., 760.),
            vec2(950., 760.),
            vec2(800., 520.),
            vec2(1200., 650.),
            vec2(1920., 1080.),
        ] {
            for dpi in [1., 1.25, 1.5, 2.] {
                let physical = native * dpi;
                let z = fit_zoom(physical / dpi);
                let logical = physical / (dpi * z);
                assert!(logical.x + 0.5 >= FORM_WIDTH && logical.y + 0.5 >= DESIGN_HEIGHT);
                if native == vec2(950., 760.) {
                    assert_eq!(z, 1.);
                    assert!(compact_layout(logical.x));
                }
                assert!((fit_zoom(logical * z) - z).abs() < 0.001);
            }
        }
        let app = AppWindow::new()?;
        app.set_selected_tab(5);
        app.set_core_count(12);
        app.set_compression_level(18.);
        app.set_thread_count(4.);
        app.set_input_items(ModelRc::new(VecModel::from(
            (0..1000)
                .map(|i| {
                    StandardListViewItem::from(format!(
                        "D:/Long library folder/Long package name {i:04}.nsp"
                    ))
                })
                .collect::<Vec<_>>(),
        )));
        let ops = Rc::new(Cell::new(0));
        let count = ops.clone();
        app.on_start_operation(move |_| count.set(count.get() + 1));
        let ctx = egui::Context::default();
        super::super::fonts::install(&ctx);
        let mut view = View::new(AppWindow(app.0.clone()), &ctx);
        let narrow = |view: &mut View, events: Vec<Event>| {
            let mut output = ctx.run_ui(
                RawInput {
                    screen_rect: Some(Rect::from_min_size(pos2(0., 0.), vec2(950., 760.))),
                    events,
                    ..Default::default()
                },
                |ui| view.draw(ui),
            );
            output.textures_delta.clear();
            output
        };
        let press = |view: &mut View, x: f32, y: f32| {
            let pos = pos2(x, y);
            narrow(view, vec![Event::PointerMoved(pos)]);
            for pressed in [true, false] {
                narrow(
                    view,
                    vec![Event::PointerButton {
                        pos,
                        button: PointerButton::Primary,
                        pressed,
                        modifiers: Modifiers::NONE,
                    }],
                );
            }
            narrow(view, vec![]);
        };
        let output = narrow(&mut view, vec![]);
        assert!(
            output.shapes.len() < 1000,
            "virtual row list must not render every row"
        );
        press(&mut view, 690., 125.);
        assert_eq!(app.get_input_current(), 1);
        press(&mut view, 890., 13.);
        assert!(view.compact_logs);
        press(&mut view, 400., 695.);
        assert_eq!(ops.get(), 0);
        press(&mut view, 890., 13.);
        assert!(!view.compact_logs);
        press(&mut view, 400., 695.);
        assert_eq!(ops.get(), 1);
        press(&mut view, 890., 13.);
        assert!(view.compact_logs);
        frame(&ctx, &mut view, vec![]);
        assert!(!view.compact_logs, "wide view restores both panes");
        println!(
            "STAGE2840 adaptive geometry 20/20; 1000-row virtualization, full-row click, compact log safety PASS"
        );
        Ok(())
    }

    #[test]
    fn restored_analysis_empty_form_and_file_tab_hide_stale_metadata() -> anyhow::Result<()> {
        let app = AppWindow::new()?;
        app.set_selected_tab(3);
        app.set_analyze_result_ready(false);
        app.set_analyze_game_title("STALE_TITLE_SENTINEL".to_owned());
        app.set_analyze_file_rows(ModelRc::new(VecModel::from(vec![TreeRow {
            name: "STALE_FILE_SENTINEL".into(),
            ..Default::default()
        }])));
        let ctx = egui::Context::default();
        let mut view = View::new(AppWindow(app.0.clone()), &ctx);
        fn collect(shape: &egui::Shape, strings: &mut Vec<String>) {
            match shape {
                egui::Shape::Text(t) => strings.push(t.galley.text().to_owned()),
                egui::Shape::Vec(shapes) => {
                    for shape in shapes {
                        collect(shape, strings);
                    }
                }
                _ => {}
            }
        }
        let snapshot = |view: &mut View| {
            let mut out = ctx.run_ui(
                RawInput {
                    screen_rect: Some(Rect::from_min_size(pos2(0., 0.), vec2(1400., 760.))),
                    ..Default::default()
                },
                |ui| view.draw(ui),
            );
            let mut text = Vec::new();
            for s in &out.shapes {
                collect(&s.shape, &mut text);
            }
            out.textures_delta.clear();
            text.join("\n")
        };
        let initial = snapshot(&mut view);
        assert!(initial.contains("타이틀 ID"));
        assert!(!initial.contains("STALE_"));
        click(&ctx, &mut view, 140., 154.);
        assert_eq!(app.get_analyze_inner_tab(), 1);
        let files = snapshot(&mut view);
        assert!(files.contains("파일명"));
        assert!(!files.contains("STALE_"));
        app.set_analyze_result_ready(true);
        let files = snapshot(&mut view);
        assert!(files.contains("STALE_FILE_SENTINEL"));
        click(&ctx, &mut view, 65., 154.);
        assert_eq!(app.get_analyze_inner_tab(), 0);
        assert!(snapshot(&mut view).contains("STALE_TITLE_SENTINEL"));
        Ok(())
    }

    #[test]
    fn restored_thread_labels_preserve_auto_sentinel() {
        assert_eq!(thread_description(1., 12), "1");
        assert_eq!(thread_description(12., 12), "12");
        assert_eq!(thread_description(13., 12), "자동 (12)");
        assert_eq!(thread_description(2., 1), "자동 (1)");
    }

    #[test]
    fn stage2780_slider_tracks_values_and_disabled_state() -> anyhow::Result<()> {
        let app = AppWindow::new()?;
        app.set_selected_tab(5);
        app.set_core_count(12);
        app.set_compression_level(18.);
        app.set_thread_count(4.);
        let ctx = egui::Context::default();
        super::super::fonts::install(&ctx);
        let mut view = View::new(AppWindow(app.0.clone()), &ctx);
        frame(&ctx, &mut view, vec![]);
        let output = ctx.run_ui(
            RawInput {
                screen_rect: Some(Rect::from_min_size(pos2(0., 0.), vec2(1400., 760.))),
                ..Default::default()
            },
            |ui| view.draw(ui),
        );
        // Check paint output, not just the existence of a Slider widget.
        for y in [539., 567.] {
            let range = rect(pos2(0., 0.), 74., y, 200., 24.);
            for color in [TRACK, BLUE] {
                assert!(
                    output.shapes.iter().any(|s| {
                        matches!(&s.shape, egui::epaint::Shape::Rect(r)
                        if r.fill == color && range.contains_rect(r.rect)
                            && s.clip_rect.contains_rect(r.rect))
                    }),
                    "missing visible slider color {color:?} at {y}"
                );
            }
        }
        click(&ctx, &mut view, 75., 551.);
        assert_eq!(app.get_compression_level(), 1.);
        click(&ctx, &mut view, 272., 551.);
        assert_eq!(app.get_compression_level(), 23.);
        click(&ctx, &mut view, 272., 579.);
        assert_eq!(app.get_thread_count(), 13.);
        click(&ctx, &mut view, 75., 579.);
        assert_eq!(app.get_thread_count(), 1.);
        app.set_busy(true);
        frame(&ctx, &mut view, vec![]);
        click(&ctx, &mut view, 272., 579.);
        assert_eq!(app.get_thread_count(), 1.);
        Ok(())
    }

    #[test]
    fn egui_title_ime_and_full_row_hit_paths() -> anyhow::Result<()> {
        let app = AppWindow::new()?;
        app.set_input_items(ModelRc::new(VecModel::from(vec![
            StandardListViewItem::from("game.nsp".to_owned()),
        ])));
        app.set_selected_tab(1);
        app.set_title_analysis_done(true);
        app.set_title_has_new_image(true);
        let icon_clicks = Rc::new(Cell::new(0));
        let count = icon_clicks.clone();
        app.on_choose_title_icon(move || count.set(count.get() + 1));
        app.set_output_dir("D:/read-only".into());
        let ctx = egui::Context::default();
        super::super::fonts::install(&ctx);
        let mut view = View::new(AppWindow(app.0.clone()), &ctx);
        frame(&ctx, &mut view, vec![]);
        click(&ctx, &mut view, 200., 240.);
        frame(
            &ctx,
            &mut view,
            vec![Event::Ime(egui::ImeEvent::Preedit {
                text: "한".into(),
                active_range_chars: Some(0..1),
            })],
        );
        frame(
            &ctx,
            &mut view,
            vec![Event::Ime(egui::ImeEvent::Commit("한글".into()))],
        );
        assert_eq!(app.get_title_korean(), "한글");
        click(&ctx, &mut view, 110., 275.);
        click(&ctx, &mut view, 360., 275.);
        assert_eq!(icon_clicks.get(), 2);
        click(&ctx, &mut view, 310., 620.);
        frame(&ctx, &mut view, vec![Event::Text("MUTATION".into())]);
        assert_eq!(app.get_output_dir(), "D:/read-only");
        app.set_selected_tab(2);
        app.set_extract_rows(ModelRc::new(VecModel::from(vec![TreeRow {
            name: "very-long-name.nca".into(),
            size: "1024".into(),
            offset: "0x200".into(),
            selected: false,
        }])));
        let row_clicked = Rc::new(Cell::new(-1));
        let row = row_clicked.clone();
        app.on_toggle_extract_row(move |index| row.set(index));
        frame(&ctx, &mut view, vec![]);
        click(&ctx, &mut view, 650., 211.);
        assert_eq!(row_clicked.get(), 0);
        Ok(())
    }

    // Optional real-package integration: the environment selects a user-owned
    // sample and its keys. All mutable data, outputs and settings are private.
    #[test]
    #[ignore = "requires explicitly supplied local ROM sample and key directory"]
    fn egui_real_sample_operation_callback_roundtrip() -> anyhow::Result<()> {
        use crate::{AppConfig, AppPaths, AtomicBool, Mutex as AppMutex};
        use nsrp::formats::pfs0::Pfs0Index;
        use sha2::{Digest, Sha256};
        use std::{
            fs,
            io::{Read, Seek, SeekFrom},
            path::{Path, PathBuf},
        };

        fn hash(path: &Path) -> anyhow::Result<[u8; 32]> {
            let mut input = fs::File::open(path)?;
            let mut hash = Sha256::new();
            std::io::copy(&mut input, &mut hash)?;
            Ok(hash.finalize().into())
        }
        fn contents(
            path: &Path,
        ) -> anyhow::Result<std::collections::BTreeMap<String, (u64, [u8; 32])>> {
            let index = Pfs0Index::parse(path)?;
            let mut input = fs::File::open(path)?;
            let mut out = std::collections::BTreeMap::new();
            for entry in index.entries {
                input.seek(SeekFrom::Start(
                    index
                        .data_start
                        .checked_add(entry.offset)
                        .ok_or_else(|| anyhow::anyhow!("entry offset overflow"))?,
                ))?;
                let mut h = Sha256::new();
                let n = std::io::copy(&mut (&mut input).take(entry.size), &mut h)?;
                anyhow::ensure!(n == entry.size, "truncated entry");
                anyhow::ensure!(
                    out.insert(entry.name, (entry.size, h.finalize().into()))
                        .is_none(),
                    "duplicate entry"
                );
            }
            Ok(out)
        }
        let sample = PathBuf::from(
            std::env::var_os("NSRP_GUI_SAMPLE")
                .ok_or_else(|| anyhow::anyhow!("missing sample path"))?,
        );
        let keydir = PathBuf::from(
            std::env::var_os("NSRP_GUI_KEYS_DIR")
                .ok_or_else(|| anyhow::anyhow!("missing key directory"))?,
        );
        anyhow::ensure!(
            sample
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("nsz")),
            "expected NSZ sample"
        );
        let original_hash = hash(&sample)?;
        let qa = tempfile::tempdir()?;
        let root = qa.path();
        for dir in [
            "keys",
            "resources",
            "work",
            "unpacked",
            "repacked",
            "roundtrip",
            "extracted",
            "split",
            "merged",
            "converted",
            "title",
            "patched",
            "patch-source",
        ] {
            fs::create_dir(root.join(dir))?;
        }
        for name in ["prod.keys", "title.keys"] {
            let from = keydir.join(name);
            if from.is_file() {
                fs::copy(from, root.join("keys").join(name))?;
            }
        }
        let paths = AppPaths {
            app_dir: root.to_path_buf(),
            data_dir: root.join("keys"),
            resource_dir: root.join("resources"),
            workspace_root: root.join("work"),
            config_path: root.join("nsrp_config.json"),
        };
        let config = std::sync::Arc::new(AppMutex::new(AppConfig::default()));
        let states = std::sync::Arc::new(AppMutex::new(crate::build_tab_states(&config.lock())));
        let busy = std::sync::Arc::new(AtomicBool::new(false));
        let cancel = std::sync::Arc::new(AtomicBool::new(false));
        let app = AppWindow::new()?;
        crate::popup_ui::wire(&app);
        crate::wire_operation_actions(
            &app,
            paths.clone(),
            cancel.clone(),
            busy.clone(),
            config.clone(),
            states,
        );
        crate::wire_title_analyzer(&app, paths.clone());
        crate::wire_patch_analyzer(&app, paths.clone());
        crate::wire_extract_analyzer(&app, paths.clone());
        crate::wire_extract_selection(&app);
        crate::wire_analyze_package(&app, paths.clone());
        app.set_core_count(2);
        app.set_notify_done(false);
        let ctx = egui::Context::default();
        let mut view = View::new(AppWindow(app.0.clone()), &ctx);
        let stem = sample.file_stem().unwrap().to_string_lossy().into_owned();
        let first = root.join("unpacked").join(format!("{stem}.nsp"));
        let compressed = root.join("repacked").join(format!("{stem}.nsz"));
        let second = root.join("roundtrip").join(format!("{stem}.nsp"));
        let pump = || {
            loop {
                let task = app.0.receiver.borrow().try_recv();
                match task {
                    Ok(task) => task(),
                    Err(_) => break,
                }
            }
        };
        let wait_analysis = || -> anyhow::Result<()> {
            let deadline = Instant::now() + Duration::from_secs(180);
            while crate::ui_has_background_analysis(&app) {
                pump();
                anyhow::ensure!(Instant::now() < deadline, "analysis timeout");
                std::thread::sleep(Duration::from_millis(10));
            }
            pump();
            anyhow::ensure!(
                !app.get_popup_open(),
                "analysis error: {}",
                app.get_popup_message()
            );
            Ok(())
        };
        let execute =
            |tab: i32, inputs: &[PathBuf], output: &Path, view: &mut View| -> anyhow::Result<()> {
                app.set_selected_tab(tab);
                crate::sync_input_ui(&app, inputs);
                app.set_output_dir(output.to_string_lossy().into_owned());
                app.set_thread_count(2.);
                app.set_compression_level(5.);
                app.set_block_mode(true);
                app.set_remove_source(false);
                app.set_notify_done(false);
                app.set_save_log(false);
                app.set_use_game_title(false);
                app.set_compress_after(false);
                app.set_unpack_nca(false);
                match tab {
                    0 => {
                        app.invoke_analyze_patch();
                        wait_analysis()?;
                        anyhow::ensure!(app.get_patch_analysis_ready(), "patch analysis not ready");
                    }
                    1 => {
                        app.invoke_analyze_title();
                        wait_analysis()?;
                        anyhow::ensure!(app.get_title_analysis_done(), "title analysis not ready");
                        app.set_title_english("NSRP QA title".into());
                    }
                    2 => {
                        app.invoke_analyze_extract();
                        wait_analysis()?;
                        anyhow::ensure!(app.get_extract_rows().row_count() > 0, "no extract rows");
                        // Select actual package member by clicking the first row.
                        frame(&ctx, view, vec![]);
                        click(&ctx, view, 220., 211.);
                        anyhow::ensure!(
                            (0..app.get_extract_rows().row_count()).any(|i| app
                                .get_extract_rows()
                                .row_data(i)
                                .is_some_and(|r| r.selected)),
                            "extract row not selected"
                        );
                    }
                    3 => {
                        app.invoke_analyze_package();
                        wait_analysis()?;
                        anyhow::ensure!(app.get_analyze_result_ready(), "metadata not ready");
                    }
                    4 => app.set_target_format("XCI".into()),
                    7 => app.set_target_format("NSP".into()),
                    _ => {}
                }
                frame(&ctx, view, vec![]);
                click(&ctx, view, if tab <= 3 { 625. } else { 400. }, 695.);
                anyhow::ensure!(
                    app.get_busy(),
                    "actual operation callback was not invoked: tab {tab}; {}",
                    app.get_popup_message()
                );
                let deadline = Instant::now() + Duration::from_secs(180);
                while app.get_busy() {
                    pump();
                    if Instant::now() >= deadline {
                        cancel.store(true, Ordering::Relaxed);
                        // Wait for cancellation before dropping temporary files.
                        let stop = Instant::now() + Duration::from_secs(30);
                        while app.get_busy() && Instant::now() < stop {
                            pump();
                            std::thread::sleep(Duration::from_millis(20));
                        }
                        anyhow::bail!("operation exceeded QA timeout: tab {tab}");
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                anyhow::ensure!(
                    !app.get_popup_open(),
                    "operation error: {}",
                    app.get_popup_message()
                );
                anyhow::ensure!(!busy.load(Ordering::Relaxed), "worker still busy");
                anyhow::ensure!(app.get_status_text() != "오류", "operation returned error");
                println!(
                    "GUI_ACTUAL_OPERATION tab={tab} status={}",
                    app.get_status_text()
                );
                Ok(())
            };
        execute(
            6,
            std::slice::from_ref(&sample),
            &root.join("unpacked"),
            &mut view,
        )?;
        anyhow::ensure!(first.is_file(), "decompression output missing");
        execute(
            5,
            std::slice::from_ref(&first),
            &root.join("repacked"),
            &mut view,
        )?;
        anyhow::ensure!(compressed.is_file(), "compression output missing");
        execute(
            6,
            std::slice::from_ref(&compressed),
            &root.join("roundtrip"),
            &mut view,
        )?;
        anyhow::ensure!(second.is_file(), "roundtrip output missing");
        let original = contents(&first)?;
        let restored = contents(&second)?;
        anyhow::ensure!(original == restored, "roundtrip package entries differ");
        if std::env::var_os("NSRP_GUI_ALL_TABS").is_some() {
            let files = |dir: &Path, ext: &str| -> anyhow::Result<Vec<PathBuf>> {
                let mut paths = Vec::new();
                let mut pending = vec![dir.to_path_buf()];
                while let Some(current) = pending.pop() {
                    for entry in fs::read_dir(current)? {
                        let entry = entry?;
                        let ty = entry.file_type()?;
                        if ty.is_dir() {
                            pending.push(entry.path());
                        } else if ty.is_file()
                            && entry
                                .path()
                                .extension()
                                .is_some_and(|e| e.eq_ignore_ascii_case(ext))
                        {
                            paths.push(entry.path());
                        }
                    }
                }
                paths.sort();
                Ok(paths)
            };
            execute(
                3,
                std::slice::from_ref(&first),
                &root.join("unpacked"),
                &mut view,
            )?;
            execute(
                8,
                std::slice::from_ref(&first),
                &root.join("split"),
                &mut view,
            )?;
            let split = files(&root.join("split"), "nsp")?;
            anyhow::ensure!(split.len() >= 2, "split missing packages");
            execute(7, &split, &root.join("merged"), &mut view)?;
            let merged = files(&root.join("merged"), "nsp")?;
            anyhow::ensure!(merged.len() == 1, "merge missing package");
            let merged_index = contents(&merged[0])?;
            // Compare the merge against its actual split inputs. Split can
            // normalize metadata and omit unreferenced content from the source.
            let mut split_ncas = std::collections::BTreeMap::new();
            for package in &split {
                for (name, digest) in contents(package)? {
                    if name.ends_with(".nca")
                        && let Some(prior) = split_ncas.insert(name, digest)
                    {
                        anyhow::ensure!(prior == digest, "conflicting split content");
                    }
                }
            }
            let merged_ncas = merged_index
                .iter()
                .filter(|(n, _)| n.ends_with(".nca"))
                .map(|(n, d)| (n.clone(), *d))
                .collect::<std::collections::BTreeMap<_, _>>();
            anyhow::ensure!(
                !split_ncas.is_empty() && split_ncas == merged_ncas,
                "split/merge NCA members differ"
            );
            execute(
                4,
                std::slice::from_ref(&merged[0]),
                &root.join("converted"),
                &mut view,
            )?;
            let xci = files(&root.join("converted"), "xci")?;
            anyhow::ensure!(xci.len() == 1, "XCI missing");
            let xci_entries = nsrp::ops::container::list_entries(&xci[0], true)?;
            anyhow::ensure!(
                xci_entries.iter().any(|e| e.name.ends_with(".nca")),
                "XCI has no NCA entries"
            );
            execute(
                2,
                std::slice::from_ref(&first),
                &root.join("extracted"),
                &mut view,
            )?;
            let extracted = root
                .join("extracted")
                .join(format!("[Disassembled] {stem}"));
            anyhow::ensure!(
                extracted.is_dir() && fs::read_dir(&extracted)?.next().is_some(),
                "extraction missing"
            );
            execute(
                1,
                std::slice::from_ref(&merged[0]),
                &root.join("title"),
                &mut view,
            )?;
            let titles = files(&root.join("title"), "nsp")?;
            anyhow::ensure!(titles.len() == 1, "title output missing");
            let title_info = nsrp::ops::title::analyze_title(
                &titles[0],
                &root.join("work"),
                &paths.tool("hactoolnet.exe"),
                &paths.key("prod.keys"),
                &cancel,
            )?;
            anyhow::ensure!(
                title_info.english == "NSRP QA title",
                "title edit readback mismatch"
            );
            let patch = root.join("patch-source").join("romfs");
            fs::create_dir_all(&patch)?;
            fs::write(
                patch.join("nsrp_qa_probe.txt"),
                b"NSRP GUI isolated patch check",
            )?;
            crate::sync_patch_ui(&app, &[root.join("patch-source")]);
            execute(0, &split, &root.join("patched"), &mut view)?;
            let patched = files(&root.join("patched"), "nsp")?;
            anyhow::ensure!(patched.len() == 1, "patch output missing");
            println!(
                "GUI_ALL_NINE_TABS PASS split={} merged_nca={} xci_entries={}",
                split.len(),
                merged_ncas.len(),
                xci_entries.len()
            );
        }
        anyhow::ensure!(hash(&sample)? == original_hash, "original NSZ changed");
        println!(
            "GUI_ACTUAL_ROUNDTRIP entries={} source_preserved=true",
            original.len()
        );
        Ok(())
    }
}
