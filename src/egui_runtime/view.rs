use super::*;
use egui::{
    Align, Align2, Button, Color32, Id, Label, Layout, Rect, RichText, ScrollArea, Sense, Stroke,
    StrokeKind, TextEdit, Ui, UiBuilder, pos2, vec2,
};

const BLUE: Color32 = Color32::from_rgb(9, 105, 218);
const BG: Color32 = Color32::from_gray(240);
const PANEL: Color32 = Color32::from_gray(249);
const BORDER: Color32 = Color32::from_gray(184);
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

pub(super) struct View {
    app: AppWindow,
    language: i32,
    last_input: String,
    #[cfg(windows)]
    last_drop_frame: Option<u64>,
    #[cfg(windows)]
    shell: Option<win::ShellBridge>,
}
impl View {
    pub(super) fn new(app: AppWindow, ctx: &egui::Context) -> Self {
        let mut style = (*ctx.global_style()).clone();
        style.spacing.item_spacing = vec2(5., 4.);
        style.spacing.button_padding = vec2(8., 3.);
        style.visuals = egui::Visuals::light();
        style.visuals.selection.bg_fill = Color32::from_rgb(220, 236, 255);
        style.visuals.selection.stroke = Stroke::new(1., BLUE);
        style.visuals.widgets.inactive.corner_radius = 3.into();
        style.visuals.widgets.hovered.corner_radius = 3.into();
        style.visuals.widgets.active.corner_radius = 3.into();
        style.visuals.panel_fill = BG;
        for font in style.text_styles.values_mut() {
            font.size = 12.;
        }
        if let Some(font) = style.text_styles.get_mut(&egui::TextStyle::Heading) {
            font.size = 14.;
        }
        ctx.set_global_style(style);
        Self {
            app,
            language: 0,
            last_input: String::new(),
            #[cfg(windows)]
            last_drop_frame: None,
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
        let mut background = child(ui, root, "main");
        if modal_open {
            background.disable();
        }
        self.menu(&mut background, o);
        let tab = app.get_selected_tab().clamp(0, 8);
        let locked = app.get_busy() || crate::ui_has_background_analysis(&app);
        let main = rect(o, 10., 32., 835., 697.);
        panel(&background, main, PANEL);
        let mut x = 10.;
        for (index, name) in TAB_NAMES.iter().enumerate() {
            let w = TAB_WIDTHS[index];
            let r = rect(o, x, 32., w, 24.);
            let mut tab_ui = child(&mut background, r, ("tab", index));
            if locked {
                tab_ui.disable();
            }
            let button = Button::new(*name)
                .selected(index as i32 == tab)
                .min_size(r.size());
            if tab_ui.put(r, button).clicked() {
                app.invoke_select_tab(index as i32);
            }
            x += w;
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
            rect(base, 0., 0., 829., 611.),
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
        self.logs(&mut background, o, &app);
        self.footer(&mut background, o, &app);
        self.dialogs(ui.ctx(), &app);
    }
    fn menu(&self, ui: &mut Ui, o: egui::Pos2) {
        let app = &self.app;
        let r = rect(o, 0., 0., 1390., 22.);
        let mut menu = child(ui, r, "menu");
        menu.horizontal(|ui| {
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
            5 => "NSP / XCI 파일 또는 폴더",
            6 => "NSZ / XCZ 파일 또는 폴더",
            _ => "NSP / XCI / NSZ / XCZ 파일 또는 폴더",
        };
        text(ui, b, 20., 10., 789., label, true);
        let single = (1..=3).contains(&tab);
        let w = if single { 717. } else { 705. };
        let r = rect(b, 20., 32., w, h);
        let mut selected = app.get_input_current();
        path_list(ui, r, "input-list", &app.get_input_items(), &mut selected);
        app.set_input_current(selected);
        let x = if single { 743. } else { 731. };
        let bw = if single { 66. } else { 78. };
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
        text(ui, b, 20., 184., 789., "패치 파일 (ZIP·7z·폴더)", true);
        let mut selected = app.get_patch_current();
        path_list(
            ui,
            rect(b, 20., 206., 705., 136.),
            "patch-list",
            &app.get_patch_items(),
            &mut selected,
        );
        app.set_patch_current(selected);
        if btn(ui, b, 731., 206., 78., 30., "+ 파일 추가") {
            app.invoke_choose_patches();
        }
        if btn(ui, b, 731., 242., 78., 30., "+ 폴더 추가") {
            app.invoke_choose_patch_folder();
        }
        if btn(ui, b, 731., 278., 78., 30., "- 선택 삭제") {
            app.invoke_remove_patch(app.get_patch_current());
        }
        text(ui, b, 20., 358., 789., "NCA 감지", true);
        scroll_text(
            ui,
            rect(b, 20., 384., 789., 100.),
            "patch-analysis",
            &app.get_patch_analysis_text(),
        );
        text(ui, b, 20., 490., 109., "ZIP·7z 암호", false);
        let mut password = app.get_zip_password();
        ui.put(
            rect(b, 135., 490., 200., 22.),
            TextEdit::singleline(&mut password)
                .password(true)
                .id_salt("password"),
        );
        app.set_zip_password(password);
        text(
            ui,
            b,
            20.,
            518.,
            162.,
            "필요 펌웨어 버전 (버전 무시)",
            false,
        );
        let mut combo = child(ui, rect(b, 188., 518., 230., 22.), "firmware");
        if !app.get_patch_version_enabled() {
            combo.disable();
        }
        let choices = app.get_firmware_choices();
        egui::ComboBox::from_id_salt("firmware-choices")
            .width(220.)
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
        if app.get_input_items().row_count() == 0 {
            editable.disable();
        }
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
            editable.put(
                rect(b, 126., y, 683., 22.),
                TextEdit::singleline(&mut value).id_salt(("title", idx)),
            );
            match idx {
                0 => app.set_title_english(value),
                1 => app.set_title_japanese(value),
                _ => app.set_title_korean(value),
            }
        }
        let old = rect(b, 20., 218., 175., 175.);
        let new = rect(b, 273., 218., 175., 175.);
        if picture(
            &mut editable,
            old,
            "current-title",
            app.get_title_current_image(),
            "원본 로고",
        )
        .clicked()
        {
            app.invoke_choose_title_icon();
        }
        if picture(
            &mut editable,
            new,
            "new-title",
            app.get_title_new_image(),
            "변경할 로고",
        )
        .clicked()
        {
            app.invoke_choose_title_icon();
        }
        text(&mut editable, b, 213., 290., 50., "→", true);
        text(
            &mut editable,
            b,
            20.,
            399.,
            175.,
            "클릭 시 로고 수정",
            false,
        );
        if btn(&mut editable, b, 273., 399., 175., 30., "로고 선택") {
            app.invoke_choose_title_icon();
        }
        text(
            &mut editable,
            b,
            20.,
            444.,
            789.,
            &app.get_title_icon(),
            false,
        );
    }
    fn extract(&self, ui: &mut Ui, b: egui::Pos2, app: &AppWindow) {
        self.input(ui, b, app, 2, 35.);
        text(ui, b, 20., 98., 789., "내부 구조 (파일 리스트)", true);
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
        panel(ui, rect(b, 20., 85., 789., 493.), Color32::WHITE);
        let labels = ["기본 정보", "파일 목록", "Base", "Update", "DLC"];
        let counts = [
            1,
            1,
            app.get_analyze_base_rows().row_count(),
            app.get_analyze_update_rows().row_count(),
            app.get_analyze_dlc_rows().row_count(),
        ];
        let inner = app.get_analyze_inner_tab().clamp(0, 4);
        for i in 0..5 {
            let r = rect(b, 22. + i as f32 * 78., 86., 78., 24.);
            let mut c = child(ui, r, ("analyze-tab", i));
            if counts[i] == 0 {
                c.disable();
            }
            if c.put(
                r,
                Button::new(labels[i])
                    .selected(inner == i as i32)
                    .min_size(r.size()),
            )
            .clicked()
            {
                app.set_analyze_inner_tab(i as i32);
            }
        }
        if !app.get_analyze_result_ready() {
            text(
                ui,
                b,
                38.,
                145.,
                740.,
                if app.get_analyze_analyzing() {
                    "분석 중..."
                } else {
                    "분석할 패키지를 등록하세요."
                },
                false,
            );
            return;
        }
        match inner {
            0 => {
                let _ = picture(
                    ui,
                    rect(b, 38., 126., 175., 175.),
                    "analyze-icon",
                    app.get_analyze_icon(),
                    "원본 로고",
                );
                for (i, (label, value)) in [
                    ("타이틀", app.get_analyze_game_title()),
                    ("타이틀 ID", app.get_analyze_title_id()),
                    ("파일 타입", app.get_analyze_package_type()),
                    ("제작사", app.get_analyze_publisher()),
                    ("표시 버전", app.get_analyze_display_version()),
                    ("연령 등급", app.get_analyze_age_rating()),
                    ("빌드 종류", app.get_analyze_build_kind()),
                ]
                .into_iter()
                .enumerate()
                {
                    let y = 126. + i as f32 * 28.;
                    text(ui, b, 230., y, 82., label, false);
                    let mut value = value;
                    ui.put(
                        rect(b, 315., y, 474., 22.),
                        TextEdit::singleline(&mut value)
                            .interactive(false)
                            .id_salt(("analysis", i)),
                    );
                }
                let languages = app.get_analyze_languages();
                let mut idx = self.language;
                path_list(
                    ui,
                    rect(b, 38., 335., 751., 226.),
                    "languages",
                    &languages,
                    &mut idx,
                );
                if idx != self.language {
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
            1 => tree(
                ui,
                rect(b, 38., 122., 751., 440.),
                "analysis-files",
                &app.get_analyze_file_rows(),
                false,
                |_| {},
            ),
            _ => {
                let rows = match inner {
                    2 => app.get_analyze_base_rows(),
                    3 => app.get_analyze_update_rows(),
                    _ => app.get_analyze_dlc_rows(),
                };
                content_table(ui, rect(b, 38., 122., 751., 440.), &rows);
            }
        }
    }
    fn batch(&self, ui: &mut Ui, b: egui::Pos2, app: &AppWindow, tab: i32) {
        let h = match tab {
            5 => 438.,
            7 => 432.,
            8 => 500.,
            _ => 464.,
        };
        self.input(ui, b, app, tab, h);
        if tab == 4 || tab == 7 {
            let y = 512.;
            text(ui, b, 20., y, 77., "출력 포맷:", false);
            let mut format = app.get_target_format();
            if ui
                .put(
                    rect(b, 93., y, 50., 20.),
                    egui::RadioButton::new(format == "NSP", "NSP"),
                )
                .clicked()
            {
                format = "NSP".to_owned();
            }
            if ui
                .put(
                    rect(b, 145., y, 50., 20.),
                    egui::RadioButton::new(format == "XCI", "XCI"),
                )
                .clicked()
            {
                format = "XCI".to_owned();
            }
            app.set_target_format(format.clone());
            let mut compressed = app.get_compress_after();
            check(ui, b, 212., y, 130., "출력 후 압축", &mut compressed);
            app.set_compress_after(compressed);
            text(
                ui,
                b,
                370.,
                y,
                250.,
                &format!(
                    "최종 결과: {}",
                    match (format.as_str(), compressed) {
                        ("NSP", true) => "NSZ",
                        ("XCI", true) => "XCZ",
                        ("XCI", false) => "XCI",
                        _ => "NSP",
                    }
                ),
                true,
            );
        }
        if tab == 5 {
            let mut level = app.get_compression_level();
            text(ui, b, 20., 480., 60., "압축률", false);
            ui.put(
                rect(b, 83., 480., 270., 22.),
                egui::Slider::new(&mut level, 1.0..=23.0).integer(),
            );
            app.set_compression_level(level);
        }
        if matches!(tab, 5..=7) {
            let y = if tab == 7 { 480. } else { 510. };
            let mut threads = app.get_thread_count();
            text(ui, b, 20., y, 60., "스레드", false);
            let max = (app.get_core_count() + 1).clamp(1, 64) as f32;
            ui.put(
                rect(b, 83., y, 270., 22.),
                egui::Slider::new(&mut threads, 1.0..=max).integer(),
            );
            app.set_thread_count(threads);
        }
    }
    fn output(&self, ui: &mut Ui, b: egui::Pos2, app: &AppWindow) {
        text(ui, b, 20., 548., 75., "출력 폴더", false);
        let mut output = app.get_output_dir();
        ui.put(
            rect(b, 99., 548., 618., 28.),
            TextEdit::singleline(&mut output).id_salt("output"),
        );
        app.set_output_dir(output);
        if btn(ui, b, 723., 548., 86., 30., "폴더 선택") {
            app.invoke_choose_output();
        }
    }
    fn options(&self, ui: &mut Ui, b: egui::Pos2, app: &AppWindow, tab: i32) {
        let mut notify = app.get_notify_done();
        let x = match tab {
            5 => 410.,
            0 | 6 | 7 | 8 => 505.,
            _ => 638.,
        };
        check(
            ui,
            b,
            x,
            594.,
            185.,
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
                    if tab == 5 { 597. } else { 690. },
                    594.,
                    119.,
                    "원본 삭제",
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
                check(ui, b, 690., 594., 119., "타이틀 가져오기", &mut v);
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
                1 => app.get_title_analysis_done(),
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
                "타이틀 수정",
                "선택 항목 분해",
                "헤더 검사",
                "변환 시작",
                "압축 시작",
                "압축 해제",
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
            Button::new(RichText::new(label).color(Color32::WHITE).strong())
                .fill(if busy || analyzing { RED } else { BLUE })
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
    fn logs(&self, ui: &mut Ui, o: egui::Pos2, app: &AppWindow) {
        let p = rect(o, 850., 32., 540., 697.);
        panel(ui, p, PANEL);
        text(ui, o, 860., 35., 400., "작업 로그", true);
        if btn(ui, o, 1300., 33., 80., 23., "로그 지우기") {
            app.invoke_clear_log();
        }
        let r = rect(o, 852., 57., 534., 668.);
        panel(ui, r, Color32::WHITE);
        let mut c = child(ui, r.shrink(4.), "logs");
        let rows = app.get_log_rows();
        ScrollArea::vertical()
            .id_salt("log-scroll")
            .auto_shrink([false, false])
            .stick_to_bottom(true)
            .show_rows(&mut c, 16., rows.row_count(), |ui, range| {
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
                            t = t.strong();
                        }
                        ui.add(Label::new(t).truncate()).on_hover_text(row.text);
                    }
                }
            });
    }
    fn footer(&self, ui: &mut Ui, o: egui::Pos2, app: &AppWindow) {
        text(ui, o, 12., 737., 900., &app.get_status_text(), false);
        ui.put(
            rect(o, 960., 739., 180., 18.),
            egui::ProgressBar::new(app.get_progress().clamp(0., 1.))
                .show_percentage()
                .fill(BLUE),
        );
        text(ui, o, 1148., 737., 240., &app.get_resource_text(), false);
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
                ui.set_width(580.);
                ui.horizontal(|ui| {
                    ui.heading(app.get_popup_title());
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.button("×").clicked() {
                            answer = Some(false);
                        }
                    });
                });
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
                ui.set_width(580.);
                ui.heading("NSRP 정보");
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
                ui.set_width(1000.);
                ui.horizontal(|ui|{ui.heading("Program 복구 이력 (읽기 전용)");ui.with_layout(Layout::right_to_left(Align::Center),|ui|{if ui.button("×").clicked(){close=true;}});});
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
    }
    #[cfg(windows)]
    fn drop_payload(&self, payload: crate::NativeDropPayload) {
        if self.app.get_popup_open() || self.app.get_about_open() || self.app.get_recovery_open() {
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
        let frame_nr = ctx.cumulative_frame_nr();
        if self.last_drop_frame == Some(frame_nr) {
            return;
        }
        let paths = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .map(|file| file.path().to_owned())
                .collect::<Vec<_>>()
        });
        if paths.is_empty() {
            return;
        }
        self.last_drop_frame = Some(frame_nr);
        if let Some((x, y)) = win::cursor_position(frame, ctx.pixels_per_point()) {
            self.drop_payload(crate::NativeDropPayload {
                paths,
                x,
                y,
                context_generation: crate::DROP_CONTEXT_GENERATION.load(Ordering::SeqCst),
            });
        } else {
            self.app
                .set_status_text("드롭 위치를 확인할 수 없습니다.".into());
        }
    }
}
impl eframe::App for View {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // Never hold the receiver or callback borrows while invoking a task.
        // Bound per-frame work so a large log burst cannot starve input.
        for index in 0..512 {
            let task = self.app.0.receiver.borrow().try_recv();
            match task {
                Ok(task) => {
                    task();
                    if index == 511 {
                        ctx.request_repaint();
                    }
                }
                Err(_) => break,
            }
        }
        pump_timers(ctx);
        if self.app.0.hidden.get() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }
        if ctx.input(|i| i.viewport().close_requested()) && !self.app.close_requested() {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
        }
        let size = ctx.content_rect().size();
        let current = ctx.zoom_factor();
        let target = (size.x * current / 1400.)
            .min(size.y * current / 760.)
            .clamp(0.50, 1.0);
        if (current - target).abs() > 0.015 {
            ctx.set_zoom_factor(target);
        }
    }
    fn ui(&mut self, ui: &mut Ui, frame: &mut eframe::Frame) {
        #[cfg(windows)]
        self.drops(ui.ctx(), frame);
        self.draw(ui);
        if self.app.0.hidden.get() {
            ui.ctx().request_repaint();
        }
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
    ui.painter().rect_filled(r, 0., fill);
    ui.painter()
        .rect_stroke(r, 0., Stroke::new(1., BORDER), StrokeKind::Inside);
}
fn text(ui: &mut Ui, o: egui::Pos2, x: f32, y: f32, w: f32, s: &str, strong: bool) {
    let r = rect(o, x, y, w, 20.);
    let t = if strong {
        RichText::new(s).strong()
    } else {
        RichText::new(s)
    };
    ui.put(r, Label::new(t).truncate()).on_hover_text(s);
}
fn btn(ui: &mut Ui, o: egui::Pos2, x: f32, y: f32, w: f32, h: f32, s: &str) -> bool {
    let r = rect(o, x, y, w, h);
    ui.put(r, Button::new(s).min_size(r.size())).clicked()
}
fn check(ui: &mut Ui, o: egui::Pos2, x: f32, y: f32, w: f32, s: &str, v: &mut bool) {
    ui.put(rect(o, x, y, w, 20.), egui::Checkbox::new(v, s));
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
    ScrollArea::vertical()
        .auto_shrink([false, false])
        .id_salt(id)
        .show_rows(&mut c, 18., rows.row_count(), |ui, range| {
            for i in range {
                if let Some(row) = rows.row_data(i) {
                    let res = ui.add_sized(
                        [ui.available_width(), 18.],
                        Button::new(&row.text)
                            .selected(*selected == i as i32)
                            .truncate(),
                    );
                    if res.clicked() {
                        *selected = i as i32;
                    }
                    res.on_hover_text(row.text);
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
    panel(ui, r, PANEL);
    if let Some(tex) = img.texture(ui.ctx()) {
        ui.painter().image(
            tex.id(),
            r,
            Rect::from_min_max(pos2(0., 0.), pos2(1., 1.)),
            Color32::WHITE,
        );
    } else {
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
fn tree(
    ui: &mut Ui,
    r: Rect,
    id: &str,
    rows: &ModelRc<TreeRow>,
    selectable: bool,
    mut click: impl FnMut(i32),
) {
    panel(ui, r, Color32::WHITE);
    let mut c = child(ui, r.shrink(4.), id);
    let w = c.available_width();
    c.horizontal(|ui| {
        ui.add_sized([w - 250., 20.], Label::new("파일명").truncate());
        ui.add_sized([110., 20.], Label::new("크기"));
        ui.label("오프셋");
    });
    c.separator();
    ScrollArea::vertical()
        .auto_shrink([false, false])
        .show_rows(&mut c, 20., rows.row_count(), |ui, range| {
            for i in range {
                if let Some(row) = rows.row_data(i) {
                    ui.horizontal(|ui| {
                        if selectable {
                            let mut selected = row.selected;
                            if ui
                                .add_sized(
                                    [w - 250., 20.],
                                    egui::Checkbox::new(&mut selected, &row.name),
                                )
                                .changed()
                            {
                                click(i as i32);
                            }
                        } else {
                            ui.add_sized([w - 250., 20.], Label::new(&row.name).truncate())
                                .on_hover_text(&row.name);
                        }
                        ui.add_sized([110., 20.], Label::new(row.size).truncate());
                        ui.add_sized([110., 20.], Label::new(row.offset).truncate());
                    });
                }
            }
        });
}
fn content_table(ui: &mut Ui, r: Rect, rows: &ModelRc<ContentRow>) {
    panel(ui, r, Color32::WHITE);
    let mut c = child(ui, r.shrink(4.), "content");
    ScrollArea::vertical()
        .auto_shrink([false, false])
        .show_rows(&mut c, 24., rows.row_count() + 1, |ui, range| {
            for i in range {
                let fields = if i == 0 {
                    [
                        "타이틀 ID".into(),
                        "버전".into(),
                        "시스템 버전".into(),
                        "빌드 ID".into(),
                    ]
                } else if let Some(row) = rows.row_data(i - 1) {
                    [row.title_id, row.version, row.system_version, row.build_id]
                } else {
                    continue;
                };
                ui.horizontal(|ui| {
                    for (j, v) in fields.into_iter().enumerate() {
                        ui.add_sized(
                            [if j == 3 { 295. } else { 145. }, 24.],
                            Label::new(&v).truncate(),
                        )
                        .on_hover_text(v);
                    }
                });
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
        let output = ctx.run_ui(input, |ui| view.draw(ui));
        assert!(!output.shapes.is_empty());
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
            invoke_from_event_loop(move || {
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
        app.set_core_count(2);
        app.set_notify_done(false);
        let ctx = egui::Context::default();
        let mut view = View::new(AppWindow(app.0.clone()), &ctx);
        let stem = sample.file_stem().unwrap().to_string_lossy().into_owned();
        let first = root.join("unpacked").join(format!("{stem}.nsp"));
        let compressed = root.join("repacked").join(format!("{stem}.nsz"));
        let second = root.join("roundtrip").join(format!("{stem}.nsp"));
        let execute =
            |tab: i32, input: &Path, output: &Path, view: &mut View| -> anyhow::Result<()> {
                app.set_selected_tab(tab);
                crate::sync_input_ui(&app, &[input.to_path_buf()]);
                app.set_output_dir(output.to_string_lossy().into_owned());
                app.set_thread_count(2.);
                app.set_compression_level(5.);
                app.set_block_mode(true);
                app.set_remove_source(false);
                app.set_notify_done(false);
                app.set_save_log(false);
                frame(&ctx, view, vec![]);
                click(&ctx, view, 400., 695.);
                anyhow::ensure!(app.get_busy(), "actual operation callback was not invoked");
                let limit = Instant::now() + Duration::from_secs(180);
                while app.get_busy() {
                    loop {
                        let task = app.0.receiver.borrow().try_recv();
                        match task {
                            Ok(task) => task(),
                            Err(_) => break,
                        }
                    }
                    if Instant::now() >= limit {
                        cancel.store(true, Ordering::Relaxed);
                        anyhow::bail!("operation exceeded QA timeout");
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                anyhow::ensure!(
                    !app.get_popup_open(),
                    "operation error: {}",
                    app.get_popup_message()
                );
                anyhow::ensure!(!busy.load(Ordering::Relaxed), "worker still busy");
                println!(
                    "GUI_ACTUAL_OPERATION tab={tab} status={}",
                    app.get_status_text()
                );
                Ok(())
            };
        execute(6, &sample, &root.join("unpacked"), &mut view)?;
        anyhow::ensure!(first.is_file(), "decompression output missing");
        execute(5, &first, &root.join("repacked"), &mut view)?;
        anyhow::ensure!(compressed.is_file(), "compression output missing");
        execute(6, &compressed, &root.join("roundtrip"), &mut view)?;
        anyhow::ensure!(second.is_file(), "roundtrip output missing");
        let original = contents(&first)?;
        let restored = contents(&second)?;
        anyhow::ensure!(original == restored, "roundtrip package entries differ");
        anyhow::ensure!(hash(&sample)? == original_hash, "original NSZ changed");
        println!(
            "GUI_ACTUAL_ROUNDTRIP entries={} source_preserved=true",
            original.len()
        );
        Ok(())
    }
}
