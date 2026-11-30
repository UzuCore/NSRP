// egui migration contract. Properties and callbacks correspond to the legacy GUI.
// Kept separate from rendering so existing operation wiring can be reused.
#[derive(Debug, Clone, Default)]
pub struct TreeRow {
    pub name: SharedString,
    pub size: SharedString,
    pub offset: SharedString,
    pub selected: bool,
}
#[derive(Debug, Clone, Default)]
pub struct ContentRow {
    pub title_id: SharedString,
    pub version: SharedString,
    pub system_version: SharedString,
    pub build_id: SharedString,
}
#[derive(Debug, Clone, Default)]
pub struct FirmwareChoice {
    pub label: SharedString,
    pub value: SharedString,
}
#[derive(Debug, Clone, Default)]
pub struct LogRow {
    pub text: SharedString,
    pub tone: i32,
}
#[allow(dead_code)]
struct UiState {
    app_version: SharedString,
    selected_tab: i32,
    menu_open: i32,
    input_paths: SharedString,
    patch_paths: SharedString,
    input_items: ModelRc<StandardListViewItem>,
    patch_items: ModelRc<StandardListViewItem>,
    input_current: i32,
    patch_current: i32,
    output_dir: SharedString,
    status_text: SharedString,
    log_text: SharedString,
    log_rows: ModelRc<LogRow>,
    extract_rows: ModelRc<TreeRow>,
    extract_analyzing: bool,
    resource_text: SharedString,
    resource_char_count: i32,
    progress: f32,
    compression_level: f32,
    thread_count: f32,
    core_count: i32,
    remove_source: bool,
    block_mode: bool,
    notify_done: bool,
    save_log: bool,
    compress_after: bool,
    use_game_title: bool,
    unpack_nca: bool,
    patch_analysis_text: SharedString,
    patch_analysis_ready: bool,
    patch_analyzing: bool,
    patch_version_enabled: bool,
    analyze_result_ready: bool,
    analyze_analyzing: bool,
    analyze_stop_requested: bool,
    analyze_inner_tab: i32,
    analyze_game_title: SharedString,
    analyze_title_id: SharedString,
    analyze_package_type: SharedString,
    analyze_publisher: SharedString,
    analyze_display_version: SharedString,
    analyze_age_rating: SharedString,
    analyze_build_kind: SharedString,
    analyze_languages: ModelRc<StandardListViewItem>,
    analyze_language_titles: ModelRc<SharedString>,
    analyze_language_publishers: ModelRc<SharedString>,
    analyze_icon: Image,
    analyze_has_icon: bool,
    analyze_file_rows: ModelRc<TreeRow>,
    analyze_base_rows: ModelRc<ContentRow>,
    analyze_update_rows: ModelRc<ContentRow>,
    analyze_dlc_rows: ModelRc<ContentRow>,
    target_format: SharedString,
    zip_password: SharedString,
    required_system_version: SharedString,
    required_system_version_display: SharedString,
    patch_current_system_version: SharedString,
    firmware_choices: ModelRc<FirmwareChoice>,
    firmware_menu_open: bool,
    title_english: SharedString,
    title_japanese: SharedString,
    title_korean: SharedString,
    title_icon: SharedString,
    title_current_image: Image,
    title_new_image: Image,
    title_has_current_image: bool,
    title_has_new_image: bool,
    title_analyzing: bool,
    title_analysis_done: bool,
    busy: bool,
    stop_requested: bool,
    about_open: bool,
    about_details: SharedString,
    popup_open: bool,
    popup_title: SharedString,
    popup_message: SharedString,
    popup_confirm: bool,
    recovery_open: bool,
    recovery_loading: bool,
    recovery_root: SharedString,
    recovery_count: i32,
    recovery_lines: ModelRc<SharedString>,
}
impl Default for UiState {
 fn default() -> Self { Self {
    app_version: "".to_owned(),
    selected_tab: 0,
    menu_open: 0,
    input_paths: "".to_owned(),
    patch_paths: "".to_owned(),
    input_items: Default::default(),
    patch_items: Default::default(),
    input_current: -1,
    patch_current: -1,
    output_dir: "".to_owned(),
    status_text: "대기".to_owned(),
    log_text: "".to_owned(),
    log_rows: Default::default(),
    extract_rows: Default::default(),
    extract_analyzing: false,
    resource_text: "".to_owned(),
    resource_char_count: 0,
    progress: 0.0,
    compression_level: 18.0,
    thread_count: 1.0,
    core_count: 1,
    remove_source: false,
    block_mode: true,
    notify_done: false,
    save_log: false,
    compress_after: false,
    use_game_title: true,
    unpack_nca: false,
    patch_analysis_text: "NSP를 등록하면 자동 분석됩니다.".to_owned(),
    patch_analysis_ready: false,
    patch_analyzing: false,
    patch_version_enabled: false,
    analyze_result_ready: false,
    analyze_analyzing: false,
    analyze_stop_requested: false,
    analyze_inner_tab: 0,
    analyze_game_title: "".to_owned(),
    analyze_title_id: "".to_owned(),
    analyze_package_type: "".to_owned(),
    analyze_publisher: "".to_owned(),
    analyze_display_version: "".to_owned(),
    analyze_age_rating: "".to_owned(),
    analyze_build_kind: "".to_owned(),
    analyze_languages: Default::default(),
    analyze_language_titles: Default::default(),
    analyze_language_publishers: Default::default(),
    analyze_icon: Default::default(),
    analyze_has_icon: false,
    analyze_file_rows: Default::default(),
    analyze_base_rows: Default::default(),
    analyze_update_rows: Default::default(),
    analyze_dlc_rows: Default::default(),
    target_format: "NSP".to_owned(),
    zip_password: "".to_owned(),
    required_system_version: "".to_owned(),
    required_system_version_display: "".to_owned(),
    patch_current_system_version: "".to_owned(),
    firmware_choices: Default::default(),
    firmware_menu_open: false,
    title_english: "".to_owned(),
    title_japanese: "".to_owned(),
    title_korean: "".to_owned(),
    title_icon: "".to_owned(),
    title_current_image: Default::default(),
    title_new_image: Default::default(),
    title_has_current_image: false,
    title_has_new_image: false,
    title_analyzing: false,
    title_analysis_done: false,
    busy: false,
    stop_requested: false,
    about_open: false,
    about_details: "".to_owned(),
    popup_open: false,
    popup_title: "".to_owned(),
    popup_message: "".to_owned(),
    popup_confirm: false,
    recovery_open: false,
    recovery_loading: false,
    recovery_root: "".to_owned(),
    recovery_count: 0,
    recovery_lines: Default::default(),
 } }
}
#[derive(Default)]
#[allow(clippy::type_complexity)]
struct Callbacks {
    choose_input: Option<Rc<dyn Fn()>>,
    choose_input_folder: Option<Rc<dyn Fn()>>,
    remove_input: Option<Rc<dyn Fn(i32)>>,
    clear_input: Option<Rc<dyn Fn()>>,
    choose_patches: Option<Rc<dyn Fn()>>,
    choose_patch_folder: Option<Rc<dyn Fn()>>,
    remove_patch: Option<Rc<dyn Fn(i32)>>,
    clear_patches: Option<Rc<dyn Fn()>>,
    choose_output: Option<Rc<dyn Fn()>>,
    choose_title_icon: Option<Rc<dyn Fn()>>,
    analyze_title: Option<Rc<dyn Fn()>>,
    analyze_patch: Option<Rc<dyn Fn()>>,
    analyze_extract: Option<Rc<dyn Fn()>>,
    analyze_package: Option<Rc<dyn Fn()>>,
    stop_analyze: Option<Rc<dyn Fn()>>,
    toggle_extract_row: Option<Rc<dyn Fn(i32)>>,
    select_tab: Option<Rc<dyn Fn(i32)>>,
    start_operation: Option<Rc<dyn Fn(i32)>>,
    stop_operation: Option<Rc<dyn Fn()>>,
    clear_log: Option<Rc<dyn Fn()>>,
    reset_current: Option<Rc<dyn Fn()>>,
    exit_app: Option<Rc<dyn Fn()>>,
    show_about: Option<Rc<dyn Fn()>>,
    popup_response: Option<Rc<dyn Fn(bool)>>,
    open_updates: Option<Rc<dyn Fn()>>,
    show_recovery: Option<Rc<dyn Fn()>>,
    refresh_recovery: Option<Rc<dyn Fn()>>,
    choose_recovery_root: Option<Rc<dyn Fn()>>,
    close_requested: Option<Rc<dyn Fn() -> CloseRequestResponse>>,
}
#[allow(dead_code)]
impl AppWindow {
    pub fn get_app_version(&self) -> SharedString { self.0.state.borrow().app_version.clone() }
    pub fn set_app_version(&self, value: SharedString) { self.0.state.borrow_mut().app_version = value; }
    pub fn get_selected_tab(&self) -> i32 { self.0.state.borrow().selected_tab.clone() }
    pub fn set_selected_tab(&self, value: i32) { self.0.state.borrow_mut().selected_tab = value; }
    pub fn get_menu_open(&self) -> i32 { self.0.state.borrow().menu_open.clone() }
    pub fn set_menu_open(&self, value: i32) { self.0.state.borrow_mut().menu_open = value; }
    pub fn get_input_paths(&self) -> SharedString { self.0.state.borrow().input_paths.clone() }
    pub fn set_input_paths(&self, value: SharedString) { self.0.state.borrow_mut().input_paths = value; }
    pub fn get_patch_paths(&self) -> SharedString { self.0.state.borrow().patch_paths.clone() }
    pub fn set_patch_paths(&self, value: SharedString) { self.0.state.borrow_mut().patch_paths = value; }
    pub fn get_input_items(&self) -> ModelRc<StandardListViewItem> { self.0.state.borrow().input_items.clone() }
    pub fn set_input_items(&self, value: ModelRc<StandardListViewItem>) { self.0.state.borrow_mut().input_items = value; }
    pub fn get_patch_items(&self) -> ModelRc<StandardListViewItem> { self.0.state.borrow().patch_items.clone() }
    pub fn set_patch_items(&self, value: ModelRc<StandardListViewItem>) { self.0.state.borrow_mut().patch_items = value; }
    pub fn get_input_current(&self) -> i32 { self.0.state.borrow().input_current.clone() }
    pub fn set_input_current(&self, value: i32) { self.0.state.borrow_mut().input_current = value; }
    pub fn get_patch_current(&self) -> i32 { self.0.state.borrow().patch_current.clone() }
    pub fn set_patch_current(&self, value: i32) { self.0.state.borrow_mut().patch_current = value; }
    pub fn get_output_dir(&self) -> SharedString { self.0.state.borrow().output_dir.clone() }
    pub fn set_output_dir(&self, value: SharedString) { self.0.state.borrow_mut().output_dir = value; }
    pub fn get_status_text(&self) -> SharedString { self.0.state.borrow().status_text.clone() }
    pub fn set_status_text(&self, value: SharedString) { self.0.state.borrow_mut().status_text = value; }
    pub fn get_log_text(&self) -> SharedString { self.0.state.borrow().log_text.clone() }
    pub fn set_log_text(&self, value: SharedString) { self.0.state.borrow_mut().log_text = value; }
    pub fn get_log_rows(&self) -> ModelRc<LogRow> { self.0.state.borrow().log_rows.clone() }
    pub fn set_log_rows(&self, value: ModelRc<LogRow>) { self.0.state.borrow_mut().log_rows = value; }
    pub fn get_extract_rows(&self) -> ModelRc<TreeRow> { self.0.state.borrow().extract_rows.clone() }
    pub fn set_extract_rows(&self, value: ModelRc<TreeRow>) { self.0.state.borrow_mut().extract_rows = value; }
    pub fn get_extract_analyzing(&self) -> bool { self.0.state.borrow().extract_analyzing.clone() }
    pub fn set_extract_analyzing(&self, value: bool) { self.0.state.borrow_mut().extract_analyzing = value; }
    pub fn get_resource_text(&self) -> SharedString { self.0.state.borrow().resource_text.clone() }
    pub fn set_resource_text(&self, value: SharedString) { self.0.state.borrow_mut().resource_text = value; }
    pub fn get_resource_char_count(&self) -> i32 { self.0.state.borrow().resource_char_count.clone() }
    pub fn set_resource_char_count(&self, value: i32) { self.0.state.borrow_mut().resource_char_count = value; }
    pub fn get_progress(&self) -> f32 { self.0.state.borrow().progress.clone() }
    pub fn set_progress(&self, value: f32) { self.0.state.borrow_mut().progress = value; }
    pub fn get_compression_level(&self) -> f32 { self.0.state.borrow().compression_level.clone() }
    pub fn set_compression_level(&self, value: f32) { self.0.state.borrow_mut().compression_level = value; }
    pub fn get_thread_count(&self) -> f32 { self.0.state.borrow().thread_count.clone() }
    pub fn set_thread_count(&self, value: f32) { self.0.state.borrow_mut().thread_count = value; }
    pub fn get_core_count(&self) -> i32 { self.0.state.borrow().core_count.clone() }
    pub fn set_core_count(&self, value: i32) { self.0.state.borrow_mut().core_count = value; }
    pub fn get_remove_source(&self) -> bool { self.0.state.borrow().remove_source.clone() }
    pub fn set_remove_source(&self, value: bool) { self.0.state.borrow_mut().remove_source = value; }
    pub fn get_block_mode(&self) -> bool { self.0.state.borrow().block_mode.clone() }
    pub fn set_block_mode(&self, value: bool) { self.0.state.borrow_mut().block_mode = value; }
    pub fn get_notify_done(&self) -> bool { self.0.state.borrow().notify_done.clone() }
    pub fn set_notify_done(&self, value: bool) { self.0.state.borrow_mut().notify_done = value; }
    pub fn get_save_log(&self) -> bool { self.0.state.borrow().save_log.clone() }
    pub fn set_save_log(&self, value: bool) { self.0.state.borrow_mut().save_log = value; }
    pub fn get_compress_after(&self) -> bool { self.0.state.borrow().compress_after.clone() }
    pub fn set_compress_after(&self, value: bool) { self.0.state.borrow_mut().compress_after = value; }
    pub fn get_use_game_title(&self) -> bool { self.0.state.borrow().use_game_title.clone() }
    pub fn set_use_game_title(&self, value: bool) { self.0.state.borrow_mut().use_game_title = value; }
    pub fn get_unpack_nca(&self) -> bool { self.0.state.borrow().unpack_nca.clone() }
    pub fn set_unpack_nca(&self, value: bool) { self.0.state.borrow_mut().unpack_nca = value; }
    pub fn get_patch_analysis_text(&self) -> SharedString { self.0.state.borrow().patch_analysis_text.clone() }
    pub fn set_patch_analysis_text(&self, value: SharedString) { self.0.state.borrow_mut().patch_analysis_text = value; }
    pub fn get_patch_analysis_ready(&self) -> bool { self.0.state.borrow().patch_analysis_ready.clone() }
    pub fn set_patch_analysis_ready(&self, value: bool) { self.0.state.borrow_mut().patch_analysis_ready = value; }
    pub fn get_patch_analyzing(&self) -> bool { self.0.state.borrow().patch_analyzing.clone() }
    pub fn set_patch_analyzing(&self, value: bool) { self.0.state.borrow_mut().patch_analyzing = value; }
    pub fn get_patch_version_enabled(&self) -> bool { self.0.state.borrow().patch_version_enabled.clone() }
    pub fn set_patch_version_enabled(&self, value: bool) { self.0.state.borrow_mut().patch_version_enabled = value; }
    pub fn get_analyze_result_ready(&self) -> bool { self.0.state.borrow().analyze_result_ready.clone() }
    pub fn set_analyze_result_ready(&self, value: bool) { self.0.state.borrow_mut().analyze_result_ready = value; }
    pub fn get_analyze_analyzing(&self) -> bool { self.0.state.borrow().analyze_analyzing.clone() }
    pub fn set_analyze_analyzing(&self, value: bool) { self.0.state.borrow_mut().analyze_analyzing = value; }
    pub fn get_analyze_stop_requested(&self) -> bool { self.0.state.borrow().analyze_stop_requested.clone() }
    pub fn set_analyze_stop_requested(&self, value: bool) { self.0.state.borrow_mut().analyze_stop_requested = value; }
    pub fn get_analyze_inner_tab(&self) -> i32 { self.0.state.borrow().analyze_inner_tab.clone() }
    pub fn set_analyze_inner_tab(&self, value: i32) { self.0.state.borrow_mut().analyze_inner_tab = value; }
    pub fn get_analyze_game_title(&self) -> SharedString { self.0.state.borrow().analyze_game_title.clone() }
    pub fn set_analyze_game_title(&self, value: SharedString) { self.0.state.borrow_mut().analyze_game_title = value; }
    pub fn get_analyze_title_id(&self) -> SharedString { self.0.state.borrow().analyze_title_id.clone() }
    pub fn set_analyze_title_id(&self, value: SharedString) { self.0.state.borrow_mut().analyze_title_id = value; }
    pub fn get_analyze_package_type(&self) -> SharedString { self.0.state.borrow().analyze_package_type.clone() }
    pub fn set_analyze_package_type(&self, value: SharedString) { self.0.state.borrow_mut().analyze_package_type = value; }
    pub fn get_analyze_publisher(&self) -> SharedString { self.0.state.borrow().analyze_publisher.clone() }
    pub fn set_analyze_publisher(&self, value: SharedString) { self.0.state.borrow_mut().analyze_publisher = value; }
    pub fn get_analyze_display_version(&self) -> SharedString { self.0.state.borrow().analyze_display_version.clone() }
    pub fn set_analyze_display_version(&self, value: SharedString) { self.0.state.borrow_mut().analyze_display_version = value; }
    pub fn get_analyze_age_rating(&self) -> SharedString { self.0.state.borrow().analyze_age_rating.clone() }
    pub fn set_analyze_age_rating(&self, value: SharedString) { self.0.state.borrow_mut().analyze_age_rating = value; }
    pub fn get_analyze_build_kind(&self) -> SharedString { self.0.state.borrow().analyze_build_kind.clone() }
    pub fn set_analyze_build_kind(&self, value: SharedString) { self.0.state.borrow_mut().analyze_build_kind = value; }
    pub fn get_analyze_languages(&self) -> ModelRc<StandardListViewItem> { self.0.state.borrow().analyze_languages.clone() }
    pub fn set_analyze_languages(&self, value: ModelRc<StandardListViewItem>) { self.0.state.borrow_mut().analyze_languages = value; }
    pub fn get_analyze_language_titles(&self) -> ModelRc<SharedString> { self.0.state.borrow().analyze_language_titles.clone() }
    pub fn set_analyze_language_titles(&self, value: ModelRc<SharedString>) { self.0.state.borrow_mut().analyze_language_titles = value; }
    pub fn get_analyze_language_publishers(&self) -> ModelRc<SharedString> { self.0.state.borrow().analyze_language_publishers.clone() }
    pub fn set_analyze_language_publishers(&self, value: ModelRc<SharedString>) { self.0.state.borrow_mut().analyze_language_publishers = value; }
    pub fn get_analyze_icon(&self) -> Image { self.0.state.borrow().analyze_icon.clone() }
    pub fn set_analyze_icon(&self, value: Image) { self.0.state.borrow_mut().analyze_icon = value; }
    pub fn get_analyze_has_icon(&self) -> bool { self.0.state.borrow().analyze_has_icon.clone() }
    pub fn set_analyze_has_icon(&self, value: bool) { self.0.state.borrow_mut().analyze_has_icon = value; }
    pub fn get_analyze_file_rows(&self) -> ModelRc<TreeRow> { self.0.state.borrow().analyze_file_rows.clone() }
    pub fn set_analyze_file_rows(&self, value: ModelRc<TreeRow>) { self.0.state.borrow_mut().analyze_file_rows = value; }
    pub fn get_analyze_base_rows(&self) -> ModelRc<ContentRow> { self.0.state.borrow().analyze_base_rows.clone() }
    pub fn set_analyze_base_rows(&self, value: ModelRc<ContentRow>) { self.0.state.borrow_mut().analyze_base_rows = value; }
    pub fn get_analyze_update_rows(&self) -> ModelRc<ContentRow> { self.0.state.borrow().analyze_update_rows.clone() }
    pub fn set_analyze_update_rows(&self, value: ModelRc<ContentRow>) { self.0.state.borrow_mut().analyze_update_rows = value; }
    pub fn get_analyze_dlc_rows(&self) -> ModelRc<ContentRow> { self.0.state.borrow().analyze_dlc_rows.clone() }
    pub fn set_analyze_dlc_rows(&self, value: ModelRc<ContentRow>) { self.0.state.borrow_mut().analyze_dlc_rows = value; }
    pub fn get_target_format(&self) -> SharedString { self.0.state.borrow().target_format.clone() }
    pub fn set_target_format(&self, value: SharedString) { self.0.state.borrow_mut().target_format = value; }
    pub fn get_zip_password(&self) -> SharedString { self.0.state.borrow().zip_password.clone() }
    pub fn set_zip_password(&self, value: SharedString) { self.0.state.borrow_mut().zip_password = value; }
    pub fn get_required_system_version(&self) -> SharedString { self.0.state.borrow().required_system_version.clone() }
    pub fn set_required_system_version(&self, value: SharedString) { self.0.state.borrow_mut().required_system_version = value; }
    pub fn get_required_system_version_display(&self) -> SharedString { self.0.state.borrow().required_system_version_display.clone() }
    pub fn set_required_system_version_display(&self, value: SharedString) { self.0.state.borrow_mut().required_system_version_display = value; }
    pub fn get_patch_current_system_version(&self) -> SharedString { self.0.state.borrow().patch_current_system_version.clone() }
    pub fn set_patch_current_system_version(&self, value: SharedString) { self.0.state.borrow_mut().patch_current_system_version = value; }
    pub fn get_firmware_choices(&self) -> ModelRc<FirmwareChoice> { self.0.state.borrow().firmware_choices.clone() }
    pub fn set_firmware_choices(&self, value: ModelRc<FirmwareChoice>) { self.0.state.borrow_mut().firmware_choices = value; }
    pub fn get_firmware_menu_open(&self) -> bool { self.0.state.borrow().firmware_menu_open.clone() }
    pub fn set_firmware_menu_open(&self, value: bool) { self.0.state.borrow_mut().firmware_menu_open = value; }
    pub fn get_title_english(&self) -> SharedString { self.0.state.borrow().title_english.clone() }
    pub fn set_title_english(&self, value: SharedString) { self.0.state.borrow_mut().title_english = value; }
    pub fn get_title_japanese(&self) -> SharedString { self.0.state.borrow().title_japanese.clone() }
    pub fn set_title_japanese(&self, value: SharedString) { self.0.state.borrow_mut().title_japanese = value; }
    pub fn get_title_korean(&self) -> SharedString { self.0.state.borrow().title_korean.clone() }
    pub fn set_title_korean(&self, value: SharedString) { self.0.state.borrow_mut().title_korean = value; }
    pub fn get_title_icon(&self) -> SharedString { self.0.state.borrow().title_icon.clone() }
    pub fn set_title_icon(&self, value: SharedString) { self.0.state.borrow_mut().title_icon = value; }
    pub fn get_title_current_image(&self) -> Image { self.0.state.borrow().title_current_image.clone() }
    pub fn set_title_current_image(&self, value: Image) { self.0.state.borrow_mut().title_current_image = value; }
    pub fn get_title_new_image(&self) -> Image { self.0.state.borrow().title_new_image.clone() }
    pub fn set_title_new_image(&self, value: Image) { self.0.state.borrow_mut().title_new_image = value; }
    pub fn get_title_has_current_image(&self) -> bool { self.0.state.borrow().title_has_current_image.clone() }
    pub fn set_title_has_current_image(&self, value: bool) { self.0.state.borrow_mut().title_has_current_image = value; }
    pub fn get_title_has_new_image(&self) -> bool { self.0.state.borrow().title_has_new_image.clone() }
    pub fn set_title_has_new_image(&self, value: bool) { self.0.state.borrow_mut().title_has_new_image = value; }
    pub fn get_title_analyzing(&self) -> bool { self.0.state.borrow().title_analyzing.clone() }
    pub fn set_title_analyzing(&self, value: bool) { self.0.state.borrow_mut().title_analyzing = value; }
    pub fn get_title_analysis_done(&self) -> bool { self.0.state.borrow().title_analysis_done.clone() }
    pub fn set_title_analysis_done(&self, value: bool) { self.0.state.borrow_mut().title_analysis_done = value; }
    pub fn get_busy(&self) -> bool { self.0.state.borrow().busy.clone() }
    pub fn set_busy(&self, value: bool) { self.0.state.borrow_mut().busy = value; }
    pub fn get_stop_requested(&self) -> bool { self.0.state.borrow().stop_requested.clone() }
    pub fn set_stop_requested(&self, value: bool) { self.0.state.borrow_mut().stop_requested = value; }
    pub fn get_about_open(&self) -> bool { self.0.state.borrow().about_open.clone() }
    pub fn set_about_open(&self, value: bool) { self.0.state.borrow_mut().about_open = value; }
    pub fn get_about_details(&self) -> SharedString { self.0.state.borrow().about_details.clone() }
    pub fn set_about_details(&self, value: SharedString) { self.0.state.borrow_mut().about_details = value; }
    pub fn get_popup_open(&self) -> bool { self.0.state.borrow().popup_open.clone() }
    pub fn set_popup_open(&self, value: bool) { self.0.state.borrow_mut().popup_open = value; }
    pub fn get_popup_title(&self) -> SharedString { self.0.state.borrow().popup_title.clone() }
    pub fn set_popup_title(&self, value: SharedString) { self.0.state.borrow_mut().popup_title = value; }
    pub fn get_popup_message(&self) -> SharedString { self.0.state.borrow().popup_message.clone() }
    pub fn set_popup_message(&self, value: SharedString) { self.0.state.borrow_mut().popup_message = value; }
    pub fn get_popup_confirm(&self) -> bool { self.0.state.borrow().popup_confirm.clone() }
    pub fn set_popup_confirm(&self, value: bool) { self.0.state.borrow_mut().popup_confirm = value; }
    pub fn get_recovery_open(&self) -> bool { self.0.state.borrow().recovery_open.clone() }
    pub fn set_recovery_open(&self, value: bool) { self.0.state.borrow_mut().recovery_open = value; }
    pub fn get_recovery_loading(&self) -> bool { self.0.state.borrow().recovery_loading.clone() }
    pub fn set_recovery_loading(&self, value: bool) { self.0.state.borrow_mut().recovery_loading = value; }
    pub fn get_recovery_root(&self) -> SharedString { self.0.state.borrow().recovery_root.clone() }
    pub fn set_recovery_root(&self, value: SharedString) { self.0.state.borrow_mut().recovery_root = value; }
    pub fn get_recovery_count(&self) -> i32 { self.0.state.borrow().recovery_count.clone() }
    pub fn set_recovery_count(&self, value: i32) { self.0.state.borrow_mut().recovery_count = value; }
    pub fn get_recovery_lines(&self) -> ModelRc<SharedString> { self.0.state.borrow().recovery_lines.clone() }
    pub fn set_recovery_lines(&self, value: ModelRc<SharedString>) { self.0.state.borrow_mut().recovery_lines = value; }
    pub fn on_choose_input(&self, f: impl Fn() + 'static) { self.0.callbacks.borrow_mut().choose_input = Some(Rc::new(f)); }
    pub fn invoke_choose_input(&self) { let f = self.0.callbacks.borrow().choose_input.clone(); if let Some(f) = f { f(); } }
    pub fn on_choose_input_folder(&self, f: impl Fn() + 'static) { self.0.callbacks.borrow_mut().choose_input_folder = Some(Rc::new(f)); }
    pub fn invoke_choose_input_folder(&self) { let f = self.0.callbacks.borrow().choose_input_folder.clone(); if let Some(f) = f { f(); } }
    pub fn on_remove_input(&self, f: impl Fn(i32) + 'static) { self.0.callbacks.borrow_mut().remove_input = Some(Rc::new(f)); }
    pub fn invoke_remove_input(&self, arg: i32) { let f = self.0.callbacks.borrow().remove_input.clone(); if let Some(f) = f { f(arg); } }
    pub fn on_clear_input(&self, f: impl Fn() + 'static) { self.0.callbacks.borrow_mut().clear_input = Some(Rc::new(f)); }
    pub fn invoke_clear_input(&self) { let f = self.0.callbacks.borrow().clear_input.clone(); if let Some(f) = f { f(); } }
    pub fn on_choose_patches(&self, f: impl Fn() + 'static) { self.0.callbacks.borrow_mut().choose_patches = Some(Rc::new(f)); }
    pub fn invoke_choose_patches(&self) { let f = self.0.callbacks.borrow().choose_patches.clone(); if let Some(f) = f { f(); } }
    pub fn on_choose_patch_folder(&self, f: impl Fn() + 'static) { self.0.callbacks.borrow_mut().choose_patch_folder = Some(Rc::new(f)); }
    pub fn invoke_choose_patch_folder(&self) { let f = self.0.callbacks.borrow().choose_patch_folder.clone(); if let Some(f) = f { f(); } }
    pub fn on_remove_patch(&self, f: impl Fn(i32) + 'static) { self.0.callbacks.borrow_mut().remove_patch = Some(Rc::new(f)); }
    pub fn invoke_remove_patch(&self, arg: i32) { let f = self.0.callbacks.borrow().remove_patch.clone(); if let Some(f) = f { f(arg); } }
    pub fn on_clear_patches(&self, f: impl Fn() + 'static) { self.0.callbacks.borrow_mut().clear_patches = Some(Rc::new(f)); }
    pub fn invoke_clear_patches(&self) { let f = self.0.callbacks.borrow().clear_patches.clone(); if let Some(f) = f { f(); } }
    pub fn on_choose_output(&self, f: impl Fn() + 'static) { self.0.callbacks.borrow_mut().choose_output = Some(Rc::new(f)); }
    pub fn invoke_choose_output(&self) { let f = self.0.callbacks.borrow().choose_output.clone(); if let Some(f) = f { f(); } }
    pub fn on_choose_title_icon(&self, f: impl Fn() + 'static) { self.0.callbacks.borrow_mut().choose_title_icon = Some(Rc::new(f)); }
    pub fn invoke_choose_title_icon(&self) { let f = self.0.callbacks.borrow().choose_title_icon.clone(); if let Some(f) = f { f(); } }
    pub fn on_analyze_title(&self, f: impl Fn() + 'static) { self.0.callbacks.borrow_mut().analyze_title = Some(Rc::new(f)); }
    pub fn invoke_analyze_title(&self) { let f = self.0.callbacks.borrow().analyze_title.clone(); if let Some(f) = f { f(); } }
    pub fn on_analyze_patch(&self, f: impl Fn() + 'static) { self.0.callbacks.borrow_mut().analyze_patch = Some(Rc::new(f)); }
    pub fn invoke_analyze_patch(&self) { let f = self.0.callbacks.borrow().analyze_patch.clone(); if let Some(f) = f { f(); } }
    pub fn on_analyze_extract(&self, f: impl Fn() + 'static) { self.0.callbacks.borrow_mut().analyze_extract = Some(Rc::new(f)); }
    pub fn invoke_analyze_extract(&self) { let f = self.0.callbacks.borrow().analyze_extract.clone(); if let Some(f) = f { f(); } }
    pub fn on_analyze_package(&self, f: impl Fn() + 'static) { self.0.callbacks.borrow_mut().analyze_package = Some(Rc::new(f)); }
    pub fn invoke_analyze_package(&self) { let f = self.0.callbacks.borrow().analyze_package.clone(); if let Some(f) = f { f(); } }
    pub fn on_stop_analyze(&self, f: impl Fn() + 'static) { self.0.callbacks.borrow_mut().stop_analyze = Some(Rc::new(f)); }
    pub fn invoke_stop_analyze(&self) { let f = self.0.callbacks.borrow().stop_analyze.clone(); if let Some(f) = f { f(); } }
    pub fn on_toggle_extract_row(&self, f: impl Fn(i32) + 'static) { self.0.callbacks.borrow_mut().toggle_extract_row = Some(Rc::new(f)); }
    pub fn invoke_toggle_extract_row(&self, arg: i32) { let f = self.0.callbacks.borrow().toggle_extract_row.clone(); if let Some(f) = f { f(arg); } }
    pub fn on_select_tab(&self, f: impl Fn(i32) + 'static) { self.0.callbacks.borrow_mut().select_tab = Some(Rc::new(f)); }
    pub fn invoke_select_tab(&self, arg: i32) { let f = self.0.callbacks.borrow().select_tab.clone(); if let Some(f) = f { f(arg); } }
    pub fn on_start_operation(&self, f: impl Fn(i32) + 'static) { self.0.callbacks.borrow_mut().start_operation = Some(Rc::new(f)); }
    pub fn invoke_start_operation(&self, arg: i32) { let f = self.0.callbacks.borrow().start_operation.clone(); if let Some(f) = f { f(arg); } }
    pub fn on_stop_operation(&self, f: impl Fn() + 'static) { self.0.callbacks.borrow_mut().stop_operation = Some(Rc::new(f)); }
    pub fn invoke_stop_operation(&self) { let f = self.0.callbacks.borrow().stop_operation.clone(); if let Some(f) = f { f(); } }
    pub fn on_clear_log(&self, f: impl Fn() + 'static) { self.0.callbacks.borrow_mut().clear_log = Some(Rc::new(f)); }
    pub fn invoke_clear_log(&self) { let f = self.0.callbacks.borrow().clear_log.clone(); if let Some(f) = f { f(); } }
    pub fn on_reset_current(&self, f: impl Fn() + 'static) { self.0.callbacks.borrow_mut().reset_current = Some(Rc::new(f)); }
    pub fn invoke_reset_current(&self) { let f = self.0.callbacks.borrow().reset_current.clone(); if let Some(f) = f { f(); } }
    pub fn on_exit_app(&self, f: impl Fn() + 'static) { self.0.callbacks.borrow_mut().exit_app = Some(Rc::new(f)); }
    pub fn invoke_exit_app(&self) { let f = self.0.callbacks.borrow().exit_app.clone(); if let Some(f) = f { f(); } }
    pub fn on_show_about(&self, f: impl Fn() + 'static) { self.0.callbacks.borrow_mut().show_about = Some(Rc::new(f)); }
    pub fn invoke_show_about(&self) { let f = self.0.callbacks.borrow().show_about.clone(); if let Some(f) = f { f(); } }
    pub fn on_popup_response(&self, f: impl Fn(bool) + 'static) { self.0.callbacks.borrow_mut().popup_response = Some(Rc::new(f)); }
    pub fn invoke_popup_response(&self, arg: bool) { let f = self.0.callbacks.borrow().popup_response.clone(); if let Some(f) = f { f(arg); } }
    pub fn on_open_updates(&self, f: impl Fn() + 'static) { self.0.callbacks.borrow_mut().open_updates = Some(Rc::new(f)); }
    pub fn invoke_open_updates(&self) { let f = self.0.callbacks.borrow().open_updates.clone(); if let Some(f) = f { f(); } }
    pub fn on_show_recovery(&self, f: impl Fn() + 'static) { self.0.callbacks.borrow_mut().show_recovery = Some(Rc::new(f)); }
    pub fn invoke_show_recovery(&self) { let f = self.0.callbacks.borrow().show_recovery.clone(); if let Some(f) = f { f(); } }
    pub fn on_refresh_recovery(&self, f: impl Fn() + 'static) { self.0.callbacks.borrow_mut().refresh_recovery = Some(Rc::new(f)); }
    pub fn invoke_refresh_recovery(&self) { let f = self.0.callbacks.borrow().refresh_recovery.clone(); if let Some(f) = f { f(); } }
    pub fn on_choose_recovery_root(&self, f: impl Fn() + 'static) { self.0.callbacks.borrow_mut().choose_recovery_root = Some(Rc::new(f)); }
    pub fn invoke_choose_recovery_root(&self) { let f = self.0.callbacks.borrow().choose_recovery_root.clone(); if let Some(f) = f { f(); } }
}
