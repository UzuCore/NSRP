use eframe::egui;
use language::StandardListViewItem;
use std::{
    any::Any,
    cell::{Cell, RefCell},
    collections::HashMap,
    marker::PhantomData,
    path::Path,
    rc::{Rc, Weak as RcWeak},
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

mod fonts;
mod view;
#[cfg(windows)]
mod win;
include!("egui_runtime/contract.rs");

pub type SharedString = String;

pub mod language {
    #[derive(Debug, Clone, Default)]
    pub struct StandardListViewItem {
        pub text: String,
    }
    impl From<String> for StandardListViewItem {
        fn from(text: String) -> Self {
            Self { text }
        }
    }
}

pub trait Model<T> {
    fn row_count(&self) -> usize;
    fn row_data(&self, index: usize) -> Option<T>;
    fn as_any(&self) -> &dyn Any;
}
pub struct VecModel<T>(RefCell<Vec<T>>);
impl<T> Default for VecModel<T> {
    fn default() -> Self {
        Self(RefCell::new(Vec::new()))
    }
}
impl<T> From<Vec<T>> for VecModel<T> {
    fn from(rows: Vec<T>) -> Self {
        Self(RefCell::new(rows))
    }
}
impl<T: Clone + 'static> Model<T> for VecModel<T> {
    fn row_count(&self) -> usize {
        self.0.borrow().len()
    }
    fn row_data(&self, index: usize) -> Option<T> {
        self.0.borrow().get(index).cloned()
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}
impl<T> VecModel<T> {
    pub fn extend(&self, rows: impl IntoIterator<Item = T>) {
        self.0.borrow_mut().extend(rows);
    }
    pub fn set_vec(&self, rows: Vec<T>) {
        *self.0.borrow_mut() = rows;
    }
}
pub struct ModelRc<T>(Rc<VecModel<T>>);
impl<T> Clone for ModelRc<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}
impl<T> Default for ModelRc<T> {
    fn default() -> Self {
        Self::new(VecModel::default())
    }
}
impl<T> ModelRc<T> {
    pub fn new(rows: VecModel<T>) -> Self {
        Self(Rc::new(rows))
    }
}
impl<T> std::ops::Deref for ModelRc<T> {
    type Target = VecModel<T>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[derive(Clone, Default)]
pub struct Image(Option<Rc<Picture>>);
struct Picture {
    pixels: RefCell<Option<egui::ColorImage>>,
    texture: RefCell<Option<egui::TextureHandle>>,
}
impl Image {
    pub fn load_from_path(path: &Path) -> anyhow::Result<Self> {
        // Preview only; the original file is passed unchanged to the engine.
        // Bound decoding and upload independently of the original image size.
        let reader = image::ImageReader::open(path)?.with_guessed_format()?;
        let image = reader.decode()?.thumbnail(512, 512).to_rgba8();
        Ok(Self(Some(Rc::new(Picture {
            pixels: RefCell::new(Some(egui::ColorImage::from_rgba_unmultiplied(
                [image.width() as usize, image.height() as usize],
                image.as_raw(),
            ))),
            texture: RefCell::new(None),
        }))))
    }
    fn texture(&self, ctx: &egui::Context) -> Option<egui::TextureHandle> {
        let pic = self.0.as_ref()?;
        let mut slot = pic.texture.borrow_mut();
        if slot.is_none() {
            let pixels = pic.pixels.borrow_mut().take()?;
            *slot = Some(ctx.load_texture("NSRP image", pixels, egui::TextureOptions::LINEAR));
        }
        slot.clone()
    }
}

type Task = Box<dyn FnOnce() + Send>;
struct EventBridge {
    sender: mpsc::Sender<Task>,
    context: Option<egui::Context>,
}
static EVENT_BRIDGE: OnceLock<Mutex<HashMap<u64, EventBridge>>> = OnceLock::new();
static NEXT_ID: AtomicU64 = AtomicU64::new(1);
fn bridge() -> &'static Mutex<HashMap<u64, EventBridge>> {
    EVENT_BRIDGE.get_or_init(|| Mutex::new(HashMap::new()))
}
thread_local! {
    static CURRENT: RefCell<RcWeak<WindowInner>> = const { RefCell::new(RcWeak::new()) };
    static TIMERS: RefCell<Vec<RcWeak<TimerInner>>> = const { RefCell::new(Vec::new()) };
}
struct WindowInner {
    id: u64,
    state: RefCell<UiState>,
    callbacks: RefCell<Callbacks>,
    receiver: RefCell<mpsc::Receiver<Task>>,
    hidden: Cell<bool>,
}
impl Drop for WindowInner {
    fn drop(&mut self) {
        bridge()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.id);
    }
}
pub struct AppWindow(Rc<WindowInner>);
impl AppWindow {
    pub fn new() -> anyhow::Result<Self> {
        let (sender, receiver) = mpsc::channel();
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let inner = Rc::new(WindowInner {
            id,
            state: RefCell::new(UiState::default()),
            callbacks: RefCell::new(Callbacks::default()),
            receiver: RefCell::new(receiver),
            hidden: Cell::new(false),
        });
        CURRENT.with(|current| *current.borrow_mut() = Rc::downgrade(&inner));
        bridge().lock().unwrap_or_else(|e| e.into_inner()).insert(
            id,
            EventBridge {
                sender,
                context: None,
            },
        );
        Ok(Self(inner))
    }
    pub fn window(&self) -> &Self {
        self
    }
    pub fn on_close_requested(&self, f: impl Fn() -> CloseRequestResponse + 'static) {
        self.0.callbacks.borrow_mut().close_requested = Some(Rc::new(f));
    }
    fn close_requested(&self) -> bool {
        let f = self.0.callbacks.borrow().close_requested.clone();
        f.is_none_or(|f| matches!(f(), CloseRequestResponse::HideWindow))
    }
}
pub enum CloseRequestResponse {
    HideWindow,
    KeepWindowShown,
}
pub trait ComponentHandle {
    fn as_weak(&self) -> Weak<AppWindow>;
    fn show(&self) -> anyhow::Result<()>;
    fn hide(&self) -> anyhow::Result<()>;
}
impl ComponentHandle for AppWindow {
    fn as_weak(&self) -> Weak<AppWindow> {
        Weak {
            id: self.0.id,
            _type: PhantomData,
        }
    }
    fn show(&self) -> anyhow::Result<()> {
        self.0.hidden.set(false);
        Ok(())
    }
    fn hide(&self) -> anyhow::Result<()> {
        self.0.hidden.set(true);
        Ok(())
    }
}
// ID-only worker handle. The actual Rc remains on the creating GUI thread.
pub struct Weak<T> {
    id: u64,
    _type: PhantomData<fn() -> T>,
}
impl<T> Clone for Weak<T> {
    fn clone(&self) -> Self {
        Self {
            id: self.id,
            _type: PhantomData,
        }
    }
}
impl Weak<AppWindow> {
    pub fn upgrade(&self) -> Option<AppWindow> {
        CURRENT.with(|slot| {
            slot.borrow()
                .upgrade()
                .filter(|inner| inner.id == self.id)
                .map(AppWindow)
        })
    }
}
pub fn invoke_from_event_loop(
    target: Weak<AppWindow>,
    f: impl FnOnce() + Send + 'static,
) -> anyhow::Result<()> {
    let lock = bridge().lock().unwrap_or_else(|e| e.into_inner());
    let event = lock
        .get(&target.id)
        .ok_or_else(|| anyhow::anyhow!("UI is closed"))?;
    event
        .sender
        .send(Box::new(f))
        .map_err(|_| anyhow::anyhow!("UI is closed"))?;
    let context = event.context.clone();
    drop(lock);
    if let Some(ctx) = context {
        ctx.request_repaint();
    }
    Ok(())
}

pub enum TimerMode {
    Repeated,
}
#[derive(Default)]
pub struct Timer(Rc<TimerInner>);
#[derive(Default)]
struct TimerInner {
    interval: Cell<Duration>,
    deadline: Cell<Option<Instant>>,
    callback: RefCell<Option<Rc<dyn Fn()>>>,
}
impl Timer {
    pub fn start(&self, _mode: TimerMode, duration: Duration, f: impl Fn() + 'static) {
        self.0.interval.set(duration.max(Duration::from_millis(10)));
        self.0
            .deadline
            .set(Some(Instant::now() + self.0.interval.get()));
        *self.0.callback.borrow_mut() = Some(Rc::new(f));
        TIMERS.with(|timers| timers.borrow_mut().push(Rc::downgrade(&self.0)));
    }
}
fn pump_timers(ctx: &egui::Context) {
    let active = TIMERS.with(|timers| {
        let mut timers = timers.borrow_mut();
        timers.retain(|t| t.strong_count() > 0);
        timers
            .iter()
            .filter_map(|t| t.upgrade())
            .collect::<Vec<_>>()
    });
    let now = Instant::now();
    for timer in active {
        if let Some(deadline) = timer.deadline.get() {
            if deadline <= now {
                timer.deadline.set(Some(now + timer.interval.get()));
                let callback = timer.callback.borrow().clone();
                if let Some(f) = callback {
                    f();
                }
            }
            if let Some(next) = timer.deadline.get() {
                ctx.request_repaint_after(next.saturating_duration_since(Instant::now()));
            }
        }
    }
}

pub fn run_event_loop() -> anyhow::Result<()> {
    let app = CURRENT
        .with(|slot| slot.borrow().upgrade())
        .ok_or_else(|| anyhow::anyhow!("no window"))?;
    let title = format!("NSRP  {}", app.state.borrow().app_version);
    let options = eframe::NativeOptions {
        renderer: eframe::Renderer::Glow,
        system_font_fallback: false,
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1400.0, 760.0])
            .with_min_inner_size([800.0, 520.0])
            .with_drag_and_drop(!cfg!(windows))
            .with_icon(window_icon()),
        ..Default::default()
    };
    eframe::run_native(
        &title,
        options,
        Box::new(move |cc| {
            let mut lock = bridge().lock().unwrap_or_else(|e| e.into_inner());
            if let Some(event) = lock.get_mut(&app.id) {
                event.context = Some(cc.egui_ctx.clone());
            }
            drop(lock);
            cc.egui_ctx.set_visuals(egui::Visuals::light());
            fonts::install(&cc.egui_ctx);
            let mut view = view::View::new(AppWindow(app), &cc.egui_ctx);
            #[cfg(windows)]
            view.attach_windows(cc);
            Ok(Box::new(view))
        }),
    )
    .map_err(|err| anyhow::anyhow!("egui window: {err}"))
}

fn window_icon() -> egui::IconData {
    let Ok(image) = image::load_from_memory_with_format(
        include_bytes!("../assets/icon.ico"),
        image::ImageFormat::Ico,
    ) else {
        return egui::IconData::default();
    };
    let image = image.to_rgba8();
    egui::IconData {
        width: image.width(),
        height: image.height(),
        rgba: image.into_raw(),
    }
}

#[cfg(test)]
mod preview_tests {
    use super::*;
    #[test]
    fn stage1680_event_bridge_routes_to_owner_and_rejects_closed_window() -> anyhow::Result<()> {
        let first = AppWindow::new()?;
        let first_weak = first.as_weak();
        let (ready, second_weak) = mpsc::channel();
        let (send, receive) = mpsc::channel();
        let worker = std::thread::spawn(move || -> anyhow::Result<()> {
            let second = AppWindow::new()?;
            ready.send(second.as_weak()).unwrap();
            receive.recv_timeout(Duration::from_secs(5))?;
            let task = second
                .0
                .receiver
                .borrow()
                .recv_timeout(Duration::from_secs(5))?;
            task();
            assert_eq!(second.get_status_text(), "second");
            Ok(())
        });
        let second_weak = second_weak.recv_timeout(Duration::from_secs(5))?;
        let target = first_weak.clone();
        invoke_from_event_loop(first_weak.clone(), move || {
            target.upgrade().unwrap().set_status_text("first".into());
        })?;
        let target = second_weak.clone();
        invoke_from_event_loop(second_weak.clone(), move || {
            target.upgrade().unwrap().set_status_text("second".into());
        })?;
        send.send(()).unwrap();
        let task = first
            .0
            .receiver
            .borrow()
            .recv_timeout(Duration::from_secs(5))?;
        task();
        assert_eq!(first.get_status_text(), "first");
        worker.join().unwrap()?;
        assert!(invoke_from_event_loop(second_weak, || panic!("closed target")).is_err());
        invoke_from_event_loop(first_weak, || {})?;
        assert!(first.0.receiver.borrow().try_recv().is_ok());
        Ok(())
    }
    #[test]
    fn preview_bmp_and_png_are_bounded_and_upload_releases_source_pixels() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        for ext in ["bmp", "png"] {
            let path = dir.path().join(format!("large.{ext}"));
            image::RgbImage::from_pixel(1024, 768, image::Rgb([30, 80, 120])).save(&path)?;
            let preview = Image::load_from_path(&path)?;
            let picture = preview.0.as_ref().unwrap();
            assert_eq!(picture.pixels.borrow().as_ref().unwrap().size, [512, 384]);
            let ctx = egui::Context::default();
            let first = preview.texture(&ctx).unwrap();
            assert!(picture.pixels.borrow().is_none());
            assert_eq!(preview.texture(&ctx).unwrap().id(), first.id());
            assert_eq!(image::image_dimensions(&path)?, (1024, 768));
        }
        let icon = window_icon();
        assert!(icon.width > 0 && icon.height > 0);
        assert_eq!(
            icon.rgba.len(),
            icon.width as usize * icon.height as usize * 4
        );
        Ok(())
    }
}
