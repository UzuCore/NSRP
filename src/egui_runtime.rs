use eframe::egui;
use language::StandardListViewItem;
use std::{
    any::Any,
    cell::{Cell, RefCell},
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

mod view;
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
    pixels: egui::ColorImage,
    texture: RefCell<Option<egui::TextureHandle>>,
}
impl Image {
    pub fn load_from_path(path: &Path) -> anyhow::Result<Self> {
        let image = image::open(path)?.to_rgba8();
        Ok(Self(Some(Rc::new(Picture {
            pixels: egui::ColorImage::from_rgba_unmultiplied(
                [image.width() as usize, image.height() as usize],
                image.as_raw(),
            ),
            texture: RefCell::new(None),
        }))))
    }
    fn texture(&self, ctx: &egui::Context) -> Option<egui::TextureHandle> {
        let pic = self.0.as_ref()?;
        let mut slot = pic.texture.borrow_mut();
        Some(
            slot.get_or_insert_with(|| {
                ctx.load_texture(
                    "NSRP image",
                    pic.pixels.clone(),
                    egui::TextureOptions::LINEAR,
                )
            })
            .clone(),
        )
    }
}

type Task = Box<dyn FnOnce() + Send>;
struct EventBridge {
    id: u64,
    sender: mpsc::Sender<Task>,
    context: Option<egui::Context>,
}
static EVENT_BRIDGE: OnceLock<Mutex<Option<EventBridge>>> = OnceLock::new();
static NEXT_ID: AtomicU64 = AtomicU64::new(1);
fn bridge() -> &'static Mutex<Option<EventBridge>> {
    EVENT_BRIDGE.get_or_init(|| Mutex::new(None))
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
        let mut slot = bridge().lock().unwrap_or_else(|e| e.into_inner());
        if slot.as_ref().is_some_and(|x| x.id == self.id) {
            *slot = None;
        }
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
        *bridge().lock().unwrap_or_else(|e| e.into_inner()) = Some(EventBridge {
            id,
            sender,
            context: None,
        });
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
pub fn invoke_from_event_loop(f: impl FnOnce() + Send + 'static) -> anyhow::Result<()> {
    let lock = bridge().lock().unwrap_or_else(|e| e.into_inner());
    let event = lock
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("UI is closed"))?;
    event
        .sender
        .send(Box::new(f))
        .map_err(|_| anyhow::anyhow!("UI is closed"))?;
    if let Some(ctx) = &event.context {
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
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1400.0, 760.0])
            .with_min_inner_size([800.0, 520.0])
            .with_drag_and_drop(true),
        ..Default::default()
    };
    eframe::run_native(
        &title,
        options,
        Box::new(move |cc| {
            let mut lock = bridge().lock().unwrap_or_else(|e| e.into_inner());
            if let Some(event) = lock.as_mut() {
                event.context = Some(cc.egui_ctx.clone());
            }
            drop(lock);
            cc.egui_ctx.set_visuals(egui::Visuals::light());
            Ok(Box::new(view::View::new(AppWindow(app), &cc.egui_ctx)))
        }),
    )
    .map_err(|err| anyhow::anyhow!("egui window: {err}"))
}
