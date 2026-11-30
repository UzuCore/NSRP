use eframe::egui;
use language::StandardListViewItem;
use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    marker::PhantomData,
    path::Path,
    rc::{Rc, Weak as RcWeak},
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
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
}
impl<T> VecModel<T> {
    pub fn update_row(&self, index: usize, update: impl FnOnce(&mut T)) -> bool {
        let mut rows = self.0.borrow_mut();
        if let Some(row) = rows.get_mut(index) {
            update(row);
            true
        } else {
            false
        }
    }
    /// Retain recent log rows without cloning their strings.
    pub fn extend_history(
        &self,
        incoming: impl IntoIterator<Item = T>,
        high_water: usize,
        retain: usize,
    ) {
        let mut rows = self.0.borrow_mut();
        rows.extend(incoming);
        if rows.len() > high_water {
            let remove = rows.len().saturating_sub(retain.min(high_water));
            rows.drain(..remove);
        }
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
        let mut reader = image::ImageReader::open(path)?.with_guessed_format()?;
        let mut limits = image::Limits::default();
        limits.max_image_width = Some(8192);
        limits.max_image_height = Some(8192);
        limits.max_alloc = Some(128 * 1024 * 1024);
        reader.limits(limits);
        use image::ImageDecoder;
        let decoder = reader.into_decoder()?;
        let (width, height) = decoder.dimensions();
        anyhow::ensure!(
            u64::from(width) * u64::from(height) <= 16 * 1024 * 1024,
            "Preview image exceeds 16 Mi pixels"
        );
        anyhow::ensure!(
            decoder.total_bytes() <= 128 * 1024 * 1024,
            "Preview raster exceeds decode budget"
        );
        let image = image::DynamicImage::from_decoder(decoder)?
            .thumbnail(512, 512)
            .to_rgba8();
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
    wake_pending: std::sync::Arc<AtomicBool>,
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
    wake_pending: std::sync::Arc<AtomicBool>,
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
        let wake_pending = std::sync::Arc::new(AtomicBool::new(false));
        let inner = Rc::new(WindowInner {
            id,
            state: RefCell::new(UiState::default()),
            callbacks: RefCell::new(Callbacks::default()),
            receiver: RefCell::new(receiver),
            wake_pending: wake_pending.clone(),
            hidden: Cell::new(false),
        });
        CURRENT.with(|current| *current.borrow_mut() = Rc::downgrade(&inner));
        bridge().lock().unwrap_or_else(|e| e.into_inner()).insert(
            id,
            EventBridge {
                sender,
                context: None,
                wake_pending,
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
    // Producers wake once per pending burst; clear before receiving so
    // concurrent arrivals cannot lose a repaint. Time-bound each drain
    // as well as its callback count, and never discard a queued callback.
    fn drain_events(&self, ctx: &egui::Context, max_count: usize, budget: Duration) -> usize {
        self.0.wake_pending.store(false, Ordering::Release);
        let start = Instant::now();
        let mut count = 0;
        while count < max_count {
            let task = self.0.receiver.borrow().try_recv();
            let Ok(task) = task else {
                return count;
            };
            task();
            count += 1;
            if start.elapsed() >= budget {
                break;
            }
        }
        ctx.request_repaint();
        count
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
    let context = if event.wake_pending.swap(true, Ordering::AcqRel) {
        None
    } else {
        event.context.clone()
    };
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
        TIMERS.with(|timers| {
            let mut timers = timers.borrow_mut();
            timers.retain(|t| t.strong_count() > 0);
            let weak = Rc::downgrade(&self.0);
            if !timers.iter().any(|t| t.ptr_eq(&weak)) {
                timers.push(weak);
            }
        });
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
            cc.egui_ctx.request_repaint();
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
    fn stage3260_event_burst_order_budget_and_timer_restart() -> anyhow::Result<()> {
        let app = AppWindow::new()?;
        let ctx = egui::Context::default();
        let weak = app.as_weak();
        let order = std::sync::Arc::new(Mutex::new(Vec::new()));
        let worker_order = order.clone();
        std::thread::spawn(move || -> anyhow::Result<()> {
            for i in 0..2048 {
                let order = worker_order.clone();
                invoke_from_event_loop(weak.clone(), move || order.lock().unwrap().push(i))?;
            }
            Ok(())
        })
        .join()
        .unwrap()?;
        assert!(app.0.wake_pending.load(Ordering::Acquire));
        assert_eq!(app.drain_events(&ctx, 512, Duration::ZERO), 1);
        assert_eq!(app.drain_events(&ctx, 100, Duration::from_secs(1)), 100);
        while app.drain_events(&ctx, 512, Duration::from_secs(1)) != 0 {}
        assert_eq!(*order.lock().unwrap(), (0..2048).collect::<Vec<_>>());
        let timer = Timer::default();
        let hits = Rc::new(Cell::new(0));
        for _ in 0..100 {
            let h = hits.clone();
            timer.start(TimerMode::Repeated, Duration::from_secs(1), move || {
                h.set(h.get() + 1)
            });
        }
        TIMERS.with(|timers| {
            assert_eq!(
                timers
                    .borrow()
                    .iter()
                    .filter(|t| t.ptr_eq(&Rc::downgrade(&timer.0)))
                    .count(),
                1
            )
        });
        timer.0.deadline.set(Some(Instant::now()));
        pump_timers(&ctx);
        assert_eq!(hits.get(), 1);
        println!("STAGE3260 events=2048 ordered=true time_budget=true timer_registrations=1");
        Ok(())
    }

    #[test]
    fn stage3261_row_mutation_and_history_retention_are_in_place() {
        let rows = VecModel::from((0..3000).map(|i| Box::new(i)).collect::<Vec<_>>());
        let ptr = {
            let data = rows.0.borrow();
            &*data[501] as *const i32
        };
        rows.extend_history([Box::new(3000)], 3000, 2500);
        assert_eq!(rows.row_count(), 2500);
        assert_eq!(&*rows.0.borrow()[0] as *const i32, ptr);
        assert!(rows.update_row(0, |r| **r = 9999));
        assert!(!rows.update_row(2500, |_| panic!("invalid index")));
        assert_eq!(*rows.0.borrow()[0], 9999);
        assert_eq!(*rows.0.borrow()[2499], 3000);
    }

    #[test]
    fn stage3262_oversized_preview_header_rejected_without_full_raster() -> anyhow::Result<()> {
        // A tiny BMP with an oversized declared raster must be rejected
        // before the decoder attempts a large allocation. No real image or
        // installed icon is changed.
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("oversized.bmp");
        let mut header = vec![0u8; 54];
        header[0..2].copy_from_slice(b"BM");
        header[2..6].copy_from_slice(&54u32.to_le_bytes());
        header[10..14].copy_from_slice(&54u32.to_le_bytes());
        header[14..18].copy_from_slice(&40u32.to_le_bytes());
        header[18..22].copy_from_slice(&32768i32.to_le_bytes());
        header[22..26].copy_from_slice(&32768i32.to_le_bytes());
        header[26..28].copy_from_slice(&1u16.to_le_bytes());
        header[28..30].copy_from_slice(&24u16.to_le_bytes());
        std::fs::write(&path, &header)?;
        assert!(Image::load_from_path(&path).is_err());
        assert_eq!(std::fs::read(&path)?, header);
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
