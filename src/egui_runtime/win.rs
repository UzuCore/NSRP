use super::*;
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use std::{collections::VecDeque, ffi::OsString, os::windows::ffi::OsStringExt, path::PathBuf};
use windows::Win32::{
    Foundation::{HWND, LPARAM, LRESULT, POINT, POINTL, RECT, WPARAM},
    Graphics::Dwm::{DWMWA_CAPTION_COLOR, DWMWA_USE_IMMERSIVE_DARK_MODE, DwmSetWindowAttribute},
    System::{
        Com::{DVASPECT_CONTENT, FORMATETC, IDataObject, STGMEDIUM, TYMED_HGLOBAL},
        Ole::{
            CF_HDROP, DROPEFFECT, DROPEFFECT_COPY, DROPEFFECT_NONE, IDropTarget, IDropTarget_Impl,
            OleInitialize, OleUninitialize, RegisterDragDrop, ReleaseStgMedium, RevokeDragDrop,
        },
        SystemServices::MODIFIERKEYS_FLAGS,
    },
    UI::{
        Shell::{
            DefSubclassProc, DragAcceptFiles, DragFinish, DragQueryFileW, DragQueryPoint, HDROP,
            RemoveWindowSubclass, SetWindowSubclass,
        },
        WindowsAndMessaging::{GetClientRect, WM_DROPFILES, WM_NCDESTROY},
    },
};

const ID: usize = 0x4e535251;
const MAX_FILES: u32 = 32768;
const MAX_QUEUE: usize = 32;
#[link(name = "user32")]
unsafe extern "system" {
    fn ScreenToClient(hwnd: *mut core::ffi::c_void, point: *mut POINT) -> i32;
}

struct State {
    hwnd: HWND,
    scale: f32,
    ctx: egui::Context,
    queue: VecDeque<crate::NativeDropPayload>,
    rejected: bool,
    form_visible: bool,
}
thread_local! {
    static SHELL: RefCell<Option<State>> = const { RefCell::new(None) };
}
pub(super) fn hwnd(handle: &impl HasWindowHandle) -> Option<HWND> {
    let RawWindowHandle::Win32(h) = handle.window_handle().ok()?.as_raw() else {
        return None;
    };
    Some(HWND(h.hwnd.get() as *mut core::ffi::c_void))
}
pub(super) struct ShellBridge {
    hwnd: HWND,
    ole: Option<IDropTarget>,
}
impl ShellBridge {
    pub(super) fn attach(handle: &impl HasWindowHandle, ctx: &egui::Context) -> Option<Self> {
        Self::attach_hwnd(hwnd(handle)?, ctx)
    }
    fn attach_hwnd(hwnd: HWND, ctx: &egui::Context) -> Option<Self> {
        if SHELL.with(|slot| slot.borrow().is_some()) {
            return None;
        }
        if !unsafe { SetWindowSubclass(hwnd, Some(subclass), ID, 0) }.as_bool() {
            return None;
        }
        SHELL.with(|slot| {
            *slot.borrow_mut() = Some(State {
                hwnd,
                scale: ctx.pixels_per_point(),
                ctx: ctx.clone(),
                queue: VecDeque::new(),
                rejected: false,
                form_visible: true,
            })
        });
        unsafe {
            DragAcceptFiles(hwnd, true);
            let dark: i32 = 0;
            let color: u32 = 0x00f3f3f3;
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_USE_IMMERSIVE_DARK_MODE,
                (&dark as *const i32).cast(),
                4,
            );
            let _ =
                DwmSetWindowAttribute(hwnd, DWMWA_CAPTION_COLOR, (&color as *const u32).cast(), 4);
        }
        // Winit OLE registration is disabled for this window; own one target.
        // If COM is unavailable, the independent Shell HDROP bridge remains.
        let ole = if unsafe { OleInitialize(None) }.is_ok() {
            let target: IDropTarget = OleTarget {
                hwnd,
                generation: Cell::new(None),
            }
            .into();
            if unsafe { RegisterDragDrop(hwnd, &target) }.is_ok() {
                Some(target)
            } else {
                unsafe { OleUninitialize() };
                None
            }
        } else {
            None
        };
        Some(Self { hwnd, ole })
    }
    pub(super) fn ole_available(&self) -> bool {
        self.ole.is_some()
    }
    pub(super) fn set_form_visible(&self, visible: bool) {
        SHELL.with(|slot| {
            if let Some(state) = slot.borrow_mut().as_mut().filter(|s| s.hwnd == self.hwnd) {
                state.form_visible = visible;
                if !visible {
                    state.queue.clear();
                }
            }
        });
    }
    pub(super) fn drain(&self, scale: f32) -> (Vec<crate::NativeDropPayload>, bool) {
        SHELL.with(|slot| {
            let mut slot = slot.borrow_mut();
            let Some(state) = slot.as_mut().filter(|s| s.hwnd == self.hwnd) else {
                return (Vec::new(), false);
            };
            state.scale = scale;
            (
                state.queue.drain(..).collect(),
                std::mem::take(&mut state.rejected),
            )
        })
    }
}
impl Drop for ShellBridge {
    fn drop(&mut self) {
        // Revoke while the HWND is still valid; WM_NCDESTROY also revokes
        // when native window destruction precedes the Rust App drop.
        if self.ole.take().is_some() {
            unsafe {
                let _ = RevokeDragDrop(self.hwnd);
                OleUninitialize();
            }
        }
        let active = SHELL.with(|slot| {
            let mut slot = slot.borrow_mut();
            if slot.as_ref().is_some_and(|s| s.hwnd == self.hwnd) {
                *slot = None;
                true
            } else {
                false
            }
        });
        if active {
            unsafe {
                DragAcceptFiles(self.hwnd, false);
                let _ = RemoveWindowSubclass(self.hwnd, Some(subclass), ID);
            }
        }
    }
}
struct DropHandle(HDROP);
impl Drop for DropHandle {
    fn drop(&mut self) {
        unsafe { DragFinish(self.0) };
    }
}
fn client_position(hwnd: HWND, point: POINT, scale: f32) -> Option<(i32, i32)> {
    let mut bounds = RECT::default();
    unsafe {
        GetClientRect(hwnd, &mut bounds).ok()?;
    }
    crate::drop_support::bounded_client_physical_to_logical(
        point.x,
        point.y,
        bounds.right - bounds.left,
        bounds.bottom - bounds.top,
        scale,
    )
    .filter(|(x, y)| (0..1400).contains(x) && (0..760).contains(y))
}
fn screen_position(hwnd: HWND, point: POINTL, scale: f32) -> Option<(i32, i32)> {
    let mut point = POINT {
        x: point.x,
        y: point.y,
    };
    if unsafe { ScreenToClient(hwnd.0, &raw mut point) } == 0 {
        return None;
    }
    client_position(hwnd, point, scale)
}
fn paths_from_hdrop(drop: HDROP) -> Option<Vec<PathBuf>> {
    let count = unsafe { DragQueryFileW(drop, u32::MAX, None) };
    if !(1..=MAX_FILES).contains(&count) {
        return None;
    }
    let mut paths = Vec::with_capacity(count as usize);
    let mut total = 0usize;
    for index in 0..count {
        let len = unsafe { DragQueryFileW(drop, index, None) };
        if !(1..=32767).contains(&len) {
            return None;
        }
        total = total.checked_add(len as usize + 1)?;
        if total > 4 * 1024 * 1024 {
            return None;
        }
        let mut buffer = vec![0u16; len as usize + 1];
        let written = unsafe { DragQueryFileW(drop, index, Some(&mut buffer)) };
        if written != len {
            return None;
        }
        paths.push(PathBuf::from(OsString::from_wide(
            &buffer[..written as usize],
        )));
    }
    Some(paths)
}
fn format() -> FORMATETC {
    FORMATETC {
        cfFormat: CF_HDROP.0,
        dwAspect: DVASPECT_CONTENT.0,
        lindex: -1,
        tymed: TYMED_HGLOBAL.0 as u32,
        ..Default::default()
    }
}
struct Medium(STGMEDIUM);
impl Drop for Medium {
    fn drop(&mut self) {
        unsafe {
            ReleaseStgMedium(&raw mut self.0);
        }
    }
}
fn read_data(data: &IDataObject) -> Option<Vec<PathBuf>> {
    let medium = Medium(unsafe { data.GetData(&format()).ok()? });
    if medium.0.tymed != TYMED_HGLOBAL.0 as u32 {
        return None;
    }
    let handle = unsafe { medium.0.u.hGlobal };
    if handle.is_invalid() {
        return None;
    }
    // COM owns this HDROP via STGMEDIUM. Never DragFinish it.
    paths_from_hdrop(HDROP(handle.0))
}
fn active_drop(hwnd: HWND, pt: POINTL) -> Option<(i32, i32, u64)> {
    let app = CURRENT
        .with(|slot| slot.try_borrow().ok()?.upgrade())
        .map(AppWindow)?;
    if app.get_busy()
        || crate::ui_has_background_analysis(&app)
        || app.get_popup_open()
        || app.get_about_open()
        || app.get_recovery_open()
    {
        return None;
    }
    SHELL.with(|slot| {
        let slot = slot.try_borrow().ok()?;
        let state = slot.as_ref().filter(|s| s.hwnd == hwnd && s.form_visible)?;
        let (x, y) = screen_position(hwnd, pt, state.scale)?;
        Some((x, y, crate::DROP_CONTEXT_GENERATION.load(Ordering::SeqCst)))
    })
}
#[windows::core::implement(IDropTarget)]
struct OleTarget {
    hwnd: HWND,
    generation: Cell<Option<u64>>,
}
impl IDropTarget_Impl for OleTarget_Impl {
    fn DragEnter(
        &self,
        data: windows::core::Ref<'_, IDataObject>,
        _keys: MODIFIERKEYS_FLAGS,
        pt: &POINTL,
        effect: *mut DROPEFFECT,
    ) -> windows::core::Result<()> {
        self.generation.set(None);
        if effect.is_null() {
            return Ok(());
        }
        let copy = unsafe { (*effect).0 & DROPEFFECT_COPY.0 != 0 };
        unsafe {
            *effect = DROPEFFECT_NONE;
        }
        if copy
            && let Some(data) = data.as_ref()
            && unsafe { data.QueryGetData(&format()) }.is_ok()
            && let Some((_, _, generation)) = active_drop(self.hwnd, *pt)
        {
            self.generation.set(Some(generation));
            unsafe {
                *effect = DROPEFFECT_COPY;
            }
        }
        Ok(())
    }
    fn DragOver(
        &self,
        _keys: MODIFIERKEYS_FLAGS,
        pt: &POINTL,
        effect: *mut DROPEFFECT,
    ) -> windows::core::Result<()> {
        if !effect.is_null() {
            let allowed = unsafe { (*effect).0 & DROPEFFECT_COPY.0 != 0 }
                && active_drop(self.hwnd, *pt)
                    .is_some_and(|(_, _, g)| self.generation.get() == Some(g));
            unsafe {
                *effect = if allowed {
                    DROPEFFECT_COPY
                } else {
                    DROPEFFECT_NONE
                };
            }
        }
        Ok(())
    }
    fn DragLeave(&self) -> windows::core::Result<()> {
        self.generation.set(None);
        Ok(())
    }
    fn Drop(
        &self,
        data: windows::core::Ref<'_, IDataObject>,
        _keys: MODIFIERKEYS_FLAGS,
        pt: &POINTL,
        effect: *mut DROPEFFECT,
    ) -> windows::core::Result<()> {
        let expected = self.generation.take();
        if effect.is_null() {
            return Ok(());
        }
        let copy = unsafe { (*effect).0 & DROPEFFECT_COPY.0 != 0 };
        unsafe {
            *effect = DROPEFFECT_NONE;
        }
        if !copy {
            return Ok(());
        }
        let Some((x, y, generation)) = active_drop(self.hwnd, *pt) else {
            return Ok(());
        };
        if expected != Some(generation) {
            return Ok(());
        }
        // Do not hold the thread-local UI borrow while invoking source COM.
        let Some(paths) = data.as_ref().and_then(read_data) else {
            return Ok(());
        };
        if crate::DROP_CONTEXT_GENERATION.load(Ordering::SeqCst) != generation {
            return Ok(());
        }
        let accepted = SHELL.with(|slot| {
            let Ok(mut slot) = slot.try_borrow_mut() else {
                return false;
            };
            let Some(state) = slot
                .as_mut()
                .filter(|s| s.hwnd == self.hwnd && s.form_visible && s.queue.len() < MAX_QUEUE)
            else {
                return false;
            };
            state.queue.push_back(crate::NativeDropPayload {
                paths,
                x,
                y,
                context_generation: generation,
            });
            state.ctx.request_repaint();
            true
        });
        if accepted {
            unsafe {
                *effect = DROPEFFECT_COPY;
            }
        }
        Ok(())
    }
}
fn receive(hwnd: HWND, drop: HDROP, scale: f32) -> Option<crate::NativeDropPayload> {
    let mut point = POINT::default();
    if !unsafe { DragQueryPoint(drop, &mut point) }.as_bool() {
        return None;
    }
    let (x, y) = client_position(hwnd, point, scale)?;
    let paths = paths_from_hdrop(drop)?;
    Some(crate::NativeDropPayload {
        paths,
        x,
        y,
        context_generation: crate::DROP_CONTEXT_GENERATION.load(Ordering::SeqCst),
    })
}
unsafe extern "system" fn subclass(
    hwnd: HWND,
    msg: u32,
    w: WPARAM,
    l: LPARAM,
    _id: usize,
    _data: usize,
) -> LRESULT {
    if msg == WM_DROPFILES {
        // Own the Shell allocation exactly once, even on rejected coordinates
        // or a stale window. Never interpret non-client/title bar drops.
        let drop = DropHandle(HDROP(w.0 as *mut core::ffi::c_void));
        SHELL.with(|slot| {
            if let Ok(mut slot) = slot.try_borrow_mut()
                && let Some(state) = slot.as_mut().filter(|s| s.hwnd == hwnd)
            {
                if state.form_visible && state.queue.len() < MAX_QUEUE {
                    if let Some(payload) = receive(hwnd, drop.0, state.scale) {
                        state.queue.push_back(payload);
                    } else {
                        state.rejected = true;
                    }
                } else {
                    state.rejected = true;
                }
                state.ctx.request_repaint();
            }
        });
        return LRESULT(0);
    }
    if msg == WM_NCDESTROY {
        unsafe {
            let _ = RevokeDragDrop(hwnd);
        }
        SHELL.with(|slot| {
            if let Ok(mut slot) = slot.try_borrow_mut()
                && slot.as_ref().is_some_and(|s| s.hwnd == hwnd)
            {
                *slot = None;
            }
        });
        unsafe {
            let _ = RemoveWindowSubclass(hwnd, Some(subclass), ID);
        }
    }
    unsafe { DefSubclassProc(hwnd, msg, w, l) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::{
        Win32::{
            Graphics::Gdi::ClientToScreen,
            UI::{
                Shell::{
                    Common::ITEMIDLIST, ILCreateFromPathW, ILFindLastID, ILFree, SHCreateDataObject,
                },
                WindowsAndMessaging::{CreateWindowExW, DestroyWindow, WINDOW_EX_STYLE, WS_POPUP},
            },
        },
        core::{PCWSTR, w},
    };
    struct OwnedWindow(HWND);
    impl Drop for OwnedWindow {
        fn drop(&mut self) {
            unsafe {
                let _ = DestroyWindow(self.0);
            }
        }
    }
    struct Pidl(*mut ITEMIDLIST);
    impl Drop for Pidl {
        fn drop(&mut self) {
            unsafe {
                ILFree(Some(self.0));
            }
        }
    }
    fn pidl(path: &std::path::Path) -> anyhow::Result<Pidl> {
        use std::os::windows::ffi::OsStrExt;
        let wide = path
            .as_os_str()
            .encode_wide()
            .chain([0])
            .collect::<Vec<_>>();
        let p = unsafe { ILCreateFromPathW(PCWSTR(wide.as_ptr())) };
        anyhow::ensure!(!p.is_null(), "Shell did not parse fixture path");
        Ok(Pidl(p))
    }

    #[test]
    fn ole_registered_window_accepts_real_shell_data_and_rejects_stale_or_outside()
    -> anyhow::Result<()> {
        let root = tempfile::tempdir()?;
        let a = root.path().join("sample-a.nsp");
        let b = root.path().join("sample-b.nsp");
        std::fs::write(&a, b"a")?;
        std::fs::write(&b, b"b")?;
        let app = AppWindow::new()?;
        app.set_selected_tab(4);
        // Own a real but invisible native window; no mouse motion or desktop
        // interference. Shell supplies an actual IDataObject, not a mock.
        let window = OwnedWindow(unsafe {
            CreateWindowExW(
                WINDOW_EX_STYLE(0),
                w!("STATIC"),
                w!("NSRP OLE test"),
                WS_POPUP,
                50,
                50,
                1400,
                760,
                None,
                None,
                None,
                None,
            )?
        });
        let ctx = egui::Context::default();
        let bridge = ShellBridge::attach_hwnd(window.0, &ctx)
            .ok_or_else(|| anyhow::anyhow!("subclass install failed"))?;
        anyhow::ensure!(bridge.ole_available(), "RegisterDragDrop failed");
        let target = bridge.ole.as_ref().unwrap();
        let a_id = pidl(&a)?;
        let b_id = pidl(&b)?;
        let parent = pidl(root.path())?;
        let ids = [
            unsafe { ILFindLastID(a_id.0) } as *const ITEMIDLIST,
            unsafe { ILFindLastID(b_id.0) } as *const ITEMIDLIST,
        ];
        let data: IDataObject =
            unsafe { SHCreateDataObject(Some(parent.0), Some(&ids), None::<&IDataObject>)? };
        anyhow::ensure!(
            unsafe { data.QueryGetData(&format()) }.is_ok(),
            "Shell object lacks CF_HDROP"
        );
        let files = read_data(&data).ok_or_else(|| anyhow::anyhow!("Shell HDROP read failed"))?;
        // Shell may return a long spelling for a TEMP path that uses
        // an 8.3 alias (e.g. RUNNER~1 on GitHub-hosted Windows). Verify the
        // ordered, resolved paths, not the input spelling.
        let expected = [&a, &b]
            .into_iter()
            .map(std::fs::canonicalize)
            .collect::<std::io::Result<Vec<_>>>()?;
        let resolved = files
            .iter()
            .map(std::fs::canonicalize)
            .collect::<std::io::Result<Vec<_>>>()?;
        assert_eq!(resolved, expected);
        let point = |x, y| {
            let mut p = POINT { x, y };
            assert!(unsafe { ClientToScreen(window.0, &raw mut p) }.as_bool());
            POINTL { x: p.x, y: p.y }
        };
        let mut effect = DROPEFFECT_COPY;
        let keys = MODIFIERKEYS_FLAGS(0);
        unsafe {
            target.DragEnter(&data, keys, point(100, 100), &raw mut effect)?;
            assert_eq!(effect, DROPEFFECT_COPY);
            target.DragOver(keys, point(410, 140), &raw mut effect)?;
            assert_eq!(effect, DROPEFFECT_COPY);
            target.Drop(&data, keys, point(410, 140), &raw mut effect)?;
        }
        assert_eq!(effect, DROPEFFECT_COPY);
        let (payloads, rejected) = bridge.drain(1.0);
        assert!(!rejected);
        assert_eq!(payloads.len(), 1);
        assert_eq!((payloads[0].x, payloads[0].y), (410, 140));
        let resolved = payloads[0]
            .paths
            .iter()
            .map(std::fs::canonicalize)
            .collect::<std::io::Result<Vec<_>>>()?;
        assert_eq!(resolved, expected);
        // The native OLE object uses physical pixels, including an
        // application zoom factor. The route remains the same at each DPI.
        for scale in [0.75, 1.25, 1.5, 2.] {
            bridge.drain(scale);
            let mut scaled_effect = DROPEFFECT_COPY;
            let pt = point((400. * scale) as i32, (140. * scale) as i32);
            unsafe {
                target.DragEnter(&data, keys, pt, &raw mut scaled_effect)?;
                assert_eq!(scaled_effect, DROPEFFECT_COPY);
                target.Drop(&data, keys, pt, &raw mut scaled_effect)?;
            }
            assert_eq!(scaled_effect, DROPEFFECT_COPY);
            let (payloads, rejected) = bridge.drain(scale);
            assert!(!rejected);
            assert_eq!(payloads.len(), 1);
            assert_eq!((payloads[0].x, payloads[0].y), (400, 140));
        }
        bridge.drain(1.);
        bridge.set_form_visible(false);
        effect = DROPEFFECT_COPY;
        unsafe {
            target.DragEnter(&data, keys, point(100, 100), &raw mut effect)?;
        }
        assert_eq!(effect, DROPEFFECT_NONE);
        assert!(bridge.drain(1.).0.is_empty());
        bridge.set_form_visible(true);
        effect = DROPEFFECT_COPY;
        unsafe {
            target.DragEnter(&data, keys, point(100, 100), &raw mut effect)?;
        }
        crate::DROP_CONTEXT_GENERATION.fetch_add(1, Ordering::SeqCst);
        unsafe {
            target.Drop(&data, keys, point(410, 140), &raw mut effect)?;
        }
        assert_eq!(effect, DROPEFFECT_NONE);
        assert!(bridge.drain(1.).0.is_empty());
        effect = DROPEFFECT_COPY;
        unsafe {
            target.DragEnter(&data, keys, point(100, 100), &raw mut effect)?;
            target.Drop(&data, keys, point(-5, 5), &raw mut effect)?;
        }
        assert_eq!(effect, DROPEFFECT_NONE);
        assert!(bridge.drain(1.).0.is_empty());
        effect = DROPEFFECT_COPY;
        unsafe {
            target.DragEnter(&data, keys, point(100, 100), &raw mut effect)?;
        }
        app.set_popup_open(true);
        unsafe {
            target.Drop(&data, keys, point(410, 140), &raw mut effect)?;
        }
        assert_eq!(effect, DROPEFFECT_NONE);
        assert!(bridge.drain(1.).0.is_empty());
        // COM medium and IDataObject release before OleUninitialize.
        drop(data);
        drop(bridge);
        println!("OLE_REAL_SHELL_DATA_REGISTERED PASS");
        Ok(())
    }
}
