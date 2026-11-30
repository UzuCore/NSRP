use super::*;
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use std::{collections::VecDeque, ffi::OsString, os::windows::ffi::OsStringExt, path::PathBuf};
use windows::Win32::{
    Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM},
    Graphics::Dwm::{DWMWA_CAPTION_COLOR, DWMWA_USE_IMMERSIVE_DARK_MODE, DwmSetWindowAttribute},
    UI::{
        Shell::{
            DefSubclassProc, DragAcceptFiles, DragFinish, DragQueryFileW, DragQueryPoint, HDROP,
            RemoveWindowSubclass, SetWindowSubclass,
        },
        WindowsAndMessaging::{GetClientRect, GetCursorPos, WM_DROPFILES, WM_NCDESTROY},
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
}
impl ShellBridge {
    pub(super) fn attach(handle: &impl HasWindowHandle, ctx: &egui::Context) -> Option<Self> {
        let hwnd = hwnd(handle)?;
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
        Some(Self { hwnd })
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
pub(super) fn cursor_position(handle: &impl HasWindowHandle, scale: f32) -> Option<(i32, i32)> {
    let hwnd = hwnd(handle)?;
    let mut point = POINT::default();
    unsafe {
        GetCursorPos(&mut point).ok()?;
        if ScreenToClient(hwnd.0, &raw mut point) == 0 {
            return None;
        }
    }
    client_position(hwnd, point, scale)
}
fn receive(hwnd: HWND, drop: HDROP, scale: f32) -> Option<crate::NativeDropPayload> {
    let mut point = POINT::default();
    if !unsafe { DragQueryPoint(drop, &mut point) }.as_bool() {
        return None;
    }
    let (x, y) = client_position(hwnd, point, scale)?;
    let count = unsafe { DragQueryFileW(drop, u32::MAX, None) };
    if !(1..=MAX_FILES).contains(&count) {
        return None;
    }
    let mut paths = Vec::with_capacity(count as usize);
    for index in 0..count {
        let len = unsafe { DragQueryFileW(drop, index, None) };
        if !(1..=32767).contains(&len) {
            return None;
        }
        let mut buf = vec![0u16; len as usize + 1];
        let written = unsafe { DragQueryFileW(drop, index, Some(&mut buf)) };
        if written != len {
            return None;
        }
        paths.push(PathBuf::from(OsString::from_wide(&buf[..written as usize])));
    }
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
                if state.queue.len() < MAX_QUEUE {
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
