//! Fast-path Windows UI glyphs, with the original full system fallback on demand.
//! Never bundle or modify OS fonts, nor enumerate every installed font at startup
//! merely to render the application's Korean labels.
use eframe::egui::{
    self, FallbackRequest, FontData, FontInsert, FontPriority, FontProvider, InsertFontFamily,
};
use egui_system_font_provider::SystemFontProvider;
use std::sync::{Arc, OnceLock};

#[derive(Default)]
pub(super) struct LazyFonts {
    #[cfg(windows)]
    korean: OnceLock<Option<FontData>>,
    #[cfg(windows)]
    symbols: OnceLock<Option<FontData>>,
    fallback: OnceLock<SystemFontProvider>,
}

#[cfg(windows)]
struct MappedFont {
    map: memmap2::Mmap,
    // Keep the read-only Windows handle open and deny write/delete sharing
    // for the lifetime of this mapping. No copied or bundled font payload.
    _file: std::fs::File,
}
#[cfg(windows)]
impl AsRef<[u8]> for MappedFont {
    fn as_ref(&self) -> &[u8] {
        &self.map
    }
}
#[cfg(windows)]
fn system_font(name: &str) -> Option<FontData> {
    use std::{
        fs::OpenOptions,
        os::windows::fs::{MetadataExt, OpenOptionsExt},
        path::PathBuf,
    };
    // The path is one of the fixed system-font names. Never map a user file.
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetWindowsDirectoryW(buffer: *mut u16, size: u32) -> u32;
    }
    let mut root = [0u16; 32768];
    let len = unsafe { GetWindowsDirectoryW(root.as_mut_ptr(), root.len() as u32) } as usize;
    if len == 0 || len >= root.len() {
        return None;
    }
    use std::os::windows::ffi::OsStringExt;
    let path = PathBuf::from(std::ffi::OsString::from_wide(&root[..len]))
        .join("Fonts")
        .join(name);
    if std::fs::symlink_metadata(&path).ok()?.file_attributes() & 0x400 != 0 {
        return None;
    }
    // FILE_SHARE_READ only: an existing writer prevents opening; future
    // writable/delete handles are denied while the protected map is in use.
    let file = OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(path)
        .ok()?;
    let size = file.metadata().ok()?.len();
    if !(12..=48 * 1024 * 1024).contains(&size) {
        return None;
    }
    // SAFETY: this is an OS-owned, fixed-name font under the actual Windows
    // directory, read-only mapping and handle denying write/delete sharing.
    // Retain the handle until after the mapping has been dropped.
    let map = unsafe { memmap2::MmapOptions::new().len(size as usize).map(&file) }.ok()?;
    skrifa::FontRef::from_index(&map, 0).ok()?;
    Some(FontData::from_blob(
        Arc::new(MappedFont { map, _file: file }),
        0,
    ))
}

#[cfg(windows)]
fn covers(data: &FontData, c: char) -> bool {
    use skrifa::MetadataProvider;
    skrifa::FontRef::from_index(data.bytes(), data.index)
        .ok()
        .and_then(|font| font.charmap().map(c))
        .is_some_and(|id| id.to_u32() != 0)
}
#[cfg(windows)]
fn hangul(c: char) -> bool {
    matches!(c as u32, 0x1100..=0x11ff | 0x3130..=0x318f | 0xa960..=0xa97f | 0xac00..=0xd7ff)
}
#[cfg(windows)]
fn symbols(c: char) -> bool {
    matches!(c as u32, 0x2000..=0x2bff | 0x00d7)
}

impl FontProvider for LazyFonts {
    fn font_for(&self, request: &FallbackRequest<'_>) -> Option<FontInsert> {
        #[cfg(windows)]
        {
            let c = request.cluster.chars().next()?;
            let fast = if hangul(c) {
                self.korean
                    .get_or_init(|| system_font("malgun.ttf"))
                    .as_ref()
                    .map(|d| ("nsrp-system:malgun", d))
            } else if symbols(c) {
                self.symbols
                    .get_or_init(|| system_font("seguisym.ttf"))
                    .as_ref()
                    .map(|d| ("nsrp-system:seguisym", d))
            } else {
                None
            };
            if let Some((name, data)) = fast.filter(|(_, data)| covers(data, c)) {
                return Some(FontInsert {
                    name: name.to_owned(),
                    data: data.clone(),
                    families: vec![InsertFontFamily {
                        family: request.family.clone(),
                        priority: FontPriority::Lowest,
                    }],
                });
            }
        }
        // Rare scripts, CJK fonts chosen by locale, emoji, missing OS optional
        // fonts, and all non-Windows environments retain eframe's normal fallback.
        self.fallback
            .get_or_init(SystemFontProvider::new)
            .font_for(request)
    }
}

pub(super) fn bold_family() -> egui::FontFamily {
    egui::FontFamily::Name("NSRP UI Bold".into())
}

// RichText::strong only changes foreground color in egui. Register real
// Malgun Gothic regular/bold faces, matching the old Windows UI, without
// bundling fonts. Keep fallback families for symbols and missing OS fonts.
pub(super) fn install(ctx: &egui::Context) {
    let installed = egui::Id::unique("nsrp-ui-fonts-installed");
    if ctx.data_mut(|data| data.get_temp::<bool>(installed).unwrap_or(false)) {
        return;
    }
    let mut defs = egui::FontDefinitions::default();
    #[cfg(windows)]
    {
        static REGULAR: OnceLock<Option<FontData>> = OnceLock::new();
        static BOLD: OnceLock<Option<FontData>> = OnceLock::new();
        if let Some(data) = REGULAR.get_or_init(|| system_font("malgun.ttf")) {
            let name = "nsrp-ui:malgun".to_owned();
            defs.font_data.insert(name.clone(), Arc::new(data.clone()));
            defs.families
                .entry(egui::FontFamily::Proportional)
                .or_default()
                .insert(0, name);
        }
        if let Some(data) = BOLD.get_or_init(|| system_font("malgunbd.ttf")) {
            defs.font_data
                .insert("nsrp-ui:malgun-bold".to_owned(), Arc::new(data.clone()));
        }
    }
    let mut bold = defs
        .families
        .get(&egui::FontFamily::Proportional)
        .cloned()
        .unwrap_or_default();
    if defs.font_data.contains_key("nsrp-ui:malgun-bold") {
        bold.insert(0, "nsrp-ui:malgun-bold".to_owned());
    }
    defs.families.insert(bold_family(), bold);
    ctx.set_fonts(defs);
    ctx.add_font_provider(Arc::new(LazyFonts::default()));
    ctx.data_mut(|data| data.insert_temp(installed, true));
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    #[test]
    fn korean_fast_path_has_real_glyphs_and_does_not_enumerate_catalog() {
        let Some(data) = system_font("malgun.ttf") else {
            return;
        };
        let provider = LazyFonts::default();
        for c in "\u{ac00}\u{d55c}\u{ae00}\u{d30c}\u{ce58}".chars() {
            // Keep tests independent of the process locale; a Windows install
            // without the optional font exercises the full fallback instead.
            assert!(covers(&data, c));
            let mut encoded = [0; 4];
            let cluster = c.encode_utf8(&mut encoded);
            let found = provider
                .font_for(&FallbackRequest {
                    cluster,
                    family: &egui::FontFamily::Proportional,
                })
                .unwrap();
            assert_eq!(found.name, "nsrp-system:malgun");
            assert!(provider.fallback.get().is_none());
        }
    }
}
