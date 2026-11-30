//! Verified, conservative Rust XCI card-image writer.
//!
//! The default-game-info layout here was independently checked against
//! three disposable hacbuild v1.1 XCI images. The 0x70-byte encrypted
//! GameCard_Info fixture is not a secret key: it is the constant output of
//! hacbuild for NSRP's bundled public game_info_preset.ini. We only use it
//! when the preset fields match. Independently verified update/normal/logo
//! partitions are supported. Independently verified public PackageID and
//! InitialDataHash overrides preserve the bundled encrypted GameCard_Info.
//! Full bounded public INI presets also reproduce the historical unsigned
//! placeholder-encrypted GameCard_Info. Unqualified capacity/layout gaps
//! are rejected instead of producing malformed or unverified output.
//!
//! Just like hacbuild, this creates a *non-retail-signed* card header. It
//! does not forge a valid Nintendo RSA signature.

use crate::formats::{
    hfs0::{self, Hfs0Index},
    name::validate_container_filename,
};
use anyhow::{Context, Result, bail, ensure};
use sha2::{Digest, Sha256};
use std::{
    borrow::Cow,
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

const ROOT_OFFSET: u64 = 0xF000;
const ROOT_HASH_SIZE: u64 = 0x200;
const HEADER_SIZE: usize = 0x200;
const CARD_2GIB: u64 = 2 * 1024 * 1024 * 1024;
const CARD_4GIB: u64 = 4 * 1024 * 1024 * 1024;
const CARD_8GIB: u64 = 8 * 1024 * 1024 * 1024;
const CARD_16GIB: u64 = 16 * 1024 * 1024 * 1024;
const CARD_32GIB: u64 = 32 * 1024 * 1024 * 1024;
const SYSTEM_FILL_START: u64 = 0x7000;
const SYSTEM_FILL_BYTES: usize = 0x8000;
const GAMECARD_DEFAULT_INFO: &[u8; 0x70] = include_bytes!("default_xci_gamecard_info.bin");
const GAME_INFO_PRESET: &[u8] = include_bytes!("../../bin/game_info_preset.ini");

/// Normalize only independently qualified INI representations. Windows
/// profile APIs also accept UTF-16LE BOM, quoted fields, positive decimal
/// signs and compact or partially separated hex strings. Reject ambiguous
/// duplicates and invalid lengths in consumed fields. Independently
/// verified well-formed unused metadata is ignored like Windows INI APIs.
fn preset_fields(bytes: &[u8]) -> Option<BTreeMap<(String, String), String>> {
    if bytes.len() > 16 * 1024 {
        return None;
    }
    let wide;
    let text = if let Some(utf16) = bytes.strip_prefix(&[0xff, 0xfe]) {
        let (words, remainder) = utf16.as_chunks::<2>();
        if !remainder.is_empty() {
            return None;
        }
        wide = String::from_utf16(
            &words
                .iter()
                .map(|b| u16::from_le_bytes(*b))
                .collect::<Vec<_>>(),
        )
        .ok()?;
        wide.as_str()
    } else {
        std::str::from_utf8(bytes)
            .ok()?
            .trim_start_matches('\u{feff}')
    };
    if text.contains('\0') {
        return None;
    }
    let mut fields = BTreeMap::new();
    let mut sections = HashSet::new();
    let mut section: Option<String> = None;
    for raw in text.lines() {
        let line = raw.trim();
        // Stage402 independent hacbuild references: full-line comments,
        // case-insensitive names and quoted decimal values are equivalent.
        // Inline comments and conflicting fields are not guessed.
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            let name = name.trim().to_ascii_lowercase();
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b' '))
                || !sections.insert(name.clone())
            {
                return None;
            }
            section = Some(name);
            continue;
        }
        let (name, value) = line.split_once('=')?;
        let name = name.trim().to_ascii_lowercase();
        let current = section.as_deref()?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b' '))
        {
            return None;
        }
        // The shipped xci_auto asks for these exact names through
        // GetPrivateProfileString. Unused notes/fields do not participate
        // in a card header, even when they reuse a name in another section.
        let consumed = match current {
            "xci_header" => matches!(
                name.as_str(),
                "packageid" | "initialdatahash" | "kekindex" | "gamecardiv"
            ),
            "gamecard_info" => matches!(
                name.as_str(),
                "version"
                    | "accesscontrolflags"
                    | "readwaittime"
                    | "readwaittime2"
                    | "writewritetime"
                    | "writewritetime2"
                    | "firmwaremode"
                    | "cupversion"
                    | "cupid"
            ),
            _ => false,
        };
        if !consumed {
            continue;
        }
        let mut value = value.trim();
        let quoted = value
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .or_else(|| value.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')));
        if let Some(inner) = quoted {
            value = inner;
        }
        let digits = value.strip_prefix('+').unwrap_or(value);
        let normalized = if matches!(name.as_str(), "gamecardiv" | "initialdatahash") {
            let digits = value.replace('-', "");
            let expected = if name == "gamecardiv" { 32 } else { 64 };
            if digits.len() != expected || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            hex::decode(digits)
                .ok()?
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<Vec<_>>()
                .join("-")
        } else if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
            digits.parse::<u64>().ok()?.to_string()
        } else {
            if quoted.is_some() {
                return None;
            }
            value.to_owned()
        };
        if name.is_empty() || value.is_empty() {
            return None;
        }
        let key = (section.as_ref()?.clone(), name);
        match fields.entry(key) {
            std::collections::btree_map::Entry::Vacant(v) => {
                v.insert(normalized);
            }
            std::collections::btree_map::Entry::Occupied(v) if v.get() == &normalized => {}
            _ => return None,
        }
    }
    (sections.contains("xci_header") && sections.contains("gamecard_info")).then_some(fields)
}

pub(crate) fn is_default_game_info(bytes: &[u8]) -> bool {
    bytes == GAME_INFO_PRESET
        || preset_fields(bytes)
            .is_some_and(|parsed| Some(parsed) == preset_fields(GAME_INFO_PRESET))
}
const PACKAGE_ID: u64 = 10_492_310_773_436_918_493;
const GAMECARD_IV: [u8; 16] = [
    0x6a, 0x6c, 0xca, 0x77, 0x93, 0x17, 0x52, 0x50, 0x4f, 0xf2, 0xa7, 0x48, 0x3c, 0xff, 0x81, 0x8a,
];
const INITIAL_DATA_HASH: [u8; 32] = [
    0x09, 0x47, 0xc7, 0x9d, 0x01, 0xc1, 0x93, 0xb3, 0xc9, 0xa7, 0x70, 0xf6, 0xe6, 0x23, 0x73, 0x4b,
    0xc6, 0x19, 0x18, 0x4a, 0xc4, 0xce, 0x48, 0x8d, 0x6f, 0x07, 0xab, 0xbb, 0xae, 0x53, 0xb9, 0x59,
];

/// Match the upstream hacbuild v1.1 card-size selection: the header's
/// last valid sector, not the total file size, selects the nominal tier.
/// Source: julesontheroad/hacbuild 6a37f1190da31af5314461a83f4b3ebf330e478b,
/// XCIManager.cs:288-306. Independently observed references on both sides
/// of the 2/4/8/16/32 GiB transitions agree with the last-sector rule.
/// Do not assign a 32 GiB card code to an unqualified larger image.
fn verified_card_tier(logical_bytes: u64) -> Option<(u64, u8)> {
    if logical_bytes <= ROOT_OFFSET || !logical_bytes.is_multiple_of(0x200) {
        return None;
    }
    let last_sector_byte = logical_bytes.checked_sub(0x200)?;
    [
        (CARD_2GIB, 0xf8),
        (CARD_4GIB, 0xf0),
        (CARD_8GIB, 0xe0),
        (CARD_16GIB, 0xe1),
        (CARD_32GIB, 0xe2),
    ]
    .into_iter()
    .find(|(capacity, _)| last_sector_byte <= *capacity)
}

pub(crate) fn validate_card_capacity_floor(entries: &[(String, u64)]) -> Result<()> {
    let floor = entries
        .iter()
        .try_fold(ROOT_OFFSET + ROOT_HASH_SIZE, |sum, (_, len)| {
            sum.checked_add(*len)
        })
        .context("XCI capacity estimate overflow")?;
    ensure!(
        floor <= CARD_32GIB + 0x200,
        "XCI content exceeds the maximum validated card capacity"
    );
    Ok(())
}

#[derive(Clone, Copy)]
struct VerifiedHeaderPreset {
    package_id: u64,
    initial_data_hash: [u8; 32],
    kek_index: u8,
    gamecard_iv: [u8; 16],
    encrypted_info: [u8; 0x70],
}

/// Fast path for the default and its independently compared public fields.
fn fixed_header_preset(bytes: &[u8]) -> Option<VerifiedHeaderPreset> {
    if is_default_game_info(bytes) {
        return Some(VerifiedHeaderPreset {
            package_id: PACKAGE_ID,
            initial_data_hash: INITIAL_DATA_HASH,
            kek_index: 0,
            gamecard_iv: GAMECARD_IV,
            encrypted_info: *GAMECARD_DEFAULT_INFO,
        });
    }
    let mut fields = preset_fields(bytes)?;
    let mut default = preset_fields(GAME_INFO_PRESET)?;
    let package_key = ("xci_header".to_owned(), "packageid".to_owned());
    let hash_key = ("xci_header".to_owned(), "initialdatahash".to_owned());
    let kek_key = ("xci_header".to_owned(), "kekindex".to_owned());
    let kek_index: u8 = fields.remove(&kek_key)?.parse().ok()?;
    default.remove(&kek_key)?;
    let package = fields.remove(&package_key)?;
    let hash = fields.remove(&hash_key)?;
    default.remove(&package_key)?;
    default.remove(&hash_key)?;
    if fields != default || package.is_empty() || !package.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let package_id = package.parse().ok()?;
    let mut initial_data_hash = [0; 32];
    let mut parts = hash.split('-');
    for byte in &mut initial_data_hash {
        let part = parts.next()?;
        if part.len() != 2 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        *byte = u8::from_str_radix(part, 16).ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(VerifiedHeaderPreset {
        package_id,
        initial_data_hash,
        kek_index,
        gamecard_iv: GAMECARD_IV,
        encrypted_info: *GAMECARD_DEFAULT_INFO,
    })
}

/// Serialize only the documented hacbuild INI fields. The reserved bytes,
/// update-partition hash and padding stay zero as in the reference layout.
/// No key material is embedded or obtained from another executable.
fn exact_custom_preset(bytes: &[u8]) -> Option<(VerifiedHeaderPreset, [u8; 0x70])> {
    let mut fields = preset_fields(bytes)?;
    let mut pop = |section: &str, name: &str| fields.remove(&(section.to_owned(), name.to_owned()));
    fn hex_bytes<const N: usize>(s: &str) -> Option<[u8; N]> {
        let mut out = [0; N];
        let mut parts = s.split('-');
        for v in &mut out {
            let p = parts.next()?;
            if p.len() != 2 || !p.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            *v = u8::from_str_radix(p, 16).ok()?;
        }
        parts.next().is_none().then_some(out)
    }
    let package_id = pop("xci_header", "packageid")?.parse().ok()?;
    let initial_data_hash = hex_bytes(&pop("xci_header", "initialdatahash")?)?;
    let kek_index = pop("xci_header", "kekindex")?.parse().ok()?;
    let gamecard_iv = hex_bytes(&pop("xci_header", "gamecardiv")?)?;
    let mut plain = [0u8; 0x70];
    let version: u64 = pop("gamecard_info", "version")?.parse().ok()?;
    plain[..8].copy_from_slice(&version.to_le_bytes());
    for (i, name) in [
        "accesscontrolflags",
        "readwaittime",
        "readwaittime2",
        "writewritetime",
        "writewritetime2",
        "firmwaremode",
        "cupversion",
    ]
    .into_iter()
    .enumerate()
    {
        let v: u32 = pop("gamecard_info", name)?.parse().ok()?;
        let at = 8 + 4 * i;
        plain[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }
    let cup_id: u64 = pop("gamecard_info", "cupid")?.parse().ok()?;
    plain[48..56].copy_from_slice(&cup_id.to_le_bytes());
    if !fields.is_empty() {
        return None;
    }
    Some((
        VerifiedHeaderPreset {
            package_id,
            initial_data_hash,
            kek_index,
            gamecard_iv,
            encrypted_info: [0; 0x70],
        },
        plain,
    ))
}

fn encrypt_gamecard_info(plain: &[u8; 0x70], iv: &[u8; 16], key: &[u8]) -> Option<[u8; 0x70]> {
    let mut previous = *iv;
    previous.reverse();
    let mut out = [0u8; 0x70];
    for (src, dst) in plain
        .as_chunks::<16>()
        .0
        .iter()
        .zip(out.as_chunks_mut::<16>().0.iter_mut())
    {
        let mut block = [0u8; 16];
        for i in 0..16 {
            block[i] = src[i] ^ previous[i];
        }
        previous = crate::crypto::aes_ecb_encrypt_block(&block, key).ok()?;
        dst.copy_from_slice(&previous);
    }
    Some(out)
}

/// Use a caller-provided key only if it reproduces the independently
/// observed default ciphertext, binding the key and serialization to the
/// reference. A missing/incorrect key must not silently emit a bogus card.
fn keyed_header_preset(
    bytes: &[u8],
    key: &[u8],
    reference: &[u8; 0x70],
) -> Option<VerifiedHeaderPreset> {
    if key.len() != 16 {
        return None;
    }
    let (baseline, plain) = exact_custom_preset(GAME_INFO_PRESET)?;
    if &encrypt_gamecard_info(&plain, &baseline.gamecard_iv, key)? != reference {
        return None;
    }
    let (mut preset, plain) = exact_custom_preset(bytes)?;
    preset.encrypted_info = encrypt_gamecard_info(&plain, &preset.gamecard_iv, key)?;
    Some(preset)
}

// hacbuild v1.1 uses a publicly documented all-FF compatibility placeholder,
// NOT a retail gamecard key. Its LoadKeys function is not invoked by xci_auto.
// The shipped binary was independently checked with no keys.txt and with two
// artificial keys.txt variants: all produced identical unsigned card bytes.
// Bind the serialization to the existing reference before using the constant.
// No configured production key is read or copied by the native writer.
const HACBUILD_PUBLIC_PLACEHOLDER: [u8; 16] = [0xff; 16];

fn verified_header_preset(bytes: &[u8]) -> Option<VerifiedHeaderPreset> {
    fixed_header_preset(bytes)
        .or_else(|| keyed_header_preset(bytes, &HACBUILD_PUBLIC_PLACEHOLDER, GAMECARD_DEFAULT_INFO))
}

/// Keep the strict, portable parser for the normal profile. The explicit
/// historical XCI profile now resolves the same public INI fields using
/// Windows' profile API, exactly as hacbuild IniFile.cs (MIT) did.
/// There is no executable, .NET runtime, or external builder involved.
pub(crate) fn normalize_build_preset(bytes: &[u8]) -> Result<Cow<'_, [u8]>> {
    #[cfg(all(windows, feature = "legacy-xci-builder"))]
    if verified_header_preset(bytes).is_none() {
        return Ok(Cow::Owned(read_legacy_profile_preset(bytes)?));
    }
    Ok(Cow::Borrowed(bytes))
}

#[cfg(all(windows, feature = "legacy-xci-builder"))]
fn read_legacy_profile_preset(bytes: &[u8]) -> Result<Vec<u8>> {
    use std::os::windows::ffi::OsStrExt;
    // hacbuild IniFile.Read/ReadBytes call the Unicode variant with
    // StringBuilder(255); use the same API and bound. A private filename
    // prevents registry INI mapping or concurrent callers from sharing it.
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetPrivateProfileStringW(
            section: *const u16,
            key: *const u16,
            default: *const u16,
            output: *mut u16,
            size: u32,
            filename: *const u16,
        ) -> u32;
    }
    ensure!(
        !bytes.is_empty() && bytes.len() <= 16 * 1024,
        "Historical XCI preset size is invalid"
    );
    if let Some(wide) = bytes.strip_prefix(&[0xff, 0xfe]) {
        let (words, tail) = wide.as_chunks::<2>();
        ensure!(tail.is_empty(), "Truncated UTF-16 XCI preset");
        let units: Vec<u16> = words.iter().map(|b| u16::from_le_bytes(*b)).collect();
        ensure!(
            !units.contains(&0) && String::from_utf16(&units).is_ok(),
            "Invalid UTF-16 XCI preset"
        );
    } else {
        ensure!(!bytes.contains(&0), "NUL in XCI preset");
    }
    let directory = tempfile::Builder::new()
        .prefix("nsrp_xci_profile_")
        .tempdir()?;
    let path = directory.path().join(format!(
        "nsrp-{}.ini",
        directory
            .path()
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
    ));
    fs::write(&path, bytes)?;
    let absolute = fs::canonicalize(&path)?;
    let filename: Vec<u16> = absolute.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut canonical = String::new();
    for (section, keys) in [
        (
            "XCI_Header",
            &["PackageID", "GamecardIV", "KEKIndex", "InitialDataHash"][..],
        ),
        (
            "GameCard_Info",
            &[
                "Version",
                "AccessControlFlags",
                "ReadWaitTime",
                "ReadWaitTime2",
                "WriteWriteTime",
                "WriteWriteTime2",
                "FirmwareMode",
                "CUPVersion",
                "CUPID",
            ][..],
        ),
    ] {
        let section_wide: Vec<u16> = section.encode_utf16().chain(Some(0)).collect();
        canonical.push_str(&format!("[{section}]\r\n"));
        for key in keys {
            let key_wide: Vec<u16> = key.encode_utf16().chain(Some(0)).collect();
            let mut buffer = [0u16; 255];
            let count = unsafe {
                GetPrivateProfileStringW(
                    section_wide.as_ptr(),
                    key_wide.as_ptr(),
                    [0u16].as_ptr(),
                    buffer.as_mut_ptr(),
                    buffer.len() as u32,
                    filename.as_ptr(),
                )
            } as usize;
            ensure!(
                (1..254).contains(&count),
                "Missing or truncated XCI preset field: {section}.{key}"
            );
            let value = String::from_utf16(&buffer[..count])?;
            let value = if matches!(*key, "GamecardIV" | "InitialDataHash") {
                let compact = value.replace('-', "");
                let expected = if *key == "GamecardIV" { 32 } else { 64 };
                ensure!(
                    compact.len() == expected && compact.bytes().all(|b| b.is_ascii_hexdigit()),
                    "Invalid XCI preset bytes: {key}"
                );
                compact
            } else {
                // UInt32/64.Parse accepts surrounding whitespace, a positive
                // sign, and negative zero. Width is checked by our native
                // header serializer after canonicalization.
                let trimmed = value.trim();
                let parsed = if let Some(negative) = trimmed.strip_prefix('-') {
                    ensure!(
                        !negative.is_empty() && negative.bytes().all(|b| b == b'0'),
                        "Negative XCI preset value: {key}"
                    );
                    0
                } else {
                    let digits = trimmed.strip_prefix('+').unwrap_or(trimmed);
                    ensure!(
                        !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()),
                        "Invalid XCI preset number: {key}"
                    );
                    digits.parse::<u64>()?
                };
                parsed.to_string()
            };
            canonical.push_str(&format!("{key}={value}\r\n"));
        }
    }
    let bytes = canonical.into_bytes();
    ensure!(
        verified_header_preset(&bytes).is_some(),
        "Historical XCI preset is outside validated field bounds"
    );
    Ok(bytes)
}

#[cfg(test)]
fn supports_preset(bytes: &[u8]) -> bool {
    verified_header_preset(bytes).is_some()
}

// Account for the root table, empty partitions, secure index and every
// alignment byte before accepting the default native layout.
fn sector_aligned(bytes: u64) -> Result<u64> {
    bytes
        .checked_add(0x1ff)
        .map(|n| n & !0x1ff)
        .context("XCI alignment overflow")
}

fn partition_layout_size<'a>(entries: impl IntoIterator<Item = (&'a str, u64)>) -> Result<u64> {
    let mut header = 16u64;
    let mut payload = 0u64;
    for (name, size) in entries {
        header = header
            .checked_add(65)
            .and_then(|v| v.checked_add(name.len() as u64))
            .context("XCI secure index size overflow")?;
        payload = sector_aligned(payload)?
            .checked_add(size)
            .context("XCI secure payload size overflow")?;
    }
    let header = sector_aligned(header)?;
    let payload = sector_aligned(payload)?;
    header
        .checked_add(payload)
        .context("XCI partition size overflow")
}

fn default_layout_size<'a>(entries: impl IntoIterator<Item = (&'a str, u64)>) -> Result<u64> {
    let part = partition_layout_size(entries)?;
    ROOT_OFFSET
        .checked_add(0x600)
        .and_then(|v| v.checked_add(part))
        .context("XCI image size overflow")
}

/// Source bytes may live inside an existing NSP or in a standalone file.
/// Native output never materializes a second copy of these NCA bytes.
#[derive(Debug, Clone)]
pub(crate) struct XciSource {
    pub name: String,
    pub path: PathBuf,
    pub offset: u64,
    pub length: u64,
}

/// One validated direct-source layout. The source cache still checks
/// regular-file type, reparse status, bounds, and stable handles when
/// copying; this avoids repeating the entire metadata scan and sort.
pub(crate) struct PreparedDirectXci {
    files: Vec<XciSource>,
    preset: VerifiedHeaderPreset,
    bytes: u64,
}
impl PreparedDirectXci {
    pub(crate) fn size(&self) -> u64 {
        self.bytes
    }
    pub(crate) fn write(&self, staged: &Path, cancel: &AtomicBool) -> Result<()> {
        build_default_xci_verified_files(staged, &self.files, self.preset, cancel)
    }
}
pub(crate) fn prepare_direct_xci(
    sources: &[XciSource],
    game_info: &[u8],
) -> Result<Option<PreparedDirectXci>> {
    let Some(preset) = verified_header_preset(game_info) else {
        return Ok(None);
    };
    let Some(files) = inspect_partition_sources(sources, true)? else {
        return Ok(None);
    };
    let bytes = default_layout_size(files.iter().map(|s| (s.name.as_str(), s.length)))?;
    if verified_card_tier(bytes).is_none() {
        return Ok(None);
    }
    Ok(Some(PreparedDirectXci {
        files,
        preset,
        bytes,
    }))
}

// An independently read-back zero-length HFS0 auxiliary record carries
// SHA256(empty) and has no hash sector. Never interpret empty ROM payloads
// or structured metadata as valid placeholders.
fn permits_empty_auxiliary(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    ![
        ".nca", ".ncz", ".tik", ".cert", ".cnmt", ".nacp", ".npdm", ".pfs0", ".hfs0",
    ]
    .iter()
    .any(|suffix| lower.ends_with(suffix))
}
fn inspect_partition_sources(
    sources: &[XciSource],
    require_nca: bool,
) -> Result<Option<Vec<XciSource>>> {
    if sources.len() > 16_384 {
        return Ok(None);
    }
    let mut files = Vec::with_capacity(sources.len());
    let mut names = HashSet::new();
    let mut nca_count = 0usize;
    let mut source_lengths = HashMap::<&Path, u64>::new();
    for source in sources {
        if source.length == 0 && !permits_empty_auxiliary(&source.name) {
            return Ok(None);
        }
        let length = if let Some(&len) = source_lengths.get(source.path.as_path()) {
            len
        } else {
            let metadata = fs::symlink_metadata(&source.path)?;
            if !metadata.is_file() || metadata.file_type().is_symlink() {
                return Ok(None);
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                if metadata.file_attributes() & 0x400 != 0 {
                    return Ok(None);
                }
            }
            let len = metadata.len();
            source_lengths.insert(source.path.as_path(), len);
            len
        };
        let name = source.name.as_str();
        validate_container_filename(name)?;
        let lower = name.to_ascii_lowercase();
        let is_nca = lower.ends_with(".nca");
        if !names.insert(name.to_lowercase()) {
            bail!("Duplicate XCI secure-partition file: {name}");
        }
        if is_nca {
            nca_count += 1;
        }
        let end = source
            .offset
            .checked_add(source.length)
            .context("XCI 원본 영역 오프셋 오버플로")?;
        ensure!(
            end <= length,
            "XCI 원본 영역이 파일 크기를 벗어났습니다: {name}"
        );
        files.push(source.clone());
    }
    if require_nca && nca_count == 0 {
        return Ok(None);
    }
    // Up to the independently observed 32 GiB tier is permitted only for
    // the verified default card layout.
    files.sort_by_cached_key(|source| source.name.to_ascii_lowercase());
    Ok(Some(files))
}

type PartitionSources = Vec<(String, Vec<XciSource>)>;

fn inspect_supported_layout(
    work_root: &Path,
    game_info: &[u8],
) -> Result<Option<PartitionSources>> {
    if verified_header_preset(game_info).is_none() {
        return Ok(None);
    }
    let mut partitions = Vec::new();
    let mut total = ROOT_OFFSET + ROOT_HASH_SIZE;
    for part in ["update", "normal", "secure", "logo"] {
        let path = work_root.join(part);
        if part == "logo" && !path.exists() {
            continue;
        }
        let Ok(metadata) = fs::symlink_metadata(&path) else {
            return Ok(None);
        };
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Ok(None);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if metadata.file_attributes() & 0x400 != 0 {
                return Ok(None);
            }
        }
        let mut sources = Vec::new();
        for entry in fs::read_dir(&path)? {
            let entry = entry?;
            if sources.len() >= 16_384 {
                return Ok(None);
            }
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                return Ok(None);
            };
            sources.push(XciSource {
                name: name.to_owned(),
                length: fs::symlink_metadata(&path)?.len(),
                path,
                offset: 0,
            });
        }
        let Some(files) = inspect_partition_sources(&sources, part == "secure")? else {
            return Ok(None);
        };

        total = total
            .checked_add(partition_layout_size(
                files
                    .iter()
                    .map(|source| (source.name.as_str(), source.length)),
            )?)
            .context("XCI total layout overflow")?;
        partitions.push((part.to_owned(), files));
    }
    if verified_card_tier(total).is_none() {
        return Ok(None);
    }
    Ok(Some(partitions))
}

/// Check whether native output is proven for this exact format. Call this
/// before attempting to publish; unsupported layouts are rejected.
#[cfg(test)]
pub(crate) fn supports_layout(work_root: &Path, game_info: &[u8]) -> Result<bool> {
    Ok(inspect_supported_layout(work_root, game_info)?.is_some())
}

pub(crate) fn planned_partitioned_layout_size(
    work_root: &Path,
    game_info: &[u8],
) -> Result<Option<u64>> {
    let Some(parts) = inspect_supported_layout(work_root, game_info)? else {
        return Ok(None);
    };
    Ok(Some(parts.iter().try_fold(
        ROOT_OFFSET + ROOT_HASH_SIZE,
        |total, (_, files)| -> Result<u64> {
            total
                .checked_add(partition_layout_size(
                    files
                        .iter()
                        .map(|source| (source.name.as_str(), source.length)),
                )?)
                .context("XCI total layout overflow")
        },
    )?))
}

#[cfg(test)]
pub(crate) fn supports_sources(sources: &[XciSource], game_info: &[u8]) -> Result<bool> {
    Ok(prepare_direct_xci(sources, game_info)?.is_some())
}

/// Virtual secure-partition sources are decoded directly into an XCI stream.
/// Each tuple is the on-card filename and *reconstructed* byte length. This
/// format gate is deliberately the same as the Stage32 native card tier.
pub(crate) struct PreparedVirtualXci<'a> {
    sources: &'a [(String, u64)],
    order: Vec<usize>,
    preset: VerifiedHeaderPreset,
    bytes: u64,
}
impl PreparedVirtualXci<'_> {
    pub(crate) fn size(&self) -> u64 {
        self.bytes
    }
    pub(crate) fn write<F>(&self, staged: &Path, cancel: &AtomicBool, write_entry: F) -> Result<()>
    where
        F: FnMut(usize, &mut File) -> Result<()>,
    {
        write_prepared_virtual_xci(staged, self, cancel, write_entry)
    }
}
pub(crate) fn prepare_virtual_xci<'a>(
    sources: &'a [(String, u64)],
    game_info: &[u8],
) -> Result<Option<PreparedVirtualXci<'a>>> {
    let Some(preset) = verified_header_preset(game_info) else {
        return Ok(None);
    };
    if sources.is_empty() || sources.len() > 16_384 {
        return Ok(None);
    }
    let mut names = HashSet::new();
    let mut ncas = 0usize;
    for (name, length) in sources {
        if *length == 0 && !permits_empty_auxiliary(name) {
            return Ok(None);
        }
        validate_container_filename(name)?;
        if !names.insert(name.to_lowercase()) {
            bail!("Duplicate virtual XCI secure-partition entry: {name}");
        }
        if name.to_ascii_lowercase().ends_with(".nca") {
            ncas += 1;
        }
    }
    if ncas == 0 {
        return Ok(None);
    }
    let mut order = (0..sources.len()).collect::<Vec<_>>();
    order.sort_by_cached_key(|i| sources[*i].0.to_ascii_lowercase());
    let total = default_layout_size(order.iter().map(|&i| (sources[i].0.as_str(), sources[i].1)))?;
    if verified_card_tier(total).is_none() {
        return Ok(None);
    }
    Ok(Some(PreparedVirtualXci {
        sources,
        order,
        preset,
        bytes: total,
    }))
}

pub(crate) fn supports_virtual_sources(
    sources: &[(String, u64)],
    game_info: &[u8],
) -> Result<bool> {
    Ok(prepare_virtual_xci(sources, game_info)?.is_some())
}

/// Exact size estimate for the native writer's disk-space preflight.
#[cfg(test)]
pub(crate) fn planned_default_layout_size(
    sources: &[(String, u64)],
    game_info: &[u8],
) -> Result<Option<u64>> {
    Ok(prepare_virtual_xci(sources, game_info)?.map(|plan| plan.size()))
}

fn write_empty_partition(file: &mut File) -> Result<()> {
    file.write_all(b"HFS0")?;
    file.write_all(&0u32.to_le_bytes())?;
    // The empty 0x200-byte partition encodes the zero-padding as the
    // string-table size; this matches independently generated hacbuild HFS0.
    file.write_all(&0x1F0u32.to_le_bytes())?;
    file.write_all(&0u32.to_le_bytes())?;
    file.write_all(&[0u8; 0x1F0])?;
    Ok(())
}

fn pad_to_sector(file: &mut File) -> Result<()> {
    let position = file.stream_position()?;
    let padding = (0x200 - (position % 0x200)) % 0x200;
    if padding != 0 {
        file.write_all(&[0u8; 0x200][..padding as usize])?;
    }
    Ok(())
}

// A package may contribute many NCA regions. Keep at most eight stable
// read handles and remember their first stamps across eviction. This
// prevents mixing two versions of the same input between member copies.
const XCI_OPEN_SOURCE_LIMIT: usize = 8;
struct StableXciSource {
    path: PathBuf,
    file: File,
    stamp: crate::atomic_file::SourceStamp,
    position: u64,
}
#[derive(Default)]
struct XciSourceCache {
    active: VecDeque<StableXciSource>,
    stamps: HashMap<PathBuf, crate::atomic_file::SourceStamp>,
    #[cfg(test)]
    opens: usize,
    #[cfg(test)]
    seeks: usize,
}
impl XciSourceCache {
    fn copy(
        &mut self,
        file: &mut File,
        source: &XciSource,
        cancel: &AtomicBool,
        buf: &mut [u8],
    ) -> Result<()> {
        ensure!(!cancel.load(Ordering::Relaxed), "XCI copy cancelled");
        let mut entry = if let Some(at) = self.active.iter().position(|s| s.path == source.path) {
            self.active
                .remove(at)
                .context("XCI cache entry disappeared")?
        } else {
            if self.active.len() == XCI_OPEN_SOURCE_LIMIT {
                let old = self
                    .active
                    .pop_front()
                    .context("XCI cache eviction failed")?;
                crate::atomic_file::check_stable_input(&old.path, &old.file, &old.stamp)?;
            }
            let meta = fs::symlink_metadata(&source.path)?;
            ensure!(
                meta.is_file() && !meta.file_type().is_symlink(),
                "XCI source is not a regular file"
            );
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                ensure!(
                    meta.file_attributes() & 0x400 == 0,
                    "XCI source is a reparse point"
                );
            }
            let input = crate::atomic_file::open_stable_input(&source.path)?;
            let stamp = crate::atomic_file::SourceStamp::capture(&input)?;
            if let Some(previous) = self.stamps.get(&source.path) {
                ensure!(
                    *previous == stamp,
                    "XCI source changed between member copies"
                );
            } else {
                self.stamps.insert(source.path.clone(), stamp.clone());
            }
            #[cfg(test)]
            {
                self.opens += 1;
            }
            StableXciSource {
                path: source.path.clone(),
                file: input,
                stamp,
                position: 0,
            }
        };
        ensure!(
            source
                .offset
                .checked_add(source.length)
                .is_some_and(|end| end <= entry.stamp.length),
            "XCI source changed before copy"
        );
        if entry.position != source.offset {
            entry.file.seek(SeekFrom::Start(source.offset))?;
            #[cfg(test)]
            {
                self.seeks += 1;
            }
        }
        let mut copied = 0u64;
        while copied < source.length {
            ensure!(!cancel.load(Ordering::Relaxed), "XCI copy cancelled");
            let chunk = (source.length - copied).min(buf.len() as u64) as usize;
            entry.file.read_exact(&mut buf[..chunk])?;
            file.write_all(&buf[..chunk])?;
            copied += chunk as u64;
        }
        ensure!(!cancel.load(Ordering::Relaxed), "XCI copy cancelled");
        ensure!(
            crate::atomic_file::SourceStamp::capture(&entry.file)? == entry.stamp,
            "XCI source changed during member copy"
        );
        entry.position = source.offset + source.length;
        self.active.push_back(entry);
        Ok(())
    }
    fn finish(self) -> Result<()> {
        for source in self.active {
            crate::atomic_file::check_stable_input(&source.path, &source.file, &source.stamp)?;
        }
        Ok(())
    }
}

fn hash_region<R: Read + Seek>(
    reader: &mut R,
    start: u64,
    length: u64,
    cancel: &AtomicBool,
) -> Result<[u8; 32]> {
    reader.seek(SeekFrom::Start(start))?;
    let mut remaining = length;
    let mut hash = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    while remaining != 0 {
        ensure!(
            !cancel.load(Ordering::Relaxed),
            "XCI verification cancelled"
        );
        let count = remaining.min(buffer.len() as u64) as usize;
        reader.read_exact(&mut buffer[..count])?;
        hash.update(&buffer[..count]);
        remaining -= count as u64;
    }
    Ok(hash.finalize().into())
}

/// Root entries describe HFS0 containers, not individual NCA files. Cover
/// the entire bounded child index, even when it exceeds the first sector.
fn finish_partition_hashes(output: &mut File, end: u64, cancel: &AtomicBool) -> Result<()> {
    let root = Hfs0Index::parse_at(output, ROOT_OFFSET, end)?;
    ensure!(
        root.data_start == ROOT_OFFSET + ROOT_HASH_SIZE,
        "Unexpected XCI root index length"
    );
    for (i, partition) in root.entries.iter().enumerate() {
        let start = root
            .data_start
            .checked_add(partition.offset)
            .context("XCI partition overflow")?;
        let child = Hfs0Index::parse_partition_at(output, start, partition.size, end)?;
        let length = child
            .data_start
            .checked_sub(start)
            .context("XCI child index underflow")?;
        ensure!(
            length >= 0x200 && length.is_multiple_of(0x200),
            "Invalid XCI partition index size"
        );
        let digest = hash_region(output, start, length, cancel)?;
        let record = ROOT_OFFSET + 16 + i as u64 * 64;
        output.seek(SeekFrom::Start(record + 20))?;
        output.write_all(&u32::try_from(length)?.to_le_bytes())?;
        output.seek(SeekFrom::Start(record + 32))?;
        output.write_all(&digest)?;
    }
    Ok(())
}

/// Native leaf records cover a complete physical sector, including real zero
/// alignment padding on short files. Recheck the prefix before publication.
fn verify_native_leaf_hashes(
    reader: &mut File,
    child: &Hfs0Index,
    partition_end: u64,
    cancel: &AtomicBool,
) -> Result<()> {
    let mut sector = [0u8; 0x200];
    for entry in &child.entries {
        ensure!(
            !cancel.load(Ordering::Relaxed),
            "XCI verification cancelled"
        );
        let start = child
            .data_start
            .checked_add(entry.offset)
            .context("XCI leaf offset overflow")?;
        if entry.size == 0 {
            ensure!(
                permits_empty_auxiliary(&entry.name)
                    && entry.hash_target_size == 0
                    && entry.hash == <[u8; 32]>::from(Sha256::digest([]))
                    && start.is_multiple_of(0x200)
                    && start <= partition_end,
                "Invalid empty XCI auxiliary record: {}",
                entry.name
            );
            continue;
        }
        ensure!(
            entry.hash_target_size == 0x200
                && start.is_multiple_of(0x200)
                && start
                    .checked_add(0x200)
                    .is_some_and(|end| end <= partition_end),
            "Native XCI leaf hash sector outside partition: {}",
            entry.name
        );
        reader.seek(SeekFrom::Start(start))?;
        reader.read_exact(&mut sector)?;
        ensure!(
            Sha256::digest(sector).as_slice() == entry.hash,
            "Native XCI leaf hash readback mismatch: {}",
            entry.name
        );
        if entry.size < 0x200 {
            ensure!(
                sector[entry.size as usize..].iter().all(|&byte| byte == 0),
                "Nonzero native XCI short-entry padding: {}",
                entry.name
            );
        }
    }
    Ok(())
}

/// Build inside an exclusively owned staging file, *not* at a user path.
/// The common XCI publisher validates its secure HFS0 and atomically commits.
#[cfg(test)]
pub(crate) fn build_default_xci(
    staged: &Path,
    work_root: &Path,
    cancel: &AtomicBool,
) -> Result<()> {
    build_verified_xci(staged, work_root, GAME_INFO_PRESET, cancel)
}

pub(crate) fn build_verified_xci(
    staged: &Path,
    work_root: &Path,
    game_info: &[u8],
    cancel: &AtomicBool,
) -> Result<()> {
    ensure!(!cancel.load(Ordering::Relaxed), "작업이 중단되었습니다");
    let preset = verified_header_preset(game_info).context("Native XCI preset not supported")?;
    let parts = inspect_supported_layout(work_root, game_info)?
        .context("Native XCI layout not supported")?;
    let names = parts
        .iter()
        .map(|(name, files)| {
            (
                name.clone(),
                files.iter().map(|f| f.name.clone()).collect::<Vec<_>>(),
            )
        })
        .collect::<Vec<_>>();
    let mut buffer = vec![0u8; 1024 * 1024];
    let mut cache = XciSourceCache::default();
    build_partitioned_xci_contents(staged, &names, preset, cancel, |i, j, output| {
        cache.copy(output, &parts[i].1[j], cancel, &mut buffer)
    })?;
    cache.finish()
}

/// Test/reference wrapper for a prepared direct-source layout.
#[cfg(test)]
pub(crate) fn build_default_xci_from_sources(
    staged: &Path,
    sources: &[XciSource],
    game_info: &[u8],
    cancel: &AtomicBool,
) -> Result<()> {
    ensure!(!cancel.load(Ordering::Relaxed), "작업이 중단되었습니다");
    prepare_direct_xci(sources, game_info)?
        .context("Native XCI source layout not supported")?
        .write(staged, cancel)
}

fn build_default_xci_verified_files(
    staged: &Path,
    files: &[XciSource],
    preset: VerifiedHeaderPreset,
    cancel: &AtomicBool,
) -> Result<()> {
    let names = files
        .iter()
        .map(|entry| entry.name.clone())
        .collect::<Vec<_>>();
    // Reuse one heap buffer for all NCA ranges instead of allocating a
    // BufReader and a second 1 MiB buffer for every individual entry.
    let mut buffer = vec![0u8; 1024 * 1024];
    let mut cache = XciSourceCache::default();
    build_default_xci_streamed_contents(staged, &names, preset, cancel, |index, output| {
        cache.copy(output, &files[index], cancel, &mut buffer)
    })?;
    cache.finish()
}

/// Write secure NCA entries directly to the card image, without materializing
/// decoded NCZ files. The entry writer must finish at the exact declared
/// output position; HFS0 hashes are computed *after* it returns, so a
/// verified legacy NCA header can be patched while still in this callback.
#[cfg(test)]
pub(crate) fn build_default_xci_from_virtual_sources<F>(
    staged: &Path,
    sources: &[(String, u64)],
    game_info: &[u8],
    cancel: &AtomicBool,
    write_entry: F,
) -> Result<()>
where
    F: FnMut(usize, &mut File) -> Result<()>,
{
    prepare_virtual_xci(sources, game_info)?
        .context("Native XCI virtual layout not supported")?
        .write(staged, cancel, write_entry)
}
fn write_prepared_virtual_xci<F>(
    staged: &Path,
    plan: &PreparedVirtualXci<'_>,
    cancel: &AtomicBool,
    mut write_entry: F,
) -> Result<()>
where
    F: FnMut(usize, &mut File) -> Result<()>,
{
    let ordered = &plan.order;
    let sources = plan.sources;
    let names = ordered
        .iter()
        .map(|index| sources[*index].0.clone())
        .collect::<Vec<_>>();
    build_default_xci_streamed_contents(staged, &names, plan.preset, cancel, |sorted_index, out| {
        let original_index = ordered[sorted_index];
        let expected_size = sources[original_index].1;
        let start = out.stream_position()?;
        write_entry(original_index, out)?;
        let written = out
            .stream_position()?
            .checked_sub(start)
            .context("Virtual XCI writer moved backwards")?;
        ensure!(
            written == expected_size,
            "Virtual XCI NCA entry size mismatch: {} (expected {expected_size}, got {written})",
            sources[original_index].0
        );
        Ok(())
    })
}

fn build_default_xci_streamed_contents<F>(
    staged: &Path,
    secure_names: &[String],
    preset: VerifiedHeaderPreset,
    cancel: &AtomicBool,
    mut write_entry: F,
) -> Result<()>
where
    F: FnMut(usize, &mut File) -> Result<()>,
{
    let parts = vec![
        ("update".into(), vec![]),
        ("normal".into(), vec![]),
        ("secure".into(), secure_names.to_vec()),
    ];
    build_partitioned_xci_contents(staged, &parts, preset, cancel, |_, i, file| {
        write_entry(i, file)
    })
}

fn build_partitioned_xci_contents<F>(
    staged: &Path,
    parts: &[(String, Vec<String>)],
    preset: VerifiedHeaderPreset,
    cancel: &AtomicBool,
    mut write_entry: F,
) -> Result<()>
where
    F: FnMut(usize, usize, &mut File) -> Result<()>,
{
    ensure!(!cancel.load(Ordering::Relaxed), "작업이 중단되었습니다");
    let mut output = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(staged)
        .context("Native XCI staging-file creation failed")?;

    output.set_len(ROOT_OFFSET)?;
    output.seek(SeekFrom::Start(SYSTEM_FILL_START))?;
    output.write_all(&[0xffu8; SYSTEM_FILL_BYTES])?;
    output.seek(SeekFrom::Start(ROOT_OFFSET))?;

    let partition_names = parts
        .iter()
        .map(|(name, _)| name.clone())
        .collect::<Vec<_>>();
    let mut secure_start = None::<u64>;
    hfs0::build_xci_to_stream(&partition_names, &mut output, cancel, |i, file| {
        let (name, entries) = &parts[i];
        if name == "secure" {
            secure_start = Some(file.stream_position()?);
        }
        if entries.is_empty() {
            write_empty_partition(file)?;
        } else {
            hfs0::build_xci_to_stream(entries, file, cancel, |j, file| write_entry(i, j, file))?;
            pad_to_sector(file)?;
        }
        Ok(())
    })?;
    let end = output.stream_position()?;
    let secure_start = secure_start.context("XCI secure-partition start missing")?;
    let (capacity, card_size_code) =
        verified_card_tier(end).context("Unverified XCI card capacity")?;
    ensure!(
        end > ROOT_OFFSET && end.checked_sub(0x200).is_some_and(|last| last <= capacity),
        "Unverified XCI card capacity"
    );
    ensure!(
        end.is_multiple_of(0x200),
        "Native XCI sector-alignment failure"
    );
    ensure!(
        secure_start.is_multiple_of(0x200),
        "Invalid secure XCI sector alignment"
    );

    finish_partition_hashes(&mut output, end, cancel)?;
    output.seek(SeekFrom::Start(ROOT_OFFSET))?;
    let mut root_header = [0u8; ROOT_HASH_SIZE as usize];
    output.read_exact(&mut root_header)?;
    let root_hash = Sha256::digest(root_header);
    let last_sector = u32::try_from(end.div_ceil(0x200) - 1)?;
    let secure_sector = u32::try_from(secure_start / 0x200)?;
    let mut header = [0u8; HEADER_SIZE];
    // Reference hacbuild also emits a freshly random, invalid RSA signature
    // for each run. It is not a genuine cryptographic gamecard signature.
    getrandom::fill(&mut header[..0x100])
        .map_err(|err| anyhow::anyhow!("XCI signature filler RNG failure: {err}"))?;
    header[0x100..0x104].copy_from_slice(b"HEAD");
    header[0x104..0x108].copy_from_slice(&secure_sector.to_le_bytes());
    header[0x108..0x10c].fill(0xff);
    header[0x10c] = preset.kek_index;
    header[0x10d] = card_size_code;
    header[0x110..0x118].copy_from_slice(&preset.package_id.to_le_bytes());
    header[0x118..0x11c].copy_from_slice(&last_sector.to_le_bytes());
    header[0x120..0x130].copy_from_slice(&preset.gamecard_iv);
    header[0x130..0x138].copy_from_slice(&ROOT_OFFSET.to_le_bytes());
    header[0x138..0x140].copy_from_slice(&ROOT_HASH_SIZE.to_le_bytes());
    header[0x140..0x160].copy_from_slice(&root_hash);
    header[0x160..0x180].copy_from_slice(&preset.initial_data_hash);
    header[0x180..0x184].copy_from_slice(&1u32.to_le_bytes());
    header[0x184..0x188].copy_from_slice(&2u32.to_le_bytes());
    header[0x18c..0x190].copy_from_slice(&secure_sector.to_le_bytes());
    header[0x190..0x200].copy_from_slice(&preset.encrypted_info);
    ensure!(!cancel.load(Ordering::Relaxed), "작업이 중단되었습니다");
    output.seek(SeekFrom::Start(0))?;
    output.write_all(&header)?;
    output.flush()?;
    output.sync_all()?;

    // Verify the card-header/root linkage before handing the image to the
    // common authenticated source-list and atomic destination validation.
    let (root, header_base) = hfs0::find_xci_root_with_header_base(staged)?;
    ensure!(
        root.base == ROOT_OFFSET && header_base == Some(0),
        "Native XCI root mismatch"
    );
    let secure = root
        .entry("secure")
        .context("Native XCI has no secure partition")?;
    ensure!(
        root.data_start + secure.offset == secure_start,
        "XCI secure header offset mismatch"
    );
    let mut f = File::open(staged)?;
    ensure!(
        hash_region(&mut f, ROOT_OFFSET, ROOT_HASH_SIZE, cancel)? == root_hash[..],
        "XCI root hash readback mismatch"
    );
    ensure!(
        root.entries.len() == parts.len(),
        "XCI partition count mismatch"
    );
    for partition in &root.entries {
        let at = root
            .data_start
            .checked_add(partition.offset)
            .context("XCI partition start overflow")?;
        let index = Hfs0Index::parse_partition_at(&mut f, at, partition.size, end)?;
        let header_length = index.data_start - at;
        ensure!(
            u64::from(partition.hash_target_size) == header_length,
            "XCI partition header hash coverage mismatch"
        );
        ensure!(
            hash_region(&mut f, at, header_length, cancel)? == partition.hash,
            "XCI partition hash readback mismatch"
        );
        let expected = parts
            .iter()
            .find(|(name, _)| name == &partition.name)
            .context("Unexpected XCI partition")?;
        ensure!(
            index.entries.iter().map(|e| &e.name).eq(expected.1.iter()),
            "XCI partition entry list mismatch"
        );
        verify_native_leaf_hashes(
            &mut f,
            &index,
            at.checked_add(partition.size)
                .context("XCI partition end overflow")?,
            cancel,
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufReader;

    #[test]
    fn stage2920_prepared_layout_and_contiguous_source_positions() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let source = tmp.path().join("source.nsp");
        let data = (0..65536).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        fs::write(&source, &data)?;
        let cancel = AtomicBool::new(false);
        let entries = (0..64)
            .map(|i| XciSource {
                name: format!("{i:02}.nca"),
                path: source.clone(),
                offset: i * 1024,
                length: 1024,
            })
            .collect::<Vec<_>>();
        let plan = prepare_direct_xci(&entries, GAME_INFO_PRESET)?.context("prepared direct")?;
        let virtual_entries = entries
            .iter()
            .map(|e| (e.name.clone(), e.length))
            .collect::<Vec<_>>();
        let virtual_plan =
            prepare_virtual_xci(&virtual_entries, GAME_INFO_PRESET)?.context("prepared virtual")?;
        assert_eq!(plan.size(), virtual_plan.size());
        let mut cache = XciSourceCache::default();
        let mut output = tempfile::tempfile()?;
        let mut scratch = [0; 257];
        for e in &entries {
            cache.copy(&mut output, e, &cancel, &mut scratch)?;
        }
        assert_eq!(cache.opens, 1);
        assert_eq!(cache.seeks, 0);
        for e in entries.iter().rev().take(3) {
            cache.copy(&mut output, e, &cancel, &mut scratch)?;
        }
        assert_eq!(cache.seeks, 3);
        cache.finish()?;
        output.seek(SeekFrom::Start(0))?;
        let mut got = Vec::new();
        output.read_to_end(&mut got)?;
        let mut expected = data.clone();
        for e in entries.iter().rev().take(3) {
            expected.extend_from_slice(&data[e.offset as usize..(e.offset + e.length) as usize]);
        }
        assert_eq!(got, expected);
        let direct = tmp.path().join("direct.xci");
        let virtual_path = tmp.path().join("virtual.xci");
        plan.write(&direct, &cancel)?;
        virtual_plan.write(&virtual_path, &cancel, |i, out| {
            let e = &entries[i];
            out.write_all(&data[e.offset as usize..(e.offset + e.length) as usize])?;
            Ok(())
        })?;
        assert_eq!(fs::metadata(&direct)?.len(), plan.size());
        assert_eq!(&fs::read(&direct)?[256..], &fs::read(&virtual_path)?[256..]);
        assert!(validate_card_capacity_floor(&[("huge.nca".into(), CARD_32GIB + 512)]).is_err());
        assert!(validate_card_capacity_floor(&[("overflow.nca".into(), u64::MAX)]).is_err());
        println!("STAGE2920_XCI exact=true contiguous_members=64 seek_calls=0 random_seek_calls=3");
        Ok(())
    }

    #[test]
    fn stage2320_xci_reuses_bounded_stable_source_handles() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let cancel = AtomicBool::new(false);
        let path = tmp.path().join("source.nsp");
        let data = (0..65536).map(|n| (n % 251) as u8).collect::<Vec<_>>();
        fs::write(&path, &data)?;
        let mut cache = XciSourceCache::default();
        let mut output = tempfile::tempfile()?;
        let mut buf = [0u8; 256];
        let mut expected = Vec::new();
        for i in 0..64 {
            let offset = (i * 997) as u64;
            let source = XciSource {
                path: path.clone(),
                name: format!("{i:02}.nca"),
                offset,
                length: 333,
            };
            cache.copy(&mut output, &source, &cancel, &mut buf)?;
            expected.extend_from_slice(&data[offset as usize..offset as usize + 333]);
        }
        assert_eq!(cache.opens, 1);
        output.seek(SeekFrom::Start(0))?;
        let mut got = Vec::new();
        output.read_to_end(&mut got)?;
        assert_eq!(got, expected);
        println!(
            "STAGE2320_XCI members=64 source_opens={} old_opens=64",
            cache.opens
        );
        for i in 0..XCI_OPEN_SOURCE_LIMIT {
            let other = tmp.path().join(format!("other-{i}.nca"));
            fs::write(&other, [i as u8; 16])?;
            cache.copy(
                &mut output,
                &XciSource {
                    path: other,
                    name: "other.nca".into(),
                    offset: 0,
                    length: 16,
                },
                &cancel,
                &mut buf,
            )?;
            assert!(cache.active.len() <= XCI_OPEN_SOURCE_LIMIT);
        }
        assert!(cache.active.iter().all(|s| s.path != path));
        let replacement = tmp.path().join("replacement");
        fs::write(&replacement, vec![0x77; data.len()])?;
        fs::remove_file(&path)?;
        fs::rename(&replacement, &path)?;
        assert!(
            cache
                .copy(
                    &mut output,
                    &XciSource {
                        path,
                        name: "changed.nca".into(),
                        offset: 0,
                        length: 333
                    },
                    &cancel,
                    &mut buf
                )
                .is_err()
        );
        cache.finish()?;
        Ok(())
    }

    #[test]
    #[ignore = "Stage2800 independent hacbuild unused INI metadata references"]
    fn stage2640_unused_preset_metadata_matches_hacbuild_three_paths() -> Result<()> {
        let root = std::env::current_dir()?.join("_qa/stage2800/xci_extra");
        let rows: Vec<serde_json::Value> =
            serde_json::from_slice(&fs::read(root.join("results.json"))?)?;
        let tmp = tempfile::tempdir()?;
        let cancel = AtomicBool::new(false);
        assert_eq!(rows.len(), 8);
        for row in rows {
            assert_eq!(row["exact"], true);
            assert_eq!(row["exit"], 0);
            let name = row["case"].as_str().context("missing case")?;
            let work = root.join(name);
            let preset = fs::read(work.join("game_info.ini"))?;
            let reference = fs::read(root.join(format!("{name}.xci")))?;
            let source = work.join("secure/00000000000000000000000000000001.nca");
            let bytes = fs::read(&source)?;
            let entries: Vec<(String, u64)> = vec![(
                "00000000000000000000000000000001.nca".into(),
                bytes.len() as u64,
            )];
            let sources = vec![XciSource {
                name: entries[0].0.clone(),
                path: source,
                offset: 0,
                length: entries[0].1,
            }];
            let staged = tmp.path().join(format!("{name}-staged.xci"));
            assert_eq!(
                crate::ops::xci_output::build_xci_auto_verified(
                    &staged,
                    &entries,
                    &work,
                    tmp.path(),
                    &tmp.path().join("no-tools"),
                    &tmp.path().join("no.keys"),
                    &preset,
                    &cancel
                )?,
                crate::ops::xci_output::XciBuilder::NativeRust
            );
            let direct = tmp.path().join(format!("{name}-direct.xci"));
            assert!(crate::ops::xci_output::build_xci_native_sources_verified(
                &direct, &entries, &sources, &preset, &cancel
            )?);
            let virt = tmp.path().join(format!("{name}-virtual.xci"));
            assert!(crate::ops::xci_output::build_xci_virtual_verified(
                &virt,
                &entries,
                &entries,
                &preset,
                &cancel,
                |_, file, _| {
                    file.write_all(&bytes)?;
                    Ok(())
                }
            )?);
            for path in [staged, direct, virt] {
                assert_eq!(&fs::read(path)?[256..], &reference[256..], "{name}");
            }
            println!("STAGE2640_XCI {name} exact_paths=3 helper_required=false");
        }
        Ok(())
    }

    // Independently generated with the preserved upstream hacbuild v1.1
    // executable on the same synthetic aligned payload. The original
    // unsigned random signature is intentionally excluded from comparison.
    #[cfg(all(windows, feature = "legacy-xci-builder"))]
    #[test]
    fn stage4210_historical_profile_syntax_matches_hacbuild_three_native_paths() -> Result<()> {
        use crate::ops::xci_output::{
            XciBuilder, build_xci_auto_verified, build_xci_native_sources_verified,
            build_xci_virtual_verified,
        };
        let default = std::str::from_utf8(GAME_INFO_PRESET)?.replace("\r\n", "\n");
        let base_digest = "ca2860741fbd317de783e1f152fa819d4962823bad3b8f3e0205e8c2c17cf758";
        let kek7_digest = "a68d6563f8a12b7e92db6d3f14e755ded5222fb3e9392618d6a2a4f369b70a7d";
        let cases = [
            ("baseline", default.clone(), base_digest),
            (
                "duplicate_first",
                default.replace("KEKIndex=0", "KEKIndex=7\nKEKIndex=3"),
                kek7_digest,
            ),
            (
                "repeated_section",
                format!("{default}\n[XCI_Header]\nKEKIndex=7\n"),
                base_digest,
            ),
            (
                "bare_line",
                default.replace("KEKIndex=0", "unparsed metadata\nKEKIndex=0"),
                base_digest,
            ),
            (
                "section_comment",
                default.replace("[XCI_Header]", "[XCI_Header] ; historical profile comment"),
                base_digest,
            ),
            (
                "quoted_spaced",
                default.replace("KEKIndex=0", "KEKIndex=\" 7 \""),
                kek7_digest,
            ),
            (
                "negative_zero",
                default.replace("KEKIndex=0", "KEKIndex=-0"),
                base_digest,
            ),
            (
                "leading_key_note",
                format!("outside_section=ignored\n{default}"),
                base_digest,
            ),
            (
                "wide_unknown",
                format!("{default}\n[metadata]\nDescription=historical unicode text\n"),
                base_digest,
            ),
        ];
        let temp = tempfile::tempdir()?;
        let work = temp.path().join("work");
        for part in ["secure", "normal", "update"] {
            fs::create_dir_all(work.join(part))?;
        }
        let data = (0..1024).map(|i| (i % 256) as u8).collect::<Vec<_>>();
        let source = work.join("secure/fixture.nca");
        fs::write(&source, &data)?;
        let entries = vec![("fixture.nca".to_owned(), data.len() as u64)];
        let sources = vec![XciSource {
            name: entries[0].0.clone(),
            path: source.clone(),
            offset: 0,
            length: data.len() as u64,
        }];
        let cancel = AtomicBool::new(false);
        let missing = temp.path().join("no-helpers-or-keys");
        for (name, ini, digest) in cases {
            let text = ini.replace('\n', "\r\n");
            let raw = if name == "wide_unknown" {
                let mut raw = vec![0xff, 0xfe];
                raw.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
                raw
            } else {
                text.into_bytes()
            };
            let staged = temp.path().join(format!("{name}-staged.xci"));
            let direct = temp.path().join(format!("{name}-direct.xci"));
            let virtual_path = temp.path().join(format!("{name}-virtual.xci"));
            assert_eq!(
                build_xci_auto_verified(
                    &staged,
                    &entries,
                    &work,
                    temp.path(),
                    &missing,
                    &missing,
                    &raw,
                    &cancel
                )?,
                XciBuilder::NativeRust
            );
            assert!(build_xci_native_sources_verified(
                &direct, &entries, &sources, &raw, &cancel
            )?);
            assert!(build_xci_virtual_verified(
                &virtual_path,
                &entries,
                &entries,
                &raw,
                &cancel,
                |_, file, _| {
                    file.write_all(&data)?;
                    Ok(())
                }
            )?);
            for path in [&staged, &direct, &virtual_path] {
                let bytes = fs::read(path)?;
                assert_eq!(bytes.len(), 64512, "{name}");
                assert_eq!(
                    hex::encode(Sha256::digest(&bytes[256..])),
                    digest,
                    "{name}: {path:?}"
                );
            }
            println!("STAGE4210_XCI {name} exact_native_paths=3");
        }
        let previous = temp.path().join("previous.xci");
        fs::write(&previous, b"protected previous output")?;
        for bad in [
            default.replace("KEKIndex=0", "KEKIndex=256"),
            default.replace("KEKIndex=0", "KEKIndex=0 ; note"),
            default.replace("KEKIndex=0\n", ""),
        ] {
            assert!(
                build_xci_auto_verified(
                    &previous,
                    &entries,
                    &work,
                    temp.path(),
                    &missing,
                    &missing,
                    bad.as_bytes(),
                    &cancel
                )
                .is_err()
            );
            assert_eq!(fs::read(&previous)?, b"protected previous output");
        }
        assert_eq!(fs::read(&source)?, data);
        assert!(!temp.path().join("tools").exists());
        assert!(!work.join("game_info.ini").exists());
        Ok(())
    }

    #[test]
    fn stage2441_custom_public_preset_matches_independent_full_card_digest() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let preset = std::str::from_utf8(GAME_INFO_PRESET)?
            .replace("Version=4778801821143285351", "Version=12345");
        let bytes = (0..=255u8).chain(0..=255u8).chain([1]).collect::<Vec<_>>();
        let entries = vec![(
            "00000000000000000000000000000001.nca".to_owned(),
            bytes.len() as u64,
        )];
        let out = temp.path().join("custom.xci");
        build_default_xci_from_virtual_sources(
            &out,
            &entries,
            preset.as_bytes(),
            &AtomicBool::new(false),
            |_, f| {
                f.write_all(&bytes)?;
                Ok(())
            },
        )?;
        let raw = fs::read(out)?;
        assert_eq!(raw.len(), 64512);
        assert_eq!(
            hex::encode(Sha256::digest(&raw[256..])),
            "dcf0d5019b5b2464bffb1c5377cecbe763c64166c8fdfca12f6472b134cf9dc6"
        );
        Ok(())
    }

    #[test]
    #[ignore = "independent Stage2600 hacbuild full-card custom-preset references"]
    fn stage2440_custom_preset_native_three_paths() -> Result<()> {
        let root = std::env::current_dir()?.join("_qa/stage2600/xci_matrix");
        let rows: Vec<serde_json::Value> =
            serde_json::from_slice(&fs::read(root.join("results.json"))?)?;
        let tmp = tempfile::tempdir()?;
        let cancel = AtomicBool::new(false);
        assert_eq!(rows.len(), 10);
        for row in rows {
            assert_eq!(row["exit"], 0);
            let name = row["case"].as_str().context("missing case")?;
            let work = root.join(name);
            let preset = fs::read(work.join("game_info.ini"))?;
            let reference = fs::read(root.join(format!("{name}.xci")))?;
            let mut sources = Vec::new();
            for item in fs::read_dir(work.join("secure"))? {
                let item = item?;
                let path = item.path();
                sources.push(XciSource {
                    name: item.file_name().into_string().unwrap(),
                    length: fs::metadata(&path)?.len(),
                    path,
                    offset: 0,
                });
            }
            let expected = sources
                .iter()
                .map(|x| (x.name.clone(), x.length))
                .collect::<Vec<_>>();
            let dest = tmp.path().join(format!("{name}.xci"));
            let planned = planned_partitioned_layout_size(&work, &preset)?
                .context("custom preset rejected")?;
            assert_eq!(planned, reference.len() as u64);
            let engine = crate::ops::xci_output::build_xci_auto_verified(
                &dest,
                &expected,
                &work,
                tmp.path(),
                &tmp.path().join("missing-tools"),
                &tmp.path().join("missing-prod.keys"),
                &preset,
                &cancel,
            )?;
            assert_eq!(engine, crate::ops::xci_output::XciBuilder::NativeRust);
            assert_eq!(
                &fs::read(&dest)?[256..],
                &reference[256..],
                "{name} partitioned"
            );
            let mut paths = 1;
            if row["partitioned"] == false {
                let direct = tmp.path().join(format!("{name}-direct.xci"));
                assert!(crate::ops::xci_output::build_xci_native_sources_verified(
                    &direct, &expected, &sources, &preset, &cancel
                )?);
                assert_eq!(
                    &fs::read(direct)?[256..],
                    &reference[256..],
                    "{name} direct"
                );
                let virtual_out = tmp.path().join(format!("{name}-virtual.xci"));
                assert!(crate::ops::xci_output::build_xci_virtual_verified(
                    &virtual_out,
                    &expected,
                    &expected,
                    &preset,
                    &cancel,
                    |i, file, _| {
                        file.write_all(&fs::read(&sources[i].path)?)?;
                        Ok(())
                    }
                )?);
                assert_eq!(
                    &fs::read(virtual_out)?[256..],
                    &reference[256..],
                    "{name} virtual"
                );
                paths += 2;
            }
            println!("STAGE2440_XCI {name} exact_paths={paths} key_and_helper_required=false");
        }
        assert!(!tmp.path().join("tools").exists());
        assert!(!tmp.path().join("missing-prod.keys").exists());
        Ok(())
    }

    #[test]
    #[ignore = "independent synthetic AES-CBC GameCard_Info reference vectors"]
    fn stage551_keyed_custom_gamecard_preset_checks_reference() -> Result<()> {
        let root = std::env::current_dir()?.join("_qa/stage560/keyed_xci");
        let reference: [u8; 0x70] = fs::read(root.join("baseline.bin"))?
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid reference"))?;
        let custom = fs::read(root.join("custom.ini"))?;
        let expected = fs::read(root.join("custom.bin"))?;
        let key: Vec<u8> = (0..16).collect();
        let preset = keyed_header_preset(&custom, &key, &reference)
            .context("synthetic reference mismatch")?;
        assert_eq!(preset.encrypted_info.as_slice(), expected);
        assert!(keyed_header_preset(&custom, &[0xff; 16], &reference).is_none());
        assert!(keyed_header_preset(&custom, &key[..15], &reference).is_none());
        // The synthetic key must not reproduce the production-compatible
        // public reference. The public placeholder does, without user keys.
        assert!(keyed_header_preset(&custom, &key, GAMECARD_DEFAULT_INFO).is_none());
        let public = verified_header_preset(&custom).context("Public placeholder mismatch")?;
        assert_ne!(public.encrypted_info, preset.encrypted_info);
        let invalid = String::from_utf8(custom.clone())?
            .replace("ReadWaitTime=123456", "ReadWaitTime=4294967296");
        assert!(keyed_header_preset(invalid.as_bytes(), &key, &reference).is_none());
        let temp = tempfile::tempdir()?;
        let out = temp.path().join("keyed.xci");
        let cancel = AtomicBool::new(false);
        build_default_xci_streamed_contents(
            &out,
            &["test.nca".into()],
            preset,
            &cancel,
            |_, f| {
                f.write_all(&[0x34; 1025])?;
                Ok(())
            },
        )?;
        let bytes = fs::read(out)?;
        assert_eq!(&bytes[0x120..0x130], &preset.gamecard_iv);
        assert_eq!(&bytes[0x190..0x200], &expected);
        println!(
            "STAGE551 custom ciphertext exact, header layout validated, wrong production reference refused"
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires independent Stage288 hacbuild references"]
    fn stage289_partition_matrix_matches_hacbuild() -> Result<()> {
        let root = std::env::current_dir()?.join("_qa/stage288_partition_matrix");
        let rows: serde_json::Value =
            serde_json::from_slice(&fs::read(root.join("results.json"))?)?;
        let temp = tempfile::tempdir()?;
        let cancel = AtomicBool::new(false);
        let mut checked = 0;
        for row in rows.as_array().context("missing reference matrix")? {
            assert_eq!(row["status"], "PASS");
            let case = row["case"].as_str().context("case")?;
            let work = root.join(case);
            let preset = fs::read(work.join("game_info.ini"))?;
            let reference = fs::read(root.join(format!("{case}.xci")))?;
            let output = temp.path().join(format!("{case}.xci"));
            if row["native_expected"] == "REJECT_RESERVED_WINDOWS_NAME" {
                assert!(planned_partitioned_layout_size(&work, &preset).is_err());
                assert!(build_verified_xci(&output, &work, &preset, &cancel).is_err());
                assert!(!output.exists());
                println!("STAGE289_RESERVED_NAME {case} rejected=true");
                continue;
            }
            let planned =
                planned_partitioned_layout_size(&work, &preset)?.context("unsupported layout")?;
            assert_eq!(planned, reference.len() as u64);
            build_verified_xci(&output, &work, &preset, &cancel)?;
            let bytes = fs::read(&output)?;
            assert_eq!(
                hex::encode(Sha256::digest(&reference[0x100..])),
                row["sha256_after_signature"].as_str().unwrap()
            );
            let exact = bytes[0x100..] == reference[0x100..];
            if case == "many_names" {
                // As in Stage174, the external builder covers only the first
                // sector here. Native output deliberately covers the full
                // 2048-byte secure index; verify both policies independently.
                let actual = checked_reference_bytes(bytes, true)?;
                let expected = checked_reference_bytes(reference, false)?;
                ensure!(
                    actual == expected,
                    "unaccounted reference difference: {case}"
                );
                assert!(!exact);
            } else {
                ensure!(exact, "unaccounted reference difference: {case}");
            }
            checked += 1;
            println!("STAGE289_PARTITION {case} bytes={planned} exact={exact} verified=true");
        }
        assert_eq!(checked, 5);
        Ok(())
    }

    #[test]
    fn stage327_capacity_matches_all_historical_boundary_observations() -> Result<()> {
        for (bytes, code) in [
            (2147483136, 0xf8),
            (2147483648, 0xf8),
            (2147484160, 0xf8),
            (2147546624, 0xf0),
            (2147547136, 0xf0),
            (2147547648, 0xf0),
            (4295030784, 0xe0),
            (4295031296, 0xe0),
            (8589935104, 0xe0),
            (8589998080, 0xe1),
            (17179869696, 0xe1),
            (17179932672, 0xe2),
            (34359737856, 0xe2),
            (34359738880, 0xe2),
        ] {
            assert_eq!(
                verified_card_tier(bytes).map(|(_, code)| code),
                Some(code),
                "size {bytes}"
            );
        }
        Ok(())
    }

    #[test]
    #[ignore = "independent Stage530 hacbuild auxiliary filename fixtures"]
    fn stage518_xml_text_image_and_readme_xci_native_parity() -> Result<()> {
        let root = std::env::current_dir()?.join("_qa/stage530/xci_aux_v2");
        let temp = tempfile::tempdir()?;
        let cancel = AtomicBool::new(false);
        for case in ["xml_txt", "images", "extensionless", "secure_only"] {
            let work = root.join(case);
            let expected = fs::read(root.join(format!("{case}.xci")))?;
            let out = temp.path().join(format!("{case}.xci"));
            assert!(supports_layout(&work, GAME_INFO_PRESET)?);
            build_default_xci(&out, &work, &cancel)?;
            let actual = fs::read(out)?;
            let matches = if case == "secure_only" {
                // The 8-entry child index occupies two sectors. As in
                // Stage174/289, preserve the stronger native full-index hash.
                checked_reference_bytes(actual, true)?
                    == checked_reference_bytes(expected.clone(), false)?
            } else {
                actual[0x100..] == expected[0x100..]
            };
            ensure!(matches, "Unaccounted XCI reference difference: {case}");
            println!("STAGE518 {case} payload/layout exact; full index verification retained");
            if case == "secure_only" {
                let mut sources = Vec::new();
                for item in fs::read_dir(work.join("secure"))? {
                    let item = item?;
                    sources.push(XciSource {
                        name: item
                            .file_name()
                            .into_string()
                            .map_err(|_| anyhow::anyhow!("invalid fixture name"))?,
                        path: item.path(),
                        offset: 0,
                        length: item.metadata()?.len(),
                    });
                }
                let direct = temp.path().join("direct.xci");
                build_default_xci_from_sources(&direct, &sources, GAME_INFO_PRESET, &cancel)?;
                ensure!(
                    checked_reference_bytes(fs::read(direct)?, true)?
                        == checked_reference_bytes(expected.clone(), false)?,
                    "Direct auxiliary layout differs"
                );
                let virtual_entries = sources
                    .iter()
                    .map(|s| (s.name.clone(), s.length))
                    .collect::<Vec<_>>();
                let virtual_path = temp.path().join("virtual.xci");
                build_default_xci_from_virtual_sources(
                    &virtual_path,
                    &virtual_entries,
                    GAME_INFO_PRESET,
                    &cancel,
                    |i, out| {
                        out.write_all(&fs::read(&sources[i].path)?)?;
                        Ok(())
                    },
                )?;
                ensure!(
                    checked_reference_bytes(fs::read(virtual_path)?, true)?
                        == checked_reference_bytes(expected, false)?,
                    "Virtual auxiliary layout differs"
                );
            }
        }
        assert!(!supports_layout(&root.join("empty_aux"), GAME_INFO_PRESET)?);
        Ok(())
    }

    #[test]
    #[ignore = "independent hacbuild metadata/filesystem auxiliary layouts"]
    fn stage580_metadata_and_filesystem_auxiliary_xci_parity() -> Result<()> {
        let root = std::env::current_dir()?.join("_qa/stage590/xci_aux");
        let temp = tempfile::tempdir()?;
        let cancel = AtomicBool::new(false);
        for case in ["metadata_aux", "filesystem_aux", "secure_only"] {
            let work = root.join(case);
            let expected = fs::read(root.join(format!("{case}.xci")))?;
            let path = temp.path().join(format!("{case}.xci"));
            assert!(supports_layout(&work, GAME_INFO_PRESET)?);
            build_default_xci(&path, &work, &cancel)?;
            let reference = checked_reference_bytes(expected, false)?;
            assert_eq!(checked_reference_bytes(fs::read(path)?, true)?, reference);
            if case == "secure_only" {
                let mut sources = Vec::new();
                for f in fs::read_dir(work.join("secure"))? {
                    let f = f?;
                    sources.push(XciSource {
                        name: f
                            .file_name()
                            .into_string()
                            .map_err(|_| anyhow::anyhow!("invalid name"))?,
                        path: f.path(),
                        offset: 0,
                        length: f.metadata()?.len(),
                    });
                }
                let direct = temp.path().join("direct.xci");
                build_default_xci_from_sources(&direct, &sources, GAME_INFO_PRESET, &cancel)?;
                assert_eq!(checked_reference_bytes(fs::read(direct)?, true)?, reference);
                let entries = sources
                    .iter()
                    .map(|s| (s.name.clone(), s.length))
                    .collect::<Vec<_>>();
                let virtual_out = temp.path().join("virtual.xci");
                build_default_xci_from_virtual_sources(
                    &virtual_out,
                    &entries,
                    GAME_INFO_PRESET,
                    &cancel,
                    |i, out| {
                        out.write_all(&fs::read(&sources[i].path)?)?;
                        Ok(())
                    },
                )?;
                assert_eq!(
                    checked_reference_bytes(fs::read(virtual_out)?, true)?,
                    reference
                );
            }
            println!("STAGE580 {case} full payload/layout exact with verified index hashes");
        }
        Ok(())
    }

    #[test]
    #[ignore = "independent hacbuild opaque ASCII filename layouts"]
    fn stage612_opaque_ascii_xci_parity() -> Result<()> {
        let root = std::env::current_dir()?.join("_qa/stage620/xci_aux");
        let temp = tempfile::tempdir()?;
        let cancel = AtomicBool::new(false);
        for case in [
            "unknown_ext",
            "names_no_ext",
            "case_punctuation",
            "single_secure",
        ] {
            let work = root.join(case);
            let expected = fs::read(root.join(format!("{case}.xci")))?;
            let path = temp.path().join(format!("{case}.xci"));
            assert!(supports_layout(&work, GAME_INFO_PRESET)?);
            build_default_xci(&path, &work, &cancel)?;
            let reference = checked_reference_bytes(expected, false)?;
            assert_eq!(checked_reference_bytes(fs::read(path)?, true)?, reference);
            if case == "single_secure" {
                let mut sources = Vec::new();
                for f in fs::read_dir(work.join("secure"))? {
                    let f = f?;
                    sources.push(XciSource {
                        name: f
                            .file_name()
                            .into_string()
                            .map_err(|_| anyhow::anyhow!("invalid name"))?,
                        path: f.path(),
                        offset: 0,
                        length: f.metadata()?.len(),
                    });
                }
                let direct = temp.path().join("direct.xci");
                build_default_xci_from_sources(&direct, &sources, GAME_INFO_PRESET, &cancel)?;
                assert_eq!(checked_reference_bytes(fs::read(direct)?, true)?, reference);
                let entries = sources
                    .iter()
                    .map(|s| (s.name.clone(), s.length))
                    .collect::<Vec<_>>();
                let virtual_out = temp.path().join("virtual.xci");
                build_default_xci_from_virtual_sources(
                    &virtual_out,
                    &entries,
                    GAME_INFO_PRESET,
                    &cancel,
                    |i, out| {
                        out.write_all(&fs::read(&sources[i].path)?)?;
                        Ok(())
                    },
                )?;
                assert_eq!(
                    checked_reference_bytes(fs::read(virtual_out)?, true)?,
                    reference
                );
            }
            println!("STAGE612 {case} full payload/layout exact with verified index hashes");
        }
        Ok(())
    }

    #[test]
    fn stage1560_empty_auxiliary_file_is_valid_but_empty_nca_is_rejected() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let work = temp.path().join("work");
        for name in ["update", "normal", "secure"] {
            fs::create_dir_all(work.join(name))?;
        }
        let files = [
            ("a-empty.txt", Vec::new()),
            ("main.nca", vec![0x53; 1025]),
            ("z-empty.custom", Vec::new()),
        ];
        for (name, bytes) in &files {
            fs::write(work.join("secure").join(name), bytes)?;
        }
        let cancel = AtomicBool::new(false);
        let physical = temp.path().join("empty.xci");
        let virtual_file = temp.path().join("virtual.xci");
        let sources = files
            .iter()
            .map(|(name, data)| (name.to_string(), data.len() as u64))
            .collect::<Vec<_>>();
        let planned = planned_partitioned_layout_size(&work, GAME_INFO_PRESET)?
            .context("empty auxiliary layout")?;
        build_default_xci(&physical, &work, &cancel)?;
        assert_eq!(fs::metadata(&physical)?.len(), planned);
        build_default_xci_from_virtual_sources(
            &virtual_file,
            &sources,
            GAME_INFO_PRESET,
            &cancel,
            |i, out| {
                out.write_all(&files[i].1)?;
                Ok(())
            },
        )?;
        let bytes = fs::read(&physical)?;
        assert_eq!(&bytes[0x100..], &fs::read(virtual_file)?[0x100..]);
        checked_reference_bytes(bytes.clone(), true)?;
        let root = hfs0::find_xci_root(&physical)?;
        let secure = root.entry("secure").context("missing secure partition")?;
        let mut f = File::open(&physical)?;
        let mut child = Hfs0Index::parse_partition_at(
            &mut f,
            root.data_start + secure.offset,
            secure.size,
            bytes.len() as u64,
        )?;
        assert_eq!(child.entries.len(), 3);
        for (name, expected) in &files {
            let entry = child.entry(name).context("empty auxiliary missing")?;
            assert_eq!(entry.size, expected.len() as u64);
            if expected.is_empty() {
                assert_eq!(entry.hash_target_size, 0);
                assert_eq!(entry.hash, <[u8; 32]>::from(Sha256::digest([])));
            }
        }
        child.entries[0].hash[0] ^= 1;
        assert!(
            verify_native_leaf_hashes(
                &mut f,
                &child,
                root.data_start + secure.offset + secure.size,
                &cancel
            )
            .is_err()
        );
        let invalid = [("empty.nca".into(), 0), ("main.nca".into(), 1025)];
        assert!(!supports_virtual_sources(&invalid, GAME_INFO_PRESET)?);
        if let Some(destination) = std::env::var_os("NSRP_STAGE1560_XCI_OUTPUT") {
            let destination = PathBuf::from(destination);
            ensure!(destination.is_dir(), "expected private QA output");
            let path = destination.join("native-empty.xci");
            ensure!(!path.exists(), "refusing to overwrite QA output");
            fs::copy(&physical, path)?;
        }
        Ok(())
    }

    #[test]
    fn stage1450_native_xci_arbitrary_utf8_auxiliary_names() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let cancel = AtomicBool::new(false);
        let work = temp.path().join("work");
        for name in ["update", "normal", "secure"] {
            fs::create_dir_all(work.join(name))?;
        }
        let files = [
            (
                "main.nca",
                (0..1025).map(|i| (i % 251) as u8).collect::<Vec<_>>(),
            ),
            ("\u{d55c}\u{ae00}.abcd", vec![0x31; 1301]),
            ("\u{65e5}\u{672c}\u{8a9e}", vec![0x72; 513]),
            ("\u{00c9}trange.custom", vec![0x55; 37]),
        ];
        let sources = files
            .iter()
            .map(|(name, bytes)| (name.to_string(), bytes.len() as u64))
            .collect::<Vec<_>>();
        for (name, data) in &files {
            fs::write(work.join("secure").join(name), data)?;
        }
        let physical = temp.path().join("physical.xci");
        let virtual_out = temp.path().join("virtual.xci");
        let expected =
            planned_partitioned_layout_size(&work, GAME_INFO_PRESET)?.context("UTF-8 layout")?;
        build_default_xci(&physical, &work, &cancel)?;
        assert_eq!(fs::metadata(&physical)?.len(), expected);
        build_default_xci_from_virtual_sources(
            &virtual_out,
            &sources,
            GAME_INFO_PRESET,
            &cancel,
            |i, out| {
                out.write_all(&files[i].1)?;
                Ok(())
            },
        )?;
        let physical_bytes = fs::read(&physical)?;
        let virtual_bytes = fs::read(&virtual_out)?;
        assert_eq!(&physical_bytes[0x100..], &virtual_bytes[0x100..]);
        let _ = checked_reference_bytes(physical_bytes.clone(), true)?;
        // The ROM-oriented leaf listing deliberately excludes auxiliary files.
        // Read the secure partition index itself to verify all stored names.
        let root = hfs0::find_xci_root(&physical)?;
        let secure = root.entry("secure").context("Missing secure partition")?;
        let mut reader = File::open(&physical)?;
        let index = Hfs0Index::parse_at(
            &mut reader,
            root.data_start + secure.offset,
            physical_bytes.len() as u64,
        )?;
        assert_eq!(index.entries.len(), files.len());
        for (name, data) in &files {
            let entry = index
                .entries
                .iter()
                .find(|e| e.name == *name)
                .context("missing UTF-8 entry")?;
            let start = usize::try_from(index.data_start + entry.offset)?;
            assert_eq!(&physical_bytes[start..start + entry.size as usize], data);
        }
        // Unicode case aliases must not get different HFS0 entries.
        let ambiguous = [
            ("main.nca".into(), 1025),
            ("\u{00c9}trange.custom".into(), 37),
            ("\u{00e9}trange.custom".into(), 37),
        ];
        assert!(supports_virtual_sources(&ambiguous, GAME_INFO_PRESET).is_err());
        if let Some(destination) = std::env::var_os("NSRP_STAGE1450_XCI_OUTPUT") {
            let destination = PathBuf::from(destination);
            ensure!(destination.is_dir(), "expected private QA destination");
            let file = destination.join("native-utf8.xci");
            ensure!(!file.exists(), "refusing to overwrite QA output");
            fs::copy(&physical, &file)?;
            for (name, data) in &files {
                fs::write(destination.join(format!("expected-{name}")), data)?;
            }
        }
        Ok(())
    }

    #[test]
    fn stage225_verified_opaque_auxiliary_files_match_hacbuild() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let cancel = AtomicBool::new(false);
        let main = (0..=255u8).chain(0..=255u8).chain([1]).collect::<Vec<_>>();
        let aux = (0..37u8).collect::<Vec<_>>();
        let cases = [
            (
                "secure",
                "bin",
                "adad658ab32557d5097d9b9e50649ec8c71767afeae436b59d1a9ef9c858f150",
            ),
            (
                "secure",
                "dat",
                "2229c5f63afefe55e942e1f1a7ed7d1d6f1a288fdbc3c423afebff646d0475b9",
            ),
            (
                "update",
                "dat",
                "3fb0c43f90e2512b67a187c4df59342476084e3ee0f9e48c295414026e0a8a4f",
            ),
            (
                "normal",
                "dat",
                "3822c361ddbb2d31220966c3d5f9b2f85af73b0859377b75a3a9278da03bdb8a",
            ),
            (
                "logo",
                "dat",
                "74c7279b5b233f4b91941e00bae50653b06c9962c2abae7d4bd2f548994d74c0",
            ),
        ];
        for (part, ext, expected) in cases {
            let work = temp.path().join(format!("{part}-{ext}"));
            for p in ["update", "normal", "secure", part] {
                fs::create_dir_all(work.join(p))?;
            }
            let main_path = work.join("secure/fixture.nca");
            let aux_name = format!("opaque.{ext}");
            let aux_path = work.join(part).join(&aux_name);
            fs::write(&main_path, &main)?;
            fs::write(&aux_path, &aux)?;
            let output = temp.path().join(format!("{part}-{ext}.xci"));
            build_default_xci(&output, &work, &cancel)?;
            assert_eq!(
                hex::encode(Sha256::digest(&fs::read(output)?[0x100..])),
                expected
            );
            if part == "secure" {
                let sources = vec![
                    XciSource {
                        name: "fixture.nca".into(),
                        path: main_path.clone(),
                        offset: 0,
                        length: main.len() as u64,
                    },
                    XciSource {
                        name: aux_name.clone(),
                        path: aux_path.clone(),
                        offset: 0,
                        length: aux.len() as u64,
                    },
                ];
                let direct = temp.path().join(format!("{part}-{ext}-direct.xci"));
                build_default_xci_from_sources(&direct, &sources, GAME_INFO_PRESET, &cancel)?;
                assert_eq!(
                    hex::encode(Sha256::digest(&fs::read(direct)?[0x100..])),
                    expected
                );
                let virtual_entries = sources
                    .iter()
                    .map(|s| (s.name.clone(), s.length))
                    .collect::<Vec<_>>();
                let virtual_path = temp.path().join(format!("{part}-{ext}-virtual.xci"));
                build_default_xci_from_virtual_sources(
                    &virtual_path,
                    &virtual_entries,
                    GAME_INFO_PRESET,
                    &cancel,
                    |i, out| {
                        out.write_all(if i == 0 { &main } else { &aux })?;
                        Ok(())
                    },
                )?;
                assert_eq!(
                    hex::encode(Sha256::digest(&fs::read(virtual_path)?[0x100..])),
                    expected
                );
            }
            assert_eq!(fs::read(main_path)?, main);
            assert_eq!(fs::read(aux_path)?, aux);
        }
        assert!(!supports_virtual_sources(
            &[("opaque.dat".into(), 37)],
            GAME_INFO_PRESET
        )?);
        Ok(())
    }

    #[test]
    fn stage224_sector_boundaries_and_case_order_match_independent_hacbuild() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let cancel = AtomicBool::new(false);
        let single = "00000000000000000000000000000001.nca";
        type GeometryCase<'a> = (&'a str, &'a [(&'a str, usize)], &'a str);
        let cases: &[GeometryCase<'_>] = &[
            (
                "single_1",
                &[(single, 1)],
                "3e03fb7047986c8d9767d08055736e95fc1f6a9356c4487d937becf8675d51ae",
            ),
            (
                "single_511",
                &[(single, 511)],
                "ba1eccf1620e8b9c8b3600c2adac7148934f3a4d40d93f62e43e97968ea030b0",
            ),
            (
                "single_512",
                &[(single, 512)],
                "e9d1f5fd9fb98ca6fd0a9136d7dc0b6d8f0ba2ea7be3a30c9604790fc375fcc4",
            ),
            (
                "single_513",
                &[(single, 513)],
                "ee8db364e3ea2f53e210dc150a7697758f2791df09edb4b4625876fad6e66e2f",
            ),
            (
                "mixed_uppercase",
                &[
                    ("F0.NCA", 513),
                    ("a0.nca", 511),
                    ("0F.nca", 512),
                    ("b0.NCA", 1),
                ],
                "120bc722059084a46132a6a57ed05b925bc0ab0db9ea2e32bbe2914a73d4db6e",
            ),
            (
                "mixed_aux",
                &[
                    ("a.nca", 513),
                    ("B.cert", 33),
                    ("c.tik", 99),
                    ("d.nca", 512),
                ],
                "250227e4630645e727e13912e47c757019e441c85572fa833b07a097b4889784",
            ),
            (
                "logo_aux",
                &[(single, 513)],
                "de5506837f75d9246a93102017b32fe191a24e7a146ea290ac5939a579fe542d",
            ),
        ];
        for (case, entries, expected) in cases {
            let work = temp.path().join(case);
            for part in ["update", "normal", "secure"] {
                fs::create_dir_all(work.join(part))?;
            }
            let mut sources = Vec::new();
            let mut virtual_entries = Vec::new();
            let mut payloads = Vec::new();
            for (i, (name, size)) in entries.iter().enumerate() {
                let data = (0..*size)
                    .map(|j| ((i * 13 + j) % 251) as u8)
                    .collect::<Vec<_>>();
                let path = work.join("secure").join(name);
                fs::write(&path, &data)?;
                sources.push(XciSource {
                    name: (*name).to_owned(),
                    path,
                    offset: 0,
                    length: *size as u64,
                });
                virtual_entries.push(((*name).to_owned(), *size as u64));
                payloads.push(data);
            }
            if *case == "logo_aux" {
                fs::create_dir(work.join("logo"))?;
                fs::write(work.join("logo/logo.bin"), (0..32u8).collect::<Vec<_>>())?;
            }
            let staged = temp.path().join(format!("{case}.xci"));
            build_default_xci(&staged, &work, &cancel)?;
            assert_eq!(
                hex::encode(Sha256::digest(&fs::read(staged)?[0x100..])),
                *expected,
                "{case} staged"
            );
            if *case != "logo_aux" {
                let direct = temp.path().join(format!("{case}-direct.xci"));
                build_default_xci_from_sources(&direct, &sources, GAME_INFO_PRESET, &cancel)?;
                assert_eq!(
                    hex::encode(Sha256::digest(&fs::read(direct)?[0x100..])),
                    *expected,
                    "{case} direct"
                );
                let virtual_path = temp.path().join(format!("{case}-virtual.xci"));
                build_default_xci_from_virtual_sources(
                    &virtual_path,
                    &virtual_entries,
                    GAME_INFO_PRESET,
                    &cancel,
                    |i, out| {
                        out.write_all(&payloads[i])?;
                        Ok(())
                    },
                )?;
                assert_eq!(
                    hex::encode(Sha256::digest(&fs::read(virtual_path)?[0x100..])),
                    *expected,
                    "{case} virtual"
                );
            }
            for (source, payload) in sources.iter().zip(payloads) {
                assert_eq!(fs::read(&source.path)?, payload);
            }
        }
        Ok(())
    }

    #[test]
    fn stage204_system_partition_opaque_files_match_hacbuild_matrix() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let data: Vec<u8> = (0..=255u8).chain(0..=255u8).chain([1]).collect();
        let cancel = AtomicBool::new(false);
        // Independent hacbuild cards, excluding only unsigned header filler.
        let cases = [
            (
                "update",
                "tik",
                "20b6fcfc1180b3049158f87da333baf1fd0bed4d505663840366956378c1281d",
            ),
            (
                "update",
                "cert",
                "7263e40670ce2cbdfbc68e6833573bd66134308ce8319162c22041bc53151985",
            ),
            (
                "update",
                "bin",
                "098a2f00942f719645280cc86f92b71fcb1f2ad2a39b3b71f97f54a5dbd9afdd",
            ),
            (
                "normal",
                "tik",
                "8c6946c5112290ab649682976796a64c25b33f82443ed2d6e330644eb96ca9d4",
            ),
            (
                "normal",
                "cert",
                "e2cd551e318fd6d9e47688b606252fc2c78c7c887387ab0dc9089c84ca4f625f",
            ),
            (
                "normal",
                "bin",
                "5bfacd7fabe1e288624185e4fda83ee011cf028c64dcd4a79bfb9cdffd4c6347",
            ),
            (
                "logo",
                "tik",
                "5e4dafa9ead5ee6a47b9eeb4f705ff5b50396fe51ef6753f02e6cb60690b743f",
            ),
            (
                "logo",
                "cert",
                "be4428d6319c39113c40c610a592ac6d4d260f0aad0b9a016709ff6aa9671e94",
            ),
            (
                "logo",
                "bin",
                "78130d38c7185ab0737fc8c186b6286a974bf484a6783c942af1bc32374a0956",
            ),
        ];
        for (part, extension, expected) in cases {
            let work = temp.path().join(format!("{part}-{extension}"));
            for p in ["update", "normal", "secure", "logo"] {
                fs::create_dir_all(work.join(p))?;
            }
            let nca = work.join("secure/00000000000000000000000000000001.nca");
            let auxiliary = work.join(part).join(format!("dummy.{extension}"));
            fs::write(&nca, &data)?;
            fs::write(&auxiliary, &data)?;
            let output = temp.path().join(format!("{part}-{extension}.xci"));
            assert_eq!(
                planned_partitioned_layout_size(&work, GAME_INFO_PRESET)?,
                Some(66048)
            );
            build_default_xci(&output, &work, &cancel)?;
            let bytes = fs::read(&output)?;
            assert_eq!(hex::encode(Sha256::digest(&bytes[0x100..])), expected);
            assert_eq!(fs::read(nca)?, data);
            assert_eq!(fs::read(auxiliary)?, data);
        }
        assert!(!supports_virtual_sources(
            &[("dummy.bin".to_owned(), 513)],
            GAME_INFO_PRESET
        )?);
        Ok(())
    }

    #[test]
    fn stage205_native_leaf_readback_detects_changed_prefix_and_padding() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let work = temp.path().join("work");
        for p in ["update", "normal", "secure"] {
            fs::create_dir_all(work.join(p))?;
        }
        fs::write(work.join("secure/fixture.nca"), [0x91; 13])?;
        let output = temp.path().join("fixture.xci");
        let cancel = AtomicBool::new(false);
        build_default_xci(&output, &work, &cancel)?;
        let root = hfs0::find_xci_root(&output)?;
        let secure = root.entry("secure").context("secure absent")?;
        let at = root.data_start + secure.offset;
        let mut f = OpenOptions::new().read(true).write(true).open(&output)?;
        let end = f.metadata()?.len();
        let mut child = Hfs0Index::parse_partition_at(&mut f, at, secure.size, end)?;
        verify_native_leaf_hashes(&mut f, &child, at + secure.size, &cancel)?;
        let start = child.data_start + child.entries[0].offset;
        for pos in [start + 2, start + 13] {
            f.seek(SeekFrom::Start(pos))?;
            let mut previous = [0u8];
            f.read_exact(&mut previous)?;
            f.seek(SeekFrom::Start(pos))?;
            f.write_all(&[previous[0] ^ 1])?;
            assert!(verify_native_leaf_hashes(&mut f, &child, at + secure.size, &cancel).is_err());
            f.seek(SeekFrom::Start(pos))?;
            f.write_all(&previous)?;
        }
        assert!(verify_native_leaf_hashes(&mut f, &child, start + 511, &cancel).is_err());
        child.entries[0].hash_target_size = 13;
        assert!(verify_native_leaf_hashes(&mut f, &child, at + secure.size, &cancel).is_err());
        assert_eq!(fs::read(work.join("secure/fixture.nca"))?, [0x91; 13]);
        Ok(())
    }

    #[test]
    fn stage184_verified_preset_and_empty_logo_match_independent_hacbuild() -> Result<()> {
        // SHA256 of bytes 0x100..EOF from five independently generated
        // hacbuild v1.1 cards. Only its random unsigned filler is excluded.
        let temp = tempfile::tempdir()?;
        let work = temp.path().join("work");
        for partition in ["update", "normal", "secure"] {
            fs::create_dir_all(work.join(partition))?;
        }
        let name = "00000000000000000000000000000001.nca";
        let data: Vec<u8> = (0..=255u8).chain(0..=255u8).chain([1]).collect();
        let source = work.join("secure").join(name);
        fs::write(&source, &data)?;
        let default = std::str::from_utf8(GAME_INFO_PRESET)?;
        let cases = [
            (
                "default",
                default.to_owned(),
                "d40a9ff016d673541cb92e3e49ac9dad24110531e76c1f27410be527988dd140",
            ),
            (
                "package",
                default.replace("10492310773436918493", "123456789"),
                "8477a9fdd5d888827b99516de17c7b7733e57fb74e29e2fbf060dc5cd9d83b31",
            ),
            (
                "hash",
                default.replace("09-47-C7-9D", "01-02-03-04"),
                "9a33b4c15f8c8ccb4f6de79f959a8902b81f71a39afae24336e736bdb52268c6",
            ),
            (
                "both",
                default
                    .replace("10492310773436918493", "0")
                    .replace("09-47-C7-9D", "FF-FE-FD-FC"),
                "39c946ec294b5b286202c53358c8a7db77cc79efa9b7641187712f7e85a1c743",
            ),
            (
                "empty_logo",
                default.to_owned(),
                "69b03356e6006ff229bbbc236ed4129cdda0aa3efa77f9b03d4c3ed231c3a685",
            ),
        ];
        let cancel = AtomicBool::new(false);
        let entries = vec![(name.to_owned(), data.len() as u64)];
        let sources = vec![XciSource {
            name: name.to_owned(),
            path: source.clone(),
            offset: 0,
            length: data.len() as u64,
        }];
        for (case, ini, expected) in cases {
            if case == "empty_logo" {
                fs::create_dir(work.join("logo"))?;
            }
            let ini = ini.as_bytes();
            let path = temp.path().join(format!("{case}.xci"));
            let size = planned_partitioned_layout_size(&work, ini)?.context("preset rejected")?;
            build_verified_xci(&path, &work, ini, &cancel)?;
            let bytes = fs::read(&path)?;
            assert_eq!(bytes.len() as u64, size);
            assert_eq!(
                hex::encode(Sha256::digest(&bytes[0x100..])),
                expected,
                "{case}"
            );
            if case != "empty_logo" {
                let direct = temp.path().join(format!("{case}-direct.xci"));
                build_default_xci_from_sources(&direct, &sources, ini, &cancel)?;
                assert_eq!(
                    hex::encode(Sha256::digest(&fs::read(direct)?[0x100..])),
                    expected
                );
                let virtual_path = temp.path().join(format!("{case}-virtual.xci"));
                build_default_xci_from_virtual_sources(
                    &virtual_path,
                    &entries,
                    ini,
                    &cancel,
                    |_, out| {
                        out.write_all(&data)?;
                        Ok(())
                    },
                )?;
                assert_eq!(
                    hex::encode(Sha256::digest(&fs::read(virtual_path)?[0x100..])),
                    expected
                );
            }
        }
        assert_eq!(fs::read(source)?, data);
        Ok(())
    }

    #[test]
    fn stage244_public_preset_edge_values_match_independent_hacbuild() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let default = std::str::from_utf8(GAME_INFO_PRESET)?;
        let name = "00000000000000000000000000000001.nca";
        let payload = (0..=255u8).chain(0..=255u8).chain([1]).collect::<Vec<_>>();
        let work = temp.path().join("work");
        for part in ["update", "normal", "secure"] {
            fs::create_dir_all(work.join(part))?;
        }
        let source = work.join("secure").join(name);
        fs::write(&source, &payload)?;
        let hash_field = default
            .lines()
            .find_map(|line| line.strip_prefix("InitialDataHash="))
            .context("preset hash missing")?;
        let cases = [
            (
                "max_package",
                default.replace("10492310773436918493", "18446744073709551615"),
                "8d946871fe5c0a5424217428a8e3ff2589abfe840c35649d7b065ec0b03b25d5",
            ),
            (
                "leading_zero_package",
                default.replace("10492310773436918493", "000123456789"),
                "8477a9fdd5d888827b99516de17c7b7733e57fb74e29e2fbf060dc5cd9d83b31",
            ),
            (
                "lower_hash",
                default.replace(hash_field, &hash_field.to_ascii_lowercase()),
                "d40a9ff016d673541cb92e3e49ac9dad24110531e76c1f27410be527988dd140",
            ),
            (
                "zero_hash",
                default.replace(hash_field, &["00"; 32].join("-")),
                "fb0c141c1cc210a53cc25b852fbacc4989e337c4c68ec255b9e78905ba401405",
            ),
        ];
        let entries = vec![(name.to_owned(), payload.len() as u64)];
        let sources = vec![XciSource {
            name: name.into(),
            path: source.clone(),
            offset: 0,
            length: payload.len() as u64,
        }];
        let cancel = AtomicBool::new(false);
        for (case, ini, expected) in cases {
            let ini = ini.as_bytes();
            let staged = temp.path().join(format!("{case}-staged.xci"));
            build_verified_xci(&staged, &work, ini, &cancel)?;
            assert_eq!(
                hex::encode(Sha256::digest(&fs::read(staged)?[0x100..])),
                expected
            );
            let direct = temp.path().join(format!("{case}-direct.xci"));
            build_default_xci_from_sources(&direct, &sources, ini, &cancel)?;
            assert_eq!(
                hex::encode(Sha256::digest(&fs::read(direct)?[0x100..])),
                expected
            );
            let virtual_path = temp.path().join(format!("{case}-virtual.xci"));
            build_default_xci_from_virtual_sources(
                &virtual_path,
                &entries,
                ini,
                &cancel,
                |_, out| {
                    out.write_all(&payload)?;
                    Ok(())
                },
            )?;
            assert_eq!(
                hex::encode(Sha256::digest(&fs::read(virtual_path)?[0x100..])),
                expected
            );
        }
        assert_eq!(fs::read(source)?, payload);
        Ok(())
    }

    #[test]
    fn stage269_all_equivalent_numeric_and_hex_preset_fields_match_hacbuild() -> Result<()> {
        let default = std::str::from_utf8(GAME_INFO_PRESET)?;
        let equivalent = default
            .lines()
            .map(|line| {
                if let Some((name, value)) = line.split_once('=') {
                    let value = if value.bytes().all(|b| b.is_ascii_digit()) {
                        format!("000{value}")
                    } else {
                        value.to_ascii_lowercase()
                    };
                    format!("{name}={value}")
                } else {
                    line.to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(is_default_game_info(equivalent.as_bytes()));
        let temp = tempfile::tempdir()?;
        let work = temp.path().join("work");
        for part in ["update", "normal", "secure"] {
            fs::create_dir_all(work.join(part))?;
        }
        let name = "00000000000000000000000000000001.nca";
        let data = (0..=255u8).chain(0..=255u8).chain([1]).collect::<Vec<_>>();
        let source = work.join("secure").join(name);
        fs::write(&source, &data)?;
        let cancel = AtomicBool::new(false);
        let sources = vec![XciSource {
            name: name.into(),
            path: source.clone(),
            offset: 0,
            length: data.len() as u64,
        }];
        let entries = vec![(name.to_owned(), data.len() as u64)];
        let ini = equivalent.as_bytes();
        let staged = temp.path().join("staged.xci");
        let direct = temp.path().join("direct.xci");
        let virtual_path = temp.path().join("virtual.xci");
        build_verified_xci(&staged, &work, ini, &cancel)?;
        build_default_xci_from_sources(&direct, &sources, ini, &cancel)?;
        build_default_xci_from_virtual_sources(&virtual_path, &entries, ini, &cancel, |_, out| {
            out.write_all(&data)?;
            Ok(())
        })?;
        for path in [staged, direct, virtual_path] {
            assert_eq!(
                hex::encode(Sha256::digest(&fs::read(path)?[0x100..])),
                "d40a9ff016d673541cb92e3e49ac9dad24110531e76c1f27410be527988dd140"
            );
        }
        // Changed cryptographic fields and empty required content remain
        // rejected. Independently verified empty opaque auxiliary files
        // are supported.
        assert!(supports_virtual_sources(
            &entries,
            default.replace("KEKIndex=0", "KEKIndex=255").as_bytes()
        )?);
        assert!(supports_virtual_sources(
            &entries,
            default
                .replace("Version=4778801821143285351", "Version=0")
                .as_bytes()
        )?);
        fs::write(work.join("secure/zz.dat"), [])?;
        assert!(supports_layout(&work, ini)?);
        fs::write(work.join("secure/zz.nca"), [])?;
        assert!(!supports_layout(&work, ini)?);
        Ok(())
    }

    #[test]
    #[ignore = "requires independent Stage268 hacbuild preset references"]
    fn stage376_kek_index_matches_independent_hacbuild() -> Result<()> {
        let root = std::env::current_dir()?.join("_qa/stage268_preset_reference");
        let default = std::str::from_utf8(GAME_INFO_PRESET)?;
        let data = (0..=255u8).chain(0..=255u8).chain([1]).collect::<Vec<_>>();
        let name = "00000000000000000000000000000001.nca";
        let temp = tempfile::tempdir()?;
        let work = temp.path().join("work");
        for part in ["update", "normal", "secure"] {
            fs::create_dir_all(work.join(part))?;
        }
        let source = work.join("secure").join(name);
        fs::write(&source, &data)?;
        let sources = [XciSource {
            name: name.into(),
            path: source.clone(),
            offset: 0,
            length: data.len() as u64,
        }];
        let entries = [(name.to_owned(), data.len() as u64)];
        let cancel = AtomicBool::new(false);
        for (case, kek) in [("kek1", 1), ("kek255", 255)] {
            let preset = default.replace("KEKIndex=0", &format!("KEKIndex={kek}"));
            let reference = fs::read(root.join(format!("{case}.xci")))?;
            assert_eq!(reference[0x10c], kek);
            let staged = temp.path().join(format!("{case}-staged.xci"));
            let direct = temp.path().join(format!("{case}-direct.xci"));
            let streamed = temp.path().join(format!("{case}-virtual.xci"));
            build_verified_xci(&staged, &work, preset.as_bytes(), &cancel)?;
            build_default_xci_from_sources(&direct, &sources, preset.as_bytes(), &cancel)?;
            build_default_xci_from_virtual_sources(
                &streamed,
                &entries,
                preset.as_bytes(),
                &cancel,
                |_, out| {
                    out.write_all(&data)?;
                    Ok(())
                },
            )?;
            for p in [staged, direct, streamed] {
                assert_eq!(fs::read(p)?[0x100..], reference[0x100..]);
            }
            println!("STAGE376_KEK case={case} exact_paths=3");
        }
        Ok(())
    }

    #[test]
    #[ignore = "independent Stage402 opaque XCI preset references"]
    fn stage403_preset_syntax_matches_hacbuild_three_paths() -> Result<()> {
        let root = std::env::current_dir()?.join("_qa/stage402_preset_syntax_reference");
        let temp = tempfile::tempdir()?;
        let cancel = AtomicBool::new(false);
        let name = "00000000000000000000000000000001.nca";
        let data = (0..=255u8).chain(0..=255u8).chain([1]).collect::<Vec<_>>();
        for case in [
            "semicolon_comment",
            "hash_comment",
            "mixed_case",
            "quoted_numeric",
            "duplicate_identical",
        ] {
            let work = root.join(case);
            let preset = fs::read(work.join("game_info.ini"))?;
            assert!(is_default_game_info(&preset));
            let expected = fs::read(root.join(format!("{case}.xci")))?;
            let source = [XciSource {
                name: name.into(),
                path: work.join("secure").join(name),
                offset: 0,
                length: data.len() as u64,
            }];
            let entries = [(name.to_owned(), data.len() as u64)];
            let staged = temp.path().join(format!("{case}-staged.xci"));
            let direct = temp.path().join(format!("{case}-direct.xci"));
            let stream = temp.path().join(format!("{case}-stream.xci"));
            build_verified_xci(&staged, &work, &preset, &cancel)?;
            build_default_xci_from_sources(&direct, &source, &preset, &cancel)?;
            build_default_xci_from_virtual_sources(
                &stream,
                &entries,
                &preset,
                &cancel,
                |_, out| {
                    out.write_all(&data)?;
                    Ok(())
                },
            )?;
            for p in [staged, direct, stream] {
                assert_eq!(fs::read(p)?[0x100..], expected[0x100..]);
            }
            println!("STAGE403_PRESET case={case} exact_paths=3");
        }
        let p = fs::read(root.join("semicolon_inline/game_info.ini"))?;
        assert!(!is_default_game_info(&p));
        let default = std::str::from_utf8(GAME_INFO_PRESET)?;
        assert!(!is_default_game_info(
            default
                .replace("KEKIndex=0", "KEKIndex=0\nKEKIndex=1")
                .as_bytes()
        ));
        Ok(())
    }

    #[test]
    #[ignore = "independent Stage2000 independent equivalent preset references"]
    fn stage1890_extended_preset_reference_three_paths() -> Result<()> {
        let root = std::env::current_dir()?.join("_qa/stage2000/preset");
        let temp = tempfile::tempdir()?;
        let cancel = AtomicBool::new(false);
        let name = "00000000000000000000000000000001.nca";
        let data = (0..=255u8).chain(0..=255u8).chain([1]).collect::<Vec<_>>();
        for case in [
            "compact_hex",
            "double_hex",
            "single_hex",
            "mixed_hex",
            "positive_decimal",
            "single_numeric",
            "utf16le",
            "quoted_plus_hex",
            "section_space",
        ] {
            let work = root.join(case);
            let preset = fs::read(work.join("game_info.ini"))?;
            assert!(is_default_game_info(&preset));
            let expected = fs::read(root.join(format!("{case}.xci")))?;
            let source = [XciSource {
                name: name.into(),
                path: work.join("secure").join(name),
                offset: 0,
                length: data.len() as u64,
            }];
            let entries = [(name.to_owned(), data.len() as u64)];
            let staged = temp.path().join(format!("{case}-staged.xci"));
            let direct = temp.path().join(format!("{case}-direct.xci"));
            let stream = temp.path().join(format!("{case}-stream.xci"));
            build_verified_xci(&staged, &work, &preset, &cancel)?;
            build_default_xci_from_sources(&direct, &source, &preset, &cancel)?;
            build_default_xci_from_virtual_sources(
                &stream,
                &entries,
                &preset,
                &cancel,
                |_, out| {
                    out.write_all(&data)?;
                    Ok(())
                },
            )?;
            for p in [staged, direct, stream] {
                assert_eq!(fs::read(p)?[0x100..], expected[0x100..]);
            }
            println!("STAGE1890_PRESET case={case} exact_paths=3");
        }
        let p = fs::read(root.join("utf16be/game_info.ini"))?;
        assert!(!is_default_game_info(&p));
        let default = std::str::from_utf8(GAME_INFO_PRESET)?;
        assert!(!is_default_game_info(
            default
                .replace("KEKIndex=0", "KEKIndex=0\nKEKIndex=1")
                .as_bytes()
        ));
        Ok(())
    }

    #[test]
    fn stage1880_preset_normalization_preserves_values_and_rejects_invalid_encoding() -> Result<()>
    {
        let text = std::str::from_utf8(GAME_INFO_PRESET)?;
        let equivalent = text
            .lines()
            .map(|line| {
                if let Some((name, value)) = line.split_once('=') {
                    if matches!(name, "GamecardIV" | "InitialDataHash") {
                        format!("{name}='{}'", value.replace('-', ""))
                    } else {
                        format!("{name}=\"+{value}\"")
                    }
                } else {
                    line.to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join("\r\n");
        assert!(is_default_game_info(equivalent.as_bytes()));
        let mut wide = vec![0xff, 0xfe];
        wide.extend(equivalent.encode_utf16().flat_map(u16::to_le_bytes));
        assert!(is_default_game_info(&wide));
        wide.push(0);
        assert!(!supports_preset(&wide));
        assert!(!supports_preset(&[0xff, 0xfe, 0, 0xd8]));
        let mut nul = equivalent.as_bytes().to_vec();
        nul.push(0);
        assert!(!supports_preset(&nul));
        assert!(!supports_preset(
            format!("{equivalent}\nCUPID=1").as_bytes()
        ));
        assert!(!supports_preset(
            equivalent
                .replace("KEKIndex=\"+0\"", "KEKIndex=\"+256\"")
                .as_bytes()
        ));
        assert!(!supports_preset(
            equivalent
                .replace("GamecardIV='", "GamecardIV='F")
                .as_bytes()
        ));
        Ok(())
    }

    #[test]
    fn stage184_preset_rejects_unverified_or_malformed_fields() -> Result<()> {
        let default = std::str::from_utf8(GAME_INFO_PRESET)?;
        let entries = vec![("test.nca".to_owned(), 513)];
        for (from, to) in [
            ("KEKIndex=0", "KEKIndex=256"),
            ("6A-6C-CA-77", "01-02-03"),
            (
                "Version=4778801821143285351",
                "Version=18446744073709551616",
            ),
            ("10492310773436918493", "18446744073709551616"),
            ("10492310773436918493", "-1"),
            ("09-47-C7-9D", "09-47-C7"),
            ("09-47-C7-9D", "GG-47-C7-9D"),
        ] {
            let changed = default.replace(from, to);
            assert_ne!(changed, default);
            assert!(
                !supports_virtual_sources(&entries, changed.as_bytes())?,
                "{to}"
            );
        }
        assert!(!supports_virtual_sources(
            &entries,
            format!("{default}\nCUPID=1").as_bytes()
        )?);
        Ok(())
    }

    #[test]
    fn stage123_equivalent_preset_formatting_uses_native_layout() -> Result<()> {
        let text = std::str::from_utf8(GAME_INFO_PRESET)?;
        let reformatted = format!(
            "\u{feff}{}\n",
            text.replace("\r\n", "\n").replace('=', " = ")
        );
        assert!(is_default_game_info(reformatted.as_bytes()));
        let changed = reformatted.replace("KEKIndex = 0", "KEKIndex = 1");
        assert!(!is_default_game_info(changed.as_bytes()));
        assert!(!is_default_game_info(
            format!("{reformatted}\nCUPID = 1").as_bytes()
        ));
        assert!(is_default_game_info(
            format!("{reformatted}\n[unknown]\na=1").as_bytes()
        ));
        assert!(!is_default_game_info(
            format!("{reformatted}\n[XCI_Header]\nKEKIndex=1").as_bytes()
        ));
        assert!(supports_virtual_sources(
            &[("fixture.nca".into(), 8193)],
            reformatted.as_bytes()
        )?);
        Ok(())
    }

    #[test]
    fn stage122_exact_layout_preflight_matches_unaligned_synthetic_images() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let entries = vec![
            ("z.nca".to_owned(), 8193),
            ("a.nca".to_owned(), 513),
            ("b.cert".to_owned(), 37),
        ];
        let expected =
            planned_default_layout_size(&entries, GAME_INFO_PRESET)?.context("layout rejected")?;
        let out = dir.path().join("fixture.xci");
        build_default_xci_from_virtual_sources(
            &out,
            &entries,
            GAME_INFO_PRESET,
            &AtomicBool::new(false),
            |i, file| {
                file.write_all(&vec![i as u8; entries[i].1 as usize])?;
                Ok(())
            },
        )?;
        assert_eq!(fs::metadata(&out)?.len(), expected);
        let boundary_payload = CARD_2GIB + 0x200 - 0xf800;
        for bytes in [
            boundary_payload - 512,
            boundary_payload,
            boundary_payload + 512,
        ] {
            assert!(supports_virtual_sources(
                &[("a.nca".to_owned(), bytes)],
                GAME_INFO_PRESET
            )?);
        }
        assert!(
            supports_virtual_sources(&[("a.nca".to_owned(), u64::MAX)], GAME_INFO_PRESET).is_err()
        );
        Ok(())
    }

    #[test]
    fn stage328_card_capacity_last_sector_transitions() {
        let tiers = [
            (CARD_2GIB, 0xf8),
            (CARD_4GIB, 0xf0),
            (CARD_8GIB, 0xe0),
            (CARD_16GIB, 0xe1),
            (CARD_32GIB, 0xe2),
        ];
        for (i, (capacity, code)) in tiers.iter().copied().enumerate() {
            for end in [capacity - 512, capacity, capacity + 512] {
                assert_eq!(verified_card_tier(end), Some((capacity, code)));
            }
            assert_eq!(
                verified_card_tier(capacity + 1024),
                tiers.get(i + 1).copied()
            );
            assert_eq!(verified_card_tier(capacity + 1), None);
        }
        assert_eq!(verified_card_tier(0), None);
        assert_eq!(verified_card_tier(u64::MAX), None);
    }

    /// Compare the complete signed-header-excluded native XCI against an
    /// independently generated hacbuild v1.1 reference, across any card tier.
    /// This does not claim Nintendo retail RSA validity or hardware boot.
    fn compare_default_card_reference(
        path: &Path,
        reference_name: &str,
        native_name: &str,
        lower: u64,
        upper: u64,
        expected_code: u8,
        marker: &str,
    ) -> Result<()> {
        ensure!(
            path.to_string_lossy().contains("SAFETY"),
            "Refusing to create a large synthetic XCI outside an isolated safety directory"
        );
        let reference = path.join(reference_name);
        let work = path.join("work");
        let reference_len = fs::metadata(&reference)?.len();
        ensure!(
            reference_len > lower && reference_len < upper,
            "Independent XCI reference length is outside requested card tier"
        );
        ensure!(
            supports_layout(&work, GAME_INFO_PRESET)?,
            "Native writer must select independently verified card tier"
        );
        // Confirm the reference's card code before spending I/O on a large
        // duplicate. The full comparison below authenticates that byte too.
        let mut reference_head = File::open(&reference)?;
        reference_head.seek(SeekFrom::Start(0x10d))?;
        let mut reference_code = [0u8];
        reference_head.read_exact(&mut reference_code)?;
        ensure!(
            reference_code[0] == expected_code,
            "Independent builder uses unexpected card capacity code"
        );
        let result = path.join(native_name);
        ensure!(
            !result.exists(),
            "Refusing to overwrite existing synthetic card-image QA output"
        );
        build_default_xci(&result, &work, &AtomicBool::new(false))?;
        ensure!(
            fs::metadata(&result)?.len() == reference_len,
            "Native and hacbuild size differ"
        );
        let mut expected = BufReader::with_capacity(1024 * 1024, File::open(&reference)?);
        let mut actual = BufReader::with_capacity(1024 * 1024, File::open(&result)?);
        expected.seek(SeekFrom::Start(0x100))?;
        actual.seek(SeekFrom::Start(0x100))?;
        let mut expected_chunk = vec![0u8; 1024 * 1024];
        let mut actual_chunk = vec![0u8; 1024 * 1024];
        let mut position = 0x100u64;
        while position < reference_len {
            let size = (reference_len - position).min(expected_chunk.len() as u64) as usize;
            expected.read_exact(&mut expected_chunk[..size])?;
            actual.read_exact(&mut actual_chunk[..size])?;
            if let Some(offset) = expected_chunk[..size]
                .iter()
                .zip(&actual_chunk[..size])
                .position(|(x, y)| x != y)
            {
                bail!(
                    "Native tier differs from independent hacbuild reference at offset {:#x}: native={:#x} reference={:#x}",
                    position + offset as u64,
                    actual_chunk[offset],
                    expected_chunk[offset]
                );
            }
            position += size as u64;
        }
        eprintln!(
            "{marker} bytes={reference_len} compared_from=0x100 card_code={expected_code:#x}"
        );
        Ok(())
    }

    /// Retained Stage40 regression; reference files are intentionally deleted
    /// after successful independent verification.
    #[test]
    #[ignore = "requires isolated Stage40 2 GiB-plus hacbuild reference directory"]
    fn stage40_native_4gib_xci_matches_hacbuild_reference_except_unsigned_signature() -> Result<()>
    {
        let root = PathBuf::from(
            std::env::var_os("NSRP_STAGE40_CARD_REFERENCE_DIR")
                .context("NSRP_STAGE40_CARD_REFERENCE_DIR QA directory required")?,
        );
        compare_default_card_reference(
            &root,
            "reference_over2gib.xci",
            "native_over2gib.xci",
            CARD_2GIB,
            CARD_4GIB,
            0xf0,
            "STAGE40_NATIVE_4GIB_HACBUILD_EXACT_MATCH",
        )
    }

    #[test]
    #[ignore = "requires independent Stage42 4GiB-plus hacbuild reference in isolated SAFETY directory"]
    fn stage42_native_8gib_xci_matches_hacbuild_reference_except_unsigned_signature() -> Result<()>
    {
        let root = PathBuf::from(
            std::env::var_os("NSRP_STAGE42_CARD_REFERENCE_DIR")
                .context("NSRP_STAGE42_CARD_REFERENCE_DIR QA directory required")?,
        );
        compare_default_card_reference(
            &root,
            "reference_over4gib.xci",
            "native_over4gib.xci",
            CARD_4GIB,
            CARD_8GIB,
            0xe0,
            "STAGE42_NATIVE_8GIB_HACBUILD_EXACT_MATCH",
        )
    }

    #[test]
    #[ignore = "requires independent Stage43 8GiB-plus hacbuild reference in isolated SAFETY directory"]
    fn stage43_native_16gib_xci_matches_hacbuild_reference_except_unsigned_signature() -> Result<()>
    {
        let root = PathBuf::from(
            std::env::var_os("NSRP_STAGE43_CARD_REFERENCE_DIR")
                .context("NSRP_STAGE43_CARD_REFERENCE_DIR QA directory required")?,
        );
        compare_default_card_reference(
            &root,
            "reference_over8gib.xci",
            "native_over8gib.xci",
            CARD_8GIB,
            CARD_16GIB,
            0xe1,
            "STAGE43_NATIVE_16GIB_HACBUILD_EXACT_MATCH",
        )
    }

    #[test]
    #[ignore = "requires Stage44 isolated independent 16GiB-plus hacbuild reference"]
    fn stage44_native_32gib_xci_matches_hacbuild_reference_except_unsigned_signature() -> Result<()>
    {
        let root = PathBuf::from(
            std::env::var_os("NSRP_STAGE44_CARD_REFERENCE_DIR")
                .context("NSRP_STAGE44_CARD_REFERENCE_DIR isolated QA directory required")?,
        );
        compare_default_card_reference(
            &root,
            "reference_over16gib.xci",
            "native_over16gib.xci",
            CARD_16GIB,
            CARD_32GIB,
            0xe2,
            "STAGE44_NATIVE_32GIB_HACBUILD_EXACT_MATCH",
        )
    }

    #[test]
    fn virtual_writer_recomputes_hfs0_after_in_place_header_recovery() -> Result<()> {
        let root = tempfile::tempdir()?;
        let sources = (0u8..4)
            .map(|n| (format!("{n:032x}.nca"), 320 * 1024u64))
            .collect::<Vec<_>>();
        let xci = root.path().join("virtual.xci");
        assert!(supports_virtual_sources(&sources, GAME_INFO_PRESET)?);
        build_default_xci_from_virtual_sources(
            &xci,
            &sources,
            GAME_INFO_PRESET,
            &AtomicBool::new(false),
            |i, file| {
                let start = file.stream_position()?;
                let bytes = vec![i as u8 + 31; sources[i].1 as usize];
                file.write_all(&bytes)?;
                if i == 0 {
                    // A legacy NCA header gets repaired before the HFS0
                    // writer calculates its 0x200-byte prefix hash.
                    file.seek(SeekFrom::Start(start))?;
                    file.write_all(b"VERIFIED")?;
                    file.seek(SeekFrom::Start(start + sources[i].1))?;
                }
                Ok(())
            },
        )?;
        let data = fs::read(&xci)?;
        let root_hfs = hfs0::find_xci_root(&xci)?;
        let secure = root_hfs.entry("secure").context("No secure partition")?;
        let mut reader = File::open(&xci)?;
        let index = Hfs0Index::parse_at(
            &mut reader,
            root_hfs.data_start + secure.offset,
            data.len() as u64,
        )?;
        let first = index.entry(&sources[0].0).context("Missing first NCA")?;
        let at = usize::try_from(index.data_start + first.offset)?;
        assert_eq!(&data[at..at + 8], b"VERIFIED");
        let digest: [u8; 32] = Sha256::digest(&data[at..at + 0x200]).into();
        assert_eq!(first.hash, digest);
        assert_eq!(
            &data[0x140..0x160],
            &Sha256::digest(&data[0xF000..0xF200])[..]
        );
        Ok(())
    }

    fn synthetic_work(root: &Path, blob_len: usize) -> Result<Vec<(String, u64)>> {
        for partition in ["secure", "normal", "update"] {
            fs::create_dir_all(root.join(partition))?;
        }
        let mut expected = Vec::new();
        for i in 0..4u8 {
            let name = format!("{i:032x}.nca");
            let contents = vec![i + 5; blob_len];
            fs::write(root.join("secure").join(&name), contents)?;
            expected.push((name, blob_len as u64));
        }
        Ok(expected)
    }

    #[test]
    fn builds_readable_signed_placeholder_gamecard_without_external_process() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let work = temp.path().join("work");
        let entries = synthetic_work(&work, 320 * 1024)?;
        ensure!(
            supports_layout(&work, GAME_INFO_PRESET)?,
            "Native layout not recognized"
        );
        let xci = temp.path().join("native.xci");
        build_default_xci(&xci, &work, &AtomicBool::new(false))?;
        let data = fs::read(&xci)?;
        assert_eq!(&data[0x100..0x104], b"HEAD");
        assert_eq!(&data[0xF000..0xF004], b"HFS0");
        assert!(data[0x7000..0xF000].iter().all(|b| *b == 0xff));
        assert_eq!(
            u64::from_le_bytes(data[0x130..0x138].try_into()?),
            ROOT_OFFSET
        );
        assert_eq!(
            &data[0x140..0x160],
            &Sha256::digest(&data[0xF000..0xF200])[..]
        );
        let root = hfs0::find_xci_root(&xci)?;
        let secure = root.entry("secure").context("Missing secure partition")?;
        let mut reader = File::open(&xci)?;
        let secure_index = Hfs0Index::parse_at(
            &mut reader,
            root.data_start + secure.offset,
            data.len() as u64,
        )?;
        assert_eq!(secure_index.entries.len(), entries.len());
        for (i, (name, length)) in entries.into_iter().enumerate() {
            let entry = secure_index.entry(&name).context("NCA missing")?;
            assert_eq!(entry.size, length);
            let start = usize::try_from(secure_index.data_start + entry.offset)?;
            let hash = Sha256::digest(&data[start..start + 0x200]);
            assert_eq!(&entry.hash[..], &hash[..]);
            assert!(
                data[start..start + length as usize]
                    .iter()
                    .all(|b| *b == 5 + i as u8)
            );
        }
        Ok(())
    }

    #[test]
    fn rejects_unverified_custom_gamecard_info_and_system_partitions() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let work = temp.path().join("work");
        synthetic_work(&work, 32)?;
        assert!(!supports_layout(&work, b"[XCI_Header]\r\ncustom")?);
        fs::write(work.join("normal").join("content.zip"), b"not empty")?;
        assert!(supports_layout(&work, GAME_INFO_PRESET)?);
        fs::remove_file(work.join("normal").join("content.zip"))?;
        fs::write(
            work.join("secure").join("unexpected.zip"),
            b"opaque auxiliary file",
        )?;
        assert!(supports_layout(&work, GAME_INFO_PRESET)?);
        fs::write(work.join("secure/empty.zip"), [])?;
        assert!(supports_layout(&work, GAME_INFO_PRESET)?);
        fs::write(work.join("secure/empty.nca"), [])?;
        assert!(!supports_layout(&work, GAME_INFO_PRESET)?);
        Ok(())
    }

    #[test]
    fn stage153_multi_partition_native_geometry_is_exact() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let work = temp.path().join("work");
        synthetic_work(&work, 8193)?;
        fs::write(work.join("update/u.nca"), [0x35; 255])?;
        fs::write(work.join("normal/n.nca"), [0x46; 127])?;
        fs::create_dir(work.join("logo"))?;
        fs::write(work.join("logo/l.nca"), [0x57; 201])?;
        let out = temp.path().join("card.xci");
        let planned = planned_partitioned_layout_size(&work, GAME_INFO_PRESET)?
            .context("unsupported geometry")?;
        build_default_xci(&out, &work, &AtomicBool::new(false))?;
        assert_eq!(fs::metadata(&out)?.len(), planned);
        let all = hfs0::collect_leaf_entries(&out, false)?;
        assert_eq!(all.len(), 7);
        assert_eq!(hfs0::collect_leaf_entries(&out, true)?.len(), 4);
        let mut file = File::open(&out)?;
        for (name, offset, len) in all
            .iter()
            .filter(|(name, _, _)| matches!(name.as_str(), "u.nca" | "n.nca" | "l.nca"))
        {
            file.seek(SeekFrom::Start(*offset))?;
            let mut data = vec![0; *len as usize];
            file.read_exact(&mut data)?;
            let expected = match name.as_str() {
                "u.nca" => 0x35,
                "n.nca" => 0x46,
                _ => 0x57,
            };
            assert!(data.iter().all(|b| *b == expected));
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires independently generated synthetic Stage151 hacbuild reference cards"]
    fn stage154_independent_multi_partition_xci_equivalence() -> Result<()> {
        let dir = PathBuf::from(
            std::env::var_os("NSRP_STAGE151_REFERENCE_DIR")
                .context("Stage151 fixture directory missing")?,
        );
        let temp = tempfile::tempdir()?;
        for case in ["system", "logo", "ticket"] {
            let path = temp.path().join(format!("{case}.xci"));
            let work = dir.join(case);
            assert!(supports_layout(&work, GAME_INFO_PRESET)?);
            build_default_xci(&path, &work, &AtomicBool::new(false))?;
            let actual = fs::read(&path)?;
            let expected = fs::read(dir.join(format!("{case}.xci")))?;
            assert_eq!(actual.len(), expected.len(), "{case}");
            if let Some(at) = (0x100..actual.len()).find(|&i| actual[i] != expected[i]) {
                bail!(
                    "{case}: reference difference at {at:#x}: {:#x} != {:#x}",
                    actual[at],
                    expected[at]
                );
            }
            println!(
                "STAGE154_REFERENCE_MATCH case={case} bytes={}",
                actual.len()
            );
        }
        Ok(())
    }

    /// Validate both reference policies without hiding layout or payload differences.
    fn checked_reference_bytes(mut bytes: Vec<u8>, full_coverage: bool) -> Result<Vec<u8>> {
        let cancel = AtomicBool::new(false);
        let size = bytes.len() as u64;
        let mut cursor = std::io::Cursor::new(&bytes);
        let root = Hfs0Index::parse_at(&mut cursor, ROOT_OFFSET, size)?;
        ensure!(
            root.data_start == ROOT_OFFSET + ROOT_HASH_SIZE,
            "Unexpected root size"
        );
        ensure!(
            hash_region(&mut cursor, ROOT_OFFSET, ROOT_HASH_SIZE, &cancel)? == bytes[0x140..0x160],
            "Reference root digest mismatch"
        );
        for partition in &root.entries {
            let start = root.data_start + partition.offset;
            let child = Hfs0Index::parse_partition_at(&mut cursor, start, partition.size, size)?;
            let length = u64::from(partition.hash_target_size);
            let full = child.data_start - start;
            ensure!(
                length >= 0x200 && length <= full && length.is_multiple_of(0x200),
                "Reference hash coverage invalid"
            );
            ensure!(
                !full_coverage || length == full,
                "Native child index not fully covered"
            );
            ensure!(
                hash_region(&mut cursor, start, length, &cancel)? == partition.hash,
                "Reference partition digest mismatch"
            );
            for entry in &child.entries {
                let start_entry = child.data_start + entry.offset;
                let hash_length = u64::from(entry.hash_target_size);
                ensure!(
                    (if entry.size == 0 {
                        permits_empty_auxiliary(&entry.name) && hash_length == 0
                    } else {
                        hash_length == 0x200
                    }) && start_entry + hash_length <= start + partition.size,
                    "Reference leaf hash extent invalid"
                );
                ensure!(
                    hash_region(&mut cursor, start_entry, hash_length, &cancel)? == entry.hash,
                    "Reference leaf digest mismatch"
                );
            }
        }
        // Mask only verified root hash metadata and the non-retail signature filler.
        // Every other byte, including each child index and payload, must match.
        bytes[..0x100].fill(0);
        bytes[0x140..0x160].fill(0);
        for i in 0..root.entries.len() {
            let record = ROOT_OFFSET as usize + 16 + i * 64;
            bytes[record + 20..record + 24].fill(0);
            bytes[record + 32..record + 64].fill(0);
        }
        Ok(bytes)
    }

    #[test]
    fn stage174_large_partition_index_has_full_hash_coverage() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let work = tmp.path().join("work");
        synthetic_work(&work, 513)?;
        for i in 4..12u8 {
            fs::write(
                work.join("secure").join(format!("{i:032x}.nca")),
                vec![i; 513],
            )?;
        }
        let card = tmp.path().join("card.xci");
        build_default_xci(&card, &work, &AtomicBool::new(false))?;
        let bytes = fs::read(card)?;
        let mut cursor = std::io::Cursor::new(&bytes);
        let root = Hfs0Index::parse_at(&mut cursor, ROOT_OFFSET, bytes.len() as u64)?;
        let secure = root.entry("secure").context("Missing secure partition")?;
        assert_eq!(secure.hash_target_size, 1536);
        checked_reference_bytes(bytes.clone(), true)?;
        let mut corrupted = bytes;
        corrupted[(root.data_start + secure.offset + 1024) as usize] ^= 1;
        assert!(checked_reference_bytes(corrupted, true).is_err());
        Ok(())
    }

    #[test]
    #[ignore = "requires independent synthetic partition references from stages 172-174"]
    fn stage174_partition_header_coverage_reference_matrix() -> Result<()> {
        let dir172 = PathBuf::from(
            std::env::var_os("NSRP_STAGE172_REFERENCE_DIR").context("Stage172 fixtures missing")?,
        );
        let dir173 = PathBuf::from(
            std::env::var_os("NSRP_STAGE173_REFERENCE_DIR").context("Stage173 fixtures missing")?,
        );
        let dir174 = PathBuf::from(
            std::env::var_os("NSRP_STAGE174_REFERENCE_DIR").context("Stage174 fixtures missing")?,
        );
        let tmp = tempfile::tempdir()?;
        let cancel = AtomicBool::new(false);
        let mut cases = Vec::new();
        for name in ["system", "logo", "ticket"] {
            cases.push((dir172.join(name), dir172.join(format!("{name}.xci"))));
        }
        for count in [
            1, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 20, 21, 24, 30, 32,
        ] {
            cases.push((
                dir173.join(format!("work{count}")),
                dir173.join(format!("card{count}.xci")),
            ));
        }
        for name in [
            "5-200000",
            "5-220000",
            "10-100000",
            "10-110000",
            "12-80000",
            "12-90000",
            "12-200000",
            "20-100000",
        ] {
            cases.push((
                dir174.join(format!("work-{name}")),
                dir174.join(format!("{name}.xci")),
            ));
        }
        for (i, (work, reference)) in cases.iter().enumerate() {
            let card = tmp.path().join(format!("native{i}.xci"));
            build_default_xci(&card, work, &cancel)?;
            let actual = fs::read(&card)?;
            let expected = fs::read(reference)?;
            assert_eq!(actual.len(), expected.len(), "{}", reference.display());
            let exact = actual[0x100..] == expected[0x100..];
            let size = actual.len();
            let normalized = checked_reference_bytes(actual, true)?;
            let expected = checked_reference_bytes(expected, false)?;
            if let Some(at) = (0..size).find(|&j| normalized[j] != expected[j]) {
                bail!(
                    "{}: unaccounted reference difference at {at:#x}: {:02x} != {:02x}",
                    reference.display(),
                    normalized[at],
                    expected[at]
                );
            }
            println!(
                "STAGE174_REFERENCE case={} exact={} bytes={}",
                reference.file_name().unwrap().to_string_lossy(),
                exact,
                size
            );
            fs::remove_file(&card)?;
        }
        assert_eq!(cases.len(), 31);
        Ok(())
    }

    #[test]
    fn native_xci_copy_runs_on_a_small_windows_thread_stack() -> Result<()> {
        // The previous 1-MiB local buffer overflowed the real E2E main
        // thread, even though normal Rust test threads were large enough.
        let handle = std::thread::Builder::new()
            .name("stage32-small-stack-xci".into())
            .stack_size(512 * 1024)
            .spawn(|| -> Result<()> {
                let temp = tempfile::tempdir()?;
                let work = temp.path().join("work");
                synthetic_work(&work, 320 * 1024)?;
                build_default_xci(
                    &temp.path().join("native.xci"),
                    &work,
                    &AtomicBool::new(false),
                )?;
                Ok(())
            })?;
        handle
            .join()
            .map_err(|_| anyhow::anyhow!("Native XCI copy panicked on a small stack"))??;
        Ok(())
    }

    #[test]
    #[ignore = "requires independently generated 1-4 NCA hacbuild reference cards"]
    fn stage84_small_secure_layouts_match_independent_hacbuild() -> Result<()> {
        let dir = PathBuf::from(
            std::env::var_os("NSRP_STAGE84_REFERENCE_DIR")
                .context("Missing independent Stage84 reference directory")?,
        );
        let scratch = tempfile::tempdir()?;
        let cancel = AtomicBool::new(false);
        for count in 1..=4 {
            let work = dir.join(format!("work{count}"));
            let expected = fs::read(dir.join(format!("reference{count}.xci")))?;
            let path = scratch.path().join(format!("native{count}.xci"));
            assert!(supports_layout(&work, GAME_INFO_PRESET)?);
            build_default_xci(&path, &work, &cancel)?;
            let actual = fs::read(&path)?;
            assert_eq!(actual.len(), expected.len(), "NCA count {count}");
            if let Some(at) = (0x100..actual.len()).find(|&i| actual[i] != expected[i]) {
                bail!(
                    "NCA count {count}: reference differs at {at:#x}: {:#x} != {:#x}",
                    actual[at],
                    expected[at]
                );
            }
            println!(
                "STAGE84_HACBUILD_REFERENCE_MATCH count={count} bytes={}",
                actual.len()
            );
        }
        Ok(())
    }

    /// The reference input is synthetic and contains neither game assets nor
    /// keys. Its hacbuild and native output must match byte-for-byte after
    /// the independently randomized 0x100-byte unsigned signature.
    #[test]
    fn exact_hacbuild_synthetic_reference_when_available() -> Result<()> {
        let Some(dir) = std::env::var_os("NSRP_STAGE32_REFERENCE_DIR") else {
            return Ok(());
        };
        let dir = PathBuf::from(dir);
        for (work, reference) in [
            ("work", "reference.xci"),
            ("work2", "reference2.xci"),
            ("work3", "reference_tickets.xci"),
        ] {
            let expected = fs::read(dir.join(reference))?;
            let scratch = tempfile::tempdir()?;
            let actual_path = scratch.path().join("native_reference.xci");
            build_default_xci(&actual_path, &dir.join(work), &AtomicBool::new(false))?;
            let actual = fs::read(&actual_path)?;
            assert_eq!(actual.len(), expected.len(), "{reference}: lengths differ");
            if let Some(offset) = (0x100..actual.len()).find(|&i| actual[i] != expected[i]) {
                bail!(
                    "{reference}: hacbuild differs at {offset:#x}: native={:#04x} reference={:#04x}",
                    actual[offset],
                    expected[offset]
                );
            }
        }
        Ok(())
    }
}
