//! Validate untrusted PFS0/HFS0 entry names before joining them to a Windows
//! filesystem path. In particular, NTFS ':' denotes an alternate data stream.

use anyhow::{Context, Result, bail};
use std::borrow::Cow;

const MAX_FILENAME_UTF16_UNITS: usize = 255;
// A valid UTF-8 character uses at most three bytes per UTF-16 code unit.
// Bound even malformed unterminated string-table entries before decoding.
const MAX_FILENAME_UTF8_BYTES: usize = MAX_FILENAME_UTF16_UNITS * 3;

/// ASCII-only case folding, matching the container extension rules without
/// allocating or scanning the rest of a possibly long Unicode filename.
pub(crate) fn ends_with_ascii_case(name: &str, suffix: &str) -> bool {
    let name = name.as_bytes();
    let suffix = suffix.as_bytes();
    name.len()
        .checked_sub(suffix.len())
        .is_some_and(|start| name[start..].eq_ignore_ascii_case(suffix))
}

/// Most content identifiers and archive entry names are already lowercase.
/// Borrow them during lookups and allocate only for actual ASCII capitals.
pub(crate) fn ascii_lowercase_cow(name: &str) -> Cow<'_, str> {
    if name.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(name.to_ascii_lowercase())
    } else {
        Cow::Borrowed(name)
    }
}

/// Conservative case-insensitive collision key for archive names and planned
/// Windows output paths. Fold each scalar independently so final sigma and
/// contextual lowercase rules cannot hide aliases. Uppercase expansions may
/// reject a few otherwise distinct names; preventing output loss takes priority.
pub fn filename_collision_key(name: &str) -> String {
    if name.is_ascii() {
        name.to_ascii_uppercase()
    } else {
        name.chars()
            .flat_map(char::to_lowercase)
            .flat_map(char::to_uppercase)
            .collect()
    }
}

pub(crate) fn parse_container_filename(strings: &[u8], offset: usize) -> Result<&str> {
    let remaining = strings
        .get(offset..)
        .context("Container filename offset outside string table")?;
    let window = &remaining[..remaining.len().min(MAX_FILENAME_UTF8_BYTES + 1)];
    let end = window
        .iter()
        .position(|&b| b == 0)
        .context("Container filename too long or missing terminator")?;
    let name = std::str::from_utf8(&window[..end]).context("Container filename is not UTF-8")?;
    validate_container_filename(name)?;
    Ok(name)
}

pub(crate) fn validate_container_filename(name: &str) -> Result<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.ends_with([' ', '.'])
        || name.encode_utf16().count() > MAX_FILENAME_UTF16_UNITS
        || name.chars().any(|c| {
            c.is_control() || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
        })
    {
        bail!("안전하지 않은 컨테이너 파일명: {name:?}");
    }
    let first_part = name
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ');
    // Avoid an allocated uppercase copy for every ordinary archive member.
    if ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"]
        .iter()
        .any(|device| first_part.eq_ignore_ascii_case(device))
        || (first_part.get(..3).is_some_and(|prefix| {
            prefix.eq_ignore_ascii_case("COM") || prefix.eq_ignore_ascii_case("LPT")
        }) && first_part.get(3..).is_some_and(|suffix| {
            matches!(
                suffix,
                "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        }))
    {
        bail!("Windows 예약 장치명은 컨테이너 파일명으로 사용할 수 없습니다: {name:?}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stage8501_unicode_destination_keys_are_context_independent() {
        for (left, right) in [
            ("A.BIN", "a.bin"),
            ("\u{391}\u{3a3}-.nca", "\u{391}\u{3c3}-.nca"),
            ("\u{3c2}.nca", "\u{3c3}.nca"),
            ("\u{212a}.bin", "k.bin"),
            ("\u{131}.bin", "I.bin"),
        ] {
            assert_eq!(filename_collision_key(left), filename_collision_key(right));
        }
        assert_ne!(
            filename_collision_key("file1.nca"),
            filename_collision_key("file2.nca")
        );
    }

    #[test]
    fn stage4207_ascii_suffix_matches_previous_semantics_without_full_name_copy() {
        for name in [
            "",
            ".CNMT.NCZ",
            "a.CnMt.NcA",
            "目录/한글.NCZ",
            "é",
            "İ.nCa",
            "abc.nca.bak",
            "㌀",
        ] {
            for suffix in [
                "",
                ".cnmt.ncz",
                ".cnmt.nca",
                ".ncz",
                ".nca",
                ".cnmt",
                "é",
                "a",
                "㌀",
            ] {
                assert_eq!(
                    ends_with_ascii_case(name, suffix),
                    name.to_ascii_lowercase()
                        .ends_with(&suffix.to_ascii_lowercase()),
                    "{name:?} / {suffix:?}"
                );
            }
            let lower = ascii_lowercase_cow(name);
            assert_eq!(lower, name.to_ascii_lowercase());
            assert_eq!(
                matches!(lower, Cow::Borrowed(_)),
                !name.bytes().any(|b| b.is_ascii_uppercase())
            );
        }
    }

    #[test]
    fn stage4201_bounded_filename_parser_preserves_utf16_limits() -> Result<()> {
        for name in [
            "a".repeat(255),
            "\u{AC00}".repeat(255),
            format!("{}a", "\u{1F600}".repeat(127)),
            "com10.nca".into(),
            "\u{AC00}\u{AC01}a.bin".into(),
        ] {
            let mut table = b"prefix\0".to_vec();
            let offset = table.len();
            table.extend_from_slice(name.as_bytes());
            table.push(0);
            assert_eq!(parse_container_filename(&table, offset)?, name);
        }
        for name in [
            "a".repeat(256),
            "\u{AC00}".repeat(256),
            "\u{1F600}".repeat(128),
            "cOm\u{00B9}.bin".into(),
            "lPt9.bin".into(),
            "conIn$.txt".into(),
        ] {
            let mut table = name.into_bytes();
            table.push(0);
            assert!(parse_container_filename(&table, 0).is_err());
        }
        let huge = vec![b'a'; 4 * 1024 * 1024];
        assert!(parse_container_filename(&huge, 0).is_err());
        assert!(parse_container_filename(b"no terminator", 0).is_err());
        assert!(parse_container_filename(b"valid\0", 6).is_err());
        assert!(parse_container_filename(b"valid\0", usize::MAX).is_err());
        assert!(parse_container_filename(&[0xff, 0], 0).is_err());
        Ok(())
    }

    #[test]
    fn stage4202_pfs_hfs_read_batched_headers_and_preserve_unicode_names() -> Result<()> {
        use std::io::{self, Cursor, Read, Seek, SeekFrom};
        struct Counted {
            cursor: Cursor<Vec<u8>>,
            reads: usize,
        }
        impl Read for Counted {
            fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
                self.reads += 1;
                self.cursor.read(out)
            }
        }
        impl Seek for Counted {
            fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
                self.cursor.seek(from)
            }
        }
        fn image(magic: &[u8; 4], entry_size: usize, table: &[u8]) -> Vec<u8> {
            let mut data = vec![0; 16 + entry_size];
            data[..4].copy_from_slice(magic);
            data[4..8].copy_from_slice(&1u32.to_le_bytes());
            data[8..12].copy_from_slice(&(table.len() as u32).to_le_bytes());
            data.extend_from_slice(table);
            data
        }
        let name = "\u{AC00}".repeat(255);
        let mut valid = name.as_bytes().to_vec();
        valid.push(0);
        for (magic, entry_size) in [(b"PFS0", 24), (b"HFS0", 64)] {
            for (table, expected) in [
                (valid.as_slice(), true),
                (b"ordinary.bin\0".as_slice(), true),
                (b"COM1.bin\0".as_slice(), false),
                (b"unterminated".as_slice(), false),
            ] {
                let data = image(magic, entry_size, table);
                let len = data.len() as u64;
                let mut reader = Counted {
                    cursor: Cursor::new(data),
                    reads: 0,
                };
                let result = if magic == b"PFS0" {
                    crate::formats::pfs0::Pfs0Index::parse_reader(&mut reader, 0, len)
                        .map(|index| (index.data_start, index.entries[0].name.clone()))
                } else {
                    crate::formats::hfs0::Hfs0Index::parse_at(&mut reader, 0, len)
                        .map(|index| (index.data_start, index.entries[0].name.clone()))
                };
                assert_eq!(result.is_ok(), expected);
                if expected {
                    let (data_start, parsed) = result?;
                    assert_eq!(data_start, len);
                    assert_eq!(parsed.as_bytes(), &table[..table.len() - 1]);
                    assert_eq!(reader.reads, 3, "one header and two table reads");
                }
            }
        }
        Ok(())
    }

    #[test]
    fn stage73_ntfs_ads_devices_and_path_variations_are_rejected() {
        for name in [
            "game.nca:hidden",
            "title.tik:overwritten",
            "CON",
            "con.nca",
            "nul.txt",
            "LPT1",
            "com9.tmp",
            "COM¹.dat",
            "lpt².txt",
            "NUL .txt",
            "a?b.nca",
            "a*b.nca",
            "a<b>.nca",
            "folder\\file.nca",
            "../file.nca",
            "trailing.",
            "trailing ",
            ".",
            "",
        ] {
            assert!(
                validate_container_filename(name).is_err(),
                "Unsafe name was accepted: {name:?}"
            );
        }
        for name in [
            "secure",
            "normal",
            "update",
            "0100123456789000.cnmt.nca",
            "game.ncz",
            "한국어タイトル.nca",
        ] {
            assert!(
                validate_container_filename(name).is_ok(),
                "Valid name was rejected: {name:?}"
            );
        }
    }
}
