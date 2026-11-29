use crate::ops::container::ContainerEntry;
use anyhow::{Context, Result, bail};
use flate2::{Compression, read::DeflateDecoder, write::DeflateEncoder};
use image::{codecs::jpeg::JpegEncoder, imageops::FilterType};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{BufReader, Read, Seek, Write},
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};

const NACP_TITLE_AREA_SIZE: usize = 0x3000;
const NACP_TITLE_SLOT_SIZE: usize = 0x300;
const NACP_NAME_SIZE: usize = 0x200;
const NACP_PUBLISHER_SIZE: usize = 0x100;
const NACP_TITLES_DATA_FORMAT_OFFSET: usize = 0x3215;

fn nacp_titles_data_format(data: &[u8]) -> Result<u8> {
    let format = data
        .get(NACP_TITLES_DATA_FORMAT_OFFSET)
        .copied()
        .unwrap_or(0);
    match format {
        0 | 1 => Ok(format),
        other => bail!("지원하지 않는 NACP TitlesDataFormat: {other}"),
    }
}

fn decode_nacp_title_table(data: &[u8]) -> Result<(Vec<u8>, usize, u8)> {
    if data.len() < NACP_TITLE_AREA_SIZE {
        bail!("NACP title 영역이 잘렸습니다");
    }
    let format = nacp_titles_data_format(data)?;
    if format == 0 {
        return Ok((data[..NACP_TITLE_AREA_SIZE].to_vec(), 16, 0));
    }

    let compressed_size = u16::from_le_bytes([data[0], data[1]]) as usize;
    if compressed_size == 0 || compressed_size > NACP_TITLE_AREA_SIZE - 2 {
        bail!("NACP 압축 title 크기가 잘못되었습니다: {compressed_size}");
    }
    // A corrupt title table must not expand without limit. The format has
    // exactly 32 fixed-size records, irrespective of the compressed size.
    let decoder = DeflateDecoder::new(&data[2..2 + compressed_size]);
    let mut decoded = Vec::with_capacity(0x6000);
    decoder
        .take(0x6001)
        .read_to_end(&mut decoded)
        .context("NACP 압축 title DEFLATE 해제 실패")?;
    if decoded.len() != 0x6000 {
        bail!(
            "NACP 압축 title 해제 크기 오류: {} (예상 24576)",
            decoded.len()
        );
    }
    Ok((decoded, 32, 1))
}

fn encode_nacp_title_table(data: &mut [u8], table: &[u8], format: u8) -> Result<()> {
    if data.len() < NACP_TITLE_AREA_SIZE {
        bail!("NACP title 영역이 잘렸습니다");
    }
    match format {
        0 => {
            if table.len() != NACP_TITLE_AREA_SIZE {
                bail!("NACP Format0 title table 크기 오류");
            }
            data[..NACP_TITLE_AREA_SIZE].copy_from_slice(table);
        }
        1 => {
            if table.len() != 0x6000 {
                bail!("NACP Format1 title table 크기 오류");
            }
            let mut encoder = DeflateEncoder::new(Vec::new(), Compression::best());
            encoder.write_all(table)?;
            let compressed = encoder.finish()?;
            if compressed.len() > NACP_TITLE_AREA_SIZE - 2 || compressed.len() > u16::MAX as usize {
                bail!("수정된 NACP title 데이터가 압축 영역에 들어가지 않습니다");
            }
            data[..NACP_TITLE_AREA_SIZE].fill(0);
            data[..2].copy_from_slice(&(compressed.len() as u16).to_le_bytes());
            data[2..2 + compressed.len()].copy_from_slice(&compressed);
        }
        other => bail!("지원하지 않는 NACP TitlesDataFormat: {other}"),
    }
    Ok(())
}

fn nacp_field(raw: &[u8]) -> String {
    let end = raw.iter().position(|&byte| byte == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).trim().to_owned()
}

pub(crate) fn nacp_language_records(data: &[u8]) -> Result<Vec<(String, String)>> {
    let (table, count, _) = decode_nacp_title_table(data)?;
    let mut out = Vec::with_capacity(count);
    for index in 0..count {
        let off = index * NACP_TITLE_SLOT_SIZE;
        out.push((
            nacp_field(&table[off..off + NACP_NAME_SIZE]),
            nacp_field(&table[off + NACP_NAME_SIZE..off + NACP_NAME_SIZE + NACP_PUBLISHER_SIZE]),
        ));
    }
    Ok(out)
}

pub(crate) fn nacp_title(data: &[u8], index: usize) -> String {
    nacp_language_records(data)
        .ok()
        .and_then(|records| records.get(index).map(|record| record.0.clone()))
        .unwrap_or_default()
}

fn validate_nacp_title(title: &str) -> Result<()> {
    if title.len() > NACP_NAME_SIZE - 1 {
        bail!(
            "타이틀이 너무 깁니다: UTF-8 {} bytes (최대 511 bytes)",
            title.len()
        );
    }
    if title.chars().any(char::is_control) {
        bail!("타이틀에는 NUL/개행 등의 제어문자를 사용할 수 없습니다");
    }
    Ok(())
}

/// NACP의 EN/JA/KO 제목을 한 번에 수정한다. Format0(16개 고정 슬롯)과
/// Format1(32개 raw-DEFLATE 압축 슬롯)을 모두 보존하며 처리한다.
pub(crate) fn patch_nacp_titles(
    data: &mut [u8],
    english: Option<&str>,
    japanese: Option<&str>,
    korean: Option<&str>,
) -> Result<u8> {
    let (mut table, count, format) = decode_nacp_title_table(data)?;
    let patches = [(0usize, english), (2usize, japanese), (12usize, korean)];
    let mut patched_indices = Vec::new();
    for (index, title) in patches {
        let Some(title) = title.filter(|value| !value.is_empty()) else {
            continue;
        };
        validate_nacp_title(title)?;
        if index >= count {
            bail!("NACP language slot out of range: {index}");
        }
        let off = index * NACP_TITLE_SLOT_SIZE;
        table[off..off + NACP_NAME_SIZE].fill(0);
        table[off..off + title.len()].copy_from_slice(title.as_bytes());
        patched_indices.push(index);
    }

    // 비어 있는 publisher에 제목 자체를 복사하던 구 로직은 제거한다.
    // 새 언어 슬롯에 publisher가 없을 때만 기존 유효 publisher를 재사용한다.
    let fallback_publisher = [0usize, 2, 12]
        .into_iter()
        .chain(0..count)
        .find_map(|index| {
            if index >= count {
                return None;
            }
            let off = index * NACP_TITLE_SLOT_SIZE + NACP_NAME_SIZE;
            let raw = &table[off..off + NACP_PUBLISHER_SIZE];
            raw.iter().any(|&byte| byte != 0).then(|| raw.to_vec())
        });
    if let Some(publisher) = fallback_publisher {
        for index in patched_indices {
            let off = index * NACP_TITLE_SLOT_SIZE + NACP_NAME_SIZE;
            if table[off..off + NACP_PUBLISHER_SIZE]
                .iter()
                .all(|&byte| byte == 0)
            {
                table[off..off + NACP_PUBLISHER_SIZE].copy_from_slice(&publisher);
            }
        }
    }

    encode_nacp_title_table(data, &table, format)?;
    Ok(format)
}

pub(crate) fn replace_icons(romfs: &Path, source_image: &Path) -> Result<()> {
    let image = image::open(source_image)
        .with_context(|| format!("failed to read icon image: {}", source_image.display()))?
        .resize_exact(256, 256, FilterType::Lanczos3)
        .to_rgb8();
    let mut jpeg = Vec::new();
    JpegEncoder::new_with_quality(&mut jpeg, 100).encode_image(&image)?;
    let mut replaced = 0usize;
    for entry in walkdir::WalkDir::new(romfs)
        .max_depth(2)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if entry.file_type().is_file() && name.starts_with("icon_") && name.ends_with(".dat") {
            fs::write(entry.path(), &jpeg)?;
            replaced += 1;
        }
    }
    if replaced == 0 {
        bail!("no icon_*.dat file was found");
    }
    Ok(())
}

pub(crate) fn find_cnmt_content_row(data: &[u8], nca_id: &str) -> Option<usize> {
    if data.len() < 0x20 {
        return None;
    }
    let ext = u16::from_le_bytes(data[0x0e..0x10].try_into().ok()?) as usize;
    let count = u16::from_le_bytes(data[0x10..0x12].try_into().ok()?) as usize;
    let base = 0x20 + ext;
    let expected = hex::decode(nca_id).ok()?;
    if expected.len() != 16 {
        return None;
    }
    let end = base.checked_add(count.checked_mul(0x38)?)?;
    let rows = data.get(base..end)?.as_chunks::<0x38>().0;
    let mut matches = rows
        .iter()
        .enumerate()
        .filter(|(_, row)| row[0x20..0x30] == expected);
    let (i, _) = matches.next()?;
    matches.next().is_none().then_some(base + i * 0x38)
}

/// The retired plaintext/XOR fallback could write an unchanged hash tree
/// around modified metadata (and used a CTR operation on XTS ciphertext).
/// Publish only a native edit whose source integrity and output readback
/// are verified. Unknown edit geometries fail before publication.
pub(crate) fn patch_cnmt_nca(
    encrypted_path: &Path,
    old_cnmt: &[u8],
    new_cnmt: &[u8],
    keys: &crate::keys::KeySet,
    temp_dir: &Path,
    cancel: &AtomicBool,
) -> Result<PathBuf> {
    if old_cnmt.len() != new_cnmt.len() {
        bail!("CNMT length changed");
    }
    let output = temp_dir.join("new_meta.cnmt.nca");
    if crate::ops::native_cnmt_edit::try_repack_standard_cnmt(
        encrypted_path,
        old_cnmt,
        new_cnmt,
        &output,
        keys,
        cancel,
    )? {
        return Ok(output);
    }
    bail!("Unsupported verified CNMT edit layout; no modified metadata published")
}

pub(crate) fn materialize_entry(
    input: &Path,
    entry: &ContainerEntry,
    output: &Path,
    cancel: &AtomicBool,
) -> Result<()> {
    crate::ops::ncz_integrity::materialize_entry_verified(input, entry, output, None, None, cancel)
        .map(|_| ())
}

pub(crate) fn copy_region<R: Read + Seek>(
    reader: &mut R,
    offset: u64,
    size: u64,
    output: &Path,
    cancel: &AtomicBool,
) -> Result<()> {
    let mut scratch = vec![0; 2 * 1024 * 1024];
    crate::ops::container::copy_region_atomic(reader, offset, size, output, &mut scratch, cancel)
}

pub(crate) fn sha256_file(path: &Path) -> Result<[u8; 32]> {
    let mut file = BufReader::new(File::open(path)?);
    let mut hash = Sha256::new();
    let mut buf = vec![0u8; 4 * 1024 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
    }
    Ok(hash.finalize().into())
}

pub(crate) fn move_file(src: &Path, dst: &Path, cancel: &AtomicBool) -> Result<()> {
    crate::atomic_file::publish_generated_file(src, dst, cancel)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stage114_compressed_title_table_expansion_is_bounded() -> Result<()> {
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::best());
        encoder.write_all(&vec![0u8; 1024 * 1024])?;
        let compressed = encoder.finish()?;
        assert!(compressed.len() < NACP_TITLE_AREA_SIZE - 2);
        let mut nacp = vec![0u8; 0x4000];
        nacp[NACP_TITLES_DATA_FORMAT_OFFSET] = 1;
        nacp[..2].copy_from_slice(&(compressed.len() as u16).to_le_bytes());
        nacp[2..2 + compressed.len()].copy_from_slice(&compressed);
        let original = nacp.clone();
        assert!(patch_nacp_titles(&mut nacp, Some("Example"), None, None).is_err());
        assert_eq!(nacp, original);
        Ok(())
    }

    #[test]
    fn patches_format1_titles_and_preserves_publisher_fallback() -> Result<()> {
        let mut nacp = vec![0u8; 0x4000];
        nacp[NACP_TITLES_DATA_FORMAT_OFFSET] = 1;
        let mut table = vec![0u8; 0x6000];
        table[..7].copy_from_slice(b"Example");
        table[NACP_NAME_SIZE..NACP_NAME_SIZE + 9].copy_from_slice(b"Publisher");
        encode_nacp_title_table(&mut nacp, &table, 1)?;

        assert_eq!(
            patch_nacp_titles(&mut nacp, None, None, Some("한국어 게임"))?,
            1
        );
        assert_eq!(nacp_title(&nacp, 12), "한국어 게임");
        let records = nacp_language_records(&nacp)?;
        assert_eq!(records[12].1, "Publisher");
        assert_eq!(nacp[NACP_TITLES_DATA_FORMAT_OFFSET], 1);
        Ok(())
    }

    #[test]
    fn refuses_unknown_title_format_and_oversized_title() {
        let mut unknown = vec![0u8; 0x4000];
        unknown[NACP_TITLES_DATA_FORMAT_OFFSET] = 2;
        assert!(patch_nacp_titles(&mut unknown, None, None, Some("테스트")).is_err());

        let mut normal = vec![0u8; 0x4000];
        let oversized = "가".repeat(171);
        assert!(patch_nacp_titles(&mut normal, None, None, Some(&oversized)).is_err());
    }
}
