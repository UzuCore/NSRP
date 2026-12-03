//! NSZ/NCZ container primitives.
//!
//! This module intentionally keeps the on-disk format independent from the
//! GUI. NCA-specific section discovery lives in `nca.rs`; this file handles
//! the NCZ section/block headers and the reversible zstd stream.

use anyhow::{Context, Result, ensure};
use std::{
    io::{Cursor, Write},
    sync::atomic::AtomicBool,
};

pub const NCZ_HEADER_SIZE: usize = 0x4000;
pub const STREAM_MAGIC: &[u8; 8] = b"NCZSECTN";
pub const BLOCK_MAGIC: &[u8; 8] = b"NCZBLOCK";
pub const ENC_NONE: i64 = 1;
pub const ENC_XTS: i64 = 2;
pub const ENC_AES_CTR: i64 = 3;
pub const ENC_AES_CTR_SKIP_LAYER_HASH: i64 = 5;
// Refuse an implausibly large claimed NCA before running a streaming
// decompressor. Legitimate multi-gigabyte Switch NCAs remain supported.
pub const MAX_NCZ_RECONSTRUCTED_NCA: u64 = 1 << 40;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NczSection {
    pub offset: u64,
    pub size: u64,
    pub crypto_type: i64,
    pub crypto_key: [u8; 16],
    pub crypto_counter: [u8; 16],
}

#[derive(Debug, Clone)]
pub struct NczHeader {
    pub original: Vec<u8>,
    pub sections: Vec<NczSection>,
    pub block: Option<NczBlockHeader>,
    pub compressed_start: usize,
}

#[derive(Debug, Clone)]
pub struct NczBlockHeader {
    pub block_size_exponent: u8,
    pub decompressed_size: u64,
    pub compressed_sizes: Vec<u32>,
}

/// Check the original NCA layout encoded by NCZ crypto spans before any
/// payload is decoded. Gaps are valid; overlap or arithmetic wrap is not.
pub fn validated_ncz_body_size(sections: &[NczSection]) -> Result<u64> {
    ensure!(
        !sections.is_empty() && sections.len() <= 4096,
        "NCZ section count is outside the supported range"
    );
    let mut previous_end = NCZ_HEADER_SIZE as u64;
    for section in sections {
        ensure!(
            section.size > 0 && section.offset >= previous_end,
            "NCZ section spans overlap or are outside the NCA body"
        );
        ensure!(
            matches!(
                section.crypto_type,
                ENC_NONE | ENC_AES_CTR | ENC_AES_CTR_SKIP_LAYER_HASH
            ),
            "NCZ section uses an unsupported encryption type"
        );
        previous_end = section
            .offset
            .checked_add(section.size)
            .context("NCZ section range overflow")?;
        ensure!(
            previous_end <= MAX_NCZ_RECONSTRUCTED_NCA,
            "NCZ section exceeds the supported NCA size limit"
        );
    }
    Ok(previous_end - NCZ_HEADER_SIZE as u64)
}

pub fn write_section_table<W: Write>(mut out: W, sections: &[NczSection]) -> Result<()> {
    validated_ncz_body_size(sections)?;
    let mut header = [0u8; 16];
    header[..8].copy_from_slice(STREAM_MAGIC);
    header[8..].copy_from_slice(&(sections.len() as i64).to_le_bytes());
    out.write_all(&header)?;
    let mut rows = [0u8; 64 * 64];
    for batch in sections.chunks(64) {
        for (s, row) in batch.iter().zip(rows.as_chunks_mut::<64>().0) {
            row[0..8].copy_from_slice(&s.offset.to_le_bytes());
            row[8..16].copy_from_slice(&s.size.to_le_bytes());
            row[16..24].copy_from_slice(&s.crypto_type.to_le_bytes());
            row[32..48].copy_from_slice(&s.crypto_key);
            row[48..64].copy_from_slice(&s.crypto_counter);
        }
        out.write_all(&rows[..batch.len() * 64])?;
    }
    Ok(())
}

/// The in-memory API shares the exact same checked parser as streamed
/// package operations, including block count, exponent and extent checks.
pub fn parse_header(data: &[u8]) -> Result<NczHeader> {
    crate::formats::ncz_stream::parse_ncz_slice_header(data)
}

#[derive(Default)]
struct CheckedVec(Vec<u8>);
impl Write for CheckedVec {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .try_reserve(bytes.len())
            .map_err(std::io::Error::other)?;
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub fn build_streaming(
    raw_header: &[u8],
    plain_body: &[u8],
    sections: &[NczSection],
    level: i32,
) -> Result<Vec<u8>> {
    ensure!(
        raw_header.len() == NCZ_HEADER_SIZE,
        "NCZ OriginalBytes must be 0x4000 bytes"
    );
    ensure!(
        validated_ncz_body_size(sections)? == plain_body.len() as u64,
        "NCZ body length differs from section table"
    );
    let mut out = CheckedVec::default();
    out.write_all(raw_header)?;
    write_section_table(&mut out, sections)?;
    // Encode directly into the result instead of allocating a duplicate
    // compressed body. This helper deliberately retains an in-memory API.
    zstd::stream::copy_encode(Cursor::new(plain_body), &mut out, level)?;
    Ok(out.0)
}

/// Convenience API for small callers. Large ROMs should use the streaming
/// reader/writer interface, which never accumulates the whole output.
/// Decode directly into a fallibly grown Vec, with all size checks performed
/// by the common production implementation (no unbounded decode_all).
pub fn decompress_to_nca(data: &[u8]) -> Result<Vec<u8>> {
    use crate::formats::ncz_stream::{prepare_ncz_region, restore_prepared_ncz_region};
    let mut reader = Cursor::new(data);
    let prepared = prepare_ncz_region(&mut reader, 0, data.len() as u64)?;
    let expected =
        usize::try_from(prepared.size()).context("NCZ result cannot fit this platform")?;
    ensure!(
        expected <= isize::MAX as usize,
        "NCZ result cannot fit a Vec"
    );
    let mut out = CheckedVec::default();
    let written = restore_prepared_ncz_region(
        &mut reader,
        prepared,
        &mut out,
        &AtomicBool::new(false),
        |_, _| {},
    )?;
    ensure!(
        written == expected as u64 && out.0.len() == expected,
        "NCZ in-memory result length mismatch"
    );
    Ok(out.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streaming_ncz_roundtrip_plain() -> Result<()> {
        let raw = vec![0x55u8; NCZ_HEADER_SIZE];
        let body = (0..2_000_000usize)
            .map(|i| (i % 239) as u8)
            .collect::<Vec<_>>();
        let section = NczSection {
            offset: NCZ_HEADER_SIZE as u64,
            size: body.len() as u64,
            crypto_type: ENC_NONE,
            crypto_key: [0; 16],
            crypto_counter: [0; 16],
        };
        let ncz = build_streaming(&raw, &body, &[section], 3)?;
        let nca = decompress_to_nca(&ncz)?;
        assert_eq!(&nca[..NCZ_HEADER_SIZE], raw.as_slice());
        assert_eq!(&nca[NCZ_HEADER_SIZE..], body.as_slice());
        Ok(())
    }
}
