//! Independent, bounded-memory reader for NCA compressed RomFS storage.
//!
//! The on-disk BucketTree resides after the compressed data and contains
//! mappings from decompressed RomFS positions to physical data offsets.
//! Supports one BucketTree index root and bounded multiple entry leaves.
//! This covers the previously verified single-leaf layout and the common
//! multi-leaf compressed-storage index without inventing multi-level roots.
//! Unknown types/levels/regions are rejected for the existing LibHac fallback.
//!
//! Entries of type 0 copy bytes directly; type 1 represents zeros; type 3
//! holds a raw LZ4 block. No GPL-licensed implementation is copied here.

use crate::cancel_io::{CancelIo, check as check_cancel};
use anyhow::{Context, Result, ensure};
use std::{
    collections::VecDeque,
    io::{self, Read, Seek, SeekFrom, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

const NODE_SIZE: usize = 0x4000;
const RECORD_SIZE: usize = 0x18;
const MAX_BLOCK: usize = 0x10000;
// Four independently validated blocks (at most 256 KiB per reader).
// Nearby file boundaries and revisits need not repeat physical reads/LZ4.
const DECODE_CACHE_BLOCKS: usize = 4;
const MAX_IMAGE: u64 = 16 * 1024 * 1024 * 1024;
const MAX_INDEX_ENTRIES: usize = 1_000_000;
const MAX_INDEX_BYTES: usize = 32 * 1024 * 1024;

/// Encode an independent LZ4 block using a bounded four-byte match table.
/// The final five bytes are always literals and the final match starts at
/// least twelve bytes before the end, as required by the LZ4 block format.
/// No external codec or executable is needed.
fn encode_lz4_block(src: &[u8], table: &mut [u16], out: &mut Vec<u8>) {
    fn length(out: &mut Vec<u8>, mut n: usize) {
        while n >= 255 {
            out.push(255);
            n -= 255;
        }
        out.push(n as u8);
    }
    // A block is at most 64 KiB, and a match starts at least 12 bytes
    // before its end. The sentinel therefore cannot be a valid position.
    // A compact table reduces the per-block reset from 512 to 128 KiB
    // on 64-bit hosts without changing the hash or match selection.
    debug_assert!(src.len() <= MAX_BLOCK);
    table.fill(u16::MAX);
    out.clear();
    let mut anchor = 0usize;
    let mut i = 0usize;
    while i + 12 <= src.len() {
        let word = u32::from_le_bytes(src[i..i + 4].try_into().unwrap());
        let hash = (word.wrapping_mul(0x9e3779b1) >> 16) as usize;
        let prior = std::mem::replace(&mut table[hash], i as u16);
        if prior == u16::MAX {
            i += 1;
            continue;
        }
        let prior = usize::from(prior);
        if i - prior > u16::MAX as usize || src[prior..prior + 4] != src[i..i + 4] {
            i += 1;
            continue;
        }
        let mut matched = 4;
        while i + matched < src.len() - 5 && src[prior + matched] == src[i + matched] {
            matched += 1;
        }
        let literals = i - anchor;
        let m = matched - 4;
        out.push(((literals.min(15) << 4) | m.min(15)) as u8);
        if literals >= 15 {
            length(out, literals - 15);
        }
        out.extend_from_slice(&src[anchor..i]);
        out.extend_from_slice(&((i - prior) as u16).to_le_bytes());
        if m >= 15 {
            length(out, m - 15);
        }
        i += matched;
        anchor = i;
    }
    let literals = src.len() - anchor;
    out.push((literals.min(15) << 4) as u8);
    if literals >= 15 {
        length(out, literals - 15);
    }
    out.extend_from_slice(&src[anchor..]);
}

/// Description of a compressed physical data layer (data + BucketTree).
/// Only use this after the caller has built a fully verified logical image.
pub(crate) struct EncodedStorage {
    pub(crate) size: u64,
    pub(crate) index_offset: u64,
    pub(crate) index_bytes: u64,
    pub(crate) entry_count: u32,
}

impl EncodedStorage {
    pub(crate) fn write_descriptor(&self, fs: &mut [u8]) {
        fs[0x178..0x1a0].fill(0);
        fs[0x178..0x180].copy_from_slice(&self.index_offset.to_le_bytes());
        fs[0x180..0x188].copy_from_slice(&self.index_bytes.to_le_bytes());
        fs[0x188..0x18c].copy_from_slice(b"BKTR");
        fs[0x18c..0x190].copy_from_slice(&1u32.to_le_bytes());
        fs[0x190..0x194].copy_from_slice(&self.entry_count.to_le_bytes());
    }
}

/// Write a compact physical data layer in bounded 64 KiB blocks. The caller
/// supplies private scratch output, not an existing published archive. Return
/// None if compression plus the index would not save bytes. In that case the
/// scratch output is disposable and the original logical image is retained.
pub(crate) fn encode_storage<R: Read, W: Write>(
    source: &mut R,
    length: u64,
    output: &mut W,
    cancel: &AtomicBool,
) -> Result<Option<EncodedStorage>> {
    check_cancel(cancel)?;
    ensure!(
        (1..=MAX_IMAGE).contains(&length),
        "Compression logical size outside supported range"
    );
    let count = usize::try_from(length.div_ceil(MAX_BLOCK as u64))?;
    let per_leaf = (NODE_SIZE - 0x10) / RECORD_SIZE;
    let buckets = count.div_ceil(per_leaf);
    let index_bytes = (buckets + 1) * NODE_SIZE;
    if index_bytes > MAX_INDEX_BYTES
        || buckets > (NODE_SIZE - 0x10) / 8
        || count > MAX_INDEX_ENTRIES
        || index_bytes as u64 >= length
    {
        return Ok(None);
    }
    let mut index = crate::memory_budget::try_zeroed::<u8>(index_bytes)?;
    index[4..8].copy_from_slice(&(buckets as u32).to_le_bytes());
    index[8..16].copy_from_slice(&length.to_le_bytes());
    let mut buffer = crate::memory_budget::try_zeroed::<u8>(MAX_BLOCK)?;
    let mut dictionary = crate::memory_budget::try_zeroed::<u16>(65536)?;
    let mut encoded = Vec::new();
    encoded.try_reserve_exact(MAX_BLOCK + 512)?;
    let mut source = CancelIo::new(source, cancel);
    let mut output = CancelIo::new(output, cancel);
    let mut physical = 0u64;
    for i in 0..count {
        ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
        let logical = i as u64 * MAX_BLOCK as u64;
        let n = (length - logical).min(MAX_BLOCK as u64) as usize;
        source.read_exact(&mut buffer[..n])?;
        let block = &buffer[..n];
        let bucket = i / per_leaf;
        let leaf = (bucket + 1) * NODE_SIZE;
        if i % per_leaf == 0 {
            let root_at = 0x10 + bucket * 8;
            index[root_at..root_at + 8].copy_from_slice(&logical.to_le_bytes());
            index[leaf..leaf + 4].copy_from_slice(&(bucket as u32).to_le_bytes());
            index[leaf + 4..leaf + 8]
                .copy_from_slice(&((count - i).min(per_leaf) as u32).to_le_bytes());
            let end = (logical + per_leaf as u64 * MAX_BLOCK as u64).min(length);
            index[leaf + 8..leaf + 16].copy_from_slice(&end.to_le_bytes());
        }
        let at = leaf + 0x10 + (i % per_leaf) * RECORD_SIZE;
        index[at..at + 8].copy_from_slice(&logical.to_le_bytes());
        // Keep the first block plain, including small filesystem headers.
        let mut kind = 0u8;
        let mut payload = block;
        if i != 0 {
            if block.iter().all(|b| *b == 0) {
                kind = 1;
                payload = &[];
            } else {
                encode_lz4_block(block, &mut dictionary, &mut encoded);
                let padding = (16 - physical % 16) % 16;
                if encoded.len() as u64 + padding < n as u64 {
                    output.write_all(&[0; 16][..padding as usize])?;
                    physical += padding;
                    kind = 3;
                    payload = &encoded;
                }
            }
        }
        index[at + 8..at + 16].copy_from_slice(&physical.to_le_bytes());
        index[at + 16] = kind;
        index[at + 20..at + 24].copy_from_slice(&(payload.len() as i32).to_le_bytes());
        output.write_all(payload)?;
        physical += payload.len() as u64;
        // Physical storage only grows, so there is no later savings once
        // the maximum possible final size has already been reached.
        if physical + index_bytes as u64 >= length {
            check_cancel(cancel)?;
            return Ok(None);
        }
    }
    let padding = (512 - physical % 512) % 512;
    let index_offset = physical + padding;
    let size = index_offset + index_bytes as u64;
    if size >= length {
        check_cancel(cancel)?;
        return Ok(None);
    }
    output.write_all(&[0; 512][..padding as usize])?;
    output.write_all(&index)?;
    ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
    Ok(Some(EncodedStorage {
        size,
        index_offset,
        index_bytes: index_bytes as u64,
        entry_count: count as u32,
    }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Compression {
    Plain,
    Zeros,
    Lz4,
}

#[derive(Debug, Clone, Copy)]
struct Entry {
    virtual_offset: u64,
    physical_offset: u64,
    compression: Compression,
    physical_size: i32,
}

/// Validate each original mapping before it is eligible for compaction.
/// Adjacent plain spans with contiguous physical addresses, and adjacent
/// zero spans, can share a single reader mapping. LZ4 boundaries must
/// remain independent because each describes one encoded block.
fn append_validated_mapping(
    entries: &mut Vec<Entry>,
    entry: Entry,
    end: u64,
    index_offset: u64,
    max_entries: usize,
) -> Result<()> {
    let span = end
        .checked_sub(entry.virtual_offset)
        .filter(|&n| n > 0)
        .context("compressed BKTR mappings are not strictly ordered")?;
    match entry.compression {
        Compression::Plain => ensure!(
            (entry.physical_size == -1 || u64::try_from(entry.physical_size).ok() == Some(span))
                && entry
                    .physical_offset
                    .checked_add(span)
                    .is_some_and(|n| n <= index_offset),
            "compressed BKTR uncompressed span exceeds physical data"
        ),
        Compression::Zeros => ensure!(
            entry.physical_size == 0 && entry.physical_offset <= index_offset,
            "compressed BKTR zero span has invalid physical metadata"
        ),
        Compression::Lz4 => ensure!(
            span <= MAX_BLOCK as u64
                && entry.physical_size > 0
                && entry.physical_size as usize <= MAX_BLOCK
                && entry.physical_offset.is_multiple_of(16)
                && entry
                    .physical_offset
                    .checked_add(entry.physical_size as u64)
                    .is_some_and(|n| n <= index_offset),
            "compressed BKTR LZ4 block is too large or out of bounds"
        ),
    }
    if let Some(previous) = entries.last_mut()
        && previous.compression == entry.compression
    {
        let contiguous = match entry.compression {
            Compression::Zeros => true,
            Compression::Plain => {
                entry
                    .virtual_offset
                    .checked_sub(previous.virtual_offset)
                    .and_then(|n| previous.physical_offset.checked_add(n))
                    == Some(entry.physical_offset)
            }
            Compression::Lz4 => false,
        };
        if contiguous {
            // The private plain mapping uses its validated virtual
            // extent, not a possibly overflowing combined i32 length.
            if entry.compression == Compression::Plain {
                previous.physical_size = -1;
            }
            return Ok(());
        }
    }
    if entries.len() == entries.capacity() {
        let capacity = (entries.len().max(2) * 2).min(max_entries);
        ensure!(
            capacity > entries.len(),
            "compressed BKTR mapping count exceeded"
        );
        entries
            .try_reserve_exact(capacity - entries.len())
            .context("compressed BKTR mapping allocation failed")?;
    }
    entries.push(entry);
    Ok(())
}

pub(crate) struct CompressedBktrReader<R> {
    source: R,
    data_offset: u64,
    logical_size: u64,
    physical_virtual_size: u64,
    entries: Arc<Vec<Entry>>,
    position: u64,
    mapping_hint: usize,
    source_next: Option<u64>,
    cached: VecDeque<(usize, Vec<u8>)>,
    cache_limit: usize,
    compressed_scratch: Vec<u8>,
    profile: Option<CompressedReaderProfile>,
}

/// The physical index is already validated by the primary reader. Sharing
/// the immutable map avoids re-reading the same 32 KiB BucketTree from each
/// worker's encrypted BKTR virtual section, while keeping independent source
/// handles and decompression buffers.
#[derive(Clone)]
pub(crate) struct CompressedBktrIndex {
    data_offset: u64,
    logical_size: u64,
    physical_virtual_size: u64,
    entries: Arc<Vec<Entry>>,
}

#[derive(Default)]
struct CompressedReaderProfile {
    index_open: Duration,
    encoded_io: Duration,
    plain_io: Duration,
    lz4: Duration,
    blocks: u64,
    cache_hits: u64,
    bytes: u64,
}

impl<R> Drop for CompressedBktrReader<R> {
    fn drop(&mut self) {
        if let Some(p) = &self.profile {
            eprintln!(
                "STAGE14_BKTR_COMPRESSED_PROFILE open_ms={} encoded_io_ms={} plain_io_ms={} lz4_ms={} blocks={} bytes={} cache_hits={}",
                p.index_open.as_millis(),
                p.encoded_io.as_millis(),
                p.plain_io.as_millis(),
                p.lz4.as_millis(),
                p.blocks,
                p.bytes,
                p.cache_hits
            );
        }
    }
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(bytes[offset..offset + 4].try_into()?))
}

fn read_i32(bytes: &[u8], offset: usize) -> Result<i32> {
    Ok(i32::from_le_bytes(bytes[offset..offset + 4].try_into()?))
}

fn read_u64(bytes: &[u8], offset: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(bytes[offset..offset + 8].try_into()?))
}

fn read_i64(bytes: &[u8], offset: usize) -> Result<i64> {
    Ok(i64::from_le_bytes(bytes[offset..offset + 8].try_into()?))
}

/// Shared, header-only geometry validation for BKTR compressed-storage
/// extraction and standalone NCA flatten/repack. A layout must be supported
/// by the reader before the builder is allowed to remove its index.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CompressedBktrLayout {
    data_offset: u64,
    index_offset: u64,
    index_bytes: usize,
    entry_count: usize,
    bucket_count: usize,
}

pub(crate) fn validate_compressed_bktr_layout(
    fs: &[u8],
    physical_virtual_size: u64,
) -> Result<CompressedBktrLayout> {
    validate_compressed_bktr_layout_inner(fs, physical_virtual_size, false, false)
}

/// Called only after the patch's metadata SHA and every lookup-table IVFC
/// block have been authenticated by verify_patch_metadata_integrity. The
/// compressed index still undergoes all usual independent bounds checks.
pub(crate) fn validate_compressed_bktr_layout_after_verified_patch(
    fs: &[u8],
    physical_virtual_size: u64,
) -> Result<CompressedBktrLayout> {
    validate_compressed_bktr_layout_inner(fs, physical_virtual_size, true, false)
}

/// The same bounded CompressionStorage geometry is supported on a
/// standalone plain/CTR/XTS RomFS or authenticated PartitionFS. Never treat sparse or indirect storage as
/// a standalone physical reader.
pub(crate) fn validate_standalone_compressed_layout(
    fs: &[u8],
    physical_size: u64,
) -> Result<CompressedBktrLayout> {
    validate_compressed_bktr_layout_inner(fs, physical_size, false, true)
}

fn validate_compressed_bktr_layout_inner(
    fs: &[u8],
    physical_virtual_size: u64,
    verified_patch_metadata: bool,
    standalone: bool,
) -> Result<CompressedBktrLayout> {
    ensure!(
        fs.len() == 0x200,
        "compressed BKTR filesystem header truncated"
    );
    let metadata_storage_supported = match fs[5] {
        0 => fs[0x1a0..0x200].iter().all(|&b| b == 0),
        1 if verified_patch_metadata => {
            u64::from_le_bytes(fs[0x1a8..0x1b0].try_into()?) == 0xe8
                && fs[0x1b0..0x1d0].iter().any(|&b| b != 0)
                && fs[0x1d0..0x200].iter().all(|&b| b == 0)
        }
        _ => false,
    };
    let crypto_supported = if standalone {
        matches!(fs[4], 1..=3)
            && fs[5] == 0
            && fs[0x100..0x140].iter().all(|&b| b == 0)
            && (fs[4] != 2 || fs[0x140..0x148].iter().all(|&b| b == 0))
    } else {
        fs[4] == 4
            || (fs[4] == 6
                && verified_patch_metadata
                && fs[5] == 0
                && fs[0xc8..0xe8].iter().any(|&b| b != 0))
    };
    let partition = standalone
        && (fs[2], fs[3]) == (1, 2)
        && read_u32(fs, 0x2c)? == 2
        && fs[8..40].iter().any(|b| *b != 0);
    ensure!(
        (partition || ((fs[2], fs[3]) == (0, 3) && &fs[8..12] == b"IVFC"))
            && crypto_supported
            && metadata_storage_supported
            && fs[0x148..0x178].iter().all(|&b| b == 0)
            && fs[0x194..0x1a0].iter().all(|&b| b == 0),
        "unsupported compressed BKTR filesystem"
    );
    let level_at = if partition {
        0x40
    } else {
        let levels = read_u32(fs, 0x14)?;
        ensure!((2..=7).contains(&levels), "invalid compressed IVFC levels");
        0x18 + (levels as usize - 2) * 0x18
    };
    let data_offset = read_u64(fs, level_at)?;
    let physical_data_size = read_u64(fs, level_at + 8)?;
    let data_end = data_offset
        .checked_add(physical_data_size)
        .context("compressed data-layer end overflow")?;
    // Real compressed NCAs can pad the declared IVFC data end up to the
    // next 16 KiB media-storage boundary. The padding is not part of the
    // compression index or the logical image. Require a declared digest
    // for the newly admitted geometry; preserve exact-size fixtures.
    let aligned_end = data_end.checked_add(0x3fff).map(|n| n & !0x3fff);
    ensure!(
        data_end == physical_virtual_size
            || (!partition
                && fs[0xc8..0xe8].iter().any(|&b| b != 0)
                && aligned_end == Some(physical_virtual_size)),
        "compressed data-level range mismatch: data_end={data_end} storage={physical_virtual_size}"
    );

    let index_offset = read_u64(fs, 0x178)?;
    let index_size = read_u64(fs, 0x180)?;
    let entry_count = read_u32(fs, 0x190)? as usize;
    let per_leaf = (NODE_SIZE - 0x10) / RECORD_SIZE;
    let bucket_count = entry_count.div_ceil(per_leaf);
    let max_root_buckets = (NODE_SIZE - 0x10) / 8;
    let index_bytes = (1usize)
        .checked_add(bucket_count)
        .and_then(|n| n.checked_mul(NODE_SIZE))
        .context("compressed BKTR index byte count overflow")?;
    ensure!(
        &fs[0x188..0x18c] == b"BKTR"
            && read_u32(fs, 0x18c)? == 1
            && (1..=MAX_INDEX_ENTRIES).contains(&entry_count)
            && (1..=max_root_buckets).contains(&bucket_count)
            && fs[0x194..0x1a0].iter().all(|&b| b == 0)
            && index_offset > 0
            && index_bytes <= MAX_INDEX_BYTES
            && index_size == index_bytes as u64
            && index_offset.checked_add(index_size) == Some(physical_data_size),
        "unsupported compressed BKTR metadata index"
    );
    Ok(CompressedBktrLayout {
        data_offset,
        index_offset,
        index_bytes,
        entry_count,
        bucket_count,
    })
}

impl<R: Read + Seek> CompressedBktrReader<R> {
    /// Same bounded-memory cursor and LZ4 cache for both the initial
    /// validated index and worker handles created from that shared index.
    fn from_index(source: R, index: &CompressedBktrIndex, index_open: Duration) -> Self {
        Self {
            source,
            data_offset: index.data_offset,
            logical_size: index.logical_size,
            physical_virtual_size: index.physical_virtual_size,
            entries: Arc::clone(&index.entries),
            position: 0,
            mapping_hint: 0,
            source_next: None,
            cached: VecDeque::new(),
            cache_limit: DECODE_CACHE_BLOCKS,
            compressed_scratch: Vec::new(),
            profile: std::env::var_os("NSRP_STAGE14_PROFILE").map(|_| CompressedReaderProfile {
                index_open,
                ..Default::default()
            }),
        }
    }

    #[cfg(test)]
    pub(crate) fn open(source: R, fs: &[u8], physical_virtual_size: u64) -> Result<Self> {
        Self::open_with_layout(source, fs, physical_virtual_size, false, false)
    }

    pub(crate) fn open_standalone(source: R, fs: &[u8], physical_size: u64) -> Result<Self> {
        Self::open_with_layout(source, fs, physical_size, false, true)
    }

    fn open_with_layout(
        mut source: R,
        fs: &[u8],
        physical_virtual_size: u64,
        verified_patch_metadata: bool,
        standalone: bool,
    ) -> Result<Self> {
        let started = Instant::now();
        let layout = if standalone {
            validate_standalone_compressed_layout(fs, physical_virtual_size)?
        } else if verified_patch_metadata {
            validate_compressed_bktr_layout_after_verified_patch(fs, physical_virtual_size)?
        } else {
            validate_compressed_bktr_layout(fs, physical_virtual_size)?
        };
        let data_offset = layout.data_offset;
        let index_offset = layout.index_offset;
        let count = layout.entry_count;
        let per_leaf = (NODE_SIZE - 0x10) / RECORD_SIZE;
        let bucket_count = layout.bucket_count;
        debug_assert_eq!(layout.index_bytes, (bucket_count + 1) * NODE_SIZE);
        source.seek(SeekFrom::Start(
            data_offset
                .checked_add(index_offset)
                .context("compression index position overflow")?,
        ))?;
        // Keep only the root and one entry leaf in memory. The validated
        // layout fixes the total number of full nodes; short reads fail
        // before a mapping can be published to a worker.
        let mut root = crate::memory_budget::try_zeroed::<u8>(NODE_SIZE)?;
        let mut leaf = crate::memory_budget::try_zeroed::<u8>(NODE_SIZE)?;
        source.read_exact(&mut root)?;
        let logical_size = read_u64(&root, 8)?;
        ensure!(
            read_u32(&root, 0)? == 0
                && read_u32(&root, 4)? as usize == bucket_count
                && (1..=MAX_IMAGE).contains(&logical_size),
            "compressed BKTR BucketTree root invalid"
        );
        // Validate root/leaf starts independently of the compacted map.
        // Legacy all-zero root offset lists remain supported.
        let root_offsets_declared = root[0x10..0x10 + bucket_count * 8].iter().any(|&b| b != 0);
        let mut entries = Vec::new();
        let mut previous_bucket_end = 0u64;
        let mut pending: Option<Entry> = None;
        for bucket in 0..bucket_count {
            source.read_exact(&mut leaf)?;
            let leaf = leaf.as_slice();
            let local_count = (count - bucket * per_leaf).min(per_leaf);
            let leaf_end = read_u64(leaf, 8)?;
            ensure!(
                read_u32(leaf, 0)? as usize == bucket
                    && read_u32(leaf, 4)? as usize == local_count
                    && leaf_end > previous_bucket_end
                    && leaf_end <= logical_size,
                "compressed BKTR BucketTree leaf invalid"
            );
            for i in 0..local_count {
                let at = 0x10 + i * RECORD_SIZE;
                let virtual_offset = read_i64(leaf, at)?;
                let physical_offset = read_i64(leaf, at + 8)?;
                let physical_size = read_i32(leaf, at + 0x14)?;
                let compression = match leaf[at + 0x10] {
                    0 => Compression::Plain,
                    1 => Compression::Zeros,
                    3 => Compression::Lz4,
                    _ => anyhow::bail!("unsupported compressed BKTR compression type"),
                };
                ensure!(
                    virtual_offset >= 0 && physical_offset >= 0,
                    "compressed BKTR mapping has invalid signed offset"
                );
                let virtual_offset = virtual_offset as u64;
                // Alignment padding after CompressionType is not a flag.
                // Check every original boundary, even if it is redundant.
                ensure!(
                    virtual_offset < leaf_end,
                    "compressed BKTR mapping outside leaf"
                );
                if i == 0 {
                    ensure!(
                        virtual_offset == previous_bucket_end,
                        "compressed BKTR leaves have a discontinuous logical boundary"
                    );
                    if root_offsets_declared {
                        ensure!(
                            read_u64(&root, 0x10 + bucket * 8)? == virtual_offset,
                            "BucketTree root/leaf offset mismatch at {bucket}"
                        );
                    }
                }
                if let Some(previous) = pending.take() {
                    append_validated_mapping(
                        &mut entries,
                        previous,
                        virtual_offset,
                        index_offset,
                        count,
                    )?;
                }
                pending = Some(Entry {
                    virtual_offset,
                    physical_offset: physical_offset as u64,
                    compression,
                    physical_size,
                });
            }
            previous_bucket_end = leaf_end;
        }
        ensure!(
            previous_bucket_end == logical_size,
            "compressed BKTR leaves do not cover the declared RomFS length"
        );
        append_validated_mapping(
            &mut entries,
            pending.context("compressed BKTR mapping absent")?,
            logical_size,
            index_offset,
            count,
        )?;
        let index = CompressedBktrIndex {
            data_offset,
            logical_size,
            physical_virtual_size,
            // Move the vector into the shared owner instead of allocating
            // and copying the entire mapping into an Arc<[Entry]>.
            entries: Arc::new(entries),
        };
        Ok(Self::from_index(source, &index, started.elapsed()))
    }

    pub(crate) fn logical_size(&self) -> u64 {
        self.logical_size
    }

    pub(crate) fn shared_index(&self) -> CompressedBktrIndex {
        CompressedBktrIndex {
            data_offset: self.data_offset,
            logical_size: self.logical_size,
            physical_virtual_size: self.physical_virtual_size,
            entries: Arc::clone(&self.entries),
        }
    }

    pub(crate) fn open_shared(
        source: R,
        shared: &CompressedBktrIndex,
        physical_virtual_size: u64,
    ) -> Result<Self> {
        ensure!(
            physical_virtual_size == shared.physical_virtual_size,
            "compressed BKTR source virtual size changed after index validation"
        );
        Ok(Self::from_index(source, shared, Duration::ZERO))
    }
}

impl CompressedBktrReader<super::native_bktr::BktrVirtualReader> {
    /// A BktrVirtualReader can only be created after verification of the
    /// authenticated metadata IVFC chain (when present). Ordinary Read+Seek
    /// handles cannot bypass this proof by setting a boolean.
    pub(crate) fn open_from_verified_bktr(
        source: super::native_bktr::BktrVirtualReader,
        fs: &[u8],
        physical_virtual_size: u64,
    ) -> Result<Self> {
        Self::open_with_layout(source, fs, physical_virtual_size, true, false)
    }
}

/// Raw LZ4 block decoding with explicit bounds, overlapping matches and exact
/// output size checks. Reuse the caller's buffer across adjacent 64 KiB blocks.
fn expand_lz4_into(src: &[u8], expected: usize, out: &mut Vec<u8>) -> io::Result<()> {
    if expected == 0 || expected > MAX_BLOCK {
        return Err(io::Error::other("LZ4 output length invalid"));
    }
    out.clear();
    if out.capacity() < expected {
        out.try_reserve_exact(expected)
            .map_err(|_| io::Error::other("LZ4 output allocation failed"))?;
    }
    let mut at = 0usize;
    while at < src.len() {
        let token = src[at];
        at += 1;
        let mut literal_length = usize::from(token >> 4);
        if literal_length == 15 {
            loop {
                let add = *src
                    .get(at)
                    .ok_or_else(|| io::Error::other("LZ4 literal length truncated"))?;
                at += 1;
                literal_length = literal_length
                    .checked_add(usize::from(add))
                    .ok_or_else(|| io::Error::other("LZ4 literal overflow"))?;
                if add != 255 {
                    break;
                }
            }
        }
        if at.checked_add(literal_length).is_none_or(|n| n > src.len())
            || out
                .len()
                .checked_add(literal_length)
                .is_none_or(|n| n > expected)
        {
            return Err(io::Error::other("LZ4 literal bytes out of bounds"));
        }
        out.extend_from_slice(&src[at..at + literal_length]);
        at += literal_length;
        if at == src.len() {
            break;
        }
        if at + 2 > src.len() {
            return Err(io::Error::other("LZ4 match offset truncated"));
        }
        let distance = usize::from(u16::from_le_bytes([src[at], src[at + 1]]));
        at += 2;
        if distance == 0 || distance > out.len() {
            return Err(io::Error::other("LZ4 invalid match distance"));
        }
        let mut match_length = usize::from(token & 0x0f) + 4;
        if token & 0x0f == 15 {
            loop {
                let add = *src
                    .get(at)
                    .ok_or_else(|| io::Error::other("LZ4 match length truncated"))?;
                at += 1;
                match_length = match_length
                    .checked_add(usize::from(add))
                    .ok_or_else(|| io::Error::other("LZ4 match length overflow"))?;
                if add != 255 {
                    break;
                }
            }
        }
        if out
            .len()
            .checked_add(match_length)
            .is_none_or(|n| n > expected)
        {
            return Err(io::Error::other("LZ4 match exceeds output block"));
        }
        // LZ4 matches can overlap their own output. Copy the first period,
        // then repeatedly double the known suffix. This replaces one Vec
        // growth/push per byte with a handful of bulk copies for long runs.
        let initial = match_length.min(distance);
        let from = out.len() - distance;
        out.extend_from_within(from..from + initial);
        let mut copied = initial;
        while copied < match_length {
            let next = copied.min(match_length - copied);
            let from = out.len() - copied;
            out.extend_from_within(from..from + next);
            copied += next;
        }
    }
    if out.len() != expected {
        return Err(io::Error::other(
            "LZ4 output length does not match BucketTree",
        ));
    }
    Ok(())
}

#[cfg(test)]
fn expand_lz4_block(src: &[u8], expected: usize) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    expand_lz4_into(src, expected, &mut out)?;
    Ok(out)
}

/// Each compressed reader owns its source cursor. Reuse it only after a
/// successful complete read, and discard the hint before any fallible I/O.
fn read_physical_at<R: Read + Seek>(
    source: &mut R,
    next: &mut Option<u64>,
    absolute: u64,
    output: &mut [u8],
) -> io::Result<()> {
    let end = absolute
        .checked_add(output.len() as u64)
        .ok_or_else(|| io::Error::other("compressed BKTR physical read overflow"))?;
    let contiguous = next.take() == Some(absolute);
    if !contiguous {
        source.seek(SeekFrom::Start(absolute))?;
    }
    source.read_exact(output)?;
    *next = Some(end);
    Ok(())
}

impl<R: Read + Seek> Read for CompressedBktrReader<R> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if bytes.is_empty() || self.position >= self.logical_size {
            return Ok(0);
        }
        let index = super::native_bktr::span_index(
            &self.entries,
            self.position,
            self.logical_size,
            &mut self.mapping_hint,
            |entry| entry.virtual_offset,
        )?;
        let entry = self.entries[index];
        let end = self
            .entries
            .get(index + 1)
            .map_or(self.logical_size, |next| next.virtual_offset);
        let take = bytes
            .len()
            .min(usize::try_from(end - self.position).unwrap_or(usize::MAX));
        let relative = self.position - entry.virtual_offset;
        match entry.compression {
            Compression::Plain => {
                let started = self.profile.as_ref().map(|_| Instant::now());
                let physical = self
                    .data_offset
                    .checked_add(entry.physical_offset)
                    .and_then(|v| v.checked_add(relative))
                    .ok_or_else(|| io::Error::other("compressed BKTR plain offset overflow"))?;
                read_physical_at(
                    &mut self.source,
                    &mut self.source_next,
                    physical,
                    &mut bytes[..take],
                )?;
                if let (Some(at), Some(p)) = (started, self.profile.as_mut()) {
                    p.plain_io += at.elapsed();
                }
            }
            Compression::Zeros => bytes[..take].fill(0),
            Compression::Lz4 => {
                if let Some(hit) = self.cached.iter().position(|(cached, _)| *cached == index) {
                    if hit != 0 {
                        let block = self.cached.remove(hit).expect("located cached block");
                        self.cached.push_front(block);
                    }
                    if let Some(p) = &mut self.profile {
                        p.cache_hits += 1;
                    }
                } else {
                    let started = self.profile.as_ref().map(|_| Instant::now());
                    let scratch = &mut self.compressed_scratch;
                    let size = entry.physical_size as usize;
                    if scratch.len() < size {
                        scratch
                            .try_reserve_exact(size - scratch.len())
                            .map_err(|_| io::Error::other("LZ4 input allocation failed"))?;
                        scratch.resize(size, 0);
                    }
                    let block = &mut scratch[..size];
                    let physical = self
                        .data_offset
                        .checked_add(entry.physical_offset)
                        .ok_or_else(|| io::Error::other("compressed BKTR block offset overflow"))?;
                    read_physical_at(&mut self.source, &mut self.source_next, physical, block)?;
                    if let (Some(at), Some(p)) = (started, self.profile.as_mut()) {
                        p.encoded_io += at.elapsed();
                    }
                    let started = self.profile.as_ref().map(|_| Instant::now());
                    let mut decoded = if self.cached.len() >= self.cache_limit {
                        self.cached
                            .pop_back()
                            .map_or_else(Vec::new, |(_, data)| data)
                    } else {
                        Vec::new()
                    };
                    expand_lz4_into(block, (end - entry.virtual_offset) as usize, &mut decoded)?;
                    self.cached.push_front((index, decoded));
                    if let (Some(at), Some(p)) = (started, self.profile.as_mut()) {
                        p.lz4 += at.elapsed();
                        p.blocks += 1;
                    }
                }
                let decoded = &self
                    .cached
                    .front()
                    .ok_or_else(|| io::Error::other("decompression cache absent"))?
                    .1;
                let from = relative as usize;
                bytes[..take].copy_from_slice(&decoded[from..from + take]);
            }
        }
        if let Some(p) = &mut self.profile {
            p.bytes += take as u64;
        }
        self.position += take as u64;
        Ok(take)
    }
}

impl<R> Seek for CompressedBktrReader<R> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let next = match pos {
            SeekFrom::Start(n) => i128::from(n),
            SeekFrom::End(n) => i128::from(self.logical_size) + i128::from(n),
            SeekFrom::Current(n) => i128::from(self.position) + i128::from(n),
        };
        if !(0..=i128::from(self.logical_size)).contains(&next) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "compressed BKTR seek exceeds virtual RomFS",
            ));
        }
        self.position = next as u64;
        Ok(self.position)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn stage613_lz4_encoder_boundaries_and_incompressible_storage() -> Result<()> {
        let mut table = vec![u16::MAX; 65536];
        let mut encoded = Vec::new();
        let mut state = 0x12345678u32;
        for size in [1, 5, 11, 12, 15, 16, 255, 256, 4095, 65535, 65536] {
            let random = (0..size)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 17;
                    state ^= state << 5;
                    state as u8
                })
                .collect::<Vec<_>>();
            for bytes in [
                random,
                vec![0x53; size],
                (0..size).map(|i| (i % 127) as u8).collect(),
            ] {
                encode_lz4_block(&bytes, &mut table, &mut encoded);
                assert_eq!(expand_lz4_block(&encoded, bytes.len())?, bytes);
            }
        }
        let cancel = AtomicBool::new(false);
        let random = (0..200000)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state as u8
            })
            .collect::<Vec<_>>();
        assert!(
            encode_storage(
                &mut Cursor::new(&random),
                random.len() as u64,
                &mut Vec::new(),
                &cancel
            )?
            .is_none()
        );
        assert!(
            encode_storage(
                &mut Cursor::new(&random),
                random.len() as u64,
                &mut Vec::new(),
                &AtomicBool::new(true)
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn stage11001_compressed_storage_cancels_short_io_and_final_io() -> Result<()> {
        struct StopRead<'a> {
            cancel: &'a AtomicBool,
            calls: usize,
            full: bool,
        }
        impl Read for StopRead<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.calls += 1;
                self.cancel.store(true, Ordering::Relaxed);
                let n = if self.full { buf.len() } else { 1 };
                buf[..n].fill(0x31);
                Ok(n)
            }
        }
        struct StopWrite<'a> {
            cancel: &'a AtomicBool,
            calls: usize,
            full: bool,
        }
        impl Write for StopWrite<'_> {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.calls += 1;
                self.cancel.store(true, Ordering::Relaxed);
                Ok(if self.full { buf.len() } else { 1 })
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        for full in [false, true] {
            let cancel = AtomicBool::new(false);
            let mut source = StopRead {
                cancel: &cancel,
                calls: 0,
                full,
            };
            let mut output = Vec::new();
            assert!(
                encode_storage(&mut source, (3 * MAX_BLOCK) as u64, &mut output, &cancel).is_err()
            );
            assert_eq!(source.calls, 1);
            assert!(output.is_empty());

            let cancel = AtomicBool::new(false);
            let bytes = vec![0x31; 3 * MAX_BLOCK];
            let mut source = Cursor::new(&bytes);
            let mut output = StopWrite {
                cancel: &cancel,
                calls: 0,
                full,
            };
            assert!(encode_storage(&mut source, bytes.len() as u64, &mut output, &cancel).is_err());
            assert_eq!(output.calls, 1);
            assert_eq!(source.position(), MAX_BLOCK as u64);
        }
        Ok(())
    }

    #[test]
    fn stage454_bounded_decode_cache_avoids_repeated_decompression() -> Result<()> {
        let data: Vec<u8> = (0..6u8)
            .flat_map(|value| [0x40, value, value, value, value])
            .collect();
        let index = CompressedBktrIndex {
            data_offset: 0,
            logical_size: 24,
            physical_virtual_size: data.len() as u64,
            entries: (0..6u64)
                .map(|i| Entry {
                    virtual_offset: i * 4,
                    physical_offset: i * 5,
                    compression: Compression::Lz4,
                    physical_size: 5,
                })
                .collect::<Vec<_>>()
                .into(),
        };
        let mut counts = Vec::new();
        for limit in [1, DECODE_CACHE_BLOCKS] {
            let mut reader =
                CompressedBktrReader::from_index(Cursor::new(data.clone()), &index, Duration::ZERO);
            reader.cache_limit = limit;
            reader.profile = Some(CompressedReaderProfile::default());
            for i in (0..100).map(|i| i % 4) {
                reader.seek(SeekFrom::Start(i * 4))?;
                let mut bytes = [0; 4];
                reader.read_exact(&mut bytes)?;
                assert_eq!(bytes, [i as u8; 4]);
                assert!(reader.cached.len() <= limit);
            }
            counts.push(reader.profile.as_ref().unwrap().blocks);
            // Eviction must retain the most recent entries and produce
            // identical bytes when the discarded block is read again.
            for i in [4, 5, 0] {
                reader.seek(SeekFrom::Start(i * 4))?;
                let mut bytes = [0; 4];
                reader.read_exact(&mut bytes)?;
                assert_eq!(bytes, [i as u8; 4]);
                assert!(reader.cached.len() <= limit);
            }
        }
        assert_eq!(counts, [100, 4]);
        println!(
            "STAGE454_DECODE_CACHE single={} bounded_four={}",
            counts[0], counts[1]
        );
        Ok(())
    }

    #[test]
    fn stage41_authenticated_compressed_bktr_requires_verified_patch_path() -> Result<()> {
        let (plain, data) = synthetic();
        let mut authenticated = plain.clone();
        authenticated[5] = 1;
        authenticated[0x1a8..0x1b0].copy_from_slice(&0xe8u64.to_le_bytes());
        authenticated[0x1b0] = 0x42;
        assert!(validate_compressed_bktr_layout(&authenticated, 0xa000).is_err());
        assert!(
            CompressedBktrReader::open(Cursor::new(data.clone()), &authenticated, 0xa000).is_err(),
            "An arbitrary Read+Seek must not bypass IVFC authentication"
        );
        let valid = validate_compressed_bktr_layout_after_verified_patch(&authenticated, 0xa000)?;
        assert_eq!(valid.index_bytes, 0x8000);

        let mut bad = authenticated.clone();
        bad[0x1a8..0x1b0].copy_from_slice(&0xffffu64.to_le_bytes());
        assert!(validate_compressed_bktr_layout_after_verified_patch(&bad, 0xa000).is_err());
        bad = authenticated.clone();
        bad[0x1d0] = 1;
        assert!(validate_compressed_bktr_layout_after_verified_patch(&bad, 0xa000).is_err());
        bad = authenticated.clone();
        bad[0x194] = 1;
        assert!(validate_compressed_bktr_layout_after_verified_patch(&bad, 0xa000).is_err());
        bad = authenticated.clone();
        bad[5] = 2;
        assert!(validate_compressed_bktr_layout_after_verified_patch(&bad, 0xa000).is_err());
        // A normal type-0 input remains readable through the legacy path.
        assert!(validate_compressed_bktr_layout(&plain, 0xa000).is_ok());
        Ok(())
    }

    fn synthetic() -> (Vec<u8>, Vec<u8>) {
        let mut fs = vec![0u8; 0x200];
        fs[2..6].copy_from_slice(&[0, 3, 4, 0]);
        fs[8..12].copy_from_slice(b"IVFC");
        fs[0x14..0x18].copy_from_slice(&3u32.to_le_bytes());
        fs[0x30..0x38].copy_from_slice(&0x1000u64.to_le_bytes());
        fs[0x38..0x40].copy_from_slice(&0x9000u64.to_le_bytes());
        fs[0x178..0x180].copy_from_slice(&0x1000u64.to_le_bytes());
        fs[0x180..0x188].copy_from_slice(&0x8000u64.to_le_bytes());
        fs[0x188..0x18c].copy_from_slice(b"BKTR");
        fs[0x18c..0x190].copy_from_slice(&1u32.to_le_bytes());
        fs[0x190..0x194].copy_from_slice(&2u32.to_le_bytes());
        let mut bytes = vec![0u8; 0xa000];
        bytes[0x1000..0x1005].copy_from_slice(b"hello");
        bytes[0x1010..0x1015].copy_from_slice(&[0x40, b'A', b'B', b'C', b'D']);
        bytes[0x2004..0x2008].copy_from_slice(&1u32.to_le_bytes());
        bytes[0x2008..0x2010].copy_from_slice(&9u64.to_le_bytes());
        bytes[0x6004..0x6008].copy_from_slice(&2u32.to_le_bytes());
        bytes[0x6008..0x6010].copy_from_slice(&9u64.to_le_bytes());
        // BucketTree entry 0: passthrough with unknown physical span (-1).
        bytes[0x6020..0x6028].copy_from_slice(&0u64.to_le_bytes());
        bytes[0x6024..0x6028].copy_from_slice(&(-1i32).to_le_bytes());
        // BucketTree entry 1: compressed block with 16-byte alignment.
        bytes[0x6028..0x6030].copy_from_slice(&5u64.to_le_bytes());
        bytes[0x6030..0x6038].copy_from_slice(&0x10u64.to_le_bytes());
        bytes[0x6038] = 3;
        bytes[0x603c..0x6040].copy_from_slice(&5i32.to_le_bytes());
        (fs, bytes)
    }

    #[test]
    fn stage11048_compact_multileaf_map_matches_independent_reference() -> Result<()> {
        use sha2::{Digest, Sha256};
        let count = 2048usize;
        let per = (NODE_SIZE - 16) / RECORD_SIZE;
        let leaves = count.div_ceil(per);
        let logical = count as u64 * 4;
        let mut raw = Vec::new();
        let mut expected = Vec::new();
        let mut records = Vec::new();
        for i in 0..count {
            let block: [u8; 4] = std::array::from_fn(|j| ((i * 17 + j * 29) % 251) as u8);
            match (i / 128) % 4 {
                0 | 3 => {
                    records.push((raw.len() as u64, 0u8, 4i32));
                    raw.extend_from_slice(&block);
                    expected.extend_from_slice(&block);
                }
                1 => {
                    records.push((raw.len() as u64, 1u8, 0i32));
                    expected.extend_from_slice(&[0; 4]);
                }
                _ => {
                    raw.resize(raw.len().next_multiple_of(16), 0);
                    records.push((raw.len() as u64, 3u8, 5i32));
                    raw.push(0x40);
                    raw.extend_from_slice(&block);
                    expected.extend_from_slice(&block);
                }
            }
        }
        raw.resize(raw.len().next_multiple_of(512), 0);
        let index_offset = raw.len();
        let index_bytes = (leaves + 1) * NODE_SIZE;
        raw.resize(index_offset + index_bytes, 0);
        let put32 =
            |b: &mut [u8], at: usize, v: u32| b[at..at + 4].copy_from_slice(&v.to_le_bytes());
        let put64 =
            |b: &mut [u8], at: usize, v: u64| b[at..at + 8].copy_from_slice(&v.to_le_bytes());
        put32(&mut raw, index_offset + 4, leaves as u32);
        put64(&mut raw, index_offset + 8, logical);
        for i in 0..leaves {
            let first = i * per;
            let n = (count - first).min(per);
            let at = index_offset + (i + 1) * NODE_SIZE;
            put64(&mut raw, index_offset + 16 + i * 8, first as u64 * 4);
            put32(&mut raw, at, i as u32);
            put32(&mut raw, at + 4, n as u32);
            put64(&mut raw, at + 8, (first + n) as u64 * 4);
            for j in 0..n {
                let k = first + j;
                let p = at + 16 + j * RECORD_SIZE;
                let (physical, kind, size) = records[k];
                put64(&mut raw, p, k as u64 * 4);
                put64(&mut raw, p + 8, physical);
                raw[p + 16] = kind;
                put32(&mut raw, p + 20, size as u32);
            }
        }
        // Independent Python struct/hashlib fixture, using literal-only LZ4
        // blocks rather than the implementation's encoder.
        assert_eq!(
            hex::encode(Sha256::digest(&raw)),
            "4679af0d231e74edef0f26a09b2a7a034f210229cb629efc1b0ba14d8bf7dbf6"
        );
        assert_eq!(
            hex::encode(Sha256::digest(&expected)),
            "dcd0503c3451c8d0b5a9ccac44b4aee0231a7b91af57479d6e564cf5ed67a579"
        );
        let mut fs = vec![0u8; 0x200];
        fs[2..6].copy_from_slice(&[0, 3, 1, 0]);
        fs[8..12].copy_from_slice(b"IVFC");
        put32(&mut fs, 0x14, 3);
        put64(&mut fs, 0x38, raw.len() as u64);
        put64(&mut fs, 0x178, index_offset as u64);
        put64(&mut fs, 0x180, index_bytes as u64);
        fs[0x188..0x18c].copy_from_slice(b"BKTR");
        put32(&mut fs, 0x18c, 1);
        put32(&mut fs, 0x190, count as u32);
        let mut reader =
            CompressedBktrReader::open_standalone(Cursor::new(&raw), &fs, raw.len() as u64)?;
        assert_eq!(reader.entries.len(), 521); // 512 LZ4 blocks, five plain and four zero ranges
        let mut actual = Vec::new();
        reader.read_to_end(&mut actual)?;
        assert_eq!(actual, expected);
        let mut worker = CompressedBktrReader::open_shared(
            Cursor::new(&raw),
            &reader.shared_index(),
            raw.len() as u64,
        )?;
        for i in 0..513usize {
            let from = (i * 173 + 37) % expected.len();
            let n = (expected.len() - from).min(1 + (i * 31) % 127);
            let mut out = vec![0; n];
            worker.seek(SeekFrom::Start(from as u64))?;
            worker.read_exact(&mut out)?;
            assert_eq!(out, expected[from..from + n]);
        }
        // All original records must be checked, even those eliminated by
        // compaction. A corrupt redundant plain or zero span is fatal.
        for (record, offset, value) in [(1usize, 20usize, 5u8), (129, 20, 1), (1, 0, 0)] {
            let mut invalid = raw.clone();
            let at =
                index_offset + (1 + record / per) * NODE_SIZE + 16 + (record % per) * RECORD_SIZE;
            invalid[at + offset] = value;
            assert!(
                CompressedBktrReader::open_standalone(
                    Cursor::new(&invalid),
                    &fs,
                    invalid.len() as u64
                )
                .is_err()
            );
        }
        let mut invalid = raw.clone();
        invalid[index_offset + 24] ^= 1;
        assert!(
            CompressedBktrReader::open_standalone(Cursor::new(&invalid), &fs, invalid.len() as u64)
                .is_err()
        );
        println!(
            "STAGE11048_COMPRESSED_MAP original={count} compacted={} capacity={} independent_sha=true random_reads=513",
            reader.entries.len(),
            reader.entries.capacity()
        );
        Ok(())
    }

    #[test]
    fn stage11049_million_compressed_zero_records_use_one_mapping() -> Result<()> {
        // Generate only one on-disk node at a time: exercise the full
        // parser without allocating the synthetic input's entire tree.
        struct ZeroIndex {
            position: u64,
            count: usize,
            invalid: bool,
            reads: usize,
        }
        impl Read for ZeroIndex {
            fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
                let per = (NODE_SIZE - 16) / RECORD_SIZE;
                let leaves = self.count.div_ceil(per);
                assert_eq!(out.len(), NODE_SIZE);
                assert!(self.position >= 512);
                assert!((self.position - 512).is_multiple_of(NODE_SIZE as u64));
                let node = ((self.position - 512) / NODE_SIZE as u64) as usize;
                if node > leaves {
                    return Ok(0);
                }
                out.fill(0);
                let put32 = |b: &mut [u8], at: usize, v: u32| {
                    b[at..at + 4].copy_from_slice(&v.to_le_bytes())
                };
                let put64 = |b: &mut [u8], at: usize, v: u64| {
                    b[at..at + 8].copy_from_slice(&v.to_le_bytes())
                };
                if node == 0 {
                    put32(out, 4, leaves as u32);
                    put64(out, 8, self.count as u64 * 16);
                    for i in 0..leaves {
                        put64(out, 16 + i * 8, (i * per) as u64 * 16);
                    }
                } else {
                    let first = (node - 1) * per;
                    let n = (self.count - first).min(per);
                    put32(out, 0, (node - 1) as u32);
                    put32(out, 4, n as u32);
                    put64(out, 8, (first + n) as u64 * 16);
                    for j in 0..n {
                        let at = 16 + j * RECORD_SIZE;
                        put64(out, at, (first + j) as u64 * 16);
                        out[at + 16] = 1;
                        if self.invalid && first + j == self.count - 1 {
                            put32(out, at + 20, 1);
                        }
                    }
                }
                self.position += NODE_SIZE as u64;
                self.reads += 1;
                Ok(NODE_SIZE)
            }
        }
        impl Seek for ZeroIndex {
            fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
                match pos {
                    SeekFrom::Start(n) => {
                        self.position = n;
                        Ok(n)
                    }
                    _ => Err(io::Error::other("unexpected index seek")),
                }
            }
        }
        let count = 1_000_000usize;
        let leaves = count.div_ceil((NODE_SIZE - 16) / RECORD_SIZE);
        let index_bytes = ((leaves + 1) * NODE_SIZE) as u64;
        let physical = 512 + index_bytes;
        let mut fs = vec![0u8; 0x200];
        fs[2..6].copy_from_slice(&[0, 3, 1, 0]);
        fs[8..12].copy_from_slice(b"IVFC");
        fs[0x14..0x18].copy_from_slice(&3u32.to_le_bytes());
        fs[0x38..0x40].copy_from_slice(&physical.to_le_bytes());
        fs[0x178..0x180].copy_from_slice(&512u64.to_le_bytes());
        fs[0x180..0x188].copy_from_slice(&index_bytes.to_le_bytes());
        fs[0x188..0x18c].copy_from_slice(b"BKTR");
        fs[0x18c..0x190].copy_from_slice(&1u32.to_le_bytes());
        fs[0x190..0x194].copy_from_slice(&(count as u32).to_le_bytes());
        let source = |invalid| ZeroIndex {
            position: 0,
            count,
            invalid,
            reads: 0,
        };
        let mut reader = CompressedBktrReader::open_standalone(source(false), &fs, physical)?;
        assert_eq!(reader.entries.len(), 1);
        assert!(reader.entries.capacity() <= 4);
        assert_eq!(reader.source.reads, leaves + 1);
        let mut out = [1u8; 4096];
        reader.seek(SeekFrom::End(-(out.len() as i64)))?;
        reader.read_exact(&mut out)?;
        assert!(out.iter().all(|&n| n == 0));
        assert_eq!(reader.source.reads, leaves + 1);
        assert!(CompressedBktrReader::open_standalone(source(true), &fs, physical).is_err());
        let old_bytes = count * std::mem::size_of::<Entry>();
        let new_bytes = reader.entries.capacity() * std::mem::size_of::<Entry>();
        println!(
            "STAGE11049_COMPRESSED_ZERO records={count} compacted={} old_mapping_bytes={old_bytes} new_mapping_bytes={new_bytes} nodes={} final_corruption_rejected=true",
            reader.entries.len(),
            reader.source.reads
        );
        Ok(())
    }

    #[test]
    fn stage361_aligned_padding_does_not_expand_compression_index() -> Result<()> {
        let (mut fs, raw) = synthetic();
        // The physical extent in the old fixture is 0xa000; the aligned
        // extent is 0xc000. Only the declared index is read, never padding.
        fs[0xc8..0xe8].fill(0x45);
        let mut padded = raw.clone();
        padded.resize(0xc000, 0);
        let mut reader = CompressedBktrReader::open(Cursor::new(padded), &fs, 0xc000)?;
        let mut actual = Vec::new();
        reader.read_to_end(&mut actual)?;
        assert_eq!(actual, b"helloABCD");
        assert!(validate_compressed_bktr_layout(&fs, 0xc200).is_err());
        fs[0xc8..0xe8].fill(0);
        assert!(validate_compressed_bktr_layout(&fs, 0xc000).is_err());
        Ok(())
    }

    #[test]
    fn stage23_multiple_compressed_bktr_leaves_and_corrupt_boundary() -> Result<()> {
        // The index reader must not allocate or request the complete tree.
        struct NodeReader(Cursor<Vec<u8>>);
        impl Read for NodeReader {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                assert!(buf.len() <= NODE_SIZE);
                self.0.read(buf)
            }
        }
        impl Seek for NodeReader {
            fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
                self.0.seek(pos)
            }
        }
        let per = (NODE_SIZE - 0x10) / RECORD_SIZE;
        let count = per + 1;
        let logical_size = count as u64;
        let index_offset = 0x1000u64;
        let index_size = (3 * NODE_SIZE) as u64;
        let physical_size = index_offset + index_size;
        let mut fs = vec![0u8; 0x200];
        fs[2..6].copy_from_slice(&[0, 3, 4, 0]);
        fs[8..12].copy_from_slice(b"IVFC");
        fs[0x14..0x18].copy_from_slice(&3u32.to_le_bytes());
        fs[0x30..0x38].copy_from_slice(&0u64.to_le_bytes());
        fs[0x38..0x40].copy_from_slice(&physical_size.to_le_bytes());
        fs[0x178..0x180].copy_from_slice(&index_offset.to_le_bytes());
        fs[0x180..0x188].copy_from_slice(&index_size.to_le_bytes());
        fs[0x188..0x18c].copy_from_slice(b"BKTR");
        fs[0x18c..0x190].copy_from_slice(&1u32.to_le_bytes());
        fs[0x190..0x194].copy_from_slice(&(count as u32).to_le_bytes());
        let mut raw = vec![0u8; physical_size as usize];
        let root = index_offset as usize;
        raw[root + 4..root + 8].copy_from_slice(&2u32.to_le_bytes());
        raw[root + 8..root + 16].copy_from_slice(&logical_size.to_le_bytes());
        for i in 0..count {
            let leaf_number = i / per;
            let local = i % per;
            let leaf = root + (leaf_number + 1) * NODE_SIZE;
            raw[leaf..leaf + 4].copy_from_slice(&(leaf_number as u32).to_le_bytes());
            raw[leaf + 4..leaf + 8]
                .copy_from_slice(&((if leaf_number == 0 { per } else { 1 }) as u32).to_le_bytes());
            raw[leaf + 8..leaf + 16].copy_from_slice(
                &(if leaf_number == 0 {
                    per as u64
                } else {
                    logical_size
                })
                .to_le_bytes(),
            );
            let at = leaf + 0x10 + local * RECORD_SIZE;
            raw[at..at + 8].copy_from_slice(&(i as u64).to_le_bytes());
            raw[at + 0x10] = 1; // zero-filled span, no physical data
        }
        let mut reader =
            CompressedBktrReader::open(NodeReader(Cursor::new(raw.clone())), &fs, physical_size)?;
        assert_eq!(reader.logical_size(), logical_size);
        let mut decoded = vec![1u8; count];
        reader.read_exact(&mut decoded)?;
        assert!(decoded.iter().all(|&byte| byte == 0));
        reader.seek(SeekFrom::Start(per as u64 - 1))?;
        let mut crossing = [0xff; 2];
        reader.read_exact(&mut crossing)?;
        assert_eq!(crossing, [0, 0]);

        let mut truncated = raw.clone();
        truncated.pop();
        assert!(
            CompressedBktrReader::open(NodeReader(Cursor::new(truncated)), &fs, physical_size)
                .is_err()
        );

        let second_leaf = root + 2 * NODE_SIZE;
        let mut wrong_leaf = raw.clone();
        wrong_leaf[second_leaf..second_leaf + 4].copy_from_slice(&0u32.to_le_bytes());
        assert!(
            CompressedBktrReader::open(Cursor::new(wrong_leaf), &fs, physical_size).is_err(),
            "repeated leaf indexes must fail closed"
        );
        let mut overlapping = raw.clone();
        overlapping[second_leaf + 0x10..second_leaf + 0x18].copy_from_slice(&0u64.to_le_bytes());
        assert!(
            CompressedBktrReader::open(Cursor::new(overlapping), &fs, physical_size).is_err(),
            "overlapping compressed leaf ranges must fail closed"
        );
        let mut broken_count = fs.clone();
        broken_count[0x190..0x194].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(
            CompressedBktrReader::open(Cursor::new(raw), &broken_count, physical_size).is_err(),
            "untrusted oversized compressed entry count must fail before allocation"
        );
        Ok(())
    }

    #[test]
    fn stage51_nonzero_alignment_padding_does_not_change_lz4_mapping() -> Result<()> {
        let (fs_header, mut data) = synthetic();
        // The second BucketTree entry begins at 0x6028. Its type is at
        // +0x10; the three following bytes are alignment padding and may
        // contain arbitrary values in legitimate images.
        data[0x6039..0x603c].copy_from_slice(&[0x10, 0xa5, 0x7e]);
        let mut reader =
            CompressedBktrReader::open(std::io::Cursor::new(data.clone()), &fs_header, 0xa000)?;
        let mut decoded = [0u8; 9];
        reader.read_exact(&mut decoded)?;
        assert_eq!(&decoded, b"helloABCD");
        // A signed negative physical offset remains rejected even when
        // nonzero alignment padding is allowed.
        data[0x6030..0x6038].copy_from_slice(&(-1i64).to_le_bytes());
        assert!(
            CompressedBktrReader::open(std::io::Cursor::new(data), &fs_header, 0xa000).is_err()
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires independent synthetic Stage235 Python LZ4 reference"]
    fn stage235_independent_multileaf_compressed_reference() -> Result<()> {
        use sha2::{Digest, Sha256};
        let root = std::env::current_dir()?.join("_qa/stage235_compressed_reference");
        let header = std::fs::read(root.join("header.bin"))?;
        let raw: Arc<[u8]> = Arc::from(std::fs::read(root.join("storage.bin"))?);
        let expected: Arc<[u8]> = Arc::from(std::fs::read(root.join("decoded.bin"))?);
        assert_eq!(
            hex::encode(Sha256::digest(&header)),
            "23af1f8e1a90abf84bb1683fd76fd6a5dffdcd9175f807c610e4fe99f6d46e90"
        );
        assert_eq!(
            hex::encode(Sha256::digest(&raw)),
            "61929b0bc869b154e1be183a7bf83e381389f59be18fde98acf8b02015149de0"
        );
        assert_eq!(
            hex::encode(Sha256::digest(&expected)),
            "a49177a4bdaf1ae0c8b8b465e622a69f7242a8c54fcc8dce344d079e721e8008"
        );
        let physical = raw.len() as u64;
        let start = Instant::now();
        let mut reader = CompressedBktrReader::open(Cursor::new(raw.clone()), &header, physical)?;
        let index = reader.shared_index();
        let mut decoded = Vec::new();
        reader.read_to_end(&mut decoded)?;
        assert_eq!(&decoded[..], &expected[..]);
        let serial = start.elapsed();
        let start = Instant::now();
        std::thread::scope(|scope| -> Result<()> {
            let mut threads = Vec::new();
            for worker in 0..4 {
                let index = index.clone();
                let raw = raw.clone();
                let expected = expected.clone();
                threads.push(scope.spawn(move || -> Result<()> {
                    let mut reader =
                        CompressedBktrReader::open_shared(Cursor::new(raw), &index, physical)?;
                    let from = expected.len() * worker / 4;
                    let to = expected.len() * (worker + 1) / 4;
                    reader.seek(SeekFrom::Start(from as u64))?;
                    let mut bytes = vec![0; to - from];
                    reader.read_exact(&mut bytes)?;
                    assert_eq!(&bytes, &expected[from..to]);
                    for i in 0..100usize {
                        let from = (i * 7919 + worker * 167) % (expected.len() - 4096);
                        reader.seek(SeekFrom::Start(from as u64))?;
                        let mut sample = [0u8; 4096];
                        reader.read_exact(&mut sample)?;
                        assert_eq!(&sample[..], &expected[from..from + sample.len()]);
                    }
                    Ok(())
                }));
            }
            for worker in threads {
                worker
                    .join()
                    .map_err(|_| anyhow::anyhow!("Synthetic reader worker panicked"))??;
            }
            Ok(())
        })?;
        assert!(CompressedBktrReader::open_shared(Cursor::new(raw), &index, physical - 1).is_err());
        eprintln!(
            "STAGE235_REFERENCE bytes={} mappings=900 leaves=2 serial_us={} four_workers_plus_400_random_reads_us={}",
            expected.len(),
            serial.as_micros(),
            start.elapsed().as_micros()
        );
        Ok(())
    }

    #[test]
    fn stage212_compressed_cursor_reuses_seeks_and_recovers_after_io_error() -> Result<()> {
        struct Counting {
            inner: Cursor<Vec<u8>>,
            seeks: usize,
            fail: bool,
        }
        impl Read for Counting {
            fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
                if std::mem::take(&mut self.fail) {
                    return Err(io::Error::other("injected physical read error"));
                }
                self.inner.read(output)
            }
        }
        impl Seek for Counting {
            fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
                self.seeks += 1;
                self.inner.seek(pos)
            }
        }
        let (fs, bytes) = synthetic();
        let mut reader = CompressedBktrReader::open(
            Counting {
                inner: Cursor::new(bytes),
                seeks: 0,
                fail: false,
            },
            &fs,
            0xa000,
        )?;
        let start = reader.source.seeks;
        let mut one = [0u8; 1];
        for expected in b"hel" {
            reader.read_exact(&mut one)?;
            assert_eq!(one[0], *expected);
        }
        assert_eq!(reader.source.seeks, start + 1);
        reader.source.fail = true;
        assert!(reader.read_exact(&mut one).is_err());
        assert_eq!(reader.source_next, None);
        assert_eq!(reader.position, 3);
        reader.read_exact(&mut one)?;
        assert_eq!(&one, b"l");
        assert_eq!(reader.source.seeks, start + 2);
        let mut tail = [0; 5];
        reader.read_exact(&mut tail)?;
        assert_eq!(&tail, b"oABCD");
        let after = reader.source.seeks;
        reader.seek(SeekFrom::Start(6))?;
        reader.read_exact(&mut one)?;
        assert_eq!(&one, b"B");
        assert_eq!(
            reader.source.seeks, after,
            "cached LZ4 read should not seek"
        );
        reader.seek(SeekFrom::Start(0))?;
        let mut full = [0; 9];
        reader.read_exact(&mut full)?;
        assert_eq!(&full, b"helloABCD");
        Ok(())
    }

    #[test]
    fn compressed_romfs_mixes_plain_and_raw_lz4() -> Result<()> {
        let (fs, data) = synthetic();
        let mut reader = CompressedBktrReader::open(Cursor::new(data), &fs, 0xa000)?;
        assert_eq!(reader.logical_size(), 9);
        let mut buf = [0u8; 9];
        reader.read_exact(&mut buf)?;
        assert_eq!(&buf, b"helloABCD");
        reader.seek(SeekFrom::Start(3))?;
        let mut overlapping = [0u8; 5];
        reader.read_exact(&mut overlapping)?;
        assert_eq!(&overlapping, b"loABC");
        assert!(reader.seek(SeekFrom::End(1)).is_err());
        Ok(())
    }

    #[test]
    fn shared_compressed_bktr_index_preserves_plain_lz4_and_random_access() -> Result<()> {
        let (fs, data) = synthetic();
        let original = CompressedBktrReader::open(Cursor::new(data.clone()), &fs, 0xa000)?;
        let index = original.shared_index();
        let mut worker =
            CompressedBktrReader::open_shared(Cursor::new(data.clone()), &index, 0xa000)?;
        assert!(Arc::ptr_eq(&index.entries, &worker.entries));
        assert_eq!(worker.logical_size(), original.logical_size());
        let mut full = [0; 9];
        worker.read_exact(&mut full)?;
        assert_eq!(&full, b"helloABCD");
        worker.seek(SeekFrom::Start(4))?;
        let mut crossing = [0; 5];
        worker.read_exact(&mut crossing)?;
        assert_eq!(&crossing, b"oABCD");
        worker.seek(SeekFrom::End(-4))?;
        let mut compressed = [0; 4];
        worker.read_exact(&mut compressed)?;
        assert_eq!(&compressed, b"ABCD");
        assert!(
            CompressedBktrReader::open_shared(Cursor::new(data), &index, 0x9000).is_err(),
            "shared mapping must reject changed virtual size"
        );
        Ok(())
    }

    #[test]
    fn shared_compressed_index_does_not_read_source_on_open() -> Result<()> {
        struct NoRead;
        impl Read for NoRead {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::other(
                    "source unexpectedly read while sharing index",
                ))
            }
        }
        impl Seek for NoRead {
            fn seek(&mut self, _: SeekFrom) -> io::Result<u64> {
                Err(io::Error::other(
                    "source unexpectedly seeked while sharing index",
                ))
            }
        }
        let (fs, data) = synthetic();
        let primary = CompressedBktrReader::open(Cursor::new(data), &fs, 0xa000)?;
        let index = primary.shared_index();
        let worker = CompressedBktrReader::open_shared(NoRead, &index, 0xa000)?;
        assert!(Arc::ptr_eq(&worker.entries, &index.entries));
        Ok(())
    }

    #[test]
    fn lz4_rejects_bad_offsets_and_output_limits() {
        assert_eq!(
            expand_lz4_block(&[0x40, b'A', b'B', b'C', b'D'], 4).unwrap(),
            b"ABCD"
        );
        assert!(expand_lz4_block(&[0x00, 0x00, 0x00], 4).is_err());
        assert!(expand_lz4_block(&[0x40, b'A'], 4).is_err());
        assert!(expand_lz4_block(&[0x00], 0).is_err());
        assert_eq!(
            expand_lz4_block(&[0x11, b'A', 0x01, 0x00], 6).unwrap(),
            b"AAAAAA"
        );
    }

    #[test]
    fn lz4_bulk_matches_reference_for_overlaps_and_boundary_sizes() -> Result<()> {
        fn extra(mut value: usize, encoded: &mut Vec<u8>) {
            while value >= 255 {
                encoded.push(255);
                value -= 255;
            }
            encoded.push(value as u8);
        }
        for distance in 1..=48usize {
            for length in [4, 5, 7, 18, 19, 20, 31, 63, 255, 1024, 4095, 65500] {
                if distance + length > MAX_BLOCK {
                    continue;
                }
                let literals = (0..distance)
                    .map(|i| ((i * 37 + distance) % 251) as u8)
                    .collect::<Vec<_>>();
                let mut encoded =
                    vec![((distance.min(15) as u8) << 4) | ((length - 4).min(15) as u8)];
                if distance >= 15 {
                    extra(distance - 15, &mut encoded);
                }
                encoded.extend_from_slice(&literals);
                encoded.extend_from_slice(&(distance as u16).to_le_bytes());
                if length - 4 >= 15 {
                    extra(length - 19, &mut encoded);
                }
                let mut expected = literals.clone();
                for _ in 0..length {
                    expected.push(expected[expected.len() - distance]);
                }
                let decoded = expand_lz4_block(&encoded, expected.len())?;
                assert_eq!(decoded, expected, "distance={distance} length={length}");
            }
        }
        Ok(())
    }

    #[test]
    fn lz4_output_allocation_is_reused_and_bad_stream_is_rejected() -> Result<()> {
        let mut decoded = Vec::with_capacity(MAX_BLOCK);
        let original = decoded.as_ptr();
        for _ in 0..100 {
            expand_lz4_into(&[0x11, b'Z', 1, 0], 6, &mut decoded)?;
            assert_eq!(&decoded, b"ZZZZZZ");
            assert_eq!(decoded.as_ptr(), original, "unexpected buffer reallocation");
            expand_lz4_into(&[0x40, b'A', b'B', b'C', b'D'], 4, &mut decoded)?;
            assert_eq!(&decoded, b"ABCD");
        }
        for bad in [&[0x11, b'X', 0, 0][..], &[0xff, 0xff][..]] {
            assert!(expand_lz4_into(bad, 20, &mut decoded).is_err());
        }
        Ok(())
    }

    #[test]
    fn compressed_bktr_plain_region_supports_offsets_above_four_gib() -> Result<()> {
        // A sparse synthetic source covers >4 GiB logical and physical
        // offsets, but allocates only the 32 KiB BucketTree metadata.
        struct SparseSource {
            pos: u64,
            length: u64,
            index_offset: u64,
            index: Vec<u8>,
        }
        impl Read for SparseSource {
            fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
                let take = output.len().min(
                    usize::try_from(self.length.saturating_sub(self.pos)).unwrap_or(usize::MAX),
                );
                output[..take].fill(0);
                let end = self.pos + take as u64;
                let index_end = self.index_offset + self.index.len() as u64;
                let start = self.pos.max(self.index_offset);
                let stop = end.min(index_end);
                if start < stop {
                    let dest = (start - self.pos) as usize;
                    let source = (start - self.index_offset) as usize;
                    let count = (stop - start) as usize;
                    output[dest..dest + count].copy_from_slice(&self.index[source..source + count]);
                }
                self.pos += take as u64;
                Ok(take)
            }
        }
        impl Seek for SparseSource {
            fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
                let next = match from {
                    SeekFrom::Start(n) => i128::from(n),
                    SeekFrom::End(n) => i128::from(self.length) + i128::from(n),
                    SeekFrom::Current(n) => i128::from(self.pos) + i128::from(n),
                };
                if !(0..=i128::from(self.length)).contains(&next) {
                    return Err(io::Error::other("sparse source seek outside file"));
                }
                self.pos = next as u64;
                Ok(self.pos)
            }
        }
        let size = (4u64 << 30) + 0x1001;
        let data_offset = 0x1000u64;
        let index_offset = size;
        let index_size = (2 * NODE_SIZE) as u64;
        let physical_size = data_offset + index_offset + index_size;
        let mut fs = vec![0u8; 0x200];
        fs[2..6].copy_from_slice(&[0, 3, 4, 0]);
        fs[8..12].copy_from_slice(b"IVFC");
        fs[0x14..0x18].copy_from_slice(&3u32.to_le_bytes());
        fs[0x30..0x38].copy_from_slice(&data_offset.to_le_bytes());
        fs[0x38..0x40].copy_from_slice(&(index_offset + index_size).to_le_bytes());
        fs[0x178..0x180].copy_from_slice(&index_offset.to_le_bytes());
        fs[0x180..0x188].copy_from_slice(&index_size.to_le_bytes());
        fs[0x188..0x18c].copy_from_slice(b"BKTR");
        fs[0x18c..0x190].copy_from_slice(&1u32.to_le_bytes());
        fs[0x190..0x194].copy_from_slice(&1u32.to_le_bytes());
        let mut index = vec![0u8; 2 * NODE_SIZE];
        index[4..8].copy_from_slice(&1u32.to_le_bytes());
        index[8..16].copy_from_slice(&size.to_le_bytes());
        index[NODE_SIZE + 4..NODE_SIZE + 8].copy_from_slice(&1u32.to_le_bytes());
        index[NODE_SIZE + 8..NODE_SIZE + 16].copy_from_slice(&size.to_le_bytes());
        index[NODE_SIZE + 0x24..NODE_SIZE + 0x28].copy_from_slice(&(-1i32).to_le_bytes());
        let sparse = SparseSource {
            pos: 0,
            length: physical_size,
            index_offset: data_offset + index_offset,
            index,
        };
        let mut reader = CompressedBktrReader::open(sparse, &fs, physical_size)?;
        assert_eq!(reader.logical_size(), size);
        let mut zeroes = [0x77u8; 128];
        reader.seek(SeekFrom::Start((4u64 << 30) - 32))?;
        reader.read_exact(&mut zeroes)?;
        assert!(zeroes.iter().all(|&value| value == 0));
        reader.seek(SeekFrom::End(-17))?;
        assert_eq!(reader.read(&mut zeroes)?, 17);
        assert!(reader.seek(SeekFrom::End(1)).is_err());
        Ok(())
    }

    #[test]
    fn compressed_index_corruption_is_rejected() {
        let (fs, data) = synthetic();
        let mut wrong_version = fs.clone();
        wrong_version[0x18c] = 2;
        assert!(
            CompressedBktrReader::open(Cursor::new(data.clone()), &wrong_version, 0xa000).is_err()
        );
        let mut bad_count = fs.clone();
        bad_count[0x190..0x194].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(CompressedBktrReader::open(Cursor::new(data.clone()), &bad_count, 0xa000).is_err());
        let mut bad = data.clone();
        bad[0x6038] = 9;
        assert!(CompressedBktrReader::open(Cursor::new(bad), &fs, 0xa000).is_err());
    }
}
