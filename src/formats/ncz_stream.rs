use crate::cancel_io::CancelIo;
use crate::formats::{
    nca::{CryptoSpanIndex, NczPlan},
    ncz::{
        BLOCK_MAGIC, ENC_AES_CTR, ENC_AES_CTR_SKIP_LAYER_HASH, ENC_NONE, ENC_XTS, NCZ_HEADER_SIZE,
        NczBlockHeader, NczHeader, NczSection, STREAM_MAGIC, validated_ncz_body_size,
        write_section_table,
    },
};
use crate::memory_budget::{available_memory_bytes, try_zeroed};
use anyhow::{Context, Result, bail, ensure};
use byteorder::{ByteOrder, LittleEndian, ReadBytesExt, WriteBytesExt};
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::{
    io::{Read, Seek, SeekFrom, Write},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

/// NCA 구간을 통째로 메모리에 올리지 않고 NCZ로 기록한다.
/// `reader`는 부모 NSP/XCI 또는 독립 NCA이고 `nca_base`는 NCA의 절대 시작점이다.
pub fn write_nca_region_to_ncz<R, W, F>(
    reader: &mut R,
    nca_base: u64,
    nca_size: u64,
    plan: &NczPlan,
    out: &mut W,
    level: i32,
    threads: usize,
    block_mode: bool,
    long_mode: bool,
    cancel: &AtomicBool,
    progress: F,
) -> Result<[u8; 32]>
where
    R: Read + Seek,
    W: Write + Seek,
    F: FnMut(u64, u64),
{
    write_nca_region_to_ncz_inner(
        reader, nca_base, nca_size, plan, out, level, threads, block_mode, long_mode, cancel,
        progress, true,
    )?
    .context("NCZ plaintext digest missing")
}

/// Encode the identical NCZ bytes without computing an unused plaintext digest.
pub(crate) fn write_nca_region_to_ncz_unhashed<R, W, F>(
    reader: &mut R,
    nca_base: u64,
    nca_size: u64,
    plan: &NczPlan,
    out: &mut W,
    level: i32,
    threads: usize,
    block_mode: bool,
    long_mode: bool,
    cancel: &AtomicBool,
    progress: F,
) -> Result<()>
where
    R: Read + Seek,
    W: Write + Seek,
    F: FnMut(u64, u64),
{
    write_nca_region_to_ncz_inner(
        reader, nca_base, nca_size, plan, out, level, threads, block_mode, long_mode, cancel,
        progress, false,
    )?;
    Ok(())
}

fn write_nca_region_to_ncz_inner<R, W, F>(
    reader: &mut R,
    nca_base: u64,
    nca_size: u64,
    plan: &NczPlan,
    out: &mut W,
    level: i32,
    threads: usize,
    block_mode: bool,
    long_mode: bool,
    cancel: &AtomicBool,
    mut progress: F,
    calculate_plaintext_digest: bool,
) -> Result<Option<[u8; 32]>>
where
    R: Read + Seek,
    W: Write + Seek,
    F: FnMut(u64, u64),
{
    if nca_size < NCZ_HEADER_SIZE as u64 {
        bail!("NCA가 NCZ 최소 헤더보다 짧습니다");
    }
    ensure!(!cancel.load(Ordering::Relaxed), "NCZ compression cancelled");
    let body_total = nca_size - NCZ_HEADER_SIZE as u64;
    ensure!(
        plan.original_bytes.len() == NCZ_HEADER_SIZE
            && validated_ncz_body_size(&plan.sections)? == body_total,
        "NCZ encode plan size mismatch"
    );
    ensure!(!block_mode || body_total != 0, "Empty NCZBLOCK body");
    ensure!(
        nca_base.checked_add(nca_size).is_some(),
        "NCZ source extent overflow"
    );
    let crypto = CryptoSpanIndex::new(&plan.crypto_spans, nca_size)?;
    {
        let mut header_out = CancelIo::new(&mut *out, cancel);
        header_out.write_all(&plan.original_bytes)?;
        write_section_table(&mut header_out, &plan.sections)?;
    }
    if block_mode {
        write_block_body(
            reader,
            nca_base,
            body_total,
            crypto,
            out,
            level,
            threads,
            long_mode,
            cancel,
            &mut progress,
            calculate_plaintext_digest,
        )
    } else {
        write_stream_body(
            reader,
            nca_base,
            body_total,
            crypto,
            out,
            level,
            threads,
            long_mode,
            cancel,
            &mut progress,
            calculate_plaintext_digest,
            available_memory_bytes(),
        )
    }
}

#[derive(Debug, Clone)]
struct RegionHeader {
    original: Vec<u8>,
    sections: Vec<NczSection>,
    block: Option<NczBlockHeader>,
    compressed_offset: u64,
}

/// One fully checked header/table for immediate decode on the same
/// stable source handle. Private fields prevent bypassing preflight.
pub(crate) struct PreparedNczRegion {
    base: u64,
    size: u64,
    header: RegionHeader,
    body_size: u64,
}
impl PreparedNczRegion {
    pub(crate) fn size(&self) -> u64 {
        NCZ_HEADER_SIZE as u64 + self.body_size
    }

    pub(crate) fn encoded_region(&self) -> (u64, u64) {
        (self.base, self.size)
    }

    /// Heap payload plus inline record size for a bounded preflight cache.
    /// No body bytes are retained. Count capacity, not just table length.
    pub(crate) fn metadata_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            .saturating_add(self.header.original.capacity())
            .saturating_add(
                self.header
                    .sections
                    .capacity()
                    .saturating_mul(std::mem::size_of::<NczSection>()),
            )
            .saturating_add(self.header.block.as_ref().map_or(0, |block| {
                block
                    .compressed_sizes
                    .capacity()
                    .saturating_mul(std::mem::size_of::<u32>())
            }))
    }

    /// Large block members already emit MiB-sized ordered writes. Do
    /// not duplicate that payload in a second output buffer. Preserve
    /// buffering for stream and small-block external NCZs.
    pub(crate) fn prefer_direct_materialization(&self) -> bool {
        self.body_size >= (1u64 << 30)
            && self
                .header
                .block
                .as_ref()
                .is_some_and(|block| block.block_size_exponent >= 20)
    }
}
pub(crate) fn prepare_ncz_region<R: Read + Seek>(
    reader: &mut R,
    base: u64,
    size: u64,
) -> Result<PreparedNczRegion> {
    let header = parse_region_header(reader, base, size)?;
    let body_size = validated_ncz_body_size(&header.sections)?;
    (NCZ_HEADER_SIZE as u64)
        .checked_add(body_size)
        .context("NCZ reconstructed NCA size overflow")?;
    Ok(PreparedNczRegion {
        base,
        size,
        header,
        body_size,
    })
}

pub(crate) fn parse_ncz_slice_header(data: &[u8]) -> Result<NczHeader> {
    let prepared = prepare_ncz_region(&mut std::io::Cursor::new(data), 0, data.len() as u64)?;
    let header = prepared.header;
    Ok(NczHeader {
        original: header.original,
        sections: header.sections,
        block: header.block,
        compressed_start: usize::try_from(header.compressed_offset)?,
    })
}

/// Validate metadata with cancellation between short reads or seeks.
pub(crate) fn prepare_ncz_region_with_cancel<R: Read + Seek>(
    reader: &mut R,
    base: u64,
    size: u64,
    cancel: &AtomicBool,
) -> Result<PreparedNczRegion> {
    let prepared = prepare_ncz_region(&mut CancelIo::new(reader, cancel), base, size)?;
    crate::cancel_io::check(cancel)?;
    Ok(prepared)
}

/// Read only bounded NCZ metadata to predict the reconstructed NCA size.
/// This does not allocate/decode the NCA body and can reject unsupported
/// XCI capacity tiers before creating multi-gigabyte temporary files.
pub(crate) fn reconstructed_nca_size<R: Read + Seek>(
    reader: &mut R,
    ncz_base: u64,
    ncz_size: u64,
) -> Result<u64> {
    Ok(prepare_ncz_region(reader, ncz_base, ncz_size)?.size())
}

/// NCZ가 NSP/NSZ 내부에 있어도 전체 엔트리를 메모리에 올리지 않고 NCA로 복원한다.
pub fn decompress_ncz_region_to_nca<R, W, F>(
    reader: &mut R,
    ncz_base: u64,
    ncz_size: u64,
    out: &mut W,
    cancel: &AtomicBool,
    progress: F,
) -> Result<u64>
where
    R: Read + Seek,
    W: Write,
    F: FnMut(u64, u64),
{
    ensure!(!cancel.load(Ordering::Relaxed), "작업이 중단되었습니다");
    let prepared = prepare_ncz_region_with_cancel(reader, ncz_base, ncz_size, cancel)?;
    restore_prepared_ncz_region(reader, prepared, out, cancel, progress)
}

// Bound the aggregate encoded + decoded payload buffers independently
// of the caller's thread preference. Zstd context overhead is additional.
const DECODE_PAYLOAD_BUDGET: usize = 128 * 1024 * 1024;
fn decode_payload_budget(available: usize) -> usize {
    (available / 8).clamp(4 * MIB, DECODE_PAYLOAD_BUDGET)
}
fn decode_worker_count(requested: usize, block_size: usize, count: usize, budget: usize) -> usize {
    let per_slot = block_size.saturating_add(zstd::zstd_safe::compress_bound(block_size));
    requested
        .clamp(1, 8)
        .min(count)
        .min((budget / per_slot.max(1)).max(1))
}
/// Two banks share the same total payload budget as the serial path.
/// At least one slot is required even under pressure; this is a scheduling
/// hint, not a hard memory cap. Keep one bank if doubling exceeds budget.
fn decode_pipeline_enabled(workers: usize, block_size: usize, count: usize, budget: usize) -> bool {
    let per_slot = block_size.saturating_add(zstd::zstd_safe::compress_bound(block_size));
    workers > 1 && count > workers && workers.saturating_mul(per_slot).saturating_mul(2) <= budget
}

fn grow_decode_buffer(buffer: &mut Vec<u8>, need: usize) -> Result<()> {
    if need > buffer.capacity() {
        buffer
            .try_reserve_exact(need - buffer.len())
            .context("NCZ decode buffer allocation failed")?;
    }
    if buffer.len() < need {
        buffer.resize(need, 0);
    }
    Ok(())
}

// All encoded blocks in a bank occupy one contiguous allocation.
// Compressed slots alone need a second, decoded buffer. Decoder contexts
// belong to lanes shared by both banks, never to the payload storage.
#[derive(Default)]
struct DecodeSlot {
    encoded_at: usize,
    encoded_len: usize,
    plain: Vec<u8>,
    expected: usize,
    absolute: u64,
    raw: bool,
}
impl DecodeSlot {
    fn decode<'a>(
        &'a mut self,
        encoded: &'a mut [u8],
        decoder: &mut Option<zstd::bulk::Decompressor<'static>>,
    ) -> Result<&'a mut [u8]> {
        ensure!(
            encoded.len() == self.encoded_len,
            "NCZ encoded extent mismatch"
        );
        if self.raw {
            ensure!(
                encoded.len() == self.expected,
                "Raw NCZ block size mismatch"
            );
            return Ok(encoded);
        }
        if self.plain.len() < self.expected {
            grow_decode_buffer(&mut self.plain, self.expected)?;
        }
        if decoder.is_none() {
            *decoder = Some(zstd::bulk::Decompressor::new()?);
        }
        let written = decoder
            .as_mut()
            .context("NCZ decoder unavailable")?
            .decompress_to_buffer(encoded, &mut self.plain[..self.expected])
            .context("NCZBLOCK zstd decode failed")?;
        ensure!(
            written == self.expected,
            "NCZBLOCK decompressed size mismatch"
        );
        Ok(&mut self.plain[..self.expected])
    }
}

/// One bounded read for a full bank; keep initialized capacity for later
/// banks and do not expose stale bytes after a short read.
fn read_decode_payload<R: Read>(reader: &mut R, bytes: &mut Vec<u8>, need: usize) -> Result<()> {
    grow_decode_buffer(bytes, need)?;
    // Keep the normal 1 MiB x 4 bank coalesced. Unusually large
    // external blocks must not delay cancellation for a whole 64+ MiB read.
    for chunk in bytes[..need].chunks_mut(4 * MIB) {
        reader.read_exact(chunk)?;
    }
    Ok(())
}

/// Avoid thread and second-bank overhead on small members and nearly raw
/// (storage-bound) NCZs. The validated table gives the exact stored bytes;
/// do not probe the underlying storage or change any block geometry.
fn automatic_decode_policy(block: &NczBlockHeader, cpus: usize) -> (usize, bool) {
    let count = block.compressed_sizes.len();
    let body = block.decompressed_size;
    if count <= 2 || body <= 2 * MIB as u64 {
        return (1, false);
    }
    let encoded: u64 = block.compressed_sizes.iter().map(|&n| u64::from(n)).sum();
    let mostly_stored = encoded >= body.saturating_sub(body / 5);
    let workers = if body <= 16 * MIB as u64 || mostly_stored {
        2
    } else {
        4
    };
    let workers = workers.min(cpus.max(1)).min(count);
    let pipeline = workers > 1 && !mostly_stored && body >= 32 * MIB as u64 && count >= workers * 3;
    (workers, pipeline)
}

/// Retain only the common two- and four-worker pools across members, not
/// codec contexts or payload banks. Other counts remain operation-local.
fn shared_block_pool(workers: usize) -> Option<&'static rayon::ThreadPool> {
    static TWO: std::sync::OnceLock<Option<rayon::ThreadPool>> = std::sync::OnceLock::new();
    static FOUR: std::sync::OnceLock<Option<rayon::ThreadPool>> = std::sync::OnceLock::new();
    let pool = match workers {
        2 => &TWO,
        4 => &FOUR,
        _ => return None,
    };
    pool.get_or_init(|| {
        rayon::ThreadPoolBuilder::new()
            .num_threads(workers)
            .thread_name(move |i| format!("nsrp-ncz-block-{workers}-{i}"))
            .build()
            .ok()
    })
    .as_ref()
}

thread_local! {
    static DECODE_WORKER_PREFERENCE: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

/// Apply a manual decoder preference to nested work on the operation thread.
/// `None` keeps the existing automatic/environment policy. A manual value
/// takes precedence over the environment, while the decoder's memory budget
/// still bounds the actual worker count. No process-wide setting is changed.
pub fn with_decode_worker_preference<T>(
    workers: Option<usize>,
    operation: impl FnOnce() -> T,
) -> T {
    struct Restore(Option<usize>);
    impl Drop for Restore {
        fn drop(&mut self) {
            DECODE_WORKER_PREFERENCE.set(self.0);
        }
    }
    let _restore = Restore(DECODE_WORKER_PREFERENCE.replace(workers.map(|n| n.clamp(1, 8))));
    operation()
}

fn selected_decode_workers(automatic: usize, environment: Option<usize>) -> (usize, bool) {
    let explicit = DECODE_WORKER_PREFERENCE.get().or(environment);
    (explicit.unwrap_or(automatic), explicit.is_some())
}

pub(crate) fn restore_prepared_ncz_region<R, W, F>(
    reader: &mut R,
    prepared: PreparedNczRegion,
    out: &mut W,
    cancel: &AtomicBool,
    progress: F,
) -> Result<u64>
where
    R: Read + Seek,
    W: Write,
    F: FnMut(u64, u64),
{
    let explicit_workers = std::env::var("NSRP_NCZ_DECODE_WORKERS")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|n| (1..=8).contains(n));
    let (auto_workers, auto_pipeline) =
        prepared.header.block.as_ref().map_or((1, false), |block| {
            automatic_decode_policy(block, num_cpus::get())
        });
    let (requested_workers, manual_workers) =
        selected_decode_workers(auto_workers, explicit_workers);
    // A manual worker preference preserves the former pipeline default.
    // Both manual and automatic choices remain bounded by memory below.
    let enable_pipeline = std::env::var("NSRP_NCZ_DECODE_PIPELINE")
        .map(|value| value != "0")
        .unwrap_or(manual_workers || auto_pipeline);
    restore_prepared_ncz_region_with_policy(
        reader,
        prepared,
        out,
        cancel,
        progress,
        requested_workers,
        enable_pipeline,
    )
}

fn restore_prepared_ncz_region_with_policy<R, W, F>(
    reader: &mut R,
    prepared: PreparedNczRegion,
    out: &mut W,
    cancel: &AtomicBool,
    mut progress: F,
    requested_workers: usize,
    enable_pipeline: bool,
) -> Result<u64>
where
    R: Read + Seek,
    W: Write,
    F: FnMut(u64, u64),
{
    let PreparedNczRegion {
        base: ncz_base,
        size: ncz_size,
        header,
        body_size: body_expected,
    } = prepared;
    // parse_region_header validates the complete block geometry and
    // compressed extent before we expose even the reconstructed header.
    ensure!(
        !cancel.load(Ordering::Relaxed),
        "NCZ reconstruction cancelled"
    );
    let mut out = CancelIo::new(out, cancel);
    out.write_all(&header.original)?;

    let mut processed = 0u64;
    if let Some(block) = &header.block {
        reader.seek(SeekFrom::Start(ncz_base + header.compressed_offset))?;
        let block_size = 1usize << block.block_size_exponent;
        let count = block.compressed_sizes.len();
        let full_blocks = (count - 1) as u64 * block_size as u64;

        // Independent blocks can be decoded and encrypted concurrently,
        // while the shared input and output remain strictly ordered.
        // Reuse the bounded set of buffers and zstd contexts for all blocks.
        let budget = decode_payload_budget(available_memory_bytes());
        let workers = decode_worker_count(requested_workers, block_size, count, budget);
        let local_pool;
        let pool = if matches!(workers, 2 | 4) {
            shared_block_pool(workers)
        } else if workers > 1 {
            local_pool = rayon::ThreadPoolBuilder::new()
                .num_threads(workers)
                .build()
                .ok();
            local_pool.as_ref()
        } else {
            None
        };
        struct DecodeBatch {
            bank: usize,
            slots: Vec<DecodeSlot>,
            encoded: Vec<u8>,
            encoded_len: usize,
            count: usize,
            decode_elapsed: Duration,
        }
        let create_batch = |bank| DecodeBatch {
            bank,
            slots: (0..workers).map(|_| DecodeSlot::default()).collect(),
            encoded: Vec::new(),
            encoded_len: 0,
            count: 0,
            decode_elapsed: Duration::ZERO,
        };
        let trace = std::env::var_os("NSRP_STAGE14_PROFILE").is_some();
        let total_start = trace.then(Instant::now);
        let (mut read_time, mut decode_time, mut write_time) =
            (Duration::ZERO, Duration::ZERO, Duration::ZERO);
        let mut plain_bytes = [0usize; 2];
        // Only one bank is decoded at a time. Keep lazy contexts in the
        // worker, so alternating banks cannot retain twice the codec state.
        let mut decoders: Vec<Option<zstd::bulk::Decompressor<'static>>> =
            (0..workers).map(|_| None).collect();
        let pipelined = pool.is_some()
            && decode_pipeline_enabled(workers, block_size, count, budget)
            && enable_pipeline;
        let read_batch = |reader: &mut R,
                          batch: &mut DecodeBatch,
                          index: usize,
                          read_time: &mut Duration|
         -> Result<()> {
            let started = trace.then(Instant::now);
            batch.count = workers.min(count - index);
            batch.encoded_len = 0;
            let mut extent = 0usize;
            for (local, slot) in batch.slots.iter_mut().take(batch.count).enumerate() {
                ensure!(
                    !cancel.load(Ordering::Relaxed),
                    "NCZ reconstruction cancelled"
                );
                let block_index = index + local;
                let expected = if block_index + 1 == count {
                    (block.decompressed_size - full_blocks) as usize
                } else {
                    block_size
                };
                slot.encoded_at = extent;
                slot.encoded_len = block.compressed_sizes[block_index] as usize;
                extent = extent
                    .checked_add(slot.encoded_len)
                    .context("NCZ decode bank overflow")?;
                slot.expected = expected;
                slot.absolute = NCZ_HEADER_SIZE as u64 + (block_index as u64) * block_size as u64;
                slot.raw = slot.encoded_len == expected;
            }
            read_decode_payload(
                &mut CancelIo::new(reader, cancel),
                &mut batch.encoded,
                extent,
            )?;
            batch.encoded_len = extent;
            ensure!(
                !cancel.load(Ordering::Relaxed),
                "NCZ reconstruction cancelled"
            );
            if let Some(started) = started {
                *read_time += started.elapsed();
            }
            Ok(())
        };
        let decode_batch = |batch: &mut DecodeBatch,
                            decoders: &mut [Option<zstd::bulk::Decompressor<'static>>]|
         -> Result<()> {
            let started = trace.then(Instant::now);
            let decode = |((slot, encoded), decoder): (
                (&mut DecodeSlot, &mut [u8]),
                &mut Option<zstd::bulk::Decompressor<'static>>,
            )|
             -> Result<()> {
                ensure!(
                    !cancel.load(Ordering::Relaxed),
                    "NCZ reconstruction cancelled"
                );
                let absolute = slot.absolute;
                crypt_sections_in_place(
                    slot.decode(encoded, decoder)?,
                    absolute,
                    &header.sections,
                )?;
                Ok(())
            };
            // Split the bank into nonoverlapping encoded slices on the
            // caller thread. No unsafe aliasing or per-block heap buffers.
            let mut slices: [&mut [u8]; 8] = Default::default();
            let mut tail = &mut batch.encoded[..batch.encoded_len];
            for (slot, dest) in batch.slots[..batch.count].iter().zip(&mut slices) {
                let (here, rest) = tail.split_at_mut(slot.encoded_len);
                *dest = here;
                tail = rest;
            }
            ensure!(tail.is_empty(), "NCZ decode bank geometry mismatch");
            let active = &mut slices[..batch.count];
            if let Some(pool) = pool.filter(|_| batch.count > 1) {
                pool.install(|| {
                    batch.slots[..batch.count]
                        .par_iter_mut()
                        .zip(active.par_iter_mut().map(|bytes| &mut **bytes))
                        .zip(decoders[..batch.count].par_iter_mut())
                        .try_for_each(decode)
                })?;
            } else {
                batch.slots[..batch.count]
                    .iter_mut()
                    .zip(active.iter_mut().map(|bytes| &mut **bytes))
                    .zip(decoders[..batch.count].iter_mut())
                    .try_for_each(decode)?;
            }
            batch.decode_elapsed = started.map(|s| s.elapsed()).unwrap_or_default();
            Ok(())
        };
        let mut flush_batch = |batch: &DecodeBatch| -> Result<()> {
            decode_time += batch.decode_elapsed;
            let started = trace.then(Instant::now);
            for slot in batch.slots.iter().take(batch.count) {
                ensure!(
                    !cancel.load(Ordering::Relaxed),
                    "NCZ reconstruction cancelled"
                );
                if slot.raw {
                    out.write_all(
                        &batch.encoded[slot.encoded_at..slot.encoded_at + slot.encoded_len],
                    )?;
                } else {
                    out.write_all(&slot.plain[..slot.expected])?;
                }
                processed += slot.expected as u64;
                progress(processed, block.decompressed_size);
            }
            plain_bytes[batch.bank] = batch.slots.iter().map(|slot| slot.plain.capacity()).sum();
            if let Some(started) = started {
                write_time += started.elapsed();
            }
            Ok(())
        };
        if pipelined {
            // Keep all reader/writer/progress accesses on the caller thread;
            // only owned banks and the read-only section table cross threads.
            // Send the next bank before publishing the finished one so CPU
            // work overlaps both ordered reads and writes.
            let (send_task, recv_task) = std::sync::mpsc::sync_channel::<DecodeBatch>(1);
            let (send_done, recv_done) = std::sync::mpsc::sync_channel::<Result<DecodeBatch>>(1);
            std::thread::scope(|scope| -> Result<()> {
                let decoders = &mut decoders;
                let worker = std::thread::Builder::new()
                    .name("nsrp-ncz-decode".into())
                    .spawn_scoped(scope, move || {
                        while let Ok(mut batch) = recv_task.recv() {
                            let result = decode_batch(&mut batch, decoders).map(|()| batch);
                            let failed = result.is_err();
                            if send_done.send(result).is_err() || failed {
                                break;
                            }
                        }
                    })
                    .context("NCZ pipeline worker creation failed")?;
                let result = (|| -> Result<()> {
                    let mut next = create_batch(0);
                    let mut spare = Some(create_batch(1));
                    let mut pending = false;
                    let mut index = 0usize;
                    while index < count {
                        read_batch(reader, &mut next, index, &mut read_time)?;
                        index += next.count;
                        if pending {
                            let finished =
                                recv_done.recv().context("NCZ pipeline worker stopped")??;
                            send_task
                                .send(next)
                                .map_err(|_| anyhow::anyhow!("NCZ pipeline worker stopped"))?;
                            flush_batch(&finished)?;
                            next = finished;
                        } else {
                            send_task
                                .send(next)
                                .map_err(|_| anyhow::anyhow!("NCZ pipeline worker stopped"))?;
                            next = spare.take().context("NCZ pipeline spare bank missing")?;
                            pending = true;
                        }
                    }
                    if pending {
                        flush_batch(&recv_done.recv().context("NCZ pipeline result missing")??)?;
                    }
                    Ok(())
                })();
                // On any read/decode/write error or cancellation release
                // both endpoints before joining; a full channel cannot hang.
                drop(send_task);
                drop(recv_done);
                worker
                    .join()
                    .map_err(|_| anyhow::anyhow!("NCZ pipeline worker panicked"))?;
                result
            })?;
        } else {
            let mut batch = create_batch(0);
            let mut index = 0usize;
            while index < count {
                read_batch(reader, &mut batch, index, &mut read_time)?;
                decode_batch(&mut batch, &mut decoders)?;
                flush_batch(&batch)?;
                index += batch.count;
            }
        }
        if let Some(total_start) = total_start {
            eprintln!(
                "STAGE14_NCZ_RESTORE_PROFILE blocks={count} workers={workers} total_ms={} read_ms={} zstd_crypt_ms={} write_ms={} plain_buffer_bytes={} decoder_slots={} pipeline={pipelined}",
                total_start.elapsed().as_millis(),
                read_time.as_millis(),
                decode_time.as_millis(),
                write_time.as_millis(),
                plain_bytes.iter().sum::<usize>(),
                decoders.iter().filter(|decoder| decoder.is_some()).count(),
            );
        }
        if processed != block.decompressed_size {
            bail!("NCZBLOCK 전체 해제 크기 불일치");
        }
    } else {
        if header.compressed_offset >= ncz_size {
            bail!("NCZ zstd 스트림이 없습니다");
        }
        reader.seek(SeekFrom::Start(ncz_base + header.compressed_offset))?;
        let limited = reader.take(ncz_size - header.compressed_offset);
        let mut decoder = zstd::stream::read::Decoder::new(CancelIo::new(limited, cancel))?;
        let scratch = stream_decode_chunk(body_expected, available_memory_bytes());
        let mut buffer = try_zeroed::<u8>(scratch)?;
        loop {
            if cancel.load(Ordering::Relaxed) {
                bail!("작업이 중단되었습니다");
            }
            let n = decoder.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            let next = processed
                .checked_add(n as u64)
                .context("NCZ zstd stream decompression size overflow")?;
            ensure!(
                next <= body_expected,
                "NCZ zstd stream expands beyond its declared NCA section range"
            );
            let absolute = NCZ_HEADER_SIZE as u64 + processed;
            crypt_sections_in_place(&mut buffer[..n], absolute, &header.sections)?;
            out.write_all(&buffer[..n])?;
            processed = next;
            progress(processed, body_expected);
        }
    }

    ensure!(
        !cancel.load(Ordering::Relaxed),
        "NCZ reconstruction cancelled"
    );
    ensure!(
        processed == body_expected,
        "NCZ decompressed body size does not match the NCA section table"
    );
    Ok(NCZ_HEADER_SIZE as u64 + processed)
}

fn parse_region_header<R: Read + Seek>(
    reader: &mut R,
    base: u64,
    size: u64,
) -> Result<RegionHeader> {
    base.checked_add(size)
        .context("NCZ archive entry range overflow")?;
    if size < (NCZ_HEADER_SIZE + 16) as u64 {
        bail!("NCZ가 너무 짧습니다");
    }
    reader.seek(SeekFrom::Start(base))?;
    let mut original = try_zeroed::<u8>(NCZ_HEADER_SIZE)?;
    reader.read_exact(&mut original)?;
    let mut magic = [0u8; 8];
    reader.read_exact(&mut magic)?;
    if &magic != STREAM_MAGIC {
        bail!("NCZSECTN magic 불일치");
    }
    let count = reader.read_i64::<LittleEndian>()?;
    if count <= 0 || count > 4096 {
        bail!("비정상 NCZ section 수: {count}");
    }
    let section_table_end = (NCZ_HEADER_SIZE as u64 + 16)
        .checked_add((count as u64) * 64)
        .context("NCZ section table size overflow")?;
    ensure!(
        section_table_end
            .checked_add(8)
            .is_some_and(|end| end <= size),
        "NCZ section table exceeds the current archive entry"
    );
    let mut sections = Vec::new();
    sections.try_reserve_exact(count as usize)?;
    // Batch up to 64 records per read, keeping scratch bounded to 4 KiB.
    let mut rows = [0u8; 64 * 64];
    let mut remaining = count as usize;
    while remaining > 0 {
        let batch = remaining.min(64);
        reader.read_exact(&mut rows[..batch * 64])?;
        for row in rows[..batch * 64].as_chunks::<64>().0 {
            let offset = LittleEndian::read_i64(&row[0..8]);
            let section_size = LittleEndian::read_i64(&row[8..16]);
            let crypto_type = LittleEndian::read_i64(&row[16..24]);
            if offset < 0 || section_size <= 0 {
                bail!("비정상 NCZ section 범위");
            }
            let mut key = [0u8; 16];
            let mut counter = [0u8; 16];
            key.copy_from_slice(&row[32..48]);
            counter.copy_from_slice(&row[48..64]);
            sections.push(NczSection {
                offset: offset as u64,
                size: section_size as u64,
                crypto_type,
                crypto_key: key,
                crypto_counter: counter,
            });
        }
        remaining -= batch;
    }

    let body_size = validated_ncz_body_size(&sections)?;
    let after_sections = reader.stream_position()?;
    if after_sections.checked_sub(base) != Some(section_table_end) {
        bail!("NCZ section table이 엔트리 범위를 벗어납니다");
    }
    let mut next = [0u8; 8];
    reader.read_exact(&mut next)?;
    if &next == BLOCK_MAGIC {
        ensure!(
            section_table_end
                .checked_add(24)
                .is_some_and(|end| end <= size),
            "NCZBLOCK fixed header exceeds the current archive entry"
        );
        let version = reader.read_u8()?;
        let _kind = reader.read_u8()?;
        let _unused = reader.read_u8()?;
        let exponent = reader.read_u8()?;
        let block_count = reader.read_i32::<LittleEndian>()?;
        let decompressed_size = reader.read_i64::<LittleEndian>()?;
        if !matches!(version, 1 | 2)
            || block_count <= 0
            || block_count > 4_000_000
            || decompressed_size < 0
        {
            bail!("비정상 NCZBLOCK 헤더");
        }
        ensure!(
            section_table_end
                .checked_add(24 + (block_count as u64) * 4)
                .is_some_and(|end| end < size),
            "NCZBLOCK size table exceeds the current archive entry"
        );
        // Byteorder reads directly into the final u32 allocation. Avoid
        // millions of tiny reads, with a bounded 64 KiB read per chunk.
        // Reject invalid geometry before allocating or reading a large table.
        ensure!((14..=24).contains(&exponent), "Unsafe NCZBLOCK exponent");
        ensure!(
            decompressed_size as u64 == body_size
                && body_size.div_ceil(1u64 << exponent) == block_count as u64,
            "NCZBLOCK body and block count differ"
        );
        let mut compressed_sizes = try_zeroed::<u32>(block_count as usize)?;
        for window in compressed_sizes.chunks_mut(16 * 1024) {
            reader.read_u32_into::<LittleEndian>(window)?;
        }
        let compressed_offset = reader
            .stream_position()?
            .checked_sub(base)
            .context("NCZ compressed offset before archive entry")?;
        if compressed_offset >= size {
            bail!("NCZBLOCK 데이터가 없습니다");
        }
        let block = NczBlockHeader {
            block_size_exponent: exponent,
            decompressed_size: decompressed_size as u64,
            compressed_sizes,
        };
        validate_block_layout(&block, body_size, compressed_offset, size)?;
        Ok(RegionHeader {
            original,
            sections,
            block: Some(block),
            compressed_offset,
        })
    } else {
        reader.seek(SeekFrom::Start(after_sections))?;
        Ok(RegionHeader {
            original,
            sections,
            block: None,
            compressed_offset: after_sections - base,
        })
    }
}

/// The same preflight is used by size prediction, decode and recovery.
fn validate_block_layout(
    block: &NczBlockHeader,
    body_size: u64,
    compressed_offset: u64,
    entry_size: u64,
) -> Result<()> {
    ensure!(
        (14..=24).contains(&block.block_size_exponent),
        "Unsafe NCZBLOCK exponent"
    );
    ensure!(
        block.decompressed_size == body_size,
        "NCZBLOCK body and section lengths differ"
    );
    let block_size = 1u64 << block.block_size_exponent;
    ensure!(
        !block.compressed_sizes.is_empty()
            && body_size.div_ceil(block_size) == block.compressed_sizes.len() as u64,
        "NCZBLOCK count and body length differ"
    );
    let max_encoded = zstd::zstd_safe::compress_bound(block_size as usize);
    let mut bytes = 0u64;
    for &size in &block.compressed_sizes {
        ensure!(
            size > 0 && size as usize <= max_encoded,
            "Invalid NCZBLOCK compressed length"
        );
        bytes = bytes
            .checked_add(u64::from(size))
            .context("NCZBLOCK compressed length overflow")?;
    }
    ensure!(
        compressed_offset
            .checked_add(bytes)
            .is_some_and(|end| end <= entry_size),
        "NCZBLOCK data exceeds source entry"
    );
    Ok(())
}

fn crypt_sections_in_place(
    chunk: &mut [u8],
    absolute_offset: u64,
    sections: &[NczSection],
) -> Result<()> {
    let chunk_end = absolute_offset
        .checked_add(chunk.len() as u64)
        .context("NCZ chunk extent overflow")?;
    // The parsed table is sorted, nonoverlapping, and bounded by
    // validated_ncz_body_size. Skip unrelated sections logarithmically.
    let first =
        sections.partition_point(|section| section.offset + section.size <= absolute_offset);
    for section in &sections[first..] {
        if section.offset >= chunk_end {
            break;
        }
        let section_end = section.offset + section.size;
        let start = absolute_offset.max(section.offset);
        let end = chunk_end.min(section_end);
        if start >= end {
            continue;
        }
        match section.crypto_type {
            ENC_NONE => {}
            ENC_AES_CTR | ENC_AES_CTR_SKIP_LAYER_HASH => {
                let local_start = (start - absolute_offset) as usize;
                let local_end = (end - absolute_offset) as usize;
                crate::crypto::nca_ctr_xcrypt_range(
                    &mut chunk[local_start..local_end],
                    &section.crypto_key,
                    &section.crypto_counter,
                    start,
                )?;
            }
            ENC_XTS => bail!("NCZ XTS section은 지원하지 않습니다"),
            other => bail!("알 수 없는 NCZ crypto type: {other}"),
        }
    }
    Ok(())
}

/// Recover old nonstandard NSRP NCZ counter output only when its entire
/// NCA matches an independently supplied digest. The destination must
/// be a disposable read/write staging file, not a user source/output.
#[allow(clippy::too_many_arguments)]
pub(crate) fn recover_legacy_counter_with_verified_hash<R: Read + Seek>(
    encoded: &mut R,
    encoded_base: u64,
    encoded_size: u64,
    stage: &mut std::fs::File,
    stage_base: u64,
    decoded_size: u64,
    expected: &[u8; 32],
    cancel: &AtomicBool,
) -> Result<bool> {
    recover_legacy_counter_with_hash_headers(
        encoded,
        encoded_base,
        encoded_size,
        stage,
        stage_base,
        decoded_size,
        expected,
        &[],
        cancel,
    )
}

/// The alternate headers, if any, are used only in the hash probe.
/// The reconstructed body is written only after a full digest match,
/// and the original stored header always stays byte-identical.
#[allow(clippy::too_many_arguments)]
pub(crate) fn recover_legacy_counter_with_hash_headers<R: Read + Seek>(
    encoded: &mut R,
    encoded_base: u64,
    encoded_size: u64,
    stage: &mut std::fs::File,
    stage_base: u64,
    decoded_size: u64,
    expected: &[u8; 32],
    hash_headers: &[Vec<u8>],
    cancel: &AtomicBool,
) -> Result<bool> {
    ensure!(!cancel.load(Ordering::Relaxed), "NCZ recovery cancelled");
    ensure!(
        hash_headers
            .iter()
            .all(|h| h.len() == crate::formats::nca::NCA_XTS_HEADER_SIZE),
        "Invalid hash-only header size"
    );
    let header = parse_region_header(
        &mut CancelIo::new(&mut *encoded, cancel),
        encoded_base,
        encoded_size,
    )?;
    ensure!(
        (NCZ_HEADER_SIZE as u64).checked_add(validated_ncz_body_size(&header.sections)?)
            == Some(decoded_size),
        "NCZ recovery size mismatch"
    );
    let affected = header
        .sections
        .iter()
        .filter(|s| {
            matches!(s.crypto_type, ENC_AES_CTR | ENC_AES_CTR_SKIP_LAYER_HASH)
                && s.crypto_counter[7] & 0xf0 != 0
        })
        .collect::<Vec<_>>();
    if affected.is_empty() {
        return Ok(false);
    }
    let file_size = stage.metadata()?.len();
    ensure!(
        stage_base
            .checked_add(decoded_size)
            .is_some_and(|end| end <= file_size),
        "NCZ recovery output outside staging region"
    );
    let position = stage.stream_position()?;
    let result = (|| -> Result<bool> {
        let mut buffer = try_zeroed::<u8>(decoded_size.clamp(1, MIB as u64) as usize)?;
        let mut digests = Vec::with_capacity(hash_headers.len() + 1);
        digests.push(Sha256::new());
        digests.extend(hash_headers.iter().map(|h| {
            let mut digest = Sha256::new();
            digest.update(h);
            digest
        }));
        let pool = crate::formats::nca::candidate_pool_for_body(
            decoded_size.saturating_sub(crate::formats::nca::NCA_XTS_HEADER_SIZE as u64),
            digests.len(),
            buffer.len(),
        );
        let mut at = 0u64;
        let transform = |bytes: &mut [u8], at: u64| -> Result<bool> {
            let end = at
                .checked_add(bytes.len() as u64)
                .context("NCZ recovery chunk overflow")?;
            let first = affected.partition_point(|s| s.offset + s.size <= at);
            let mut changed = false;
            for s in &affected[first..] {
                if s.offset >= end {
                    break;
                }
                let from = at.max(s.offset);
                let to = end.min(s.offset + s.size);
                if from < to {
                    changed = true;
                    let part = &mut bytes[(from - at) as usize..(to - at) as usize];
                    crate::crypto::nca_ctr_xcrypt_range(
                        part,
                        &s.crypto_key,
                        &s.crypto_counter,
                        from,
                    )?;
                    crate::crypto::legacy_ncz_ctr_xcrypt_range(
                        part,
                        &s.crypto_key,
                        &s.crypto_counter,
                        from,
                    )?;
                }
            }
            Ok(changed)
        };
        // First pass never writes. A wrong digest cannot choose a legacy
        // variant or damage the standard reconstruction.
        stage.seek(SeekFrom::Start(stage_base))?;
        while at < decoded_size {
            ensure!(!cancel.load(Ordering::Relaxed), "NCZ recovery cancelled");
            let count = (decoded_size - at).min(buffer.len() as u64) as usize;
            stage.read_exact(&mut buffer[..count])?;
            transform(&mut buffer[..count], at)?;
            let skip = (crate::formats::nca::NCA_XTS_HEADER_SIZE as u64)
                .saturating_sub(at)
                .min(count as u64) as usize;
            // The exact state consumes the real header; historical states
            // were seeded with their independent candidate headers.
            digests[0].update(&buffer[..skip]);
            crate::formats::nca::update_candidate_hashes(&mut digests, &buffer[skip..count], pool);
            at += count as u64;
        }
        let mut completed = digests.into_iter();
        let actual_digest: [u8; 32] = completed
            .next()
            .context("Missing exact recovery digest")?
            .finalize()
            .into();
        if &actual_digest != expected && !completed.any(|h| h.finalize().as_slice() == expected) {
            return Ok(false);
        }
        at = 0;
        let mut written_digest = Sha256::new();
        while at < decoded_size {
            ensure!(!cancel.load(Ordering::Relaxed), "NCZ recovery cancelled");
            let count = (decoded_size - at).min(buffer.len() as u64) as usize;
            let absolute = stage_base + at;
            stage.seek(SeekFrom::Start(absolute))?;
            stage.read_exact(&mut buffer[..count])?;
            let changed = transform(&mut buffer[..count], at)?;
            written_digest.update(&buffer[..count]);
            if changed {
                stage.seek(SeekFrom::Start(absolute))?;
                stage.write_all(&buffer[..count])?;
            }
            at += count as u64;
        }
        ensure!(
            written_digest.finalize().as_slice() == actual_digest,
            "NCZ recovery stage changed before verified write"
        );
        stage.flush()?;
        stage.seek(SeekFrom::Start(stage_base))?;
        let mut left = decoded_size;
        let mut readback = Sha256::new();
        while left > 0 {
            ensure!(!cancel.load(Ordering::Relaxed), "NCZ recovery cancelled");
            let count = left.min(buffer.len() as u64) as usize;
            stage.read_exact(&mut buffer[..count])?;
            readback.update(&buffer[..count]);
            left -= count as u64;
        }
        ensure!(
            readback.finalize().as_slice() == actual_digest,
            "NCZ recovery readback hash mismatch"
        );
        Ok(true)
    })();
    stage.seek(SeekFrom::Start(position))?;
    result
}

const MIB: usize = 1024 * 1024;

/// Estimate per-context + payload cost from 1 MiB bulk contexts. Keep
/// headroom above the measured 18 MiB high-level context. High levels are
/// CPU dominated: spend the budget on parallel contexts, not duplicate banks.
fn block_worker_plan(
    level: i32,
    requested: usize,
    count: usize,
    long_mode: bool,
    available: usize,
) -> (usize, bool) {
    let estimate = match level {
        ..=6 => 8 * MIB,
        7..=12 => 16 * MIB,
        _ => 32 * MIB,
    };
    // Long-mode blocks have independent frames. Moderate high levels
    // can use four contexts on a well-provisioned host without changing
    // block geometry, level, frame bytes or the memory-pressure fallback.
    // Level 20-22 contexts can use four workers only with greater
    // headroom. Keep the existing two-context and emergency paths.
    // NCZBLOCK frames remain independent and the selected level,
    // dictionary geometry and bytes are unchanged.
    let high_long = long_mode && level >= 20 && count >= 16 && available >= 4 * 1024 * MIB;
    let limit = if long_mode {
        if high_long || ((18..=19).contains(&level) && count >= 16 && available >= 2 * 1024 * MIB) {
            4
        } else {
            2
        }
    } else {
        16
    };
    // Account more conservatively for the highest-level long contexts
    // when the expanded worker policy is used.
    let estimate = if high_long { 48 * MIB } else { estimate };
    let budget = (available / 8).clamp(32 * MIB, 256 * MIB);
    let desired = requested.clamp(1, limit).min(count.max(1));
    let slots = (budget / estimate).max(1);
    let workers = if level >= 18 {
        desired.min(slots)
    } else {
        // For inexpensive contexts preserve the double-buffer fast path
        // whenever there is enough room. Do not allocate a second bank
        // just to process a single batch or to exceed the budget.
        desired.min((slots / 2).max(1))
    };
    let double = level < 18 && count > workers && workers.saturating_mul(2) <= slots;
    (workers, double)
}

/// Zstd's ordinary MT job size is four times windowLog by default. Preserve
/// the previous 32 MiB cap, but size the worker pool to the body and memory
/// budget. Pledged source size also avoids oversized contexts on small NCAs.
/// These are scheduling estimates, not a hard bound on Zstd allocation.
fn stream_worker_plan(
    level: i32,
    requested: usize,
    long_mode: bool,
    body_total: u64,
    available: usize,
) -> (u32, Option<u32>) {
    // For large level18/19 ordinary streams, keep the established
    // 32 MiB jobs and default overlap/search parameters. More workers
    // can process those same independent MT jobs concurrently without
    // shrinking the history or lowering the requested level. Reserve
    // the expanded budget only when there is ample host headroom.
    let expanded = !long_mode
        && (18..=19).contains(&level)
        && body_total >= 128 * MIB as u64
        && available >= 4 * 1024 * MIB
        && requested >= 3;
    // Highest-level ordinary streams are serial by default. A large
    // level22 body can amortize two MT contexts, but only with substantial
    // memory headroom. Bound its MT job and overlap to 16 MiB so an
    // aborted encoder has less queued work to drain. Keep the requested
    // level and window; the shorter overlap can trade ratio for latency.
    // Do not change level20/21 or the Long geometry.
    // The level22 LDM experiment below needs a separate, larger budget.
    let highest = !long_mode
        && level == 22
        && body_total >= 256 * MIB as u64
        && requested >= 2
        && available >= 5 * 1024 * MIB;
    // Long-distance matching retains the normal window and LDM settings.
    // A 64 MiB job allows real parallelism on large members, but two LDM
    // contexts are expensive. Never enable this path on limited headroom.
    let highest_long = long_mode
        && level == 22
        && body_total >= 256 * MIB as u64
        && requested >= 2
        && available >= 6 * 1024 * MIB;
    let limit = if expanded {
        4
    } else if highest_long {
        2
    } else if long_mode && level >= 18 {
        1
    } else if long_mode || level >= 18 {
        2
    } else {
        4
    };
    let estimate = match level {
        ..=12 => {
            if long_mode {
                256 * MIB
            } else {
                128 * MIB
            }
        }
        13..=17 => 256 * MIB,
        18..=19 => 384 * MIB,
        _ if highest_long => 1024 * MIB,
        _ => 640 * MIB,
    };
    let budget = if highest_long {
        (available / 3).clamp(128 * MIB, 2048 * MIB)
    } else if expanded {
        (available / 3).clamp(128 * MIB, 1536 * MIB)
    } else if highest {
        (available / 4).clamp(128 * MIB, 1536 * MIB)
    } else {
        (available / 6).clamp(128 * MIB, 1024 * MIB)
    };
    let workers = requested.clamp(1, limit).min((budget / estimate).max(1));
    let job = if highest_long {
        Some((64 * MIB) as u32)
    } else if highest {
        Some((16 * MIB) as u32)
    } else if long_mode {
        None
    } else {
        Some((32 * MIB) as u32)
    };
    let minimum_parallel_body = u64::from(job.unwrap_or((8 * MIB) as u32));
    if workers == 1 || body_total <= minimum_parallel_body {
        return (0, None);
    }
    (workers as u32, job)
}

/// Preserve the normal 32/128 MiB maximum window when there is enough
/// headroom. Under memory pressure, bound the expensive high-level match
/// tables indirectly through windowLog. The requested level and LDM flag
/// remain unchanged; a smaller window can trade compression ratio for RAM.
/// Zstd may additionally shrink its parameters to the pledged input size.
fn stream_window_log(level: i32, long_mode: bool, body_total: u64, available: usize) -> u32 {
    let configured = if long_mode { 27 } else { 25 };
    let source_log =
        (u64::BITS - body_total.saturating_sub(1).leading_zeros()).clamp(10, configured);
    let estimated_multiplier = match level {
        20.. => 8,
        18..=19 => 6,
        _ => 4,
    };
    let budget = (available / 4).clamp(8 * MIB, 1024 * MIB);
    let affordable_window = (budget / estimated_multiplier).max(MIB);
    let memory_log = affordable_window.ilog2().clamp(20, configured);
    source_log.min(memory_log)
}

/// Long-distance matching has a separate sparse index. Under moderate
/// pressure preserve more history for it while limiting the much larger
/// ordinary binary-tree/hash tables. The configured level and LDM flag
/// stay intact. This is an allocation estimate, not an allocator limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StreamMemoryPlan {
    window_log: u32,
    table_log: Option<u32>,
    ldm_log: Option<u32>,
}
fn stream_memory_plan(
    level: i32,
    long_mode: bool,
    body_total: u64,
    available: usize,
) -> StreamMemoryPlan {
    let original = stream_window_log(level, long_mode, body_total, available);
    let mut plan = StreamMemoryPlan {
        window_log: original,
        table_log: None,
        ldm_log: None,
    };
    // Never override normal high-memory defaults or add tables for
    // small members. Keep the conservative plan below 96 MiB. Above it,
    // bridge the former abrupt 128 MiB threshold with a larger history
    // and index, while still limiting the ordinary match tables.
    if long_mode
        && level >= 18
        && (64 * MIB..1024 * MIB).contains(&available)
        && body_total > (1u64 << original)
    {
        let source_log = (u64::BITS - body_total.saturating_sub(1).leading_zeros()).clamp(10, 27);
        let tight = available < 96 * MIB;
        plan.window_log = source_log.min((original + if tight { 1 } else { 2 }).min(25));
        plan.table_log = Some(
            original
                .saturating_sub(if tight { 2 } else { 1 })
                .clamp(18, 23),
        );
        plan.ldm_log = Some(
            original
                .saturating_sub(if tight { 4 } else { 3 })
                .clamp(16, 21),
        );
    } else if long_mode
        && level == 22
        && (1024 * MIB..3 * 1024 * MIB).contains(&available)
        && body_total >= 64 * MIB as u64
    {
        // Retain the existing history window and level, but limit the
        // largest serial LDM search tables under moderate headroom.
        // This reduces context allocation at a small, data-dependent
        // compression-ratio cost. Ample-memory and other levels retain
        // the original settings.
        plan.table_log = Some(24);
        plan.ldm_log = Some(21);
    }
    plan
}

/// The I/O scratch is independent of Zstd history/tables. Retain the
/// normal throughput geometry but avoid an 8 MiB allocation on a host
/// with little memory left. Never reduce the requested compression level.
fn stream_input_chunk(level: i32, available: usize) -> usize {
    let normal = if level >= 18 { MIB } else { 8 * MIB };
    normal.min((available / 64).max(256 * 1024))
}

/// Limit only the output scratch, not Zstd history or frame validation.
fn stream_decode_chunk(body_expected: u64, available: usize) -> usize {
    let budget = (available / 64).clamp(256 * 1024, 8 * MIB);
    body_expected.saturating_add(1).clamp(1, budget as u64) as usize
}

/// A short-read source may perform many reads to fill a codec chunk.
/// Do not let read_exact silently continue after a cancellation, or retry
/// Interrupted indefinitely. Preserve the codec chunk and frame geometry.
fn read_encode_chunk<R: Read>(reader: &mut R, bytes: &mut [u8], cancel: &AtomicBool) -> Result<()> {
    CancelIo::new(reader, cancel)
        .read_exact(bytes)
        .context("NCZ compression input read failed")?;
    ensure!(!cancel.load(Ordering::Relaxed), "NCZ compression cancelled");
    Ok(())
}

fn write_stream_body<R, W, F>(
    reader: &mut R,
    nca_base: u64,
    body_total: u64,
    crypto: CryptoSpanIndex<'_>,
    out: &mut W,
    level: i32,
    threads: usize,
    long_mode: bool,
    cancel: &AtomicBool,
    progress: &mut F,
    calculate_plaintext_digest: bool,
    available: usize,
) -> Result<Option<[u8; 32]>>
where
    R: Read + Seek,
    W: Write,
    F: FnMut(u64, u64),
{
    reader.seek(SeekFrom::Start(nca_base + NCZ_HEADER_SIZE as u64))?;
    let mut encoder = zstd::stream::write::Encoder::new(CancelIo::new(out, cancel), level)?;
    encoder.set_pledged_src_size(Some(body_total))?;
    // Keep the established streaming format (unknown content-size flag).
    encoder.include_contentsize(false)?;
    if long_mode {
        encoder.long_distance_matching(true)?;
    }
    let plan_memory = stream_memory_plan(level, long_mode, body_total, available);
    let window_log = plan_memory.window_log;
    encoder.window_log(window_log)?;
    use zstd::zstd_safe::CParameter;
    if let Some(log) = plan_memory.table_log {
        encoder.set_parameter(CParameter::HashLog(log))?;
        encoder.set_parameter(CParameter::ChainLog(log))?;
    }
    if let Some(log) = plan_memory.ldm_log {
        encoder.set_parameter(CParameter::LdmHashLog(log))?;
    }
    let (workers, job_bytes) = stream_worker_plan(level, threads, long_mode, body_total, available);
    if workers != 0 {
        encoder.multithread(workers)?;
        if let Some(job_bytes) = job_bytes {
            encoder.set_parameter(zstd::zstd_safe::CParameter::JobSize(job_bytes))?;
        }
        if level == 22 && !long_mode {
            // Level 22's btultra2 default overlap is the full 32 MiB
            // window. Zstd would otherwise silently enlarge a 16 MiB
            // job back to that overlap size. The half-window overlap
            // is limited to this verified ordinary MT policy.
            encoder.set_parameter(CParameter::OverlapSizeLog(8))?;
        }
    }
    if std::env::var_os("NSRP_STAGE14_PROFILE").is_some() {
        eprintln!(
            "STAGE4481_NCZ_STREAM_PLAN level={level} requested={threads} workers={workers} job_bytes={} long={long_mode} available_mib={} body_bytes={body_total} window_log={window_log} table_log={} ldm_log={}",
            job_bytes.unwrap_or(0),
            available / MIB,
            plan_memory.table_log.unwrap_or(0),
            plan_memory.ldm_log.unwrap_or(0)
        );
    }
    let mut hasher = calculate_plaintext_digest.then(Sha256::new);
    let mut processed = 0u64;
    let chunk_size = stream_input_chunk(level, available);
    let mut buffer = try_zeroed::<u8>(usize::try_from(body_total.min(chunk_size as u64))?)?;
    while processed < body_total {
        if cancel.load(Ordering::Relaxed) {
            bail!("작업이 중단되었습니다");
        }
        let take = (body_total - processed).min(buffer.len() as u64) as usize;
        read_encode_chunk(reader, &mut buffer[..take], cancel)?;
        let absolute = NCZ_HEADER_SIZE as u64 + processed;
        crypto.apply(&mut buffer[..take], absolute)?;
        if let Some(hasher) = &mut hasher {
            hasher.update(&buffer[..take]);
        }
        encoder.write_all(&buffer[..take])?;
        processed += take as u64;
        progress(processed, body_total);
    }
    ensure!(!cancel.load(Ordering::Relaxed), "NCZ compression cancelled");
    encoder.finish()?;
    ensure!(!cancel.load(Ordering::Relaxed), "NCZ compression cancelled");
    Ok(hasher.map(|hash| hash.finalize().into()))
}

fn write_zero_placeholder<W: Write>(
    out: &mut W,
    mut bytes: usize,
    cancel: &AtomicBool,
) -> Result<()> {
    let zeros = [0u8; 64 * 1024];
    while bytes > 0 {
        ensure!(!cancel.load(Ordering::Relaxed), "NCZ table write cancelled");
        let n = bytes.min(zeros.len());
        out.write_all(&zeros[..n])?;
        bytes -= n;
    }
    Ok(())
}
fn write_block_sizes<W: Write>(out: &mut W, sizes: &[u32], cancel: &AtomicBool) -> Result<()> {
    let mut bytes = [0u8; 64 * 1024];
    for chunk in sizes.chunks(bytes.len() / 4) {
        ensure!(!cancel.load(Ordering::Relaxed), "NCZ table write cancelled");
        for (dst, size) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(chunk) {
            dst.copy_from_slice(&size.to_le_bytes());
        }
        out.write_all(&bytes[..chunk.len() * 4])?;
    }
    Ok(())
}

/// A single-block NCA needs neither a worker thread nor a channel or
/// backpatch. Preserve the identical NCZBLOCK v2 header and bulk Zstd
/// parameters; store plaintext if the compressed frame is not smaller.
#[allow(clippy::too_many_arguments)]
fn write_single_block_body<R, W, F>(
    reader: &mut R,
    nca_base: u64,
    body_total: u64,
    crypto: CryptoSpanIndex<'_>,
    out: &mut W,
    level: i32,
    long_mode: bool,
    cancel: &AtomicBool,
    progress: &mut F,
    calculate_plaintext_digest: bool,
) -> Result<Option<[u8; 32]>>
where
    R: Read + Seek,
    W: Write,
    F: FnMut(u64, u64),
{
    ensure!(!cancel.load(Ordering::Relaxed), "NCZ compression cancelled");
    let size = usize::try_from(body_total)?;
    ensure!((1..=MIB).contains(&size), "Invalid single-block NCZ body");
    let mut out = CancelIo::new(out, cancel);
    let mut plain = try_zeroed::<u8>(size)?;
    reader.seek(SeekFrom::Start(nca_base + NCZ_HEADER_SIZE as u64))?;
    read_encode_chunk(reader, &mut plain, cancel)?;
    crypto.apply(&mut plain, NCZ_HEADER_SIZE as u64)?;
    let digest = calculate_plaintext_digest.then(|| Sha256::digest(&plain).into());
    let mut compressor = zstd::bulk::Compressor::new(level)?;
    if long_mode {
        compressor.long_distance_matching(true)?;
        compressor.window_log(27)?;
    }
    let mut encoded = Vec::new();
    encoded
        .try_reserve_exact(zstd::zstd_safe::compress_bound(size))
        .context("NCZ encoded buffer allocation failed")?;
    compressor.compress_to_buffer(&plain, &mut encoded)?;
    ensure!(!cancel.load(Ordering::Relaxed), "NCZ compression cancelled");
    let data = if encoded.len() < plain.len() {
        &encoded[..]
    } else {
        &plain[..]
    };
    out.write_all(BLOCK_MAGIC)?;
    out.write_all(&[2, 2, 0, 20])?;
    out.write_i32::<LittleEndian>(1)?;
    out.write_i64::<LittleEndian>(body_total as i64)?;
    out.write_u32::<LittleEndian>(u32::try_from(data.len())?)?;
    out.write_all(data)?;
    progress(body_total, body_total);
    ensure!(!cancel.load(Ordering::Relaxed), "NCZ compression cancelled");
    Ok(digest)
}

fn write_block_body<R, W, F>(
    reader: &mut R,
    nca_base: u64,
    body_total: u64,
    crypto: CryptoSpanIndex<'_>,
    out: &mut W,
    level: i32,
    threads: usize,
    long_mode: bool,
    cancel: &AtomicBool,
    progress: &mut F,
    calculate_plaintext_digest: bool,
) -> Result<Option<[u8; 32]>>
where
    R: Read + Seek,
    W: Write + Seek,
    F: FnMut(u64, u64),
{
    const EXP: u8 = 20;
    const BLOCK: usize = 1 << EXP;
    let block_count = u64::div_ceil(body_total, BLOCK as u64);
    ensure!(
        (1..=4_000_000).contains(&block_count),
        "NCZBLOCK invalid block count"
    );
    let block_count = usize::try_from(block_count)?;
    if block_count == 1 {
        return write_single_block_body(
            reader,
            nca_base,
            body_total,
            crypto,
            out,
            level,
            long_mode,
            cancel,
            progress,
            calculate_plaintext_digest,
        );
    }
    // Cover header, payload and table backpatch I/O, including retry
    // loops inside write_all and seek/stream_position after cancellation.
    let mut out = CancelIo::new(out, cancel);
    out.write_all(BLOCK_MAGIC)?;
    let header_pos = out.stream_position()?;
    write_zero_placeholder(&mut out, 16 + block_count * 4, cancel)?;

    reader.seek(SeekFrom::Start(nca_base + NCZ_HEADER_SIZE as u64))?;
    // Budget for both payload buffers and retained Zstd contexts even if
    // the caller requests dozens of threads. High-level compression uses
    // a single bank; low-level compression overlaps two when budget allows.
    let available = available_memory_bytes();
    let (worker_count, double_buffer) =
        block_worker_plan(level, threads, block_count, long_mode, available);
    // A single bank cannot overlap preparation/writing with compression.
    // Keep its contexts, but let the caller coordinate it directly instead
    // of handing ownership of the bank through a thread and two channels.
    let inline = !double_buffer;
    // Isolated ignored benchmarks can compare the same build against the
    // previous single-bank scheduler; this override is not in production.
    #[cfg(test)]
    let inline = inline && std::env::var_os("NSRP_TEST_NCZ_LEGACY_SINGLE_BANK").is_none();
    // Unhashed package encoding does not need the ordered plaintext digest.
    // Each independent CTR range can therefore be decrypted in its worker.
    let parallel_decrypt =
        inline && worker_count > 1 && !calculate_plaintext_digest && !crypto.is_empty();
    // Reuse only common thread pools, never per-operation codec state.
    let local_pool;
    let pool = if let Some(pool) = shared_block_pool(worker_count) {
        Some(pool)
    } else if worker_count > 1 {
        local_pool = rayon::ThreadPoolBuilder::new()
            .num_threads(worker_count)
            .build()
            .context("NCZBLOCK worker creation failed")?;
        Some(&local_pool)
    } else {
        None
    };

    // The compression thread processes one bank at a time. Keep one
    // context per worker independently of the payload banks so overlapping
    // reads/writes do not retain a second set of expensive match tables.
    // compress_to_buffer starts an independent frame for every block.
    let mut compressors: Vec<zstd::bulk::Compressor<'static>> = (0..worker_count)
        .map(|_| {
            let mut compressor = zstd::bulk::Compressor::new(level)?;
            if long_mode {
                compressor.long_distance_matching(true)?;
                compressor.window_log(27)?;
            }
            Ok(compressor)
        })
        .collect::<Result<_>>()?;
    let compressor_contexts = compressors.len();
    // Two bounded payload banks (when enabled) let the caller prepare the
    // next batch and write the previous one during compression.
    struct CompressSlot {
        plain: Vec<u8>,
        encoded: Vec<u8>,
        length: usize,
        absolute: u64,
    }
    struct CompressBatch {
        slots: Vec<CompressSlot>,
        count: usize,
        zstd_elapsed: Duration,
    }
    let slot_capacity = usize::try_from(body_total.min(BLOCK as u64))?;
    let create_batch = || -> Result<CompressBatch> {
        let slots: Result<Vec<CompressSlot>> = (0..worker_count)
            .map(|_| {
                Ok(CompressSlot {
                    plain: try_zeroed::<u8>(slot_capacity)?,
                    encoded: {
                        let mut encoded = Vec::new();
                        encoded
                            .try_reserve_exact(zstd::zstd_safe::compress_bound(slot_capacity))
                            .context("NCZ encoded buffer allocation failed")?;
                        encoded
                    },
                    length: 0,
                    absolute: 0,
                })
            })
            .collect();
        Ok(CompressBatch {
            slots: slots?,
            count: 0,
            zstd_elapsed: Duration::ZERO,
        })
    };
    let first_batch = create_batch()?;
    let spare_batch = double_buffer.then(create_batch).transpose()?;
    let allocated_batches = 1 + usize::from(spare_batch.is_some());

    let mut compressed_sizes = Vec::new();
    compressed_sizes
        .try_reserve_exact(block_count)
        .context("NCZ block table allocation failed")?;
    let mut hasher = calculate_plaintext_digest.then(Sha256::new);
    let mut processed = 0u64;
    let mut block_index = 0usize;
    let trace = std::env::var_os("NSRP_STAGE14_PROFILE").is_some();
    let total_start = trace.then(Instant::now);
    let (mut prepare_time, mut zstd_time, mut write_time) =
        (Duration::ZERO, Duration::ZERO, Duration::ZERO);

    let mut prepare_batch = |batch: &mut CompressBatch, block_index: usize| -> Result<()> {
        let started = trace.then(Instant::now);
        let batch_count = worker_count.min(block_count - block_index);
        for (local, slot) in batch.slots.iter_mut().take(batch_count).enumerate() {
            ensure!(!cancel.load(Ordering::Relaxed), "NCZ compression cancelled");
            let index = block_index + local;
            let absolute = NCZ_HEADER_SIZE as u64 + index as u64 * BLOCK as u64;
            let remaining = body_total.saturating_sub(index as u64 * BLOCK as u64);
            let take = remaining.min(BLOCK as u64) as usize;
            read_encode_chunk(reader, &mut slot.plain[..take], cancel)?;
            if !parallel_decrypt {
                crypto.apply(&mut slot.plain[..take], absolute)?;
            }
            if let Some(hasher) = &mut hasher {
                hasher.update(&slot.plain[..take]);
            }
            slot.length = take;
            slot.absolute = absolute;
        }
        batch.count = batch_count;
        if let Some(started) = started {
            prepare_time += started.elapsed();
        }
        Ok(())
    };
    let mut compress_batch = |batch: &mut CompressBatch| -> Result<()> {
        let start = trace.then(Instant::now);
        let compress = |(slot, compressor): (
            &mut CompressSlot,
            &mut zstd::bulk::Compressor<'static>,
        )|
         -> Result<()> {
            ensure!(!cancel.load(Ordering::Relaxed), "NCZ compression cancelled");
            if parallel_decrypt {
                crypto.apply(&mut slot.plain[..slot.length], slot.absolute)?;
                ensure!(!cancel.load(Ordering::Relaxed), "NCZ compression cancelled");
            }
            slot.encoded.clear();
            compressor.compress_to_buffer(&slot.plain[..slot.length], &mut slot.encoded)?;
            Ok(())
        };
        if let Some(pool) = pool {
            pool.install(|| {
                batch.slots[..batch.count]
                    .par_iter_mut()
                    .zip(compressors[..batch.count].par_iter_mut())
                    .try_for_each(compress)
            })?;
        } else {
            batch.slots[..batch.count]
                .iter_mut()
                .zip(compressors[..batch.count].iter_mut())
                .try_for_each(compress)?;
        }
        batch.zstd_elapsed = start.map(|s| s.elapsed()).unwrap_or_default();
        Ok(())
    };
    let mut flush_batch = |batch: &CompressBatch| -> Result<()> {
        let started = trace.then(Instant::now);
        for slot in batch.slots.iter().take(batch.count) {
            ensure!(!cancel.load(Ordering::Relaxed), "NCZ compression cancelled");
            let data = if slot.encoded.len() < slot.length {
                &slot.encoded[..]
            } else {
                &slot.plain[..slot.length]
            };
            compressed_sizes.push(u32::try_from(data.len())?);
            out.write_all(data)?;
            processed += slot.length as u64;
            progress(processed, body_total);
        }
        if let Some(started) = started {
            write_time += started.elapsed();
        }
        Ok(())
    };
    if inline {
        let mut batch = first_batch;
        while block_index < block_count {
            prepare_batch(&mut batch, block_index)?;
            compress_batch(&mut batch)?;
            zstd_time += batch.zstd_elapsed;
            flush_batch(&batch)?;
            block_index += batch.count;
        }
    } else {
        let (send_task, recv_task) = std::sync::mpsc::sync_channel::<CompressBatch>(1);
        let (send_done, recv_done) = std::sync::mpsc::channel::<Result<CompressBatch>>();
        std::thread::scope(|scope| -> Result<()> {
            let compressor_thread = scope.spawn(move || {
                while let Ok(mut batch) = recv_task.recv() {
                    if let Err(error) = compress_batch(&mut batch) {
                        let _ = send_done.send(Err(error));
                        break;
                    }
                    if send_done.send(Ok(batch)).is_err() {
                        break;
                    }
                }
            });
            let pipeline_result = (|| -> Result<()> {
                let mut available = Some(first_batch);
                let mut spare = spare_batch;
                let mut pending = false;
                while block_index < block_count {
                    let mut batch = available.take().context("NCZ block batch missing")?;
                    prepare_batch(&mut batch, block_index)?;
                    let batch_count = batch.count;
                    let finished = if pending {
                        Some(
                            recv_done
                                .recv()
                                .context("NCZBLOCK compression worker stopped")??,
                        )
                    } else {
                        None
                    };
                    send_task
                        .send(batch)
                        .map_err(|_| anyhow::anyhow!("NCZBLOCK work send failed"))?;
                    pending = true;
                    block_index += batch_count;
                    if let Some(finished) = finished {
                        zstd_time += finished.zstd_elapsed;
                        flush_batch(&finished)?;
                        spare = Some(finished);
                    }
                    // The single-bank case here is only the benchmark fallback.
                    if !double_buffer {
                        let finished = recv_done
                            .recv()
                            .context("NCZBLOCK compression worker stopped")??;
                        zstd_time += finished.zstd_elapsed;
                        flush_batch(&finished)?;
                        available = Some(finished);
                        pending = false;
                    } else if block_index < block_count {
                        available = Some(spare.take().context("NCZBLOCK spare buffer missing")?);
                    }
                }
                if pending {
                    let finished = recv_done
                        .recv()
                        .context("NCZBLOCK final compression result missing")??;
                    zstd_time += finished.zstd_elapsed;
                    flush_batch(&finished)?;
                }
                Ok(())
            })();
            drop(send_task);
            drop(recv_done);
            compressor_thread
                .join()
                .map_err(|_| anyhow::anyhow!("NCZBLOCK compressor thread panicked"))?;
            pipeline_result
        })?;
    }

    if let Some(total_start) = total_start {
        let compressor_bytes = compressors
            .iter_mut()
            .map(|compressor| compressor.context_mut().sizeof())
            .sum::<usize>();
        eprintln!(
            "STAGE14_NCZ_COMPRESS_PROFILE blocks={block_count} workers={worker_count} allocated_batches={allocated_batches} compressor_contexts={compressor_contexts} compressor_bytes={compressor_bytes} total_ms={} read_decrypt_hash_ms={} zstd_ms={} write_ms={} level={level} long={long_mode} inline={inline} parallel_decrypt={parallel_decrypt} available_mib={}",
            total_start.elapsed().as_millis(),
            prepare_time.as_millis(),
            zstd_time.as_millis(),
            write_time.as_millis(),
            available / MIB
        );
    }

    ensure!(!cancel.load(Ordering::Relaxed), "NCZ compression cancelled");
    let eof = out.stream_position()?;
    out.seek(SeekFrom::Start(header_pos))?;
    out.write_all(&[2, 2, 0, EXP])?;
    out.write_i32::<LittleEndian>(block_count as i32)?;
    out.write_i64::<LittleEndian>(body_total as i64)?;
    write_block_sizes(&mut out, &compressed_sizes, cancel)?;
    out.seek(SeekFrom::Start(eof))?;
    ensure!(!cancel.load(Ordering::Relaxed), "NCZ compression cancelled");
    Ok(hasher.map(|hash| hash.finalize().into()))
}

#[cfg(test)]
mod stage14_tests {
    use super::*;
    use crate::{formats::nca::NczPlan, memory_budget::memory_headroom};
    use anyhow::ensure;
    use std::io::Cursor;

    fn fixture() -> Result<(Vec<u8>, Vec<u8>)> {
        fixture_size(4 * (1 << 20) + 2533, 4)
    }
    fn fixture_size(body_size: usize, workers: usize) -> Result<(Vec<u8>, Vec<u8>)> {
        const BLOCK: usize = 1 << 20;
        let mut nca = vec![0x5a; NCZ_HEADER_SIZE];
        let mut body = vec![0u8; body_size];
        for (i, b) in body.iter_mut().enumerate() {
            *b = match i / BLOCK {
                0 => (i % 31) as u8,
                1 => ((i.wrapping_mul(131).wrapping_add(i / 253)) % 251) as u8,
                2 => 0,
                3 => ((i >> 4) % 256) as u8,
                _ => 0xbe,
            };
        }
        nca.extend_from_slice(&body);
        let plan = NczPlan {
            original_bytes: nca[..NCZ_HEADER_SIZE].to_vec(),
            decrypted_recrypted_header: Vec::new(),
            section_key: [0; 16],
            sections: vec![NczSection {
                offset: NCZ_HEADER_SIZE as u64,
                size: body.len() as u64,
                crypto_type: ENC_NONE,
                crypto_key: [0; 16],
                crypto_counter: [0; 16],
            }],
            crypto_spans: Vec::new(),
            content_type: 0,
        };
        let mut source = Cursor::new(&nca);
        let mut compressed = Cursor::new(Vec::new());
        let digest = write_nca_region_to_ncz(
            &mut source,
            0,
            nca.len() as u64,
            &plan,
            &mut compressed,
            3,
            workers,
            true,
            false,
            &AtomicBool::new(false),
            |_, _| {},
        )?;
        let expected: [u8; 32] = Sha256::digest(&body).into();
        ensure!(digest == expected);
        Ok((nca, compressed.into_inner()))
    }

    #[test]
    fn stage4481_stream_worker_plan_bounds_jobs_without_changing_level() {
        let enough = usize::MAX;
        let body = 1024 * MIB as u64;
        assert_eq!(stream_worker_plan(1, 1, false, body, enough), (0, None));
        assert_eq!(
            stream_worker_plan(3, 2, false, body, enough),
            (2, Some(32 * MIB as u32))
        );
        assert_eq!(
            stream_worker_plan(1, usize::MAX, false, body, enough),
            (4, Some(32 * MIB as u32))
        );
        assert_eq!(
            stream_worker_plan(18, 12, false, body, enough),
            (4, Some(32 * MIB as u32))
        );
        assert_eq!(
            stream_worker_plan(22, 12, false, body, enough),
            (2, Some(16 * MIB as u32))
        );
        assert_eq!(stream_worker_plan(3, 12, true, body, enough), (2, None));
        assert_eq!(
            stream_worker_plan(22, 12, true, body, enough),
            (2, Some(64 * MIB as u32))
        );
        assert_eq!(
            stream_worker_plan(1, 16, false, MIB as u64, enough),
            (0, None)
        );
        assert_eq!(
            stream_worker_plan(18, 16, false, body, 256 * MIB),
            (0, None)
        );
    }

    #[test]
    fn stage6210_expanded_stream_workers_preserve_geometry_and_fallbacks() {
        let job = Some((32 * MIB) as u32);
        let large = 256 * MIB as u64;
        let ample = 6 * 1024 * MIB;
        assert_eq!(stream_worker_plan(18, 4, false, large, ample), (4, job));
        assert_eq!(stream_worker_plan(19, 3, false, large, ample), (3, job));
        assert_eq!(
            stream_worker_plan(18, 4, false, large, 4 * 1024 * MIB),
            (3, job)
        );
        assert_eq!(
            stream_worker_plan(18, 4, false, large, 4 * 1024 * MIB - 1),
            (0, None)
        );
        assert_eq!(stream_worker_plan(18, 2, false, large, ample), (2, job));
        assert_eq!(stream_worker_plan(18, 1, false, large, ample), (0, None));
        assert_eq!(
            stream_worker_plan(18, 8, false, 128 * MIB as u64 - 1, ample),
            (2, job)
        );
        assert_eq!(stream_worker_plan(18, 8, true, large, ample), (0, None));
        assert_eq!(
            stream_worker_plan(22, 8, false, large, ample),
            (2, Some(16 * MIB as u32))
        );
        assert_eq!(
            stream_worker_plan(18, 8, false, large, 128 * MIB),
            (0, None)
        );
    }

    #[test]
    fn stage6330_level22_stream_expansion_is_large_and_memory_gated() {
        let ample = 5 * 1024 * MIB;
        let body = 256 * MIB as u64;
        assert_eq!(
            stream_worker_plan(22, 4, true, body, 6 * 1024 * MIB),
            (2, Some(64 * MIB as u32))
        );
        assert_eq!(
            stream_worker_plan(22, 4, false, body, ample),
            (2, Some(16 * MIB as u32))
        );
        for (level, threads, long, size, memory) in [
            (22, 1, false, body, ample),
            (22, 4, true, body, 6 * 1024 * MIB - 1),
            (22, 1, true, body, usize::MAX),
            (22, 4, true, body - 1, usize::MAX),
            (22, 4, false, body - 1, usize::MAX),
            (22, 4, false, body, ample - 1),
            (22, 4, false, body, 128 * MIB),
            (20, 4, false, body, usize::MAX),
            (21, 4, false, body, usize::MAX),
        ] {
            assert_eq!(
                stream_worker_plan(level, threads, long, size, memory),
                (0, None)
            );
        }
    }

    #[test]
    fn stage4975_parallel_legacy_recovery_requires_independent_full_digest() -> Result<()> {
        let key = [0x21; 16];
        let mut counter = [0u8; 16];
        counter[7] = 0xa1;
        let header = vec![0x37u8; NCZ_HEADER_SIZE];
        let original: Vec<u8> = (0..(9 * MIB + 73))
            .map(|i| ((i * 19 + i / 113) % 251) as u8)
            .collect();
        let mut legacy_plain = original.clone();
        crate::crypto::legacy_ncz_ctr_xcrypt_range(
            &mut legacy_plain,
            &key,
            &counter,
            NCZ_HEADER_SIZE as u64,
        )?;
        let section = NczSection {
            offset: NCZ_HEADER_SIZE as u64,
            size: original.len() as u64,
            crypto_type: ENC_AES_CTR,
            crypto_key: key,
            crypto_counter: counter,
        };
        let mut encoded = header.clone();
        write_section_table(&mut encoded, &[section])?;
        encoded.extend_from_slice(&zstd::stream::encode_all(Cursor::new(legacy_plain), 1)?);
        let mut input = Cursor::new(&encoded);
        let cancel = AtomicBool::new(false);
        let mut stage = tempfile::tempfile()?;
        let prefix = b"private prefix";
        let suffix = b"private suffix";
        stage.write_all(prefix)?;
        let size = decompress_ncz_region_to_nca(
            &mut input,
            0,
            encoded.len() as u64,
            &mut stage,
            &cancel,
            |_, _| {},
        )?;
        stage.write_all(suffix)?;
        stage.flush()?;
        let position = stage.stream_position()?;
        let snapshot = |file: &mut std::fs::File| -> Result<Vec<u8>> {
            file.seek(SeekFrom::Start(0))?;
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes)?;
            file.seek(SeekFrom::Start(position))?;
            Ok(bytes)
        };
        let before = snapshot(&mut stage)?;
        let header_size = crate::formats::nca::NCA_XTS_HEADER_SIZE;
        let candidates = vec![vec![0x11; header_size], vec![0x22; header_size]];
        let mut h = Sha256::new();
        h.update(&candidates[1]);
        h.update(&header[header_size..]);
        h.update(&original);
        let expected: [u8; 32] = h.finalize().into();
        assert!(!recover_legacy_counter_with_hash_headers(
            &mut input,
            0,
            encoded.len() as u64,
            &mut stage,
            prefix.len() as u64,
            size,
            &[0x45; 32],
            &candidates,
            &cancel,
        )?);
        assert_eq!(stage.stream_position()?, position);
        assert_eq!(snapshot(&mut stage)?, before);
        assert!(recover_legacy_counter_with_hash_headers(
            &mut input,
            0,
            encoded.len() as u64,
            &mut stage,
            prefix.len() as u64,
            size,
            &expected,
            &candidates,
            &cancel,
        )?);
        assert_eq!(stage.stream_position()?, position);
        let mut wanted = prefix.to_vec();
        wanted.extend_from_slice(&header);
        wanted.extend_from_slice(&original);
        wanted.extend_from_slice(suffix);
        assert_ne!(before, wanted);
        assert_eq!(snapshot(&mut stage)?, wanted);
        Ok(())
    }

    #[test]
    fn stage6480_moderate_headroom_level22_long_keeps_window() {
        let size = 512 * MIB as u64;
        for available in [1024 * MIB, 2048 * MIB, 3 * 1024 * MIB - 1] {
            assert_eq!(
                stream_memory_plan(22, true, size, available),
                StreamMemoryPlan {
                    window_log: stream_window_log(22, true, size, available),
                    table_log: Some(24),
                    ldm_log: Some(21),
                }
            );
        }
        for (level, long, body, available) in [
            (21, true, size, 2048 * MIB),
            (22, false, size, 2048 * MIB),
            (22, true, 64 * MIB as u64 - 1, 2048 * MIB),
            (22, true, size, 3 * 1024 * MIB),
        ] {
            assert_eq!(
                stream_memory_plan(level, long, body, available).table_log,
                None
            );
        }
    }

    #[test]
    fn stage5120_long_window_and_tables_are_independently_bounded() {
        let large = 12 * 1024 * MIB as u64;
        assert_eq!(
            stream_memory_plan(22, true, large, 256 * MIB),
            StreamMemoryPlan {
                window_log: 25,
                table_log: Some(22),
                ldm_log: Some(20)
            }
        );
        let low = stream_memory_plan(22, true, large, 64 * MIB);
        assert_eq!(
            low,
            StreamMemoryPlan {
                window_log: 22,
                table_log: Some(19),
                ldm_log: Some(17)
            }
        );
        assert_eq!(stream_memory_plan(22, true, large, 95 * MIB), low);
        assert_eq!(
            stream_memory_plan(22, true, large, 96 * MIB),
            StreamMemoryPlan {
                window_log: 23,
                table_log: Some(20),
                ldm_log: Some(18),
            }
        );
        let emergency = stream_memory_plan(22, true, large, 32 * MIB);
        assert_eq!(emergency.table_log, None);
        assert_eq!(emergency.window_log, 20);
        let normal = stream_memory_plan(22, true, large, 8 * 1024 * MIB);
        assert_eq!(normal.window_log, 27);
        assert_eq!(normal.table_log, None);
        assert_eq!(
            stream_memory_plan(22, false, large, 256 * MIB).table_log,
            None
        );
        assert_eq!(
            stream_memory_plan(22, true, 4096, 256 * MIB).table_log,
            None
        );
    }

    #[test]
    fn stage5000_stream_window_pressure_retains_level_and_exact_bytes() -> Result<()> {
        let huge = 8 * 1024 * MIB as u64;
        assert_eq!(stream_window_log(22, true, huge, usize::MAX), 27);
        assert_eq!(stream_window_log(22, false, huge, usize::MAX), 25);
        assert_eq!(stream_window_log(22, true, huge, 2 * 1024 * MIB), 26);
        assert_eq!(stream_window_log(22, true, huge, 256 * MIB), 23);
        assert_eq!(stream_window_log(22, true, huge, 0), 20);
        assert_eq!(stream_window_log(22, true, 0, 0), 10);
        assert_eq!(stream_window_log(22, true, MIB as u64 + 1, usize::MAX), 21);
        let mut raw = vec![0x53; NCZ_HEADER_SIZE];
        let body: Vec<u8> = (0..(5 * MIB + 173))
            .map(|i| ((i * 31 + i / 257) % 251) as u8)
            .collect();
        raw.extend_from_slice(&body);
        let plan = NczPlan {
            original_bytes: raw[..NCZ_HEADER_SIZE].to_vec(),
            decrypted_recrypted_header: Vec::new(),
            section_key: [0; 16],
            sections: vec![NczSection {
                offset: NCZ_HEADER_SIZE as u64,
                size: body.len() as u64,
                crypto_type: ENC_NONE,
                crypto_key: [0; 16],
                crypto_counter: [0; 16],
            }],
            crypto_spans: vec![],
            content_type: 0,
        };
        let cancel = AtomicBool::new(false);
        for available in [32 * MIB, 64 * MIB, usize::MAX] {
            let mut encoded = Vec::new();
            let actual = write_stream_body(
                &mut Cursor::new(&raw),
                0,
                body.len() as u64,
                CryptoSpanIndex::new(&plan.crypto_spans, raw.len() as u64)?,
                &mut encoded,
                22,
                16,
                true,
                &cancel,
                &mut |_, _| {},
                true,
                available,
            )?;
            assert_eq!(actual, Some(Sha256::digest(&body).into()));
            assert_eq!(zstd::stream::decode_all(Cursor::new(encoded))?, body);
        }
        Ok(())
    }

    #[test]
    fn stage4715_decode_pressure_and_fallible_buffers() -> Result<()> {
        assert_eq!(memory_headroom(8 * MIB as u64, 2 * MIB as u64), 2 * MIB);
        assert_eq!(memory_headroom(2 * MIB as u64, 8 * MIB as u64), 2 * MIB);
        assert_eq!(memory_headroom(u64::MAX, 0), 0);
        assert_eq!(decode_payload_budget(0), 4 * MIB);
        assert_eq!(decode_payload_budget(usize::MAX), DECODE_PAYLOAD_BUDGET);
        let budget = decode_payload_budget(64 * MIB);
        let workers = decode_worker_count(8, MIB, 100, budget);
        assert!(workers <= 3);
        assert!(!decode_pipeline_enabled(workers, MIB, 100, budget));
        assert_eq!(decode_worker_count(8, 16 * MIB, 100, budget), 1);
        assert!(try_zeroed::<u32>(usize::MAX).is_err());
        assert_eq!(try_zeroed::<u8>(3)?, [0, 0, 0]);
        let cancel = AtomicBool::new(true);
        let mut reader = CancelIo::new(Cursor::new([1u8, 2]), &cancel);
        assert!(reader.read(&mut [0u8; 1]).is_err());
        assert_eq!(reader.get_ref().position(), 0);
        cancel.store(false, Ordering::Relaxed);
        let mut byte = [0u8; 1];
        assert_eq!(reader.read(&mut byte)?, 1);
        assert_eq!(byte, [1]);
        Ok(())
    }

    #[test]
    fn stage5910_high_long_block_workers_are_bounded() {
        let enough = 2 * 1024 * MIB;
        assert_eq!(block_worker_plan(18, 16, 100, true, enough), (4, false));
        assert_eq!(block_worker_plan(19, 3, 100, true, enough), (3, false));
        assert_eq!(block_worker_plan(18, 1, 100, true, enough), (1, false));
        assert_eq!(block_worker_plan(18, 16, 100, true, enough - 1), (2, false));
        assert_eq!(block_worker_plan(18, 16, 15, true, enough), (2, false));
        assert_eq!(block_worker_plan(20, 16, 100, true, enough), (2, false));
        assert_eq!(block_worker_plan(18, 16, 100, true, 64 * MIB), (1, false));
    }

    #[test]
    fn stage6030_direct_materialization_requires_large_block_geometry() {
        let mut prepared = PreparedNczRegion {
            base: 0,
            size: 0,
            body_size: 1u64 << 30,
            header: RegionHeader {
                original: Vec::new(),
                sections: Vec::new(),
                block: None,
                compressed_offset: 0,
            },
        };
        assert!(!prepared.prefer_direct_materialization());
        prepared.header.block = Some(NczBlockHeader {
            block_size_exponent: 19,
            decompressed_size: prepared.body_size,
            compressed_sizes: Vec::new(),
        });
        assert!(!prepared.prefer_direct_materialization());
        prepared.header.block.as_mut().unwrap().block_size_exponent = 20;
        assert!(prepared.prefer_direct_materialization());
        prepared.body_size -= 1;
        assert!(!prepared.prefer_direct_materialization());
    }

    #[test]
    fn stage6060_highest_long_block_workers_preserve_memory_and_request_limits() {
        let ample = 4 * 1024 * MIB;
        assert_eq!(block_worker_plan(20, 8, 100, true, ample), (4, false));
        assert_eq!(block_worker_plan(21, 3, 100, true, ample), (3, false));
        assert_eq!(block_worker_plan(22, 1, 100, true, ample), (1, false));
        assert_eq!(block_worker_plan(22, 8, 100, true, ample - 1), (2, false));
        assert_eq!(block_worker_plan(22, 8, 15, true, ample), (2, false));
        assert_eq!(block_worker_plan(22, 8, 100, true, 128 * MIB), (1, false));
        assert_eq!(block_worker_plan(22, 8, 100, false, ample), (8, false));
    }

    #[test]
    fn stage4565_block_context_budget_and_decode_pipeline_geometry() {
        let enough = usize::MAX;
        assert_eq!(block_worker_plan(1, 64, 100, false, enough), (16, true));
        assert_eq!(block_worker_plan(22, 64, 100, false, enough), (8, false));
        assert_eq!(block_worker_plan(22, 64, 100, true, enough), (4, false));
        assert_eq!(block_worker_plan(22, 64, 100, false, 64 * MIB), (1, false));
        assert_eq!(block_worker_plan(1, 64, 1, false, enough), (1, false));
        assert!(decode_pipeline_enabled(4, MIB, 100, DECODE_PAYLOAD_BUDGET));
        assert!(!decode_pipeline_enabled(
            3,
            16 * MIB,
            100,
            DECODE_PAYLOAD_BUDGET
        ));
        assert!(!decode_pipeline_enabled(4, MIB, 4, DECODE_PAYLOAD_BUDGET));
        assert!(!decode_pipeline_enabled(1, MIB, 100, DECODE_PAYLOAD_BUDGET));
    }

    #[test]
    #[ignore = "multi-job streaming geometry and bounded worker policy"]
    fn stage4482_stream_multiple_jobs_roundtrip() -> Result<()> {
        let body_len = 70 * 1024 * 1024 + 59;
        let mut nca = vec![0x7a; NCZ_HEADER_SIZE + body_len];
        for (i, b) in nca[NCZ_HEADER_SIZE..].iter_mut().enumerate() {
            *b = ((i % 103) ^ (i / 4099)) as u8;
        }
        let plan = NczPlan {
            original_bytes: nca[..NCZ_HEADER_SIZE].to_vec(),
            decrypted_recrypted_header: Vec::new(),
            section_key: [0; 16],
            sections: vec![NczSection {
                offset: NCZ_HEADER_SIZE as u64,
                size: body_len as u64,
                crypto_type: ENC_NONE,
                crypto_key: [0; 16],
                crypto_counter: [0; 16],
            }],
            crypto_spans: Vec::new(),
            content_type: 0,
        };
        let cancel = AtomicBool::new(false);
        let mut encoded = Cursor::new(Vec::new());
        write_nca_region_to_ncz_unhashed(
            &mut Cursor::new(&nca),
            0,
            nca.len() as u64,
            &plan,
            &mut encoded,
            1,
            32,
            false,
            false,
            &cancel,
            |_, _| {},
        )?;
        let size = encoded.get_ref().len() as u64;
        let mut restored = Vec::new();
        decompress_ncz_region_to_nca(&mut encoded, 0, size, &mut restored, &cancel, |_, _| {})?;
        assert_eq!(restored, nca);
        Ok(())
    }

    #[test]
    fn stage4388_indexed_ncz_crypto_spans_match_linear_reference() -> Result<()> {
        let first = NCZ_HEADER_SIZE as u64;
        let sections: Vec<_> = (0..4096u64)
            .map(|i| NczSection {
                offset: first + i * 67,
                size: 51,
                crypto_type: if i % 3 == 0 { ENC_NONE } else { ENC_AES_CTR },
                crypto_key: [i as u8; 16],
                crypto_counter: [(i >> 4) as u8; 16],
            })
            .collect();
        let size = validated_ncz_body_size(&sections)?;
        let starts = [
            first - 9,
            first,
            first + 49,
            first + 52,
            first + 67,
            first + 2047 * 67 + 17,
            first + 4095 * 67,
            first + size,
            first + size + 1,
        ];
        for at in starts {
            for len in [0usize, 1, 17, 257, 8192] {
                let mut indexed = vec![0x6a; len];
                let mut linear = indexed.clone();
                for section in &sections {
                    let from = at.max(section.offset);
                    let to = (at + len as u64).min(section.offset + section.size);
                    if from < to && section.crypto_type != ENC_NONE {
                        crate::crypto::nca_ctr_xcrypt_range(
                            &mut linear[(from - at) as usize..(to - at) as usize],
                            &section.crypto_key,
                            &section.crypto_counter,
                            from,
                        )?;
                    }
                }
                crypt_sections_in_place(&mut indexed, at, &sections)?;
                assert_eq!(indexed, linear);
                crypt_sections_in_place(&mut indexed, at, &sections)?;
                assert!(indexed.iter().all(|b| *b == 0x6a));
            }
        }
        assert!(crypt_sections_in_place(&mut [0; 2], u64::MAX, &sections).is_err());
        Ok(())
    }

    #[test]
    fn stage4255_optional_plaintext_digest_preserves_ncz_bytes_and_roundtrip() -> Result<()> {
        let (nca, _) = fixture_size(3 * 1024 * 1024 + 37, 2)?;
        let cancel = AtomicBool::new(false);
        let plan = NczPlan {
            original_bytes: nca[..NCZ_HEADER_SIZE].to_vec(),
            decrypted_recrypted_header: Vec::new(),
            section_key: [0; 16],
            sections: vec![NczSection {
                offset: NCZ_HEADER_SIZE as u64,
                size: (nca.len() - NCZ_HEADER_SIZE) as u64,
                crypto_type: ENC_NONE,
                crypto_key: [0; 16],
                crypto_counter: [0; 16],
            }],
            crypto_spans: Vec::new(),
            content_type: 0,
        };
        for block in [false, true] {
            for long in [false, true] {
                let mut hashed = Cursor::new(Vec::new());
                let digest = write_nca_region_to_ncz(
                    &mut Cursor::new(&nca),
                    0,
                    nca.len() as u64,
                    &plan,
                    &mut hashed,
                    3,
                    2,
                    block,
                    long,
                    &cancel,
                    |_, _| {},
                )?;
                assert_eq!(digest, Sha256::digest(&nca[NCZ_HEADER_SIZE..])[..]);
                let mut unhashed = Cursor::new(Vec::new());
                write_nca_region_to_ncz_unhashed(
                    &mut Cursor::new(&nca),
                    0,
                    nca.len() as u64,
                    &plan,
                    &mut unhashed,
                    3,
                    2,
                    block,
                    long,
                    &cancel,
                    |_, _| {},
                )?;
                assert_eq!(hashed.get_ref(), unhashed.get_ref());
                let size = unhashed.get_ref().len() as u64;
                let mut restored = Vec::new();
                decompress_ncz_region_to_nca(
                    &mut unhashed,
                    0,
                    size,
                    &mut restored,
                    &cancel,
                    |_, _| {},
                )?;
                assert_eq!(restored, nca);
            }
        }
        let mut out = Cursor::new(Vec::new());
        assert!(
            write_nca_region_to_ncz_unhashed(
                &mut Cursor::new(&nca),
                0,
                nca.len() as u64 - 1,
                &plan,
                &mut out,
                3,
                2,
                true,
                false,
                &cancel,
                |_, _| {},
            )
            .is_err()
        );
        assert!(out.get_ref().is_empty());
        assert!(
            write_nca_region_to_ncz_unhashed(
                &mut Cursor::new(&nca),
                0,
                nca.len() as u64,
                &plan,
                &mut out,
                3,
                2,
                true,
                false,
                &AtomicBool::new(true),
                |_, _| {},
            )
            .is_err()
        );
        assert!(out.get_ref().is_empty());
        Ok(())
    }

    #[test]
    fn stage4518_pipeline_and_serial_mixed_raw_and_compressed_banks_exact() -> Result<()> {
        const BLOCK: usize = 1 << 14;
        let count = 19usize;
        let tail = 97usize;
        let length = (count - 1) * BLOCK + tail;
        let mut body = vec![0u8; length];
        let mut random = 0x8128_36e9u32;
        for (i, byte) in body.iter_mut().enumerate() {
            random ^= random << 13;
            random ^= random >> 17;
            random ^= random << 5;
            *byte = if (i / BLOCK).is_multiple_of(3) {
                random as u8
            } else {
                (i % 61) as u8
            };
        }
        let sections = vec![
            NczSection {
                offset: NCZ_HEADER_SIZE as u64 + 13,
                size: (length / 2) as u64,
                crypto_type: ENC_AES_CTR,
                crypto_key: [0x21; 16],
                crypto_counter: [0x67; 16],
            },
            NczSection {
                offset: (NCZ_HEADER_SIZE + length / 2 + 53) as u64,
                size: (length - length / 2 - 53) as u64,
                crypto_type: ENC_AES_CTR_SKIP_LAYER_HASH,
                crypto_key: [0x36; 16],
                crypto_counter: [0x81; 16],
            },
        ];
        // Construct independent mixed blocks, including a raw short tail,
        // with unaligned crypto sections/gaps crossing bank boundaries.
        let mut encoded = vec![0x91; NCZ_HEADER_SIZE];
        write_section_table(&mut encoded, &sections)?;
        encoded.extend_from_slice(BLOCK_MAGIC);
        encoded.extend_from_slice(&[1, 2, 0, 14]);
        encoded.write_i32::<LittleEndian>(count as i32)?;
        encoded.write_i64::<LittleEndian>(length as i64)?;
        let mut stored = Vec::new();
        for (index, chunk) in body.chunks(BLOCK).enumerate() {
            let payload = if index.is_multiple_of(3) || index + 1 == count {
                chunk.to_vec()
            } else {
                zstd::bulk::compress(chunk, 1)?
            };
            encoded.write_u32::<LittleEndian>(payload.len() as u32)?;
            stored.extend_from_slice(&payload);
        }
        encoded.extend_from_slice(&stored);
        let mut expected = vec![0x91; NCZ_HEADER_SIZE];
        expected.extend_from_slice(&body);
        for section in &sections {
            let start = section.offset as usize;
            let end = start + section.size as usize;
            crate::crypto::nca_ctr_xcrypt_range(
                &mut expected[start..end],
                &section.crypto_key,
                &section.crypto_counter,
                section.offset,
            )?;
        }
        for pipeline in [false, true] {
            let cancel = AtomicBool::new(false);
            let mut reader = Cursor::new(&encoded);
            let prepared = prepare_ncz_region(&mut reader, 0, encoded.len() as u64)?;
            let mut out = Vec::new();
            let mut progress = Vec::new();
            assert_eq!(
                restore_prepared_ncz_region_with_policy(
                    &mut reader,
                    prepared,
                    &mut out,
                    &cancel,
                    |done, total| {
                        assert_eq!(total, length as u64);
                        progress.push(done);
                    },
                    4,
                    pipeline
                )?,
                expected.len() as u64
            );
            assert_eq!(out, expected);
            assert_eq!(progress.len(), count);
            assert!(progress.windows(2).all(|w| w[0] < w[1]));
            assert_eq!(progress.last(), Some(&(length as u64)));
        }
        assert_eq!(crate::formats::ncz::decompress_to_nca(&encoded)?, expected);

        struct FailingWriter {
            bytes: usize,
            limit: usize,
        }
        impl Write for FailingWriter {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                if self.bytes >= self.limit {
                    return Err(std::io::Error::other("injected disk failure"));
                }
                let n = bytes.len().min(self.limit - self.bytes);
                self.bytes += n;
                Ok(n)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        // Cancellation at an intermediate/final progress callback and
        // write failure must join the worker without deadlock or success.
        for stop_at in [BLOCK as u64, length as u64] {
            let cancel = AtomicBool::new(false);
            let mut reader = Cursor::new(&encoded);
            let prepared = prepare_ncz_region(&mut reader, 0, encoded.len() as u64)?;
            assert!(
                restore_prepared_ncz_region_with_policy(
                    &mut reader,
                    prepared,
                    &mut std::io::sink(),
                    &cancel,
                    |done, _| {
                        if done >= stop_at {
                            cancel.store(true, Ordering::Relaxed);
                        }
                    },
                    4,
                    true
                )
                .is_err()
            );
        }
        let mut reader = Cursor::new(&encoded);
        let prepared = prepare_ncz_region(&mut reader, 0, encoded.len() as u64)?;
        let mut failing = FailingWriter {
            bytes: 0,
            limit: NCZ_HEADER_SIZE + 5 * BLOCK + 1,
        };
        assert!(
            restore_prepared_ncz_region_with_policy(
                &mut reader,
                prepared,
                &mut failing,
                &AtomicBool::new(false),
                |_, _| {},
                4,
                true
            )
            .is_err()
        );
        assert_eq!(failing.bytes, failing.limit);
        // Preflight succeeded; inject truncation only after preparation.
        let mut reader = Cursor::new(encoded.clone());
        let prepared = prepare_ncz_region(&mut reader, 0, encoded.len() as u64)?;
        reader.get_mut().truncate(encoded.len() - 1);
        assert!(
            restore_prepared_ncz_region_with_policy(
                &mut reader,
                prepared,
                &mut std::io::sink(),
                &AtomicBool::new(false),
                |_, _| {},
                4,
                true
            )
            .is_err()
        );
        // Corrupt a compressed block in the second bank. Raw bytes are
        // authenticated by the package's independent CNMT hash, not zstd.
        let mut damaged = encoded;
        let parsed = crate::formats::ncz::parse_header(&damaged)?;
        let sizes = &parsed.block.as_ref().unwrap().compressed_sizes;
        let at = parsed.compressed_start + sizes[..7].iter().map(|&s| s as usize).sum::<usize>();
        damaged[at..at + 4].fill(0);
        let mut reader = Cursor::new(&damaged);
        let prepared = prepare_ncz_region(&mut reader, 0, damaged.len() as u64)?;
        assert!(
            restore_prepared_ncz_region_with_policy(
                &mut reader,
                prepared,
                &mut std::io::sink(),
                &AtomicBool::new(false),
                |_, _| {},
                4,
                true
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn stage10501_short_read_cancel_stops_all_encoder_paths() -> Result<()> {
        struct ShortRead<'a> {
            pos: u64,
            calls: usize,
            cancel: &'a AtomicBool,
            full: bool,
        }
        impl Read for ShortRead<'_> {
            fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
                self.calls += 1;
                let n = if self.full {
                    out.len()
                } else {
                    out.len().min(17)
                };
                out[..n].fill(0x51);
                self.pos += n as u64;
                self.cancel.store(true, Ordering::Relaxed);
                Ok(n)
            }
        }
        impl Seek for ShortRead<'_> {
            fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
                match pos {
                    SeekFrom::Start(n) => {
                        self.pos = n;
                        Ok(n)
                    }
                    SeekFrom::Current(0) => Ok(self.pos),
                    _ => Err(std::io::Error::other("unexpected seek")),
                }
            }
        }
        for (block, body) in [(false, 2 * MIB + 1), (true, 4096), (true, 2 * MIB + 1)] {
            for full in [false, true] {
                let cancel = AtomicBool::new(false);
                let plan = NczPlan {
                    original_bytes: vec![0; NCZ_HEADER_SIZE],
                    decrypted_recrypted_header: Vec::new(),
                    section_key: [0; 16],
                    sections: vec![NczSection {
                        offset: NCZ_HEADER_SIZE as u64,
                        size: body as u64,
                        crypto_type: ENC_NONE,
                        crypto_key: [0; 16],
                        crypto_counter: [0; 16],
                    }],
                    crypto_spans: Vec::new(),
                    content_type: 0,
                };
                let mut reader = ShortRead {
                    pos: 0,
                    calls: 0,
                    cancel: &cancel,
                    full,
                };
                let mut output = Cursor::new(Vec::new());
                let result = write_nca_region_to_ncz_unhashed(
                    &mut reader,
                    0,
                    NCZ_HEADER_SIZE as u64 + body as u64,
                    &plan,
                    &mut output,
                    1,
                    4,
                    block,
                    false,
                    &cancel,
                    |_, _| panic!("cancelled read reached encode progress"),
                );
                assert!(result.is_err());
                assert_eq!(reader.calls, 1, "block={block}, body={body}, full={full}");
            }
        }
        Ok(())
    }

    #[test]
    fn stage11005_short_block_writes_never_retry_after_cancel() -> Result<()> {
        struct StopWriter<'a> {
            cursor: Cursor<Vec<u8>>,
            cancel: &'a AtomicBool,
            trigger: u64,
            interrupted: bool,
            stopped: bool,
            calls_after_cancel: usize,
        }
        impl Write for StopWriter<'_> {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                if self.stopped {
                    self.calls_after_cancel += 1;
                } else if self.cursor.position() >= self.trigger && !bytes.is_empty() {
                    self.stopped = true;
                    self.cancel.store(true, Ordering::Relaxed);
                    if self.interrupted {
                        return Err(std::io::ErrorKind::Interrupted.into());
                    }
                    return self.cursor.write(&bytes[..1]);
                }
                self.cursor.write(bytes)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl Seek for StopWriter<'_> {
            fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
                self.cursor.seek(pos)
            }
        }
        for body in [4096usize, 2 * MIB + 1] {
            let nca = vec![0x51; NCZ_HEADER_SIZE + body];
            let plan = NczPlan {
                original_bytes: nca[..NCZ_HEADER_SIZE].to_vec(),
                decrypted_recrypted_header: Vec::new(),
                section_key: [0; 16],
                sections: vec![NczSection {
                    offset: NCZ_HEADER_SIZE as u64,
                    size: body as u64,
                    crypto_type: ENC_NONE,
                    crypto_key: [0; 16],
                    crypto_counter: [0; 16],
                }],
                crypto_spans: Vec::new(),
                content_type: 0,
            };
            let magic = (NCZ_HEADER_SIZE + 16 + 64) as u64;
            for trigger in [magic, magic + 8] {
                for interrupted in [false, true] {
                    let cancel = AtomicBool::new(false);
                    let mut out = StopWriter {
                        cursor: Cursor::new(Vec::new()),
                        cancel: &cancel,
                        trigger,
                        interrupted,
                        stopped: false,
                        calls_after_cancel: 0,
                    };
                    assert!(
                        write_nca_region_to_ncz_unhashed(
                            &mut Cursor::new(&nca),
                            0,
                            nca.len() as u64,
                            &plan,
                            &mut out,
                            1,
                            2,
                            true,
                            false,
                            &cancel,
                            |_, _| {},
                        )
                        .is_err()
                    );
                    assert!(out.stopped);
                    assert_eq!(out.calls_after_cancel, 0);
                }
            }
        }
        Ok(())
    }

    #[test]
    fn stage4568_final_progress_cancel_rejects_stream_and_block_encode() -> Result<()> {
        let size = NCZ_HEADER_SIZE + 2 * MIB + 31;
        let nca = vec![0x51; size];
        let plan = NczPlan {
            original_bytes: nca[..NCZ_HEADER_SIZE].to_vec(),
            decrypted_recrypted_header: Vec::new(),
            section_key: [0; 16],
            sections: vec![NczSection {
                offset: NCZ_HEADER_SIZE as u64,
                size: (size - NCZ_HEADER_SIZE) as u64,
                crypto_type: ENC_NONE,
                crypto_key: [0; 16],
                crypto_counter: [0; 16],
            }],
            crypto_spans: Vec::new(),
            content_type: 0,
        };
        for block_mode in [false, true] {
            let cancel = AtomicBool::new(false);
            assert!(
                write_nca_region_to_ncz_unhashed(
                    &mut Cursor::new(&nca),
                    0,
                    nca.len() as u64,
                    &plan,
                    &mut Cursor::new(Vec::new()),
                    1,
                    4,
                    block_mode,
                    false,
                    &cancel,
                    |done, total| {
                        if done == total {
                            cancel.store(true, Ordering::Relaxed);
                        }
                    },
                )
                .is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn stage7651_high_level_single_bank_encrypted_bytes_and_cancellation() -> Result<()> {
        use crate::formats::nca::CryptoSpan;
        let body_len = 3 * MIB + 137;
        let base = NCZ_HEADER_SIZE as u64;
        let split = MIB + 13;
        let spans = vec![CryptoSpan {
            offset: base,
            size: split as u64,
            key: [0x53; 16],
            counter: [0x39; 16],
        }];
        let mut nca = vec![0x5a; NCZ_HEADER_SIZE + body_len];
        let mut state = 0x16a8_7291u32;
        for (i, value) in nca[NCZ_HEADER_SIZE..].iter_mut().enumerate() {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            *value = if (MIB..2 * MIB).contains(&i) {
                state as u8
            } else {
                (i % 97) as u8
            };
        }
        let digest: [u8; 32] = Sha256::digest(&nca[NCZ_HEADER_SIZE..]).into();
        crate::formats::nca::decrypt_chunk_in_place(&mut nca[NCZ_HEADER_SIZE..], base, &spans)?;
        let plan = NczPlan {
            original_bytes: nca[..NCZ_HEADER_SIZE].to_vec(),
            decrypted_recrypted_header: Vec::new(),
            section_key: [0; 16],
            sections: vec![
                NczSection {
                    offset: base,
                    size: split as u64,
                    crypto_type: ENC_AES_CTR,
                    crypto_key: spans[0].key,
                    crypto_counter: spans[0].counter,
                },
                NczSection {
                    offset: base + split as u64,
                    size: (body_len - split) as u64,
                    crypto_type: ENC_NONE,
                    crypto_key: [0; 16],
                    crypto_counter: [0; 16],
                },
            ],
            crypto_spans: spans,
            content_type: 0,
        };
        let cancel = AtomicBool::new(false);
        for long in [false, true] {
            let mut hashed = Cursor::new(Vec::new());
            assert_eq!(
                write_nca_region_to_ncz(
                    &mut Cursor::new(&nca),
                    0,
                    nca.len() as u64,
                    &plan,
                    &mut hashed,
                    18,
                    1,
                    true,
                    long,
                    &cancel,
                    |_, _| {}
                )?,
                digest
            );
            let mut unhashed = Cursor::new(Vec::new());
            let mut steps = Vec::new();
            write_nca_region_to_ncz_unhashed(
                &mut Cursor::new(&nca),
                0,
                nca.len() as u64,
                &plan,
                &mut unhashed,
                18,
                4,
                true,
                long,
                &cancel,
                |done, _| steps.push(done),
            )?;
            assert_eq!(hashed.get_ref(), unhashed.get_ref());
            assert_eq!(
                steps,
                [MIB as u64, 2 * MIB as u64, 3 * MIB as u64, body_len as u64]
            );
            let mut restored = Vec::new();
            let len = unhashed.get_ref().len() as u64;
            decompress_ncz_region_to_nca(&mut unhashed, 0, len, &mut restored, &cancel, |_, _| {})?;
            assert_eq!(restored, nca);
        }
        assert!(
            write_nca_region_to_ncz_unhashed(
                &mut Cursor::new(&nca),
                0,
                nca.len() as u64,
                &plan,
                &mut Cursor::new(Vec::new()),
                18,
                4,
                true,
                false,
                &cancel,
                |done, _| {
                    if done >= MIB as u64 {
                        cancel.store(true, Ordering::Relaxed);
                    }
                }
            )
            .is_err()
        );
        cancel.store(false, Ordering::Relaxed);
        assert!(
            write_nca_region_to_ncz_unhashed(
                &mut Cursor::new(&nca[..nca.len() - 1]),
                0,
                nca.len() as u64,
                &plan,
                &mut Cursor::new(Vec::new()),
                18,
                4,
                true,
                false,
                &cancel,
                |_, _| {}
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn stage7900_reused_contexts_preserve_independent_frames_across_banks() -> Result<()> {
        let body_len = 9 * MIB + 137;
        let mut raw = vec![0x5a; NCZ_HEADER_SIZE + body_len];
        let mut state = 0xa7c3_195du32;
        for (i, byte) in raw[NCZ_HEADER_SIZE..].iter_mut().enumerate() {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            *byte = match (i / MIB) % 3 {
                0 => (i % 31) as u8,
                1 => state as u8,
                _ => ((i * 13 + i / 113) % 251) as u8,
            };
        }
        let plan = NczPlan {
            original_bytes: raw[..NCZ_HEADER_SIZE].to_vec(),
            decrypted_recrypted_header: Vec::new(),
            section_key: [0; 16],
            sections: vec![NczSection {
                offset: NCZ_HEADER_SIZE as u64,
                size: body_len as u64,
                crypto_type: ENC_NONE,
                crypto_key: [0; 16],
                crypto_counter: [0; 16],
            }],
            crypto_spans: Vec::new(),
            content_type: 0,
        };
        let count = body_len.div_ceil(MIB);
        for (level, long) in [(3, false), (17, true)] {
            // Independent fresh contexts are the reference, so retained
            // state from any preceding raw/full/tail block cannot pass.
            let mut frames = Vec::new();
            for plain in raw[NCZ_HEADER_SIZE..].chunks(MIB) {
                let mut codec = zstd::bulk::Compressor::new(level)?;
                if long {
                    codec.long_distance_matching(true)?;
                    codec.window_log(27)?;
                }
                let encoded = codec.compress(plain)?;
                frames.push(if encoded.len() < plain.len() {
                    encoded
                } else {
                    plain.to_vec()
                });
            }
            assert!(frames.iter().any(|frame| frame.len() == MIB));
            assert!(frames.iter().any(|frame| frame.len() < 1024));
            let mut expected = plan.original_bytes.clone();
            write_section_table(&mut expected, &plan.sections)?;
            expected.write_all(BLOCK_MAGIC)?;
            expected.write_all(&[2, 2, 0, 20])?;
            expected.write_i32::<LittleEndian>(count as i32)?;
            expected.write_i64::<LittleEndian>(body_len as i64)?;
            for frame in &frames {
                expected.write_u32::<LittleEndian>(frame.len() as u32)?;
            }
            for frame in frames {
                expected.extend_from_slice(&frame);
            }
            for workers in [1, 4] {
                let cancel = AtomicBool::new(false);
                let mut encoded = Cursor::new(Vec::new());
                let digest = write_nca_region_to_ncz(
                    &mut Cursor::new(&raw),
                    0,
                    raw.len() as u64,
                    &plan,
                    &mut encoded,
                    level,
                    workers,
                    true,
                    long,
                    &cancel,
                    |_, _| {},
                )?;
                assert_eq!(digest, Sha256::digest(&raw[NCZ_HEADER_SIZE..])[..]);
                assert_eq!(encoded.get_ref(), &expected);
                let size = encoded.get_ref().len() as u64;
                let mut restored = Vec::new();
                decompress_ncz_region_to_nca(
                    &mut encoded,
                    0,
                    size,
                    &mut restored,
                    &cancel,
                    |_, _| {},
                )?;
                assert_eq!(restored, raw);
            }
            // Cancellation while another bank is in flight must drain
            // the worker without publishing the remaining bank.
            let cancel = AtomicBool::new(false);
            assert!(
                write_nca_region_to_ncz_unhashed(
                    &mut Cursor::new(&raw),
                    0,
                    raw.len() as u64,
                    &plan,
                    &mut Cursor::new(Vec::new()),
                    level,
                    4,
                    true,
                    long,
                    &cancel,
                    |done, _| {
                        if done >= MIB as u64 {
                            cancel.store(true, Ordering::Relaxed);
                        }
                    },
                )
                .is_err()
            );
        }
        Ok(())
    }

    #[test]
    #[ignore = "bounded codec context allocation matrix; run without concurrent compilation"]
    fn stage7920_block_context_memory_qualification() -> Result<()> {
        let mut body = vec![0u8; 16 * MIB + 137];
        let mut state = 0x35a7_19cdu32;
        for (i, byte) in body.iter_mut().enumerate() {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            *byte = match (i / MIB) % 4 {
                0 => 0,
                1 => state as u8,
                2 => (i % 251) as u8,
                _ => ((i * 17 + i / 257) % 251) as u8,
            };
        }
        let codec = |level: i32, long: bool| -> Result<zstd::bulk::Compressor<'static>> {
            let mut compressor = zstd::bulk::Compressor::new(level)?;
            if long {
                compressor.long_distance_matching(true)?;
                compressor.window_log(27)?;
            }
            Ok(compressor)
        };
        // Measure the actual CCtx allocations for the previous bank-local
        // topology and the shared topology separately. This is not RSS:
        // payload buffers, allocator overhead and thread stacks are excluded.
        for long in [false, true] {
            let (workers, double) = block_worker_plan(17, 4, 17, long, usize::MAX);
            assert!(double);
            let mut results = Vec::new();
            for banks in [2, 1] {
                let mut contexts = (0..workers * banks)
                    .map(|_| codec(17, long))
                    .collect::<Result<Vec<_>>>()?;
                let mut output_hash = Sha256::new();
                for (index, plain) in body.chunks(MIB).enumerate() {
                    let slot = (index / workers % banks) * workers + index % workers;
                    let encoded = contexts[slot].compress(plain)?;
                    let stored = if encoded.len() < plain.len() {
                        encoded.as_slice()
                    } else {
                        plain
                    };
                    output_hash.update((stored.len() as u32).to_le_bytes());
                    output_hash.update(stored);
                }
                let bytes: usize = contexts.iter_mut().map(|c| c.context_mut().sizeof()).sum();
                results.push((bytes, <[u8; 32]>::from(output_hash.finalize())));
            }
            assert_eq!(results[0].1, results[1].1);
            assert!(results[1].0 < results[0].0);
            println!(
                "STAGE7920_CONTEXT_BANKS level=17 long={long} workers={workers} legacy_contexts={} shared_contexts={workers} legacy_bytes={} shared_bytes={} identical=true",
                workers * 2,
                results[0].0,
                results[1].0,
            );
        }
        for level in 18..=22 {
            for long in [false, true] {
                let mut compressor = codec(level, long)?;
                let mut peak = 0usize;
                for plain in body.chunks(MIB) {
                    let encoded = compressor.compress(plain)?;
                    assert_eq!(zstd::bulk::decompress(&encoded, plain.len())?, plain);
                    peak = peak.max(compressor.context_mut().sizeof());
                }
                println!(
                    "STAGE7920_HIGH_CONTEXT level={level} long={long} blocks=17 context_peak_bytes={peak} retained_after_tail={} payload_bytes={} roundtrip=true",
                    compressor.context_mut().sizeof(),
                    MIB + zstd::zstd_safe::compress_bound(MIB),
                );
            }
        }
        Ok(())
    }

    #[test]
    fn stage3801_single_and_multi_batch_roundtrip_exact() -> Result<()> {
        let cancel = AtomicBool::new(false);
        for bytes in [
            173,
            1 << 20,
            (1 << 20) + 137,
            4 * (1 << 20),
            4 * (1 << 20) + 2533,
        ] {
            let (plain, one) = fixture_size(bytes, 1)?;
            let (_, four) = fixture_size(bytes, 4)?;
            assert_eq!(one, four, "different worker counts changed block encoding");
            let mut restored = Vec::new();
            let mut progress_values = Vec::new();
            decompress_ncz_region_to_nca(
                &mut Cursor::new(&four),
                0,
                four.len() as u64,
                &mut restored,
                &cancel,
                |done, total| {
                    assert!(done <= total);
                    progress_values.push(done);
                },
            )?;
            assert_eq!(plain, restored);
            assert_eq!(progress_values.last().copied(), Some(bytes as u64));
            assert!(progress_values.windows(2).all(|w| w[0] < w[1]));
        }
        println!("STAGE3801 five payload sizes, one/four workers bit-identical and restored");
        Ok(())
    }

    #[test]
    fn stage3800_ncz_budget_and_batched_table_writer() -> Result<()> {
        assert_eq!(
            decode_worker_count(8, 1 << 20, 100, DECODE_PAYLOAD_BUDGET),
            8
        );
        assert_eq!(
            decode_worker_count(8, 1 << 24, 100, DECODE_PAYLOAD_BUDGET),
            3
        );
        assert_eq!(decode_worker_count(4, 1 << 20, 1, DECODE_PAYLOAD_BUDGET), 1);
        for exp in 14..=24 {
            let block = 1usize << exp;
            assert!(
                decode_worker_count(8, block, 100, DECODE_PAYLOAD_BUDGET)
                    * (block + zstd::zstd_safe::compress_bound(block))
                    <= DECODE_PAYLOAD_BUDGET
            );
        }
        struct Counter {
            bytes: Vec<u8>,
            writes: usize,
        }
        impl Write for Counter {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.writes += 1;
                self.bytes.extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let cancel = AtomicBool::new(false);
        let sizes = (0..50_003).map(|i| i * 31 + 1).collect::<Vec<u32>>();
        let mut c = Counter {
            bytes: Vec::new(),
            writes: 0,
        };
        write_block_sizes(&mut c, &sizes, &cancel)?;
        assert_eq!(c.writes, 4);
        assert_eq!(
            c.bytes,
            sizes
                .iter()
                .flat_map(|n| n.to_le_bytes())
                .collect::<Vec<_>>()
        );
        c.bytes.clear();
        c.writes = 0;
        write_zero_placeholder(&mut c, 200_012, &cancel)?;
        assert_eq!(c.writes, 4);
        assert_eq!(c.bytes, vec![0; 200_012]);
        cancel.store(true, Ordering::Relaxed);
        assert!(write_block_sizes(&mut c, &sizes, &cancel).is_err());
        println!("STAGE3800 50003 table values: 4 writes; payload buffer budget 128MiB");
        Ok(())
    }

    #[test]
    fn stage2910_raw_slots_do_not_allocate_unused_decode_buffers() -> Result<()> {
        let mut raw = vec![17; 16384];
        let mut slot = DecodeSlot {
            encoded_len: raw.len(),
            expected: raw.len(),
            raw: true,
            ..Default::default()
        };
        let mut decoder = None;
        assert_eq!(slot.decode(&mut raw, &mut decoder)?, &[17; 16384]);
        assert_eq!(slot.plain.capacity(), 0);
        assert!(decoder.is_none());
        for size in [16384, 8192, 32768, 137] {
            let bytes = vec![9; size];
            let mut encoded = zstd::bulk::compress(&bytes, 3)?;
            slot.encoded_len = encoded.len();
            slot.raw = false;
            slot.expected = size;
            assert_eq!(slot.decode(&mut encoded, &mut decoder)?, bytes);
            assert!(slot.plain.capacity() >= size);
            assert!(decoder.is_some());
        }
        let capacity = slot.plain.capacity();
        let mut raw = [31; 257];
        slot.encoded_len = raw.len();
        slot.expected = raw.len();
        slot.raw = true;
        assert_eq!(slot.decode(&mut raw, &mut decoder)?, &[31; 257]);
        assert_eq!(slot.plain.capacity(), capacity);
        slot.expected = 258;
        assert!(slot.decode(&mut raw, &mut decoder).is_err());
        Ok(())
    }

    #[test]
    fn stage4291_decode_slot_high_water_mark_ignores_stale_tail() -> Result<()> {
        let mut slot = DecodeSlot::default();
        let mut decoder = None;
        let full = vec![0x71; 32768];
        let mut bank = Vec::new();
        read_decode_payload(&mut &full[..], &mut bank, full.len())?;
        let allocation = bank.as_ptr();
        for len in [13, 1, 16384, 7, 32768] {
            let bytes = vec![0x38; len];
            read_decode_payload(&mut &bytes[..], &mut bank, len)?;
            slot.raw = true;
            slot.encoded_len = len;
            slot.expected = len;
            assert_eq!(slot.decode(&mut bank[..len], &mut decoder)?, bytes);
            assert_eq!(bank.len(), full.len());
            assert_eq!(bank.as_ptr(), allocation);
        }
        assert!(read_decode_payload(&mut &[0x55; 3][..], &mut bank, 4).is_err());
        assert!(slot.decode(&mut bank[..4], &mut decoder).is_err());
        assert!(decoder.is_none());
        Ok(())
    }

    #[test]
    fn stage8251_decode_contexts_are_reused_across_banks() -> Result<()> {
        let mut banks = [DecodeSlot::default(), DecodeSlot::default()];
        let mut decoder = None;
        for (index, len) in [32768, 16384, 32768, 97, 8192, 65536]
            .into_iter()
            .enumerate()
        {
            let expected = vec![index as u8; len];
            let mut encoded = zstd::bulk::compress(&expected, 3)?;
            let slot = &mut banks[index % 2];
            slot.encoded_len = encoded.len();
            slot.expected = len;
            assert_eq!(slot.decode(&mut encoded, &mut decoder)?, expected);
            assert!(decoder.is_some());
        }
        assert!(banks.iter().all(|slot| !slot.plain.is_empty()));
        Ok(())
    }

    #[test]
    fn stage5260_shared_block_pool_and_bounded_read_cancellation() -> Result<()> {
        let a = shared_block_pool(4).context("decode worker pool unavailable")?;
        let b = shared_block_pool(4).context("decode worker pool unavailable")?;
        assert!(std::ptr::eq(a, b));
        assert_eq!(a.current_num_threads(), 4);
        let two = shared_block_pool(2).context("two-worker pool unavailable")?;
        assert!(std::ptr::eq(two, shared_block_pool(2).unwrap()));
        assert_eq!(two.current_num_threads(), 2);
        assert!(shared_block_pool(3).is_none());
        struct CancelAfter<'a> {
            cancel: &'a AtomicBool,
            calls: usize,
        }
        impl Read for CancelAfter<'_> {
            fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
                self.calls += 1;
                assert!(bytes.len() <= 4 * MIB);
                bytes.fill(0x51);
                self.cancel.store(true, Ordering::Relaxed);
                Ok(bytes.len())
            }
        }
        let cancel = AtomicBool::new(false);
        let mut source = CancelAfter {
            cancel: &cancel,
            calls: 0,
        };
        let mut buffer = Vec::new();
        assert!(
            read_decode_payload(
                &mut CancelIo::new(&mut source, &cancel),
                &mut buffer,
                8 * MIB
            )
            .is_err()
        );
        assert_eq!(source.calls, 1);
        assert!(buffer[..4 * MIB].iter().all(|&b| b == 0x51));
        Ok(())
    }

    #[test]
    fn stage5420_auto_decode_and_stream_scratch_geometry() {
        let block = |count: usize, encoded: u32| NczBlockHeader {
            block_size_exponent: 20,
            decompressed_size: count as u64 * MIB as u64,
            compressed_sizes: vec![encoded; count],
        };
        assert_eq!(automatic_decode_policy(&block(2, 256), 16), (1, false));
        assert_eq!(automatic_decode_policy(&block(8, 256), 16), (2, false));
        assert_eq!(
            automatic_decode_policy(&block(64, MIB as u32), 16),
            (2, false)
        );
        assert_eq!(automatic_decode_policy(&block(64, 256), 16), (4, true));
        assert_eq!(automatic_decode_policy(&block(64, 256), 1), (1, false));
        assert_eq!(stream_input_chunk(3, usize::MAX), 8 * MIB);
        assert_eq!(stream_input_chunk(3, 64 * MIB), MIB);
        assert_eq!(stream_input_chunk(22, 32 * MIB), MIB / 2);
        assert_eq!(stream_input_chunk(22, 0), MIB / 4);
        assert_eq!(stream_decode_chunk(u64::MAX, usize::MAX), 8 * MIB);
        assert_eq!(stream_decode_chunk(u64::MAX, 64 * MIB), MIB);
        assert_eq!(stream_decode_chunk(u64::MAX, 0), MIB / 4);
        assert_eq!(stream_decode_chunk(0, 0), 1);
        assert_eq!(stream_decode_chunk(123, 64 * MIB), 124);
    }

    #[test]
    fn stage5140_contiguous_bank_reads_mixed_raw_and_short_blocks() -> Result<()> {
        use std::io::{self, Cursor};
        struct Counted {
            inner: Cursor<Vec<u8>>,
            reads: usize,
        }
        impl Read for Counted {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.reads += 1;
                self.inner.read(buf)
            }
        }
        impl Seek for Counted {
            fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
                self.inner.seek(pos)
            }
        }
        let block = 1usize << 14;
        let mut body = Vec::new();
        let mut payload = Vec::new();
        let mut sizes = Vec::new();
        for i in 0..13 {
            let len = if i == 12 { 123 } else { block };
            let bytes = vec![i as u8; len];
            let encoded = if i % 2 == 0 {
                bytes.clone()
            } else {
                zstd::bulk::compress(&bytes, 3)?
            };
            body.extend_from_slice(&bytes);
            sizes.push(encoded.len() as u32);
            payload.extend_from_slice(&encoded);
        }
        let mut encoded = vec![0x71; NCZ_HEADER_SIZE];
        write_section_table(
            &mut encoded,
            &[NczSection {
                offset: NCZ_HEADER_SIZE as u64,
                size: body.len() as u64,
                crypto_type: ENC_NONE,
                crypto_key: [0; 16],
                crypto_counter: [0; 16],
            }],
        )?;
        encoded.extend_from_slice(BLOCK_MAGIC);
        encoded.extend_from_slice(&[2, 2, 0, 14]);
        encoded.write_i32::<LittleEndian>(sizes.len() as i32)?;
        encoded.write_i64::<LittleEndian>(body.len() as i64)?;
        for size in sizes {
            encoded.write_u32::<LittleEndian>(size)?;
        }
        encoded.extend_from_slice(&payload);
        let size = encoded.len() as u64;
        for (workers, pipeline) in [(1, false), (4, false), (4, true), (8, true)] {
            let mut reader = Counted {
                inner: Cursor::new(encoded.clone()),
                reads: 0,
            };
            let prepared = prepare_ncz_region(&mut reader, 0, size)?;
            reader.reads = 0;
            let cancel = AtomicBool::new(false);
            let mut out = Vec::new();
            let mut callbacks = 0;
            restore_prepared_ncz_region_with_policy(
                &mut reader,
                prepared,
                &mut out,
                &cancel,
                |_, _| callbacks += 1,
                workers,
                pipeline,
            )?;
            assert_eq!(&out[..NCZ_HEADER_SIZE], &[0x71; NCZ_HEADER_SIZE]);
            assert_eq!(&out[NCZ_HEADER_SIZE..], body.as_slice());
            assert_eq!(callbacks, 13);
            assert_eq!(reader.reads, 13usize.div_ceil(workers));
        }
        // The callback still cancels at the first block boundary; a
        // speculative read of the next bank cannot publish another block.
        let mut reader = Cursor::new(encoded);
        let prepared = prepare_ncz_region(&mut reader, 0, size)?;
        let cancel = AtomicBool::new(false);
        let mut out = Vec::new();
        assert!(
            restore_prepared_ncz_region_with_policy(
                &mut reader,
                prepared,
                &mut out,
                &cancel,
                |_, _| cancel.store(true, Ordering::Relaxed),
                4,
                true,
            )
            .is_err()
        );
        assert_eq!(out.len(), NCZ_HEADER_SIZE + block);
        Ok(())
    }

    #[test]
    fn block_multithread_roundtrip_matches_every_byte() -> Result<()> {
        let (nca, ncz) = fixture()?;
        let mut restored = Vec::new();
        let count = decompress_ncz_region_to_nca(
            &mut Cursor::new(&ncz),
            0,
            ncz.len() as u64,
            &mut restored,
            &AtomicBool::new(false),
            |_, _| {},
        )?;
        ensure!(count as usize == nca.len());
        ensure!(restored == nca, "parallel NCZ roundtrip differs");
        Ok(())
    }

    #[test]
    fn oversized_or_truncated_block_is_rejected_before_allocation() -> Result<()> {
        let (_, compressed) = fixture()?;
        let exponent_at = NCZ_HEADER_SIZE + 16 + 64 + 8 + 3;
        let mut oversized = compressed.clone();
        oversized[exponent_at] = 31;
        ensure!(
            decompress_ncz_region_to_nca(
                &mut Cursor::new(&oversized),
                0,
                oversized.len() as u64,
                &mut Vec::new(),
                &AtomicBool::new(false),
                |_, _| {},
            )
            .is_err(),
            "unsafe NCZ exponent accepted"
        );
        let mut truncated = compressed;
        truncated.truncate(truncated.len() - 128);
        ensure!(
            decompress_ncz_region_to_nca(
                &mut Cursor::new(&truncated),
                0,
                truncated.len() as u64,
                &mut Vec::new(),
                &AtomicBool::new(false),
                |_, _| {},
            )
            .is_err(),
            "truncated NCZBLOCK accepted"
        );
        Ok(())
    }

    #[test]
    fn stage11002_batched_section_table_and_header_cancellation() -> Result<()> {
        struct Counted<'a> {
            inner: Cursor<&'a [u8]>,
            reads: usize,
            cancel: &'a AtomicBool,
            stop_at: Option<u64>,
        }
        impl Read for Counted<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.reads += 1;
                if self.stop_at.is_some_and(|at| self.inner.position() >= at) {
                    self.cancel.store(true, Ordering::Relaxed);
                    return self.inner.read(&mut buf[..1]);
                }
                self.inner.read(buf)
            }
        }
        impl Seek for Counted<'_> {
            fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
                self.inner.seek(pos)
            }
        }
        let sections: Vec<_> = (0..130u64)
            .map(|i| NczSection {
                offset: NCZ_HEADER_SIZE as u64 + i * 16,
                size: 16,
                crypto_type: ENC_NONE,
                crypto_key: [i as u8; 16],
                crypto_counter: [255 - i as u8; 16],
            })
            .collect();
        let mut reference = Vec::new();
        reference.extend_from_slice(STREAM_MAGIC);
        reference.write_i64::<LittleEndian>(sections.len() as i64)?;
        for section in &sections {
            reference.write_i64::<LittleEndian>(section.offset as i64)?;
            reference.write_i64::<LittleEndian>(section.size as i64)?;
            reference.write_i64::<LittleEndian>(section.crypto_type)?;
            reference.extend_from_slice(&[0; 8]);
            reference.extend_from_slice(&section.crypto_key);
            reference.extend_from_slice(&section.crypto_counter);
        }
        let mut encoded_table = Vec::new();
        write_section_table(&mut encoded_table, &sections)?;
        assert_eq!(encoded_table, reference);
        let base = 31u64;
        let mut bytes = vec![0x42; base as usize + NCZ_HEADER_SIZE];
        bytes.extend_from_slice(&encoded_table);
        bytes.extend_from_slice(&zstd::bulk::compress(&vec![0x55; 130 * 16], 1)?);
        let cancel = AtomicBool::new(false);
        let size = bytes.len() as u64 - base;
        let mut reader = Counted {
            inner: Cursor::new(&bytes),
            reads: 0,
            cancel: &cancel,
            stop_at: None,
        };
        let prepared = prepare_ncz_region_with_cancel(&mut reader, base, size, &cancel)?;
        assert_eq!(prepared.header.sections, sections);
        assert!(reader.reads < 16, "section reads: {}", reader.reads);
        let mut reader = Counted {
            inner: Cursor::new(&bytes),
            reads: 0,
            cancel: &cancel,
            stop_at: Some(base + NCZ_HEADER_SIZE as u64 + 16 + 4096),
        };
        let mut output = b"untouched".to_vec();
        assert!(
            decompress_ncz_region_to_nca(&mut reader, base, size, &mut output, &cancel, |_, _| {})
                .is_err()
        );
        assert!(cancel.load(Ordering::Relaxed));
        assert_eq!(
            reader.inner.position(),
            base + NCZ_HEADER_SIZE as u64 + 16 + 4097
        );
        assert_eq!(output, b"untouched");
        Ok(())
    }

    #[test]
    fn stage2120_ncz_block_table_batched_preflight_and_no_partial_header() -> Result<()> {
        const COUNT: usize = 65536;
        const EXP: u8 = 14;
        let block = vec![0u8; 1 << EXP];
        let encoded = zstd::bulk::compress(&block, 1)?;
        let body = (COUNT * block.len()) as u64;
        let mut bytes = vec![0; NCZ_HEADER_SIZE];
        write_section_table(
            &mut bytes,
            &[NczSection {
                offset: NCZ_HEADER_SIZE as u64,
                size: body,
                crypto_type: ENC_NONE,
                crypto_key: [0; 16],
                crypto_counter: [0; 16],
            }],
        )?;
        let block_header = bytes.len();
        bytes.extend_from_slice(BLOCK_MAGIC);
        bytes.extend_from_slice(&[2, 2, 0, EXP]);
        bytes.write_i32::<LittleEndian>(COUNT as i32)?;
        bytes.write_i64::<LittleEndian>(body as i64)?;
        let table = bytes.len();
        for _ in 0..COUNT {
            bytes.write_u32::<LittleEndian>(encoded.len() as u32)?;
        }
        for _ in 0..COUNT {
            bytes.extend_from_slice(&encoded);
        }
        struct Counted<'a> {
            inner: Cursor<&'a [u8]>,
            reads: usize,
        }
        impl Read for Counted<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.reads += 1;
                self.inner.read(buf)
            }
        }
        impl Seek for Counted<'_> {
            fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
                self.inner.seek(pos)
            }
        }
        let mut counted = Counted {
            inner: Cursor::new(&bytes),
            reads: 0,
        };
        assert_eq!(
            reconstructed_nca_size(&mut counted, 0, bytes.len() as u64)?,
            body + NCZ_HEADER_SIZE as u64
        );
        assert!(
            counted.reads < 100,
            "block table read amplification: {}",
            counted.reads
        );
        println!(
            "STAGE2120_NCZ_TABLE entries={COUNT} reader_calls={} legacy_table_only_calls={COUNT}",
            counted.reads
        );
        let mut malformed = Vec::new();
        let mut bad = bytes.clone();
        bad[block_header + 11] = 31;
        malformed.push(bad);
        let mut bad = bytes.clone();
        bad[table..table + 4].fill(0);
        malformed.push(bad);
        let mut bad = bytes.clone();
        bad[table..table + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        malformed.push(bad);
        let mut bad = bytes.clone();
        bad[block_header + 12..block_header + 16]
            .copy_from_slice(&((COUNT - 1) as i32).to_le_bytes());
        malformed.push(bad);
        let mut bad = bytes.clone();
        bad[block_header + 16..block_header + 24].copy_from_slice(&(body + 1).to_le_bytes());
        malformed.push(bad);
        let mut bad = bytes.clone();
        bad.pop();
        malformed.push(bad);
        for bad in malformed {
            assert!(reconstructed_nca_size(&mut Cursor::new(&bad), 0, bad.len() as u64).is_err());
            let mut output = b"unchanged".to_vec();
            assert!(
                decompress_ncz_region_to_nca(
                    &mut Cursor::new(&bad),
                    0,
                    bad.len() as u64,
                    &mut output,
                    &AtomicBool::new(false),
                    |_, _| {}
                )
                .is_err()
            );
            assert_eq!(output, b"unchanged");
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires independently generated Stage254 synthetic NCA/NCZ references"]
    fn stage257_standard_ncz_and_hash_verified_legacy_counter_recovery() -> Result<()> {
        use crate::{keys::KeySet, ops::native_meta::read_cnmt_from_nca_bytes};
        use std::{fs, io::Cursor};
        let root = std::env::current_dir()?.join("_qa/stage254_ctr_reference");
        let correct = fs::read(root.join("standard.nca"))?;
        let expected: [u8; 32] = Sha256::digest(&correct).into();
        assert_eq!(
            hex::encode(expected),
            "08b3b76ba38025013246c90e9a04f69d9d6df75fd325f6d4acdf98087d04870b"
        );
        let keys = KeySet::load(&root.join("synthetic.keys"), None)?;
        let cnmt = fs::read(
            root.parent()
                .unwrap()
                .join("stage246_nca_reference/fixture.cnmt"),
        )?;
        assert_eq!(read_cnmt_from_nca_bytes(&correct, &keys)?, cnmt);
        assert!(
            read_cnmt_from_nca_bytes(&fs::read(root.join("legacy_nibble.nca"))?, &keys).is_err()
        );
        let cancel = AtomicBool::new(false);
        let standard = fs::read(root.join("standard.ncz"))?;
        assert_eq!(crate::formats::ncz::decompress_to_nca(&standard)?, correct);
        let mut streamed = Vec::new();
        decompress_ncz_region_to_nca(
            &mut Cursor::new(&standard),
            0,
            standard.len() as u64,
            &mut streamed,
            &cancel,
            |_, _| {},
        )?;
        assert_eq!(streamed, correct);
        let legacy = fs::read(root.join("legacy_archive.ncz"))?;
        let mut stage = tempfile::tempfile()?;
        let prefix = b"unchanged prefix";
        stage.write_all(prefix)?;
        decompress_ncz_region_to_nca(
            &mut Cursor::new(&legacy),
            0,
            legacy.len() as u64,
            &mut stage,
            &cancel,
            |_, _| {},
        )?;
        let end = stage.stream_position()?;
        stage.write_all(b"unchanged suffix")?;
        stage.seek(SeekFrom::Start(end))?;
        let read_stage = |stage: &mut std::fs::File| -> Result<Vec<u8>> {
            stage.seek(SeekFrom::Start(0))?;
            let mut b = Vec::new();
            stage.read_to_end(&mut b)?;
            stage.seek(SeekFrom::Start(end))?;
            Ok(b)
        };
        let before = read_stage(&mut stage)?;
        assert_ne!(&before[prefix.len()..end as usize], &correct[..]);
        assert!(!recover_legacy_counter_with_verified_hash(
            &mut Cursor::new(&legacy),
            0,
            legacy.len() as u64,
            &mut stage,
            prefix.len() as u64,
            correct.len() as u64,
            &[0; 32],
            &cancel
        )?);
        assert_eq!(read_stage(&mut stage)?, before);
        assert!(
            recover_legacy_counter_with_verified_hash(
                &mut Cursor::new(&legacy),
                0,
                legacy.len() as u64,
                &mut stage,
                prefix.len() as u64,
                correct.len() as u64,
                &expected,
                &AtomicBool::new(true)
            )
            .is_err()
        );
        assert_eq!(read_stage(&mut stage)?, before);
        assert!(recover_legacy_counter_with_verified_hash(
            &mut Cursor::new(&legacy),
            0,
            legacy.len() as u64,
            &mut stage,
            prefix.len() as u64,
            correct.len() as u64,
            &expected,
            &cancel
        )?);
        assert_eq!(stage.stream_position()?, end);
        let after = read_stage(&mut stage)?;
        assert_eq!(&after[..prefix.len()], prefix);
        assert_eq!(&after[prefix.len()..end as usize], &correct[..]);
        assert_eq!(&after[end as usize..], b"unchanged suffix");
        assert_eq!(fs::read(root.join("legacy_archive.ncz"))?, legacy);
        Ok(())
    }

    #[test]
    fn malformed_ncz_metadata_is_rejected_before_any_output() -> Result<()> {
        let (_, compressed) = fixture()?;
        let count_at = NCZ_HEADER_SIZE + 8;
        let section_offset_at = NCZ_HEADER_SIZE + 16;
        let section_size_at = section_offset_at + 8;
        let crypto_at = section_offset_at + 16;
        let block_at = section_offset_at + 64;
        let decompressed_size_at = block_at + 16;
        let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();

        let mut forged_count = compressed.clone();
        forged_count[count_at..count_at + 8].copy_from_slice(&4096_i64.to_le_bytes());
        cases.push(("section count exceeds entry", forged_count));

        let mut header_overlap = compressed.clone();
        header_overlap[section_offset_at..section_offset_at + 8]
            .copy_from_slice(&0x2000_i64.to_le_bytes());
        cases.push(("section begins inside NCZ header", header_overlap));

        let mut huge_section = compressed.clone();
        huge_section[section_size_at..section_size_at + 8].copy_from_slice(&i64::MAX.to_le_bytes());
        cases.push(("declared 8 EiB NCA cannot allocate", huge_section));

        let mut unsupported_crypto = compressed.clone();
        unsupported_crypto[crypto_at..crypto_at + 8].copy_from_slice(&ENC_XTS.to_le_bytes());
        cases.push(("unsupported XTS crypto", unsupported_crypto));

        let mut wrong_block_length = compressed.clone();
        wrong_block_length[decompressed_size_at..decompressed_size_at + 8]
            .copy_from_slice(&1_i64.to_le_bytes());
        cases.push(("block size disagrees with sections", wrong_block_length));

        let mut forged_block_count = compressed.clone();
        forged_block_count[block_at + 12..block_at + 16]
            .copy_from_slice(&1_000_000_i32.to_le_bytes());
        cases.push(("block table extends beyond entry", forged_block_count));

        for (case, bytes) in cases {
            let mut restored = Vec::new();
            ensure!(
                decompress_ncz_region_to_nca(
                    &mut Cursor::new(&bytes),
                    0,
                    bytes.len() as u64,
                    &mut restored,
                    &AtomicBool::new(false),
                    |_, _| {},
                )
                .is_err(),
                "Malformed NCZ was accepted: {case}"
            );
            ensure!(
                restored.is_empty(),
                "Malformed NCZ produced output before validation: {case}"
            );
        }
        Ok(())
    }

    #[test]
    fn stream_body_cannot_expand_beyond_section_table_size() -> Result<()> {
        let original = vec![0xa5; NCZ_HEADER_SIZE];
        let body = vec![0x33u8; 2 * 1024 * 1024];
        let sections = vec![NczSection {
            offset: NCZ_HEADER_SIZE as u64,
            size: (body.len() / 2) as u64,
            crypto_type: ENC_NONE,
            crypto_key: [0; 16],
            crypto_counter: [0; 16],
        }];
        let mut ncz = original;
        write_section_table(&mut ncz, &sections)?;
        zstd::stream::copy_encode(Cursor::new(&body), &mut ncz, 3)?;
        assert!(crate::formats::ncz::decompress_to_nca(&ncz).is_err());
        let mut restored = Vec::new();
        ensure!(
            decompress_ncz_region_to_nca(
                &mut Cursor::new(&ncz),
                0,
                ncz.len() as u64,
                &mut restored,
                &AtomicBool::new(false),
                |_, _| {},
            )
            .is_err(),
            "An oversized zstd stream must not be accepted"
        );
        ensure!(
            restored.len() == NCZ_HEADER_SIZE,
            "Oversized stream must not write any of its invalid body"
        );
        Ok(())
    }

    #[test]
    fn cancellation_after_first_batch_drains_worker_without_deadlock() -> Result<()> {
        const BLOCK: usize = 1 << 20;
        let nca = vec![0x5a; NCZ_HEADER_SIZE + 12 * BLOCK];
        let plan = NczPlan {
            original_bytes: nca[..NCZ_HEADER_SIZE].to_vec(),
            decrypted_recrypted_header: Vec::new(),
            section_key: [0; 16],
            sections: vec![NczSection {
                offset: NCZ_HEADER_SIZE as u64,
                size: (12 * BLOCK) as u64,
                crypto_type: ENC_NONE,
                crypto_key: [0; 16],
                crypto_counter: [0; 16],
            }],
            crypto_spans: Vec::new(),
            content_type: 0,
        };
        let cancelled = AtomicBool::new(false);
        let result = write_nca_region_to_ncz(
            &mut Cursor::new(&nca),
            0,
            nca.len() as u64,
            &plan,
            &mut Cursor::new(Vec::new()),
            3,
            4,
            true,
            false,
            &cancelled,
            |processed, _| {
                if processed > 0 {
                    cancelled.store(true, Ordering::Relaxed);
                }
            },
        );
        ensure!(
            result.is_err(),
            "cancelled NCZ encoder completed as success"
        );
        Ok(())
    }
}

#[cfg(test)]
mod decode_worker_preference_tests {
    use super::*;

    #[test]
    fn manual_decode_preference_overrides_environment_and_restores_nested_scopes() {
        assert_eq!(selected_decode_workers(4, None), (4, false));
        assert_eq!(selected_decode_workers(4, Some(8)), (8, true));
        with_decode_worker_preference(Some(1), || {
            assert_eq!(selected_decode_workers(4, Some(8)), (1, true));
            with_decode_worker_preference(Some(3), || {
                assert_eq!(selected_decode_workers(4, Some(8)), (3, true));
            });
            with_decode_worker_preference(None, || {
                assert_eq!(selected_decode_workers(4, None), (4, false));
            });
            assert_eq!(selected_decode_workers(4, None), (1, true));
        });
        assert_eq!(selected_decode_workers(4, None), (4, false));
        with_decode_worker_preference(Some(64), || {
            assert_eq!(selected_decode_workers(4, None), (8, true));
            // The preference cannot bypass the existing aggregate memory cap.
            assert_eq!(decode_worker_count(8, 16 * MIB, 100, 4 * MIB), 1);
        });
    }

    #[test]
    fn decode_preference_is_thread_local_and_restored_after_failure_or_panic() {
        with_decode_worker_preference(Some(1), || {
            let worker = std::thread::spawn(|| {
                assert_eq!(selected_decode_workers(4, None), (4, false));
                with_decode_worker_preference(Some(2), || {
                    assert_eq!(selected_decode_workers(4, None), (2, true));
                });
                assert_eq!(selected_decode_workers(4, None), (4, false));
            });
            worker.join().unwrap();
            let failed: Result<()> =
                with_decode_worker_preference(Some(3), || anyhow::bail!("failure"));
            assert!(failed.is_err());
            assert_eq!(selected_decode_workers(4, None), (1, true));
            assert!(
                std::panic::catch_unwind(|| {
                    with_decode_worker_preference(Some(8), || panic!("test unwind"));
                })
                .is_err()
            );
            assert_eq!(selected_decode_workers(4, None), (1, true));
        });
        assert_eq!(selected_decode_workers(4, None), (4, false));
    }
}
