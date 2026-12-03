use crate::{
    formats::{
        nca::{NCA_NCZ_HEADER_SIZE, NCA_XTS_HEADER_SIZE, NczPlan, make_ncz_plan_from_reader},
        ncz_stream::{restore_prepared_ncz_region, write_nca_region_to_ncz_unhashed},
        pfs0::{Pfs0Index, build_from_minimum_streams, build_from_sized_streams},
    },
    keys::KeySet,
    ops::{
        cnmt::{discover_game_metadata, extract_and_parse_cnmts},
        container::list_entries,
        ncz_integrity::{
            ExpectedNcas, NczPreflightCache, NczVerification,
            copy_raw_member_verified_with_progress, discover_expected_ncas,
            prepare_verified_ncz_region, verify_decoded_ncz,
        },
    },
};
use anyhow::{Context, Result, bail};
use rayon::prelude::*;
use std::{
    fs::{self, File},
    io::{BufReader, Read, Seek, SeekFrom, Write},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

#[derive(Debug, Clone)]
pub struct CompressOptions {
    pub level: i32,
    pub threads: usize,
    pub block_mode: bool,
    pub long_mode: bool,
}

impl Default for CompressOptions {
    fn default() -> Self {
        Self {
            level: 18,
            threads: num_cpus::get().max(1),
            block_mode: true,
            long_mode: false,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct CompressStats {
    pub nca_count: usize,
    pub ncz_count: usize,
    pub tickets_removed: usize,
    pub input_size: u64,
    pub output_size: u64,
}

pub fn compress_nsp(
    input: &Path,
    output: &Path,
    keys: &mut KeySet,
    options: &CompressOptions,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(f32),
    log: &mut dyn FnMut(String),
) -> Result<CompressStats> {
    if !input.is_file() {
        bail!("입력 NSP가 없습니다: {}", input.display());
    }
    anyhow::ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
    anyhow::ensure!(
        !crate::atomic_file::same_file(input, output)?,
        "NSZ output aliases source"
    );
    let file = crate::atomic_file::open_stable_input(input)?;
    let stamp = crate::atomic_file::SourceStamp::capture(&file)?;
    let input_size = stamp.length;
    let mut source = BufReader::with_capacity(2 * 1024 * 1024, file);
    let index = Pfs0Index::parse_reader(&mut source, 0, input_size)?;
    let ticket_count = keys.add_ticket_keys_from_index(&mut source, &index, Some(cancel))?;
    if ticket_count > 0 {
        log(format!("티켓 {ticket_count}개에서 title key를 읽었습니다"));
    }
    let total_payload = index.entries.iter().map(|e| e.size).sum::<u64>().max(1);
    let mut names = Vec::with_capacity(index.entries.len());
    let mut plans = Vec::with_capacity(index.entries.len());
    let mut stats = CompressStats {
        input_size,
        ..Default::default()
    };

    // Plan the output table first. NCZ sizes are only known after encoding, so
    // the PFS0 writer backfills lengths while all payloads stream in place.
    let mut head = vec![0u8; NCA_NCZ_HEADER_SIZE];
    for entry in &index.entries {
        if cancel.load(Ordering::Relaxed) {
            bail!("작업이 중단되었습니다");
        }
        let abs = index
            .data_start
            .checked_add(entry.offset)
            .context("NCA offset overflow")?;
        let mut plan = None;
        let mut name = entry.name.clone();
        if crate::formats::name::ends_with_ascii_case(&entry.name, ".nca") {
            stats.nca_count += 1;
            if entry.size < NCA_XTS_HEADER_SIZE as u64 {
                bail!("NCA 엔트리가 너무 짧습니다: {}", entry.name);
            }
            let head_len = entry.size.min(NCA_NCZ_HEADER_SIZE as u64) as usize;
            let head = &mut head[..head_len];
            let mut reader = crate::cancel_io::CancelIo::new(&mut source, cancel);
            reader.seek(SeekFrom::Start(abs))?;
            reader.read_exact(head)?;
            anyhow::ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");

            if head.len() >= NCA_NCZ_HEADER_SIZE {
                let planned = make_ncz_plan_from_reader(&mut reader, abs, entry.size, head, keys);
                crate::cancel_io::check(cancel)?;
                match planned {
                    Ok(ncz_plan) => {
                        name = replace_last_extension(&entry.name, "ncz");
                        plan = Some(ncz_plan);
                        stats.ncz_count += 1;
                    }
                    Err(reason) => {
                        log(format!("NCA 유지(비압축): {} — {reason}", entry.name));
                    }
                }
            }
        }
        names.push(name);
        plans.push(plan);
    }

    // Compression ratios are unknown, but raw members and NCZ headers
    // have a provable minimum size. Reject an impossible output before
    // allocating codec contexts or starting a multi-GiB compression.
    let minimum_payload =
        index
            .entries
            .iter()
            .zip(&plans)
            .try_fold(0u64, |total, (entry, plan)| {
                let minimum = plan.as_ref().map_or(entry.size, |plan| {
                    NCA_NCZ_HEADER_SIZE as u64 + 16 + plan.sections.len() as u64 * 64
                });
                total
                    .checked_add(minimum)
                    .context("NSZ minimum payload overflow")
            })?;
    let mut done_bytes = 0u64;
    let mut small_batch = SmallNczBatch::default();
    let largest_raw = index
        .entries
        .iter()
        .zip(&plans)
        .filter(|(_, plan)| plan.is_none())
        .map(|(entry, _)| entry.size)
        .max()
        .unwrap_or(0);
    let mut scratch =
        crate::memory_budget::try_zeroed::<u8>(largest_raw.clamp(1, 2 * 1024 * 1024) as usize)?;
    build_from_minimum_streams(&names, minimum_payload, output, cancel, |i, out| {
        let entry = &index.entries[i];
        let abs = index.data_start + entry.offset;
        small_batch.prepare(i, &mut source, &index, &mut plans, options, cancel)?;
        if let Some(encoded) = small_batch.take(i) {
            anyhow::ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
            out.write_all(&encoded)?;
            log(format!("NCZ 압축: {}", entry.name));
        } else if let Some(plan) = plans[i].take() {
            let base_done = done_bytes;
            write_nca_region_to_ncz_unhashed(
                &mut source,
                abs,
                entry.size,
                &plan,
                out,
                options.level.clamp(1, 22),
                options.threads.max(1),
                options.block_mode,
                options.long_mode,
                cancel,
                |current, total| {
                    let ratio = if total == 0 {
                        1.0
                    } else {
                        current as f64 / total as f64
                    };
                    let weighted = base_done as f64 + entry.size as f64 * ratio.clamp(0.0, 1.0);
                    progress((weighted / total_payload as f64 * 0.94) as f32);
                },
            )?;
            log(format!("NCZ 압축: {}", entry.name));
        } else {
            // The unchanged encrypted NCA, ticket or XML must remain byte
            // identical to its source: rewriting a header breaks CNMT hashes.
            copy_plain_region_with_progress(
                &mut source,
                abs,
                entry.size,
                out,
                &mut scratch,
                cancel,
                |current, _| {
                    progress(((done_bytes + current) as f64 / total_payload as f64 * 0.94) as f32);
                },
            )?;
        }
        done_bytes += entry.size;
        progress((done_bytes as f64 / total_payload as f64 * 0.94) as f32);
        if i + 1 == names.len() {
            crate::atomic_file::check_stable_input(input, source.get_ref(), &stamp)?;
        }
        Ok(())
    })
    .context("NSZ PFS0 패키징 실패")?;
    stats.output_size = fs::metadata(output)?.len();
    progress(1.0);
    Ok(stats)
}

const SMALL_NCZ_BODY: u64 = 1024 * 1024;
const SMALL_NCZ_BATCH: usize = 4;

/// Only group independent single-block members. Allow a few small raw
/// entries between them without reordering any output or crossing large
/// payloads. Keep stream and memory-constrained operations unchanged.
fn small_ncz_group(
    start: usize,
    index: &Pfs0Index,
    plans: &[Option<NczPlan>],
    block_mode: bool,
    threads: usize,
    available: usize,
) -> Vec<usize> {
    let small = |i: usize| {
        plans.get(i).is_some_and(Option::is_some)
            && index.entries[i].size > NCA_NCZ_HEADER_SIZE as u64
            && index.entries[i].size - NCA_NCZ_HEADER_SIZE as u64 <= SMALL_NCZ_BODY
    };
    if !block_mode || threads < 2 || available < 512 * 1024 * 1024 || !small(start) {
        return Vec::new();
    }
    let mut group = Vec::with_capacity(SMALL_NCZ_BATCH);
    let mut raw = 0u64;
    for (i, plan) in plans.iter().enumerate().skip(start).take(16) {
        if small(i) {
            group.push(i);
            if group.len() == SMALL_NCZ_BATCH {
                break;
            }
        } else if plan.is_some() {
            break;
        } else {
            raw = raw.saturating_add(index.entries[i].size);
            if raw > 2 * SMALL_NCZ_BODY {
                break;
            }
        }
    }
    if group.len() < 3 {
        group.clear();
    }
    group
}

/// The reader and writer remain strictly serial. A bounded group owns
/// at most four small source regions and four NCZ results; two workers
/// encode independent members, never nested block pools. No large member
/// or raw auxiliary file is staged here.
#[derive(Default)]
struct SmallNczBatch {
    ready: std::collections::VecDeque<(usize, Vec<u8>)>,
}

impl SmallNczBatch {
    fn take(&mut self, index: usize) -> Option<Vec<u8>> {
        if self.ready.front().is_some_and(|item| item.0 == index) {
            self.ready.pop_front().map(|item| item.1)
        } else {
            None
        }
    }

    fn prepare<R: Read + Seek>(
        &mut self,
        start: usize,
        source: &mut R,
        index: &Pfs0Index,
        plans: &mut [Option<NczPlan>],
        options: &CompressOptions,
        cancel: &AtomicBool,
    ) -> Result<()> {
        if !self.ready.is_empty()
            || !options.block_mode
            || options.threads < 2
            || plans[start].is_none()
            || index.entries[start].size > SMALL_NCZ_BODY + NCA_NCZ_HEADER_SIZE as u64
        {
            return Ok(());
        }
        let group = small_ncz_group(
            start,
            index,
            plans,
            options.block_mode,
            options.threads,
            usize::MAX,
        );
        if group.is_empty() || crate::memory_budget::available_memory_bytes() < 512 * 1024 * 1024 {
            return Ok(());
        }
        static POOL: std::sync::OnceLock<Option<rayon::ThreadPool>> = std::sync::OnceLock::new();
        let Some(pool) = POOL
            .get_or_init(|| rayon::ThreadPoolBuilder::new().num_threads(2).build().ok())
            .as_ref()
        else {
            return Ok(());
        };
        let mut tasks = Vec::with_capacity(group.len());
        for i in group {
            anyhow::ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
            let entry = &index.entries[i];
            let mut bytes = crate::memory_budget::try_zeroed::<u8>(usize::try_from(entry.size)?)?;
            let offset = index
                .data_start
                .checked_add(entry.offset)
                .context("NCZ offset overflow")?;
            source.seek(SeekFrom::Start(offset))?;
            source.read_exact(&mut bytes)?;
            anyhow::ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
            let plan = plans[i].take().context("Small NCZ plan unavailable")?;
            tasks.push((i, bytes, plan));
        }
        let encoded: Result<Vec<_>> = pool.install(|| {
            tasks
                .into_par_iter()
                .map(|(i, bytes, plan)| {
                    let size = bytes.len();
                    let capacity = size
                        .checked_add(16 + 28)
                        .and_then(|n| n.checked_add(plan.sections.len().checked_mul(64)?))
                        .context("Small NCZ result size overflow")?;
                    let mut output = Vec::new();
                    output
                        .try_reserve_exact(capacity)
                        .context("Small NCZ result allocation failed")?;
                    let mut output = std::io::Cursor::new(output);
                    write_nca_region_to_ncz_unhashed(
                        &mut std::io::Cursor::new(bytes),
                        0,
                        size as u64,
                        &plan,
                        &mut output,
                        options.level.clamp(1, 22),
                        1,
                        true,
                        options.long_mode,
                        cancel,
                        |_, _| {},
                    )?;
                    let output = output.into_inner();
                    anyhow::ensure!(
                        output.len() <= capacity,
                        "Small NCZ result exceeded its bound"
                    );
                    Ok((i, output))
                })
                .collect()
        });
        anyhow::ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
        self.ready = encoded?.into();
        Ok(())
    }
}

pub fn decompress_nsz(
    input: &Path,
    output: &Path,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(f32),
    log: &mut dyn FnMut(String),
) -> Result<()> {
    decompress_nsz_verified(
        input,
        output,
        &ExpectedNcas::new(),
        None,
        cancel,
        progress,
        log,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn decompress_nsz_verified(
    input: &Path,
    output: &Path,
    expected: &ExpectedNcas,
    keys: Option<&KeySet>,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(f32),
    log: &mut dyn FnMut(String),
) -> Result<()> {
    decompress_nsz_verified_records(input, output, expected, keys, cancel, progress, log)
        .map(|_| ())
}

/// Exact records belong only to the just-published private stage.
/// Historical/counter recovery matches must still run the repair policy.
#[allow(clippy::too_many_arguments)]
fn decompress_nsz_verified_records(
    input: &Path,
    output: &Path,
    expected: &ExpectedNcas,
    keys: Option<&KeySet>,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(f32),
    log: &mut dyn FnMut(String),
) -> Result<ExpectedNcas> {
    anyhow::ensure!(
        !crate::atomic_file::same_file(input, output)?,
        "NSZ output aliases source"
    );
    let file = crate::atomic_file::open_stable_input(input)?;
    let stamp = crate::atomic_file::SourceStamp::capture(&file)?;
    let mut source = BufReader::with_capacity(2 * 1024 * 1024, file);
    let index = Pfs0Index::parse_reader(&mut source, 0, stamp.length)?;
    let total_payload = index.entries.iter().map(|e| e.size).sum::<u64>().max(1);
    let names = index
        .entries
        .iter()
        .map(|entry| {
            if entry.name.to_ascii_lowercase().ends_with(".ncz") {
                replace_last_extension(&entry.name, "nca")
            } else {
                entry.name.clone()
            }
        })
        .collect::<Vec<_>>();
    let mut planned = Vec::with_capacity(names.len());
    // A single large NCZ does not benefit enough from retaining its
    // preflight table across the build. Cache multi-member inventories,
    // where avoiding repeated small reads pays off.
    let ncz_count = index
        .entries
        .iter()
        .filter(|entry| crate::formats::name::ends_with_ascii_case(&entry.name, ".ncz"))
        .count();
    let cache_headroom = if ncz_count >= 2 {
        crate::memory_budget::available_memory_bytes()
    } else {
        0
    };
    let mut preflight = NczPreflightCache::new(cache_headroom);
    let mut largest_raw = 0u64;
    for (i, (entry, name)) in index.entries.iter().zip(&names).enumerate() {
        anyhow::ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
        if crate::formats::name::ends_with_ascii_case(&entry.name, ".ncz") {
            let prepared = prepare_verified_ncz_region(
                &mut source,
                index
                    .data_start
                    .checked_add(entry.offset)
                    .context("NCZ offset overflow")?,
                entry.size,
                expected.get(&name.to_ascii_lowercase()),
                cancel,
            )?;
            planned.push(prepared.size());
            preflight.retain(i, prepared);
        } else {
            if let Some(record) = expected.get(&name.to_ascii_lowercase()) {
                crate::integrity::require_match(
                    record.size == entry.size && record.hash != [0; 32],
                    "Raw content size or digest differs from CNMT",
                )?;
            }
            planned.push(entry.size);
            largest_raw = largest_raw.max(entry.size);
        }
    }
    let mut done_bytes = 0u64;
    // Allocate only what unchanged members can actually consume.
    let mut scratch =
        crate::memory_budget::try_zeroed::<u8>(largest_raw.clamp(1, 2 * 1024 * 1024) as usize)?;
    let mut exact = ExpectedNcas::new();
    build_from_sized_streams(&names, &planned, output, cancel, |i, out| {
        let entry = &index.entries[i];
        let abs = index.data_start + entry.offset;
        let lower = names[i].to_ascii_lowercase();
        if entry.name.to_ascii_lowercase().ends_with(".ncz") {
            let base_done = done_bytes;
            let start = out.stream_position()?;
            let prepared = match preflight.take(i) {
                Some(prepared) => prepared,
                None => prepare_verified_ncz_region(
                    &mut source,
                    abs,
                    entry.size,
                    expected.get(&lower),
                    cancel,
                )?,
            };
            let decoded = restore_prepared_ncz_region(
                &mut source,
                prepared,
                out,
                cancel,
                |current, total| {
                    let ratio = if total == 0 {
                        1.0
                    } else {
                        current as f64 / total as f64
                    };
                    let weighted = base_done as f64 + entry.size as f64 * ratio.clamp(0.0, 1.0);
                    progress((weighted / total_payload as f64 * 0.94) as f32);
                },
            )?;
            if let Some(record) = expected.get(&lower) {
                out.flush()?;
                let result = verify_decoded_ncz(
                    &mut source,
                    abs,
                    entry.size,
                    out.get_mut(),
                    start,
                    decoded,
                    record,
                    keys,
                    cancel,
                )?;
                if result == NczVerification::Exact {
                    exact.insert(lower, record.clone());
                } else {
                    log(format!(
                        "Verified historical NCZ: {} ({result:?})",
                        entry.name
                    ));
                }
            }
            log(format!("NCZ 해제: {}", entry.name));
        } else if let Some(record) = expected.get(&lower) {
            // A package can mix compressed and unchanged NCAs. Known
            // CNMT digests must protect both before atomic publication.
            let verification = copy_raw_member_verified_with_progress(
                &mut source,
                abs,
                entry.size,
                out,
                Some(record),
                keys,
                &mut scratch,
                cancel,
                &mut |current, _| {
                    progress(((done_bytes + current) as f64 / total_payload as f64 * 0.94) as f32)
                },
            )?;
            if let Some(result) = verification {
                if result == NczVerification::Exact {
                    exact.insert(lower, record.clone());
                } else {
                    log(format!(
                        "Verified historical NCA: {} ({result:?})",
                        entry.name
                    ));
                }
            }
        } else {
            copy_plain_region_with_progress(
                &mut source,
                abs,
                entry.size,
                out,
                &mut scratch,
                cancel,
                |current, _| {
                    progress(((done_bytes + current) as f64 / total_payload as f64 * 0.94) as f32);
                },
            )?;
        }
        done_bytes += entry.size;
        progress((done_bytes as f64 / total_payload as f64 * 0.94) as f32);
        if i + 1 == names.len() {
            crate::atomic_file::check_stable_input(input, source.get_ref(), &stamp)?;
        }
        Ok(())
    })
    .context("NSP PFS0 패키징 실패")?;
    progress(1.0);
    Ok(exact)
}

pub(crate) fn copy_plain_region<R: Read + Seek, W: Write>(
    source: &mut R,
    offset: u64,
    remaining: u64,
    out: &mut W,
    scratch: &mut [u8],
    cancel: &AtomicBool,
) -> Result<()> {
    copy_plain_region_with_progress(source, offset, remaining, out, scratch, cancel, |_, _| {})
}

fn copy_plain_region_with_progress<R: Read + Seek, W: Write>(
    source: &mut R,
    offset: u64,
    size: u64,
    out: &mut W,
    scratch: &mut [u8],
    cancel: &AtomicBool,
    mut progress: impl FnMut(u64, u64),
) -> Result<()> {
    anyhow::ensure!(!scratch.is_empty(), "Empty package copy buffer");
    offset
        .checked_add(size)
        .context("Package copy extent overflow")?;
    let mut source = crate::cancel_io::CancelIo::new(source, cancel);
    let mut out = crate::cancel_io::CancelIo::new(out, cancel);
    let mut remaining = size;
    source.seek(SeekFrom::Start(offset))?;
    while remaining > 0 {
        if cancel.load(Ordering::Relaxed) {
            bail!("작업이 중단되었습니다");
        }
        let count = remaining.min(scratch.len() as u64) as usize;
        source.read_exact(&mut scratch[..count])?;
        anyhow::ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
        out.write_all(&scratch[..count])?;
        remaining -= count as u64;
        progress(size - remaining, size);
    }
    anyhow::ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
    Ok(())
}

/// NSZ를 NSP로 해제한 뒤, 구버전 NSRP가 ticketless로 변형해 둔 NCZ 헤더를
/// CNMT의 Title ID와 전체 content hash로 검증하면서 원래 rights 헤더로 복원한다.
pub fn decompress_nsz_repaired(
    input: &Path,
    output: &Path,
    hactool: &Path,
    prod_keys: &Path,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(f32),
    log: &mut dyn FnMut(String),
) -> Result<()> {
    anyhow::ensure!(
        !crate::atomic_file::same_file(input, output)?,
        "NSZ output aliases source"
    );
    let source_guard = crate::atomic_file::open_stable_input(input)?;
    let source_stamp = crate::atomic_file::SourceStamp::capture(&source_guard)?;
    let expected = discover_expected_ncas(input, hactool, prod_keys, cancel, log)?;
    crate::atomic_file::check_stable_input(input, &source_guard, &source_stamp)?;
    let keys = KeySet::load(prod_keys, None).ok();
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let stage = tempfile::Builder::new()
        .prefix("nsrp_verified_nsp_")
        .tempdir_in(parent)?;
    let staged = stage.path().join("verified.nsp");
    let exact = decompress_nsz_verified_records(
        input,
        &staged,
        &expected,
        keys.as_ref(),
        cancel,
        &mut |p| progress(p * 0.92),
        log,
    )?;
    repair_legacy_container_headers_policy(
        &staged,
        false,
        hactool,
        prod_keys,
        None,
        Some(&exact),
        cancel,
        &mut |p| progress(0.92 + p * 0.075),
        log,
    )?;
    fs::OpenOptions::new()
        .write(true)
        .open(&staged)?
        .sync_all()?;
    crate::atomic_file::check_stable_input(input, &source_guard, &source_stamp)?;
    crate::atomic_file::ensure_distinct_output([input], output)?;
    crate::atomic_file::publish_generated_file(&staged, output, cancel)?;
    progress(1.0);
    Ok(())
}

pub fn repair_legacy_nsp_headers(
    output: &Path,
    hactool: &Path,
    prod_keys: &Path,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(f32),
    log: &mut dyn FnMut(String),
) -> Result<()> {
    repair_legacy_container_headers(output, false, hactool, prod_keys, cancel, progress, log)
}

/// Only patch packaging uses this policy. Preserve working ticketless
/// headers when their original retail Rights IDs have no matching title keys.
#[allow(clippy::too_many_arguments)]
pub fn repair_legacy_nsp_headers_for_launch(
    output: &Path,
    hactool: &Path,
    prod_keys: &Path,
    available_keys: &KeySet,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(f32),
    log: &mut dyn FnMut(String),
) -> Result<()> {
    repair_legacy_container_headers_policy(
        output,
        false,
        hactool,
        prod_keys,
        Some(available_keys),
        None,
        cancel,
        progress,
        log,
    )
    .map(|_| ())
}

pub fn repair_legacy_container_headers(
    output: &Path,
    skip_system_partitions: bool,
    hactool: &Path,
    prod_keys: &Path,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(f32),
    log: &mut dyn FnMut(String),
) -> Result<()> {
    repair_legacy_container_headers_policy(
        output,
        skip_system_partitions,
        hactool,
        prod_keys,
        None,
        None,
        cancel,
        progress,
        log,
    )
    .map(|_| ())
}

pub(crate) fn repair_legacy_container_headers_regions(
    output: &Path,
    skip_system_partitions: bool,
    hactool: &Path,
    prod_keys: &Path,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(f32),
    log: &mut dyn FnMut(String),
) -> Result<Vec<(u64, u64)>> {
    repair_legacy_container_headers_policy(
        output,
        skip_system_partitions,
        hactool,
        prod_keys,
        None,
        None,
        cancel,
        progress,
        log,
    )
}

#[allow(clippy::too_many_arguments)]
fn repair_legacy_container_headers_policy(
    output: &Path,
    skip_system_partitions: bool,
    hactool: &Path,
    prod_keys: &Path,
    available_keys: Option<&KeySet>,
    verified_exact: Option<&ExpectedNcas>,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(f32),
    log: &mut dyn FnMut(String),
) -> Result<Vec<(u64, u64)>> {
    let temp = crate::workspace::temp_workspace("nsrp_nsz_repair_")?;
    let discovered = if skip_system_partitions {
        discover_game_metadata(
            output,
            &temp.path().join("metadata"),
            hactool,
            prod_keys,
            cancel,
        )
        .map(|(entries, cnmts, _)| (entries, cnmts))
    } else {
        let entries = list_entries(output, false)?;
        extract_and_parse_cnmts(
            output,
            &entries,
            &temp.path().join("cnmt"),
            hactool,
            prod_keys,
            cancel,
        )
        .map(|cnmts| (entries, cnmts))
    };
    let (entries, cnmts) = match discovered {
        Ok(value) => value,
        Err(err) => {
            anyhow::ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
            log(format!(
                "레거시 NCZ 헤더 복원 건너뜀: CNMT를 확인할 수 없음 ({err})"
            ));
            progress(1.0);
            return Ok(Vec::new());
        }
    };
    let _ = crate::ops::ncz_integrity::expected_ncas(&cnmts)?;
    // A converted NSP/XCI may be copied to a different emulator whose local
    // title.keys is empty. Do not turn its bootable ticketless headers into
    // Rights ID managed ones based on this machine's unrelated key database.
    // Only original tickets that are actually shipped inside this package
    // can authorize that nonportable header change.
    let mut package_keys = match available_keys {
        Some(keys) => KeySet {
            prod: keys.prod.clone(),
            title: Default::default(),
        },
        None => KeySet::load(prod_keys, None)?,
    };
    let mut ticket_reader = BufReader::new(File::open(output)?);
    let mut ticket_prefix = [0u8; 0x190];
    for entry in entries.iter().filter(|entry| {
        entry.name.to_ascii_lowercase().ends_with(".tik") && entry.size <= 1024 * 1024
    }) {
        if cancel.load(Ordering::Relaxed) {
            bail!("작업이 중단되었습니다");
        }
        let mut reader = crate::cancel_io::CancelIo::new(&mut ticket_reader, cancel);
        reader.seek(SeekFrom::Start(entry.offset))?;
        let len = entry.size.min(ticket_prefix.len() as u64) as usize;
        reader.read_exact(&mut ticket_prefix[..len])?;
        package_keys.add_ticket_data(&entry.name, &ticket_prefix[..len]);
    }
    if package_keys.title.is_empty() {
        log("포함된 유효 티켓 없음: 무티켓 NCA 헤더 보존 (외부 title.keys 비의존)".to_owned());
        progress(1.0);
        return Ok(Vec::new());
    }
    let total = cnmts
        .iter()
        .map(|cnmt| cnmt.contents.len())
        .sum::<usize>()
        .max(1);
    let mut checked = 0usize;
    let mut repaired = Vec::new();
    let mut reused_exact = 0usize;
    // Preserve the former first-match precedence for legacy containers.
    // Index once instead of scanning all package entries for every record.
    let mut by_name = std::collections::HashMap::with_capacity(entries.len());
    for entry in &entries {
        crate::cancel_io::check(cancel)?;
        by_name
            .entry(entry.name.to_ascii_lowercase())
            .or_insert(entry);
    }

    for cnmt in &cnmts {
        for content in &cnmt.contents {
            if cancel.load(Ordering::Relaxed) {
                bail!("작업이 중단되었습니다");
            }
            let name = format!("{}.nca", content.nca_id.to_ascii_lowercase());
            if let Some(entry) = by_name.get(&name) {
                // Never introduce a retail Rights ID without an available
                // title key, including the ordinary NSZ/XCZ decompressor
                // path. This must be consistent with split and merge.
                let exact = verified_exact
                    .and_then(|records| records.get(&name))
                    .is_some_and(|record| {
                        record.hash == content.hash
                            && record.size == entry.size
                            && record.size == content.size
                    });
                let restored =
                    crate::formats::nca::restore_legacy_rights_header_region_with_verified_digest(
                        output,
                        entry.offset,
                        entry.size,
                        &cnmt.title_id,
                        &content.hash,
                        &package_keys,
                        cancel,
                        exact,
                    )?;
                reused_exact += usize::from(exact);
                if restored {
                    repaired.push((entry.offset, entry.size));
                    log(format!("레거시 NCZ rights 헤더 복원: {name}"));
                }
            }
            checked += 1;
            progress(checked as f32 / total as f32);
        }
    }
    if !repaired.is_empty() {
        log(format!("Legacy NCZ headers repaired: {}", repaired.len()));
    }
    progress(1.0);
    if reused_exact != 0 {
        log(format!(
            "CNMT exact digest reused for {reused_exact} NCA header checks"
        ));
    }
    Ok(repaired)
}

fn replace_last_extension(name: &str, extension: &str) -> String {
    match name.rsplit_once('.') {
        Some((stem, _)) => format!("{stem}.{extension}"),
        None => format!("{name}.{extension}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        crypto::{aes_ecb_encrypt_block, nca_ctr_xcrypt_range, nca_xts_transform},
        formats::{nca::decrypt_header, pfs0::build_from_paths},
    };
    use std::collections::HashMap;

    fn synthetic_keys() -> KeySet {
        let mut prod = HashMap::new();
        prod.insert("header_key".into(), (0..32u8).collect());
        prod.insert("key_area_key_application_00".into(), vec![0x31; 16]);
        KeySet {
            prod,
            title: HashMap::new(),
        }
    }

    fn synthetic_nca(path: &Path, keys: &KeySet) -> Result<Vec<u8>> {
        let section_key = [0x42u8; 16];
        let kaek = keys.prod_key("key_area_key_application_00").unwrap();
        let enc_slot = aes_ecb_encrypt_block(&section_key, kaek)?;
        let mut header = vec![0u8; NCA_XTS_HEADER_SIZE];
        header[0x200..0x204].copy_from_slice(b"NCA3");
        header[0x205] = 0;
        header[0x206] = 1;
        header[0x207] = 0;
        header[0x208..0x210].copy_from_slice(&(0x8000u64).to_le_bytes());
        header[0x320..0x330].copy_from_slice(&enc_slot);
        header[0x240..0x244].copy_from_slice(&(0x20u32).to_le_bytes());
        header[0x244..0x248].copy_from_slice(&(0x40u32).to_le_bytes());
        header[0x404] = 3;
        header[0x540..0x548].copy_from_slice(&0x1122334455667788u64.to_le_bytes());
        let mut encrypted_header = header;
        nca_xts_transform(
            &mut encrypted_header,
            keys.prod_key("header_key").unwrap(),
            true,
        )?;

        let mut nca = vec![0u8; 0x8000];
        nca[..NCA_XTS_HEADER_SIZE].copy_from_slice(&encrypted_header);
        let info = decrypt_header(&nca, keys)?;
        let section = &info.sections[0];
        let mut body = (0..section.size as usize)
            .map(|i| ((i * 17 + 3) % 251) as u8)
            .collect::<Vec<_>>();
        nca_ctr_xcrypt_range(&mut body, &section_key, &section.counter, section.offset)?;
        nca[section.offset as usize..(section.offset + section.size) as usize]
            .copy_from_slice(&body);
        fs::write(path, &nca)?;
        Ok(nca)
    }

    fn roundtrip(block_mode: bool, long_mode: bool) -> Result<()> {
        let temp = tempfile::tempdir()?;
        let mut keys = synthetic_keys();
        let nca_path = temp.path().join("program.nca");
        let original = synthetic_nca(&nca_path, &keys)?;
        let nsp = temp.path().join("input.nsp");
        build_from_paths(&[("program.nca".into(), nca_path)], &nsp)?;
        let nsz = temp.path().join("output.nsz");
        let nsp2 = temp.path().join("roundtrip.nsp");
        let cancel = AtomicBool::new(false);
        let mut progress = |_| {};
        let mut log = |_| {};
        compress_nsp(
            &nsp,
            &nsz,
            &mut keys,
            &CompressOptions {
                level: 3,
                threads: 2,
                block_mode,
                long_mode,
            },
            &cancel,
            &mut progress,
            &mut log,
        )?;
        decompress_nsz(&nsz, &nsp2, &cancel, &mut progress, &mut log)?;
        let idx = Pfs0Index::parse(&nsp2)?;
        let entry = idx.entry("program.nca").context("roundtrip NCA 없음")?;
        let restored = idx.read_entry(&nsp2, entry)?;
        assert_eq!(restored, original);
        Ok(())
    }

    #[test]
    fn stage6390_preflight_cache_is_bounded_ordered_and_consumed_once() -> Result<()> {
        use crate::ops::ncz_integrity::nsz_preflight_budget;
        let temp = tempfile::tempdir()?;
        let f = crate::ops::cnmt::compressed_tests::fixture(temp.path(), true)?;
        let entry = list_entries(&f.nsz, true)?
            .into_iter()
            .find(|entry| crate::ops::cnmt::is_cnmt_container_entry(&entry.name))
            .context("fixture metadata missing")?;
        let mut file = File::open(&f.nsz)?;
        let cancel = AtomicBool::new(false);
        let mut prepare =
            || prepare_verified_ncz_region(&mut file, entry.offset, entry.size, None, &cancel);
        assert_eq!(nsz_preflight_budget(0), 0);
        assert_eq!(nsz_preflight_budget(128 * 1024 * 1024), 1024 * 1024);
        assert_eq!(nsz_preflight_budget(usize::MAX), 2 * 1024 * 1024);
        let mut cache = NczPreflightCache::new(0);
        cache.retain(0, prepare()?);
        assert!(cache.take(0).is_none());
        let mut cache = NczPreflightCache::new(usize::MAX);
        let prepared = prepare()?;
        let cost = prepared.metadata_bytes();
        let size = prepared.size();
        cache.retain(1, prepared);
        cache.retain(3, prepare()?);
        assert_eq!(cache.remaining(), 2 * 1024 * 1024 - cost * 2);
        assert!(cache.take(0).is_none());
        assert_eq!(cache.take(1).context("cached entry")?.size(), size);
        assert!(cache.take(1).is_none());
        assert!(cache.take(2).is_none());
        assert_eq!(cache.take(3).context("cached entry")?.size(), size);
        for i in 4..100 {
            cache.retain(i, prepare()?);
        }
        assert!(cache.count() <= 64);
        assert!(cache.retained_bytes() <= 2 * 1024 * 1024);
        Ok(())
    }

    #[test]
    fn stage6510_small_ncz_batches_preserve_serial_bytes_order_and_cancel() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let mut keys = synthetic_keys();
        let raw = temp.path().join("program.nca");
        let original = synthetic_nca(&raw, &keys)?;
        let auxiliary = temp.path().join("auxiliary");
        fs::write(&auxiliary, b"unchanged auxiliary")?;
        let mut files = Vec::new();
        for i in 0..9 {
            files.push((format!("program{i}.nca"), raw.clone()));
            if i % 2 == 0 {
                files.push((format!("aux{i}.xml"), auxiliary.clone()));
            }
        }
        let input = temp.path().join("source.nsp");
        build_from_paths(&files, &input)?;
        let source_before = fs::read(&input)?;
        let cancel = AtomicBool::new(false);
        for (level, long_mode) in [(3, false), (18, false), (22, true)] {
            let mut options = CompressOptions {
                level,
                threads: 1,
                block_mode: true,
                long_mode,
            };
            let serial = temp.path().join("serial.nsz");
            let parallel = temp.path().join("parallel.nsz");
            compress_nsp(
                &input,
                &serial,
                &mut keys,
                &options,
                &cancel,
                &mut |_| {},
                &mut |_| {},
            )?;
            options.threads = 4;
            compress_nsp(
                &input,
                &parallel,
                &mut keys,
                &options,
                &cancel,
                &mut |_| {},
                &mut |_| {},
            )?;
            assert_eq!(fs::read(serial)?, fs::read(&parallel)?);
            let restored = temp.path().join("restored.nsp");
            decompress_nsz(&parallel, &restored, &cancel, &mut |_| {}, &mut |_| {})?;
            let index = Pfs0Index::parse(&restored)?;
            assert_eq!(
                index
                    .entries
                    .iter()
                    .map(|entry| entry.name.as_str())
                    .collect::<Vec<_>>(),
                files
                    .iter()
                    .map(|(name, _)| name.as_str())
                    .collect::<Vec<_>>()
            );
            for entry in &index.entries {
                if entry.name.ends_with(".nca") {
                    assert_eq!(index.read_entry(&restored, entry)?, original);
                } else {
                    assert_eq!(index.read_entry(&restored, entry)?, b"unchanged auxiliary");
                }
            }
        }
        let previous = temp.path().join("previous.nsz");
        fs::write(&previous, b"previous verified package")?;
        let result = compress_nsp(
            &input,
            &previous,
            &mut keys,
            &CompressOptions {
                level: 18,
                threads: 4,
                block_mode: true,
                long_mode: false,
            },
            &cancel,
            &mut |p| {
                if p > 0.0 {
                    cancel.store(true, Ordering::Relaxed);
                }
            },
            &mut |_| {},
        );
        assert!(result.is_err());
        assert_eq!(fs::read(&previous)?, b"previous verified package");
        assert_eq!(fs::read(input)?, source_before);
        Ok(())
    }

    #[test]
    fn stage6511_small_ncz_group_bounds_and_raw_gaps() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let keys = synthetic_keys();
        let path = temp.path().join("fixture.nca");
        let bytes = synthetic_nca(&path, &keys)?;
        let mut reader = std::io::Cursor::new(&bytes);
        let plan = make_ncz_plan_from_reader(
            &mut reader,
            0,
            bytes.len() as u64,
            &bytes[..NCA_NCZ_HEADER_SIZE],
            &keys,
        )?;
        let entries = (0..10)
            .map(|i| crate::formats::pfs0::Pfs0Entry {
                name: format!("member{i}"),
                offset: 0,
                size: bytes.len() as u64,
            })
            .collect();
        let mut index = Pfs0Index {
            data_start: 0,
            entries,
        };
        let mut plans = vec![Some(plan.clone()); 10];
        plans[1] = None;
        plans[3] = None;
        let headroom = 512 * 1024 * 1024;
        assert_eq!(
            small_ncz_group(0, &index, &plans, true, 4, headroom),
            [0, 2, 4, 5]
        );
        assert!(small_ncz_group(0, &index, &plans, true, 1, headroom).is_empty());
        assert!(small_ncz_group(0, &index, &plans, false, 4, headroom).is_empty());
        assert!(small_ncz_group(0, &index, &plans, true, 4, headroom - 1).is_empty());
        index.entries[3].size = 3 * SMALL_NCZ_BODY;
        assert!(small_ncz_group(0, &index, &plans, true, 4, headroom).is_empty());
        index.entries[3].size = 0;
        index.entries[4].size = 2 * SMALL_NCZ_BODY;
        assert!(small_ncz_group(0, &index, &plans, true, 4, headroom).is_empty());
        Ok(())
    }

    #[test]
    fn stage6240_plain_copy_cancel_boundary_and_empty_scratch() -> Result<()> {
        struct CancelAfterRead<'a> {
            cursor: std::io::Cursor<Vec<u8>>,
            cancel: &'a AtomicBool,
        }
        impl Read for CancelAfterRead<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let n = self.cursor.read(buf)?;
                if n != 0 {
                    self.cancel.store(true, Ordering::Relaxed);
                }
                Ok(n)
            }
        }
        impl Seek for CancelAfterRead<'_> {
            fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
                self.cursor.seek(pos)
            }
        }
        let cancel = AtomicBool::new(false);
        let mut source = CancelAfterRead {
            cursor: std::io::Cursor::new(vec![0x55; 64]),
            cancel: &cancel,
        };
        let mut out = b"previous".to_vec();
        assert!(copy_plain_region(&mut source, 0, 64, &mut out, &mut [], &cancel).is_err());
        assert!(copy_plain_region(&mut source, 0, 64, &mut out, &mut [0; 64], &cancel).is_err());
        assert_eq!(out, b"previous");
        Ok(())
    }

    #[test]
    fn stage11007_plain_copy_reports_bytes_and_stops_short_io() -> Result<()> {
        use std::io::{self, Cursor};
        struct Stop<'a> {
            inner: Cursor<Vec<u8>>,
            cancel: &'a AtomicBool,
            calls: usize,
            interrupted: bool,
        }
        impl Stop<'_> {
            fn call(&mut self) -> io::Result<usize> {
                self.calls += 1;
                self.cancel.store(true, Ordering::Relaxed);
                if self.interrupted {
                    Err(io::ErrorKind::Interrupted.into())
                } else {
                    Ok(1)
                }
            }
        }
        impl Read for Stop<'_> {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                self.call()
            }
        }
        impl Write for Stop<'_> {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                self.call()
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        impl Seek for Stop<'_> {
            fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
                self.inner.seek(pos)
            }
        }
        for interrupted in [false, true] {
            let cancel = AtomicBool::new(false);
            let mut stop = Stop {
                inner: Cursor::new(vec![0; 32]),
                cancel: &cancel,
                calls: 0,
                interrupted,
            };
            let mut out = Vec::new();
            assert!(copy_plain_region(&mut stop, 0, 32, &mut out, &mut [0; 8], &cancel).is_err());
            assert_eq!(stop.calls, 1);
            assert!(out.is_empty());
            cancel.store(false, Ordering::Relaxed);
            stop.calls = 0;
            assert!(
                copy_plain_region(
                    &mut Cursor::new([0; 32]),
                    0,
                    32,
                    &mut stop,
                    &mut [0; 8],
                    &cancel
                )
                .is_err()
            );
            assert_eq!(stop.calls, 1);
        }
        let cancel = AtomicBool::new(false);
        let mut progress = Vec::new();
        let mut out = Vec::new();
        copy_plain_region_with_progress(
            &mut Cursor::new([7u8; 30]),
            0,
            30,
            &mut out,
            &mut [0; 8],
            &cancel,
            |done, total| {
                assert_eq!(total, 30);
                progress.push(done);
            },
        )?;
        assert_eq!(progress, [8, 16, 24, 30]);
        assert_eq!(out, [7; 30]);
        assert!(
            copy_plain_region_with_progress(
                &mut Cursor::new([7; 30]),
                0,
                30,
                &mut out,
                &mut [0; 8],
                &cancel,
                |_, _| cancel.store(true, Ordering::Relaxed)
            )
            .is_err()
        );
        assert_eq!(out.len(), 38);
        Ok(())
    }

    #[test]
    fn stage4261_compress_rejects_source_alias_and_preserves_output_on_cancel() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let mut keys = synthetic_keys();
        let nca = tmp.path().join("program.nca");
        synthetic_nca(&nca, &keys)?;
        let source = tmp.path().join("source.nsp");
        build_from_paths(&[("program.nca".into(), nca)], &source)?;
        let before = fs::read(&source)?;
        let cancel = AtomicBool::new(false);
        let options = CompressOptions {
            level: 3,
            threads: 2,
            block_mode: true,
            long_mode: false,
        };
        let alias = tmp.path().join("alias.nsz");
        fs::hard_link(&source, &alias)?;
        assert!(
            compress_nsp(
                &source,
                &alias,
                &mut keys,
                &options,
                &cancel,
                &mut |_| {},
                &mut |_| {}
            )
            .is_err()
        );
        assert_eq!(fs::read(&source)?, before);
        assert_eq!(fs::read(&alias)?, before);
        let output = tmp.path().join("output.nsz");
        fs::write(&output, b"old verified output")?;
        assert!(
            compress_nsp(
                &source,
                &output,
                &mut keys,
                &options,
                &cancel,
                &mut |_| cancel.store(true, Ordering::Relaxed),
                &mut |_| {},
            )
            .is_err()
        );
        assert_eq!(fs::read(&output)?, b"old verified output");
        assert_eq!(fs::read(&source)?, before);
        assert!(fs::read_dir(tmp.path())?.all(|e| {
            !e.unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with("nsrp_pfs0_")
        }));
        Ok(())
    }

    #[test]
    fn stage4262_decoded_size_and_digest_preflight_keeps_old_output() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let mut keys = synthetic_keys();
        let nca = tmp.path().join("program.nca");
        let original = synthetic_nca(&nca, &keys)?;
        let nsp = tmp.path().join("source.nsp");
        build_from_paths(&[("program.nca".into(), nca)], &nsp)?;
        let nsz = tmp.path().join("source.nsz");
        let output = tmp.path().join("output.nsp");
        let cancel = AtomicBool::new(false);
        compress_nsp(
            &nsp,
            &nsz,
            &mut keys,
            &CompressOptions {
                level: 3,
                threads: 2,
                block_mode: true,
                long_mode: false,
            },
            &cancel,
            &mut |_| {},
            &mut |_| {},
        )?;
        fs::write(&output, b"old output")?;
        let record = crate::ops::ncz_integrity::ExpectedNca {
            size: original.len() as u64 + 1,
            hash: <sha2::Sha256 as sha2::Digest>::digest(&original).into(),
            title_id: None,
        };
        let mut expected = ExpectedNcas::new();
        expected.insert("program.nca".into(), record);
        let mut callbacks = 0;
        assert!(
            decompress_nsz_verified(
                &nsz,
                &output,
                &expected,
                Some(&keys),
                &cancel,
                &mut |_| callbacks += 1,
                &mut |_| {},
            )
            .is_err()
        );
        assert_eq!(callbacks, 0);
        assert_eq!(fs::read(&output)?, b"old output");
        let rec = expected.get_mut("program.nca").unwrap();
        rec.size = original.len() as u64;
        rec.hash = [0; 32];
        assert!(
            decompress_nsz_verified(
                &nsz,
                &output,
                &expected,
                Some(&keys),
                &cancel,
                &mut |_| callbacks += 1,
                &mut |_| {},
            )
            .is_err()
        );
        assert_eq!(callbacks, 0);
        assert_eq!(fs::read(&output)?, b"old output");
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn stage4263_huge_ncz_claim_rejected_by_real_disk_preflight() -> Result<()> {
        use crate::formats::ncz::{
            ENC_NONE, MAX_NCZ_RECONSTRUCTED_NCA, NCZ_HEADER_SIZE, NczSection, write_section_table,
        };
        let tmp = tempfile::tempdir()?;
        let claimed = MAX_NCZ_RECONSTRUCTED_NCA - 1024 * 1024;
        if crate::disk_space::ensure_disk_space(tmp.path(), claimed).is_ok() {
            // A volume with more than 1 TiB free cannot exercise this case.
            return Ok(());
        }
        let ncz = tmp.path().join("claimed.ncz");
        let mut bytes = vec![0; NCZ_HEADER_SIZE];
        write_section_table(
            &mut bytes,
            &[NczSection {
                offset: NCZ_HEADER_SIZE as u64,
                size: claimed - NCZ_HEADER_SIZE as u64,
                crypto_type: ENC_NONE,
                crypto_key: [0; 16],
                crypto_counter: [0; 16],
            }],
        )?;
        bytes.extend_from_slice(&zstd::stream::encode_all(&b"tiny payload"[..], 1)?);
        fs::write(&ncz, bytes)?;
        let nsz = tmp.path().join("source.nsz");
        build_from_paths(&[("claimed.ncz".into(), ncz)], &nsz)?;
        let output = tmp.path().join("output.nsp");
        fs::write(&output, b"old complete output")?;
        let mut callbacks = 0;
        let err = decompress_nsz(
            &nsz,
            &output,
            &AtomicBool::new(false),
            &mut |_| callbacks += 1,
            &mut |_| {},
        )
        .expect_err("Disk reservation must reject the claimed expansion");
        assert!(format!("{err:#}").contains("MiB"), "{err:#}");
        assert_eq!(callbacks, 0);
        assert_eq!(fs::read(&output)?, b"old complete output");
        assert!(fs::read_dir(tmp.path())?.all(|e| {
            !e.unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with("nsrp_pfs0_")
        }));
        Ok(())
    }

    #[test]
    fn mixed_nsz_raw_cnmt_validation_preserves_previous_package() -> Result<()> {
        use crate::formats::ncz::{ENC_NONE, NCZ_HEADER_SIZE, NczSection, build_streaming};
        use crate::ops::ncz_integrity::ExpectedNca;
        use sha2::{Digest, Sha256};

        let temp = tempfile::tempdir()?;
        let raw = temp.path().join("program.nca");
        let original = synthetic_nca(&raw, &synthetic_keys())?;
        let packed = temp.path().join("packed.ncz");
        fs::write(
            &packed,
            build_streaming(
                &original[..NCZ_HEADER_SIZE],
                &original[NCZ_HEADER_SIZE..],
                &[NczSection {
                    offset: NCZ_HEADER_SIZE as u64,
                    size: (original.len() - NCZ_HEADER_SIZE) as u64,
                    crypto_type: ENC_NONE,
                    crypto_key: [0; 16],
                    crypto_counter: [0; 16],
                }],
                3,
            )?,
        )?;
        let note = temp.path().join("note.xml");
        fs::write(&note, b"unchanged auxiliary")?;
        let source = temp.path().join("source.nsz");
        build_from_paths(
            &[
                ("packed.ncz".into(), packed),
                ("Program.NCA".into(), raw),
                ("note.xml".into(), note),
            ],
            &source,
        )?;
        let record = ExpectedNca {
            hash: Sha256::digest(&original).into(),
            size: original.len() as u64,
            title_id: None,
        };
        let mut expected = ExpectedNcas::from([
            ("packed.nca".into(), record.clone()),
            ("program.nca".into(), record.clone()),
        ]);
        let output = temp.path().join("output.nsp");
        let cancel = AtomicBool::new(false);
        let exact = decompress_nsz_verified_records(
            &source,
            &output,
            &expected,
            None,
            &cancel,
            &mut |_| {},
            &mut |_| {},
        )?;
        assert_eq!(exact, expected);
        let index = Pfs0Index::parse(&output)?;
        for name in ["packed.nca", "Program.NCA"] {
            assert_eq!(
                index.read_entry(&output, index.entry(name).unwrap())?,
                original
            );
        }
        let previous = fs::read(&output)?;
        // Both raw and compressed historical headers may authenticate, but
        // neither is an exact digest that can suppress header repair.
        let keys = synthetic_keys();
        let title_id = "01006d901dbc6800";
        let header_key = keys.prod_key("header_key").unwrap();
        let mut retail = original.clone();
        nca_xts_transform(&mut retail[..NCA_XTS_HEADER_SIZE], header_key, false)?;
        retail[0x230..0x240].fill(0);
        retail[0x230..0x238].copy_from_slice(&hex::decode(title_id)?);
        retail[0x23f] = 1;
        retail[0x300..0x340].fill(0);
        nca_xts_transform(&mut retail[..NCA_XTS_HEADER_SIZE], header_key, true)?;
        let historical = ExpectedNca {
            hash: Sha256::digest(&retail).into(),
            size: record.size,
            title_id: Some(title_id.into()),
        };
        for (exact_name, historical_name) in
            [("packed.nca", "program.nca"), ("program.nca", "packed.nca")]
        {
            let records = ExpectedNcas::from([
                (exact_name.to_owned(), record.clone()),
                (historical_name.to_owned(), historical.clone()),
            ]);
            let result = decompress_nsz_verified_records(
                &source,
                &output,
                &records,
                Some(&keys),
                &cancel,
                &mut |_| {},
                &mut |_| {},
            )?;
            assert_eq!(
                result,
                ExpectedNcas::from([(exact_name.to_owned(), record.clone())])
            );
            assert_eq!(fs::read(&output)?, previous);
        }
        for invalid in [
            ExpectedNca {
                size: record.size + 1,
                ..record.clone()
            },
            ExpectedNca {
                hash: [0; 32],
                ..record.clone()
            },
        ] {
            expected.insert("program.nca".into(), invalid);
            let mut callbacks = 0;
            let error = decompress_nsz_verified(
                &source,
                &output,
                &expected,
                None,
                &cancel,
                &mut |_| callbacks += 1,
                &mut |_| {},
            )
            .expect_err("Raw metadata mismatch must fail preflight");
            assert!(crate::integrity::is_mismatch(&error));
            assert_eq!(callbacks, 0);
            assert_eq!(fs::read(&output)?, previous);
        }
        expected.insert("program.nca".into(), record);
        let source_index = Pfs0Index::parse(&source)?;
        let entry = source_index.entry("Program.NCA").unwrap();
        let mut corrupted = original.clone();
        *corrupted.last_mut().unwrap() ^= 0x80;
        {
            let mut file = fs::OpenOptions::new().write(true).open(&source)?;
            file.seek(SeekFrom::Start(source_index.data_start + entry.offset))?;
            file.write_all(&corrupted)?;
        }
        let error = decompress_nsz_verified(
            &source,
            &output,
            &expected,
            None,
            &cancel,
            &mut |_| {},
            &mut |_| {},
        )
        .expect_err("Known raw digest must reject same-length corruption");
        assert!(crate::integrity::is_mismatch(&error));
        assert_eq!(fs::read(&output)?, previous);

        // Unknown content retains the standard byte-preserving copy path.
        expected.remove("program.nca");
        let exact = decompress_nsz_verified_records(
            &source,
            &output,
            &expected,
            None,
            &cancel,
            &mut |_| {},
            &mut |_| {},
        )?;
        assert_eq!(exact, expected);
        let index = Pfs0Index::parse(&output)?;
        assert_eq!(
            index.read_entry(&output, index.entry("Program.NCA").unwrap())?,
            corrupted
        );
        assert_eq!(
            index.read_entry(&output, index.entry("note.xml").unwrap())?,
            b"unchanged auxiliary"
        );
        assert!(fs::read_dir(temp.path())?.all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with("nsrp_pfs0_")
        }));
        Ok(())
    }

    #[test]
    fn nsp_nsz_roundtrip_stream() -> Result<()> {
        roundtrip(false, false)
    }

    #[test]
    fn nsp_nsz_roundtrip_block() -> Result<()> {
        roundtrip(true, false)
    }

    #[test]
    fn nsp_nsz_roundtrip_long_stream() -> Result<()> {
        roundtrip(false, true)
    }

    #[test]
    fn nsp_nsz_roundtrip_long_block() -> Result<()> {
        roundtrip(true, true)
    }
}

#[cfg(test)]
#[path = "compress_bktr_tests.rs"]
mod bktr_tests;
