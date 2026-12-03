use crate::{
    formats::{
        hfs0::{self, Hfs0Index},
        nca::{NCA_NCZ_HEADER_SIZE, make_ncz_plan_from_reader},
        ncz_stream::write_nca_region_to_ncz_unhashed,
    },
    keys::KeySet,
    ops::ncz_integrity::{
        ExpectedNcas, NczVerification, copy_raw_member_verified, discover_expected_ncas,
        prepare_verified_ncz_region, restore_verified_ncz_to_stage,
    },
};
use anyhow::{Context, Result, bail};
use byteorder::{LittleEndian, WriteBytesExt};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

#[derive(Debug, Clone)]
pub struct XczOptions {
    pub level: i32,
    pub threads: usize,
    pub block_mode: bool,
    pub long_mode: bool,
}

impl Default for XczOptions {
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
pub struct XczStats {
    pub nca_count: usize,
    pub ncz_count: usize,
    pub input_size: u64,
    pub output_size: u64,
}

pub fn compress_xci(
    input: &Path,
    output: &Path,
    keys: &mut KeySet,
    options: &XczOptions,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(f32),
    log: &mut dyn FnMut(String),
) -> Result<XczStats> {
    transform_xci(
        input,
        output,
        Some((keys, options)),
        None,
        cancel,
        progress,
        log,
    )
}

pub fn decompress_xcz(
    input: &Path,
    output: &Path,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(f32),
    log: &mut dyn FnMut(String),
) -> Result<XczStats> {
    transform_xci(input, output, None, None, cancel, progress, log)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn decompress_xcz_verified(
    input: &Path,
    output: &Path,
    expected: &ExpectedNcas,
    keys: Option<&KeySet>,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(f32),
    log: &mut dyn FnMut(String),
) -> Result<XczStats> {
    transform_xci(
        input,
        output,
        None,
        Some((expected, keys)),
        cancel,
        progress,
        log,
    )
}

pub fn decompress_xcz_repaired(
    input: &Path,
    output: &Path,
    hactool: &Path,
    prod_keys: &Path,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(f32),
    log: &mut dyn FnMut(String),
) -> Result<XczStats> {
    anyhow::ensure!(
        !crate::atomic_file::same_file(input, output)?,
        "XCZ output aliases source"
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
        .prefix("nsrp_verified_xci_")
        .tempdir_in(parent)?;
    let staged = stage.path().join("verified.xci");
    let stats = decompress_xcz_verified(
        input,
        &staged,
        &expected,
        keys.as_ref(),
        cancel,
        &mut |p| progress(p * 0.92),
        log,
    )?;
    let repaired = crate::ops::compress::repair_legacy_container_headers_regions(
        &staged,
        true,
        hactool,
        prod_keys,
        cancel,
        &mut |p| progress(0.92 + p * 0.075),
        log,
    )?;
    // Header repairs happen only inside the private transaction. Refresh
    // affected HFS0 digest fields bottom-up before the enclosing root hash.
    if !repaired.is_empty() {
        refresh_repaired_hashes(&staged, &repaired, cancel)?;
    }
    fs::OpenOptions::new()
        .write(true)
        .open(&staged)?
        .sync_all()?;
    crate::atomic_file::check_stable_input(input, &source_guard, &source_stamp)?;
    crate::atomic_file::ensure_distinct_output([input], output)?;
    crate::atomic_file::publish_generated_file(&staged, output, cancel)?;
    progress(1.0);
    Ok(stats)
}

/// Refresh only repaired member paths, from leaves to the root. HFS0
/// entries may hash more than the first sector; changing a legacy NCA
/// header can otherwise leave valid CNMT bytes behind a stale HFS0 digest.
/// Keep every untouched hash/reserved field and the declared hash geometry.
fn refresh_repaired_hashes(
    path: &Path,
    repaired: &[(u64, u64)],
    cancel: &AtomicBool,
) -> Result<()> {
    use anyhow::ensure;
    use byteorder::ReadBytesExt;
    if repaired.is_empty() {
        return Ok(());
    }
    let mut file = fs::OpenOptions::new().read(true).write(true).open(path)?;
    let size = file.metadata()?.len();
    let (root, header) = hfs0::find_xci_root_from(&mut file, size, cancel)?;
    let mut regions = repaired.to_vec();
    regions.sort_unstable();
    regions.dedup();
    let mut previous_end = 0;
    for &(offset, len) in &regions {
        let end = offset
            .checked_add(len)
            .context("Repaired NCA extent overflow")?;
        ensure!(
            len >= crate::formats::nca::NCA_XTS_HEADER_SIZE as u64
                && offset >= previous_end
                && end <= size,
            "Invalid repaired NCA extents"
        );
        previous_end = end;
    }
    let declared = if let Some(base) = header {
        ensure!(base + 0x160 <= root.base, "XCI header overlaps root");
        file.seek(SeekFrom::Start(base + 0x138))?;
        let length = file.read_u64::<LittleEndian>()?;
        ensure!(
            root.base.checked_add(length).is_some_and(|end| end <= size),
            "XCI root hash range invalid"
        );
        Some((base, length))
    } else {
        None
    };
    let mut scratch = crate::memory_budget::try_zeroed::<u8>(2 * 1024 * 1024)?;
    fn hash_region(
        file: &mut File,
        offset: u64,
        length: u64,
        scratch: &mut [u8],
        cancel: &AtomicBool,
    ) -> Result<[u8; 32]> {
        use anyhow::ensure;
        ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
        file.seek(SeekFrom::Start(offset))?;
        let mut digest = Sha256::new();
        let mut left = length;
        while left > 0 {
            ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
            let n = left.min(scratch.len() as u64) as usize;
            file.read_exact(&mut scratch[..n])?;
            digest.update(&scratch[..n]);
            left -= n as u64;
        }
        ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
        Ok(digest.finalize().into())
    }
    #[allow(clippy::too_many_arguments)]
    fn walk(
        file: &mut File,
        index: &Hfs0Index,
        size: u64,
        depth: usize,
        regions: &[(u64, u64)],
        budget: &mut hfs0::TraversalBudget,
        scratch: &mut [u8],
        cancel: &AtomicBool,
    ) -> Result<usize> {
        use anyhow::ensure;
        budget.enter(index, depth)?;
        let mut matched = 0;
        for (i, entry) in index.entries.iter().enumerate() {
            ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
            let at = index
                .data_start
                .checked_add(entry.offset)
                .context("HFS0 repair offset overflow")?;
            let end = at
                .checked_add(entry.size)
                .context("HFS0 repair extent overflow")?;
            let first = regions.partition_point(|&(offset, _)| offset < at);
            let last = regions.partition_point(|&(offset, _)| offset < end);
            let affected = &regions[first..last];
            if affected.is_empty() {
                continue;
            }
            ensure!(
                affected
                    .iter()
                    .all(|&(offset, len)| offset.checked_add(len).is_some_and(|n| n <= end)),
                "Repair extent crosses HFS0 member"
            );
            if hfs0::is_content_leaf(&entry.name) {
                ensure!(
                    crate::formats::name::ends_with_ascii_case(&entry.name, ".nca")
                        && affected == [(at, entry.size)],
                    "Repair extent is not an exact NCA member"
                );
                matched += 1;
            } else {
                let child = hfs0::read_child_partition(file, index, entry, size)?
                    .context("Repair extent lies inside an opaque partition")?;
                let child_matched = walk(
                    file,
                    &child,
                    size,
                    depth + 1,
                    affected,
                    budget,
                    scratch,
                    cancel,
                )?;
                ensure!(
                    child_matched == affected.len(),
                    "Repaired nested NCA was omitted"
                );
                matched += child_matched;
            }
            let length = u64::from(entry.hash_target_size);
            if length == 0 {
                continue;
            }
            ensure!(
                length <= entry.size,
                "Repaired HFS0 hash extent exceeds member"
            );
            let digest = hash_region(file, at, length, scratch, cancel)?;
            if digest != entry.hash {
                let field = index
                    .base
                    .checked_add(16 + i as u64 * 64 + 32)
                    .context("HFS0 digest field overflow")?;
                ensure!(
                    field
                        .checked_add(32)
                        .is_some_and(|end| end <= index.data_start),
                    "HFS0 digest field crosses index"
                );
                file.seek(SeekFrom::Start(field))?;
                file.write_all(&digest)?;
            }
        }
        Ok(matched)
    }
    let count = walk(
        &mut file,
        &root,
        size,
        0,
        &regions,
        &mut hfs0::TraversalBudget::default(),
        &mut scratch,
        cancel,
    )?;
    ensure!(
        count == regions.len(),
        "Repaired NCA missing from HFS0 tree"
    );
    if let Some((base, length)) = declared {
        let digest = hash_region(&mut file, root.base, length, &mut scratch, cancel)?;
        file.seek(SeekFrom::Start(base + 0x140))?;
        file.write_all(&digest)?;
    }
    file.sync_all()?;
    ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
    Ok(())
}

fn transform_xci(
    input: &Path,
    output: &Path,
    compress: Option<(&mut KeySet, &XczOptions)>,
    verification: Option<(&ExpectedNcas, Option<&KeySet>)>,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(f32),
    log: &mut dyn FnMut(String),
) -> Result<XczStats> {
    anyhow::ensure!(
        !crate::atomic_file::same_file(input, output)?,
        "XCI/XCZ output aliases source"
    );
    // Preserve the previous staging implementation for isolated A/B
    // benchmarking and compatibility diagnosis. Normal jobs never create
    // intermediate HFS0 partitions or per-entry NCA/NCZ copies.
    if std::env::var_os("NSRP_XCZ_COMPAT_STAGING").is_some() {
        return transform_xci_staged(input, output, compress, verification, cancel, progress, log);
    }
    streaming::transform_xci_streamed(input, output, compress, verification, cancel, progress, log)
}

#[path = "xcz_streaming.rs"]
mod streaming;

/// Both writers transform direct members of gamecard partitions. Record
/// exactly which leaf extents they visit. Deeper compressed leaves require
/// the bounded recursive streaming writer; raw opaque leaves still need verification.
struct RestoreInventory {
    leaves: Vec<crate::ops::container::ContainerEntry>,
    direct: std::collections::HashSet<(u64, u64)>,
    requires_recursive: bool,
}

fn validated_restore_entries<R: Read + Seek>(
    source: &mut R,
    input_size: u64,
    root: &Hfs0Index,
    cancel: &AtomicBool,
) -> Result<RestoreInventory> {
    let leaves = hfs0::collect_leaf_entries_from(source, input_size, root, false, cancel)?
        .into_iter()
        .map(|(name, offset, size)| crate::ops::container::ContainerEntry { name, offset, size })
        .collect::<Vec<_>>();
    let mut direct = std::collections::HashSet::new();
    for partition in &root.entries {
        anyhow::ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
        if let Some(sub) = hfs0::read_child_partition(source, root, partition, input_size)? {
            for entry in &sub.entries {
                anyhow::ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
                if crate::formats::name::ends_with_ascii_case(&entry.name, ".ncz")
                    || crate::formats::name::ends_with_ascii_case(&entry.name, ".nca")
                {
                    let absolute = sub
                        .data_start
                        .checked_add(entry.offset)
                        .context("XCI member offset overflow")?;
                    direct.insert((absolute, entry.size));
                }
            }
        }
    }
    let requires_recursive = leaves.iter().any(|entry| {
        crate::formats::name::ends_with_ascii_case(&entry.name, ".ncz")
            && !direct.contains(&(entry.offset, entry.size))
    });
    Ok(RestoreInventory {
        leaves,
        direct,
        requires_recursive,
    })
}

/// In a mixed container the direct writer copies a nested raw partition
/// opaquely. Verify any known leaf not visited by that writer before copying
/// it. The caller holds a stable source through the final publication.
fn verify_opaque_restore_members<R: Read + Seek>(
    source: &mut R,
    inventory: &RestoreInventory,
    verification: Option<(&ExpectedNcas, Option<&KeySet>)>,
    cancel: &AtomicBool,
    log: &mut dyn FnMut(String),
) -> Result<()> {
    let Some((expected, keys)) = verification else {
        return Ok(());
    };
    let mut scratch = Vec::new();
    for entry in &inventory.leaves {
        anyhow::ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
        if inventory.direct.contains(&(entry.offset, entry.size)) {
            continue;
        }
        let Some(record) = expected.get(&entry.name.to_ascii_lowercase()) else {
            continue;
        };
        if scratch.is_empty() {
            scratch = crate::memory_budget::try_zeroed::<u8>(2 * 1024 * 1024)?;
        }
        let result = crate::ops::ncz_integrity::verify_raw_member_region(
            source,
            entry.offset,
            entry.size,
            record,
            keys,
            &mut scratch,
            cancel,
        )?;
        if result != NczVerification::Exact {
            log(format!(
                "Verified historical opaque NCA: {} ({result:?})",
                entry.name
            ));
        }
    }
    Ok(())
}

fn transform_xci_staged(
    input: &Path,
    output: &Path,
    mut compress: Option<(&mut KeySet, &XczOptions)>,
    verification: Option<(&ExpectedNcas, Option<&KeySet>)>,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(f32),
    log: &mut dyn FnMut(String),
) -> Result<XczStats> {
    anyhow::ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
    let file = crate::atomic_file::open_stable_input(input)?;
    let stamp = crate::atomic_file::SourceStamp::capture(&file)?;
    let input_size = stamp.length;
    let mut source = BufReader::with_capacity(8 * 1024 * 1024, file);
    let (root, header_base) = hfs0::find_xci_root_from(&mut source, input_size, cancel)?;
    if compress.is_none() {
        let inventory = validated_restore_entries(&mut source, input_size, &root, cancel)?;
        if inventory.requires_recursive {
            // The historical staged implementation only understands the
            // usual gamecard partition depth. Use the same recursive writer
            // with this stable source instead of silently skipping leaves.
            log("Nested NCZ: using recursive native streaming restore".into());
            return streaming::restore_recursive(
                input,
                output,
                &mut source,
                &stamp,
                &root,
                header_base,
                &inventory,
                verification,
                cancel,
                progress,
                log,
            );
        }
        verify_opaque_restore_members(&mut source, &inventory, verification, cancel, log)?;
    }
    let out_parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(out_parent)?;
    let temp = tempfile::Builder::new()
        .prefix("nsrp_xcz_")
        .tempdir_in(out_parent)?;

    if let Some((keys, _)) = compress.as_mut() {
        collect_xci_ticket_keys(&mut source, input_size, &root, keys)?;
    }

    let total_payload = root.entries.iter().map(|e| e.size).sum::<u64>().max(1);
    let mut root_done = 0u64;
    let mut root_paths = Vec::<(String, PathBuf)>::new();
    let mut stats = XczStats {
        input_size,
        ..Default::default()
    };

    for (partition_index, entry) in root.entries.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            bail!("작업이 중단되었습니다");
        }
        let abs = root.data_start + entry.offset;
        let partition_path = temp
            .path()
            .join(format!("partition_{partition_index}.hfs0"));
        match hfs0::read_child_partition(&mut source, &root, entry, input_size)? {
            Some(sub) if !sub.entries.is_empty() => {
                let subdir = temp.path().join(format!("partition_{partition_index}"));
                fs::create_dir_all(&subdir)?;
                let mut sub_paths = Vec::<(String, PathBuf)>::new();
                let sub_total = sub.entries.iter().map(|e| e.size).sum::<u64>().max(1);
                let mut sub_done = 0u64;
                for (file_index, file_entry) in sub.entries.iter().enumerate() {
                    if cancel.load(Ordering::Relaxed) {
                        bail!("작업이 중단되었습니다");
                    }
                    let file_abs = sub.data_start + file_entry.offset;
                    let lower = file_entry.name.to_ascii_lowercase();
                    if let Some((keys, options)) = compress.as_mut() {
                        let keys: &mut KeySet = keys;
                        let options: &XczOptions = options;
                        if lower.ends_with(".nca") {
                            stats.nca_count += 1;
                            let mut head =
                                vec![0u8; file_entry.size.min(NCA_NCZ_HEADER_SIZE as u64) as usize];
                            source.seek(SeekFrom::Start(file_abs))?;
                            source.read_exact(&mut head)?;
                            if head.len() >= NCA_NCZ_HEADER_SIZE
                                && let Ok(plan) = make_ncz_plan_from_reader(
                                    &mut source,
                                    file_abs,
                                    file_entry.size,
                                    &head,
                                    keys,
                                )
                            {
                                let name = replace_extension(&file_entry.name, "ncz");
                                let path = subdir.join(format!("{file_index}.ncz"));
                                let mut out =
                                    BufWriter::with_capacity(8 * 1024 * 1024, File::create(&path)?);
                                let base_root = root_done;
                                let base_sub = sub_done;
                                write_nca_region_to_ncz_unhashed(
                                    &mut source,
                                    file_abs,
                                    file_entry.size,
                                    &plan,
                                    &mut out,
                                    options.level.clamp(1, 22),
                                    options.threads.max(1),
                                    options.block_mode,
                                    options.long_mode,
                                    cancel,
                                    |cur, total| {
                                        let frac = if total == 0 {
                                            1.0
                                        } else {
                                            cur as f32 / total as f32
                                        };
                                        let current_partition =
                                            base_sub as f32 + file_entry.size as f32 * frac;
                                        let overall = base_root as f32
                                            + entry.size as f32
                                                * (current_partition / sub_total as f32).min(1.0);
                                        progress((overall / total_payload as f32) * 0.95);
                                    },
                                )?;
                                out.flush()?;
                                stats.ncz_count += 1;
                                log(format!("NCZ 압축: {}", file_entry.name));
                                sub_paths.push((name, path));
                                sub_done += file_entry.size;
                                continue;
                            }
                            let path = subdir.join(format!("{file_index}.nca"));
                            copy_region(&mut source, file_abs, file_entry.size, &path, cancel)?;
                            sub_paths.push((file_entry.name.clone(), path));
                        } else {
                            let path = subdir.join(format!("{file_index}.bin"));
                            copy_region(&mut source, file_abs, file_entry.size, &path, cancel)?;
                            sub_paths.push((file_entry.name.clone(), path));
                        }
                    } else if lower.ends_with(".ncz") {
                        let name = replace_extension(&file_entry.name, "nca");
                        let path = subdir.join(format!("{file_index}.nca"));
                        let record = verification
                            .and_then(|(records, _)| records.get(&name.to_ascii_lowercase()));
                        let keys = verification.and_then(|(_, keys)| keys);
                        let prepared = prepare_verified_ncz_region(
                            &mut source,
                            file_abs,
                            file_entry.size,
                            record,
                            cancel,
                        )?;
                        let capacity = if prepared.prefer_direct_materialization() {
                            0
                        } else {
                            prepared.size().clamp(1, 8 * 1024 * 1024) as usize
                        };
                        let file = fs::OpenOptions::new()
                            .create_new(true)
                            .read(true)
                            .write(true)
                            .open(&path)?;
                        let mut out = BufWriter::with_capacity(capacity, file);
                        let base_root = root_done;
                        let base_sub = sub_done;
                        let (decoded, verified) = restore_verified_ncz_to_stage(
                            &mut source,
                            prepared,
                            &mut out,
                            record,
                            keys,
                            cancel,
                            |cur, total| {
                                let frac = if total == 0 {
                                    1.0
                                } else {
                                    cur as f32 / total as f32
                                };
                                let current_partition =
                                    base_sub as f32 + file_entry.size as f32 * frac.min(1.0);
                                let overall = base_root as f32
                                    + entry.size as f32
                                        * (current_partition / sub_total as f32).min(1.0);
                                progress((overall / total_payload as f32) * 0.95);
                            },
                        )?;
                        out.flush()?;
                        anyhow::ensure!(
                            out.get_ref().metadata()?.len() == decoded,
                            "Staged XCZ member length mismatch"
                        );
                        drop(out);
                        if let Some(result) = verified
                            && result != NczVerification::Exact
                        {
                            log(format!("Verified historical NCZ: {name} ({result:?})"));
                        }
                        stats.ncz_count += 1;
                        log(format!("NCZ 해제: {}", file_entry.name));
                        sub_paths.push((name, path));
                    } else {
                        let path = subdir.join(format!("{file_index}.bin"));
                        if let Some((expected, keys)) = verification
                            && let Some(record) = expected.get(&lower)
                        {
                            let file = fs::OpenOptions::new()
                                .create_new(true)
                                .read(true)
                                .write(true)
                                .open(&path)?;
                            let mut out = BufWriter::with_capacity(0, file);
                            let mut scratch = crate::memory_budget::try_zeroed::<u8>(
                                file_entry.size.clamp(1, 2 * 1024 * 1024) as usize,
                            )?;
                            let result = copy_raw_member_verified(
                                &mut source,
                                file_abs,
                                file_entry.size,
                                &mut out,
                                Some(record),
                                keys,
                                &mut scratch,
                                cancel,
                            )?;
                            out.flush()?;
                            if let Some(result) = result
                                && result != NczVerification::Exact
                            {
                                log(format!(
                                    "Verified historical NCA: {} ({result:?})",
                                    file_entry.name
                                ));
                            }
                        } else {
                            copy_region(&mut source, file_abs, file_entry.size, &path, cancel)?;
                        }
                        sub_paths.push((file_entry.name.clone(), path));
                    }
                    sub_done += file_entry.size;
                }
                if sub_paths.is_empty() {
                    bail!("HFS0 파티션이 변환 후 비었습니다: {}", entry.name);
                }
                hfs0::build_from_paths_layout(&sub_paths, &partition_path, 0x200, 1)?;
            }
            _ => {
                copy_region(&mut source, abs, entry.size, &partition_path, cancel)?;
            }
        }
        root_paths.push((entry.name.clone(), partition_path));
        root_done += entry.size;
        progress((root_done as f32 / total_payload as f32) * 0.95);
    }

    let new_root = temp.path().join("root.hfs0");
    hfs0::build_from_paths_layout(&root_paths, &new_root, 0x200, 1)?;
    let new_root_size = fs::metadata(&new_root)?.len();
    let root_hash = sha256_file(&new_root, cancel)?;
    // The opt-in compatibility writer must observe the same atomic-output
    // guarantees as the default streaming writer. A fixed .partial name
    // collides with concurrent jobs and deleting an existing result before
    // rename could lose the user's prior file if rename fails.
    let mut staged = tempfile::Builder::new()
        .prefix("nsrp_xcz_compat_")
        .tempfile_in(out_parent)?;
    {
        let mut out = BufWriter::with_capacity(8 * 1024 * 1024, staged.as_file_mut());
        source.seek(SeekFrom::Start(0))?;
        copy_exact(&mut source, &mut out, root.base, cancel)?;
        let mut root_file = BufReader::with_capacity(8 * 1024 * 1024, File::open(&new_root)?);
        copy_exact(&mut root_file, &mut out, new_root_size, cancel)?;
        out.flush()?;
    }
    if let Some(base) = header_base {
        let out = staged.as_file_mut();
        out.seek(SeekFrom::Start(base + 0x138))?;
        out.write_u64::<LittleEndian>(new_root_size)?;
        out.seek(SeekFrom::Start(base + 0x118))?;
        let pages = (root.base + new_root_size) / 0x200;
        out.write_u32::<LittleEndian>(pages.min(u32::MAX as u64) as u32)?;
        out.seek(SeekFrom::Start(base + 0x140))?;
        out.write_all(&root_hash)?;
        out.flush()?;
    }
    if cancel.load(Ordering::Relaxed) {
        bail!("작업이 중단되었습니다");
    }
    staged.as_file_mut().sync_all()?;
    crate::atomic_file::check_stable_input(input, source.get_ref(), &stamp)?;
    crate::atomic_file::ensure_distinct_output([input], output)?;
    anyhow::ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
    staged
        .persist(output)
        .map_err(|err| err.error)
        .with_context(|| format!("XCZ 호환 출력 확정 실패: {}", output.display()))?;
    stats.output_size = fs::metadata(output)?.len();
    progress(1.0);
    Ok(stats)
}

fn collect_xci_ticket_keys<R: Read + Seek>(
    source: &mut R,
    file_size: u64,
    root: &Hfs0Index,
    keys: &mut KeySet,
) -> Result<()> {
    for partition in &root.entries {
        let Some(sub) = hfs0::read_child_partition(source, root, partition, file_size)? else {
            continue;
        };
        for entry in sub
            .entries
            .iter()
            .filter(|e| e.name.to_ascii_lowercase().ends_with(".tik") && e.size <= 1024 * 1024)
        {
            let size = usize::try_from(entry.size).context("ticket 크기 오류")?;
            let mut data = vec![0u8; size];
            source.seek(SeekFrom::Start(sub.data_start + entry.offset))?;
            source.read_exact(&mut data)?;
            keys.add_ticket_data(&entry.name, &data);
        }
    }
    Ok(())
}

fn copy_region<R: Read + Seek>(
    source: &mut R,
    offset: u64,
    size: u64,
    output: &Path,
    cancel: &AtomicBool,
) -> Result<()> {
    source.seek(SeekFrom::Start(offset))?;
    let mut out = BufWriter::with_capacity(8 * 1024 * 1024, File::create(output)?);
    copy_exact(source, &mut out, size, cancel)?;
    out.flush()?;
    Ok(())
}

fn copy_exact<R: Read, W: Write>(
    source: &mut R,
    output: &mut W,
    mut remaining: u64,
    cancel: &AtomicBool,
) -> Result<()> {
    crate::cancel_io::check(cancel)?;
    let mut buffer =
        crate::memory_budget::try_zeroed::<u8>(remaining.clamp(1, 8 * 1024 * 1024) as usize)?;
    let mut source = crate::cancel_io::CancelIo::new(source, cancel);
    let mut output = crate::cancel_io::CancelIo::new(output, cancel);
    while remaining > 0 {
        if cancel.load(Ordering::Relaxed) {
            bail!("작업이 중단되었습니다");
        }
        let take = remaining.min(buffer.len() as u64) as usize;
        source.read_exact(&mut buffer[..take])?;
        output.write_all(&buffer[..take])?;
        remaining -= take as u64;
    }
    crate::cancel_io::check(cancel)?;
    Ok(())
}

fn sha256_file(path: &Path, cancel: &AtomicBool) -> Result<[u8; 32]> {
    let mut file = BufReader::new(File::open(path)?);
    let mut hash = Sha256::new();
    let mut buffer = vec![0u8; 4 * 1024 * 1024];
    loop {
        anyhow::ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
    }
    Ok(hash.finalize().into())
}

fn replace_extension(name: &str, extension: &str) -> String {
    match name.rsplit_once('.') {
        Some((stem, _)) => format!("{stem}.{extension}"),
        None => format!("{name}.{extension}"),
    }
}

#[cfg(test)]
#[path = "xcz_bktr_tests.rs"]
mod bktr_tests;

#[cfg(test)]
mod raw_integrity_tests {
    use super::*;
    use crate::formats::ncz::{ENC_NONE, NCZ_HEADER_SIZE, NczSection, build_streaming};
    use crate::ops::{container::list_entries, ncz_integrity::ExpectedNca};

    fn make_package(dir: &Path, raw: &[u8], mixed: bool) -> Result<PathBuf> {
        let raw_path = dir.join("raw.nca");
        fs::write(&raw_path, raw)?;
        let mut members = vec![("Program.NCA".into(), raw_path)];
        if mixed {
            let packed = dir.join("packed.ncz");
            fs::write(
                &packed,
                build_streaming(
                    &raw[..NCZ_HEADER_SIZE],
                    &raw[NCZ_HEADER_SIZE..],
                    &[NczSection {
                        offset: NCZ_HEADER_SIZE as u64,
                        size: (raw.len() - NCZ_HEADER_SIZE) as u64,
                        crypto_type: ENC_NONE,
                        crypto_key: [0; 16],
                        crypto_counter: [0; 16],
                    }],
                    3,
                )?,
            )?;
            members.push(("packed.ncz".into(), packed));
        }
        let secure = dir.join("secure.hfs0");
        hfs0::build_from_paths_layout(&members, &secure, 0x200, 1)?;
        let root = dir.join("root.hfs0");
        hfs0::build_from_paths_layout(&[("secure".into(), secure)], &root, 0x200, 1)?;
        let mut bytes = vec![0u8; 0x200];
        bytes[0x100..0x104].copy_from_slice(b"HEAD");
        bytes[0x130..0x138].copy_from_slice(&0x200u64.to_le_bytes());
        bytes.extend_from_slice(&fs::read(root)?);
        let input = dir.join("source.xcz");
        fs::write(&input, bytes)?;
        Ok(input)
    }

    fn read_member(container: &Path, name: &str) -> Result<Vec<u8>> {
        let entries = list_entries(container, false)?;
        let entry = entries
            .iter()
            .find(|e| e.name.eq_ignore_ascii_case(name))
            .unwrap();
        let mut file = File::open(container)?;
        file.seek(SeekFrom::Start(entry.offset))?;
        let mut bytes = vec![0; entry.size as usize];
        file.read_exact(&mut bytes)?;
        Ok(bytes)
    }

    #[test]
    fn stage10001_legacy_repair_refreshes_only_affected_ancestor_digests() -> Result<()> {
        // Make a private HFS0 tree whose leaf uses a larger header digest
        // than the default 0x200 bytes. Simulate the already-verified
        // legacy NCA header repair by changing bytes in its second sector.
        for header in [false, true] {
            let dir = tempfile::tempdir()?;
            let raw = vec![0x41; NCZ_HEADER_SIZE + 4096];
            let leaf = dir.path().join("legacy.nca");
            let other = dir.path().join("sibling.nca");
            fs::write(&leaf, &raw)?;
            fs::write(&other, &raw)?;
            let sub = dir.path().join("inner.hfs0");
            hfs0::build_from_paths_layout(
                &[("legacy.nca".into(), leaf), ("sibling.nca".into(), other)],
                &sub,
                0x200,
                1,
            )?;
            // The independent fixture declares a full NCA header hash.
            let mut bytes = fs::read(&sub)?;
            let hash_size = crate::formats::nca::NCA_XTS_HEADER_SIZE;
            bytes[16 + 20..16 + 24].copy_from_slice(&(hash_size as u32).to_le_bytes());
            bytes[16 + 32..16 + 64].copy_from_slice(&Sha256::digest(&raw[..hash_size]));
            fs::write(&sub, &bytes)?;
            let secure = dir.path().join("secure.hfs0");
            hfs0::build_from_paths_layout(&[("inner".into(), sub)], &secure, 0x200, 1)?;
            let root_path = dir.path().join("root.hfs0");
            hfs0::build_from_paths_layout(&[("secure".into(), secure)], &root_path, 0x200, 1)?;
            let mut root_bytes = fs::read(&root_path)?;
            let mut prefix = vec![0; 0x200];
            if header {
                prefix[0x100..0x104].copy_from_slice(b"HEAD");
                prefix[0x130..0x138].copy_from_slice(&0x200u64.to_le_bytes());
                prefix[0x138..0x140].copy_from_slice(&(root_bytes.len() as u64).to_le_bytes());
                prefix[0x140..0x160].copy_from_slice(&Sha256::digest(&root_bytes));
            }
            prefix.append(&mut root_bytes);
            let staged = dir.path().join("staged.xci");
            fs::write(&staged, &prefix)?;
            let root = hfs0::find_xci_root(&staged)?;
            let mut reader = std::io::Cursor::new(&prefix);
            let secure = hfs0::read_child_partition(
                &mut reader,
                &root,
                &root.entries[0],
                prefix.len() as u64,
            )?
            .unwrap();
            let inner = hfs0::read_child_partition(
                &mut reader,
                &secure,
                &secure.entries[0],
                prefix.len() as u64,
            )?
            .unwrap();
            let entry = inner.entry("legacy.nca").unwrap();
            let offset = inner.data_start + entry.offset;
            let sibling = inner.entry("sibling.nca").unwrap();
            let sibling_at = (inner.data_start + sibling.offset) as usize;
            let mut modified = prefix.clone();
            modified[offset as usize + 0x200..offset as usize + 0x220].fill(0x71);
            fs::write(&staged, &modified)?;
            let cancel = AtomicBool::new(false);
            refresh_repaired_hashes(&staged, &[(offset, entry.size)], &cancel)?;
            let actual = fs::read(&staged)?;
            // Construct the expected bytes independently, including the
            // propagated child-index hashes and optional root-header hash.
            let leaf_hash = Sha256::digest(&modified[offset as usize..offset as usize + hash_size]);
            modified[inner.base as usize + 48..inner.base as usize + 80]
                .copy_from_slice(&leaf_hash);
            let inner_hash =
                Sha256::digest(&modified[inner.base as usize..inner.base as usize + 512]);
            modified[secure.base as usize + 48..secure.base as usize + 80]
                .copy_from_slice(&inner_hash);
            let secure_hash =
                Sha256::digest(&modified[secure.base as usize..secure.base as usize + 512]);
            modified[root.base as usize + 48..root.base as usize + 80]
                .copy_from_slice(&secure_hash);
            if header {
                let root_hash = Sha256::digest(&modified[root.base as usize..]);
                modified[0x140..0x160].copy_from_slice(&root_hash);
            }
            assert_eq!(actual, modified);
            assert_eq!(
                &actual[sibling_at..sibling_at + sibling.size as usize],
                &raw
            );
            assert_ne!(
                &actual[inner.base as usize + 48..inner.base as usize + 80],
                &prefix[inner.base as usize + 48..inner.base as usize + 80]
            );
            // A false repair extent must fail; caller discards its stage.
            assert!(
                refresh_repaired_hashes(&staged, &[(offset + 1, entry.size - 1)], &cancel).is_err()
            );
            assert_eq!(fs::read(&staged)?, actual);
            cancel.store(true, Ordering::Relaxed);
            assert!(refresh_repaired_hashes(&staged, &[(offset, entry.size)], &cancel).is_err());
            assert_eq!(fs::read(&staged)?, actual);
        }
        Ok(())
    }

    #[test]
    fn stage10002_root_content_named_leaf_is_never_probed_as_partition() -> Result<()> {
        // Root NCA payload begins with HFS0 magic but is a declared leaf.
        // Mixed recursive and ordinary writers must preserve it exactly.
        let dir = tempfile::tempdir()?;
        let mut raw = vec![0x42; NCZ_HEADER_SIZE + 4096];
        raw[..4].copy_from_slice(b"HFS0");
        let leaf = dir.path().join("raw.nca");
        fs::write(&leaf, &raw)?;
        let packed = dir.path().join("packed.ncz");
        fs::write(
            &packed,
            build_streaming(
                &raw[..NCZ_HEADER_SIZE],
                &raw[NCZ_HEADER_SIZE..],
                &[NczSection {
                    offset: NCZ_HEADER_SIZE as u64,
                    size: 4096,
                    crypto_type: ENC_NONE,
                    crypto_key: [0; 16],
                    crypto_counter: [0; 16],
                }],
                3,
            )?,
        )?;
        let secure = dir.path().join("secure.hfs0");
        hfs0::build_from_paths_layout(&[("packed.ncz".into(), packed)], &secure, 0x200, 1)?;
        let root = dir.path().join("root.hfs0");
        hfs0::build_from_paths_layout(
            &[("raw.nca".into(), leaf), ("secure".into(), secure)],
            &root,
            0x200,
            1,
        )?;
        let input = dir.path().join("source.xcz");
        let mut bytes = vec![0; 0x200];
        bytes.extend_from_slice(&fs::read(root)?);
        fs::write(&input, &bytes)?;
        let record = ExpectedNca {
            size: raw.len() as u64,
            hash: Sha256::digest(&raw).into(),
            title_id: None,
        };
        let expected = ExpectedNcas::from([
            ("raw.nca".into(), record.clone()),
            ("packed.nca".into(), record),
        ]);
        for staged in [false, true] {
            let output = dir.path().join("out.xci");
            let cancel = AtomicBool::new(false);
            let stats = if staged {
                transform_xci_staged(
                    &input,
                    &output,
                    None,
                    Some((&expected, None)),
                    &cancel,
                    &mut |_| {},
                    &mut |_| {},
                )?
            } else {
                streaming::transform_xci_streamed(
                    &input,
                    &output,
                    None,
                    Some((&expected, None)),
                    &cancel,
                    &mut |_| {},
                    &mut |_| {},
                )?
            };
            assert_eq!(stats.ncz_count, 1);
            assert_eq!(read_member(&output, "raw.nca")?, raw);
            assert_eq!(read_member(&output, "packed.nca")?, raw);
            assert_eq!(fs::read(&input)?, bytes);
        }
        Ok(())
    }

    #[test]
    fn compatibility_writer_rejects_source_mutation_before_publication() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let input = make_package(temp.path(), &vec![0x42; NCZ_HEADER_SIZE + 4096], true)?;
        let original = fs::read(&input)?;
        let output = temp.path().join("previous.xci");
        fs::write(&output, b"previous complete output")?;
        let cancel = AtomicBool::new(false);
        let mut mutation = None;
        let result = transform_xci_staged(
            &input,
            &output,
            None,
            None,
            &cancel,
            &mut |_| {
                if mutation.is_none() {
                    let attempt = fs::OpenOptions::new()
                        .append(true)
                        .open(&input)
                        .and_then(|mut file| file.write_all(b"source changed"));
                    // Windows prevents mutation while the stable handle is
                    // open. Cancel this attempted edit; portable platforms
                    // must detect the changed stamp before publication.
                    if attempt.is_err() {
                        cancel.store(true, Ordering::Relaxed);
                    }
                    mutation = Some(attempt);
                }
            },
            &mut |_| {},
        );
        assert!(mutation.is_some());
        #[cfg(windows)]
        {
            assert!(mutation.as_ref().unwrap().is_err());
            assert_eq!(fs::read(&input)?, original);
        }
        #[cfg(not(windows))]
        {
            assert!(mutation.as_ref().unwrap().is_ok());
            assert_ne!(fs::read(&input)?, original);
        }
        assert!(result.is_err());
        assert_eq!(fs::read(&output)?, b"previous complete output");
        assert!(fs::read_dir(temp.path())?.all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with("nsrp_xcz_")
        }));
        Ok(())
    }

    #[test]
    fn stage9401_recursive_restore_verifies_root_and_nested_members() -> Result<()> {
        for placement in ["deep_only", "direct_and_deep", "root_leaf"] {
            let temp = tempfile::tempdir()?;
            let raw = vec![0x42; NCZ_HEADER_SIZE + 4096];
            let packed = temp.path().join("payload.ncz");
            fs::write(
                &packed,
                build_streaming(
                    &raw[..NCZ_HEADER_SIZE],
                    &raw[NCZ_HEADER_SIZE..],
                    &[NczSection {
                        offset: NCZ_HEADER_SIZE as u64,
                        size: (raw.len() - NCZ_HEADER_SIZE) as u64,
                        crypto_type: ENC_NONE,
                        crypto_key: [0; 16],
                        crypto_counter: [0; 16],
                    }],
                    3,
                )?,
            )?;
            // An unchanged sibling contains a known raw NCA and deliberate
            // noncanonical trailing padding that must remain byte-identical.
            let retained = temp.path().join("retained.nca");
            fs::write(&retained, &raw)?;
            let keep = temp.path().join("keep.hfs0");
            hfs0::build_from_paths_layout(&[("retained.nca".into(), retained)], &keep, 0x200, 1)?;
            let mut keep_bytes = fs::read(&keep)?;
            keep_bytes.extend_from_slice(b"opaque padding 123");
            fs::write(&keep, &keep_bytes)?;
            let root = temp.path().join("root.hfs0");
            if placement == "root_leaf" {
                hfs0::build_from_paths_layout(
                    &[
                        ("root.ncz".into(), packed.clone()),
                        ("keep".into(), keep.clone()),
                    ],
                    &root,
                    0x200,
                    1,
                )?;
            } else {
                let nested = temp.path().join("nested.hfs0");
                hfs0::build_from_paths_layout(
                    &[("deep.ncz".into(), packed.clone())],
                    &nested,
                    0x200,
                    1,
                )?;
                let deep = temp.path().join("level2.hfs0");
                hfs0::build_from_paths_layout(&[("second-level".into(), nested)], &deep, 0x200, 1)?;
                let mut members = Vec::new();
                if placement == "direct_and_deep" {
                    // A direct NCZ would take the transform path, so the
                    // guard must cover more than unchanged-container copies.
                    members.push(("direct.ncz".into(), packed.clone()));
                }
                members.push(("nested".into(), deep));
                let secure = temp.path().join("secure.hfs0");
                hfs0::build_from_paths_layout(&members, &secure, 0x200, 1)?;
                hfs0::build_from_paths_layout(
                    &[("secure".into(), secure), ("keep".into(), keep.clone())],
                    &root,
                    0x200,
                    1,
                )?;
            }
            let mut original = vec![0u8; 0x200];
            original[0x100..0x104].copy_from_slice(b"HEAD");
            original[0x130..0x138].copy_from_slice(&0x200u64.to_le_bytes());
            original.extend_from_slice(&fs::read(&root)?);
            let input = temp.path().join("source.xcz");
            fs::write(&input, &original)?;
            assert!(
                list_entries(&input, false)?
                    .iter()
                    .any(|entry| entry.name.ends_with(".ncz"))
            );
            let output = temp.path().join("previous.xci");
            let previous = b"previous complete output";
            let record = ExpectedNca {
                size: raw.len() as u64,
                hash: Sha256::digest(&raw).into(),
                title_id: None,
            };
            let mut expected = ExpectedNcas::from([("retained.nca".into(), record.clone())]);
            let decoded_name = if placement == "root_leaf" {
                "root.nca"
            } else {
                "deep.nca"
            };
            expected.insert(decoded_name.into(), record.clone());
            if placement == "direct_and_deep" {
                expected.insert("direct.nca".into(), record.clone());
            }
            let count = if placement == "direct_and_deep" { 2 } else { 1 };
            for staged in [false, true] {
                fs::write(&output, previous)?;
                let cancel = AtomicBool::new(false);
                let run = |expected: &ExpectedNcas, progress: &mut dyn FnMut(f32)| {
                    if staged {
                        transform_xci_staged(
                            &input,
                            &output,
                            None,
                            Some((expected, None)),
                            &cancel,
                            progress,
                            &mut |_| {},
                        )
                    } else {
                        streaming::transform_xci_streamed(
                            &input,
                            &output,
                            None,
                            Some((expected, None)),
                            &cancel,
                            progress,
                            &mut |_| {},
                        )
                    }
                };
                let mut reports = Vec::new();
                let stats = run(&expected, &mut |p| reports.push(p))?;
                assert_eq!(stats.ncz_count, count);
                assert!(reports.windows(2).all(|w| w[0] <= w[1]));
                assert_eq!(reports.last(), Some(&1.0));
                assert_eq!(read_member(&output, decoded_name)?, raw);
                assert_eq!(read_member(&output, "retained.nca")?, raw);
                if count == 2 {
                    assert_eq!(read_member(&output, "direct.nca")?, raw);
                }
                assert!(
                    list_entries(&output, false)?
                        .iter()
                        .all(|e| !e.name.ends_with(".ncz"))
                );
                let restored = fs::read(&output)?;
                let idx = hfs0::find_xci_root(&output)?;
                let keep_entry = idx.entry("keep").unwrap();
                let pos = (idx.data_start + keep_entry.offset) as usize;
                assert_eq!(&restored[pos..pos + keep_entry.size as usize], &keep_bytes);
                assert_eq!(
                    u64::from_le_bytes(restored[0x138..0x140].try_into()?),
                    restored.len() as u64 - idx.base
                );
                assert_eq!(
                    &restored[0x140..0x160],
                    Sha256::digest(&restored[idx.base as usize..]).as_slice()
                );
                assert_eq!(stats.output_size, restored.len() as u64);
                fn verify_tree<R: Read + Seek>(
                    reader: &mut R,
                    idx: &Hfs0Index,
                    length: u64,
                ) -> Result<()> {
                    for entry in &idx.entries {
                        let offset = idx.data_start + entry.offset;
                        reader.seek(SeekFrom::Start(offset))?;
                        let mut head = vec![0u8; entry.hash_target_size as usize];
                        assert!(head.len() <= 0x200 && head.len() as u64 <= entry.size);
                        reader.read_exact(&mut head)?;
                        assert_eq!(
                            Sha256::digest(&head).as_slice(),
                            entry.hash,
                            "{}",
                            entry.name
                        );
                        if ![".nca", ".ncz", ".tik", ".cert"]
                            .iter()
                            .any(|suffix| entry.name.ends_with(suffix))
                            && let Some(sub) =
                                Hfs0Index::read_partition_index(reader, offset, entry.size, length)?
                        {
                            verify_tree(reader, &sub, length)?;
                        }
                    }
                    Ok(())
                }
                verify_tree(
                    &mut std::io::Cursor::new(&restored),
                    &idx,
                    restored.len() as u64,
                )?;
                for name in [decoded_name, "retained.nca"] {
                    let mut invalid = expected.clone();
                    invalid.get_mut(name).unwrap().hash = [0x91; 32];
                    assert!(run(&invalid, &mut |_| {}).is_err());
                    assert_eq!(fs::read(&output)?, restored);
                }
                let mut invalid = expected.clone();
                invalid.get_mut(decoded_name).unwrap().size += 1;
                assert!(
                    run(&invalid, &mut |_| panic!(
                        "Invalid size reached payload write"
                    ))
                    .is_err()
                );
                assert_eq!(fs::read(&output)?, restored);
                assert!(run(&expected, &mut |_| cancel.store(true, Ordering::Relaxed)).is_err());
                assert_eq!(fs::read(&output)?, restored);
                assert_eq!(fs::read(&input)?, original);
                assert!(fs::read_dir(temp.path())?.all(|entry| {
                    !entry
                        .unwrap()
                        .file_name()
                        .to_string_lossy()
                        .starts_with("nsrp_xcz_")
                }));
            }
        }
        Ok(())
    }

    #[test]
    fn stage9402_recursive_restore_rejects_bad_depth_names_and_truncation() -> Result<()> {
        for mode in ["depth", "collision", "truncated"] {
            let temp = tempfile::tempdir()?;
            let raw = vec![0x3b; NCZ_HEADER_SIZE + 65536];
            let path = temp.path().join("source.ncz");
            let mut encoded = build_streaming(
                &raw[..NCZ_HEADER_SIZE],
                &raw[NCZ_HEADER_SIZE..],
                &[NczSection {
                    offset: NCZ_HEADER_SIZE as u64,
                    size: 65536,
                    crypto_type: ENC_NONE,
                    crypto_key: [0; 16],
                    crypto_counter: [0; 16],
                }],
                3,
            )?;
            if mode == "truncated" {
                encoded.truncate(encoded.len() - 1);
            }
            fs::write(&path, encoded)?;
            let mut members = vec![("payload.ncz".into(), path)];
            if mode == "collision" {
                let raw_path = temp.path().join("same.nca");
                fs::write(&raw_path, &raw)?;
                members.push(("payload.nca".into(), raw_path));
            }
            for i in 0..if mode == "depth" { 10 } else { 3 } {
                let nested = temp.path().join(format!("part{i}.hfs0"));
                hfs0::build_from_paths_layout(&members, &nested, 0x200, 1)?;
                members = vec![(format!("part{i}"), nested)];
            }
            let root = temp.path().join("root.hfs0");
            hfs0::build_from_paths_layout(&members, &root, 0x200, 1)?;
            let mut bytes = vec![0; 0x200];
            bytes[0x100..0x104].copy_from_slice(b"HEAD");
            bytes[0x130..0x138].copy_from_slice(&0x200u64.to_le_bytes());
            bytes.extend_from_slice(&fs::read(root)?);
            let input = temp.path().join("source.xcz");
            fs::write(&input, &bytes)?;
            let output = temp.path().join("output.xci");
            fs::write(&output, b"previous")?;
            for staged in [false, true] {
                let cancel = AtomicBool::new(false);
                let mut progress = |_| {
                    if mode != "truncated" {
                        panic!("Bad structure wrote payload");
                    }
                };
                let result = if staged {
                    transform_xci_staged(
                        &input,
                        &output,
                        None,
                        None,
                        &cancel,
                        &mut progress,
                        &mut |_| {},
                    )
                } else {
                    streaming::transform_xci_streamed(
                        &input,
                        &output,
                        None,
                        None,
                        &cancel,
                        &mut progress,
                        &mut |_| {},
                    )
                };
                assert!(result.is_err(), "{mode} / staged={staged}");
                assert_eq!(fs::read(&output)?, b"previous");
                assert_eq!(fs::read(&input)?, bytes);
                assert!(fs::read_dir(temp.path())?.all(|e| {
                    !e.unwrap()
                        .file_name()
                        .to_string_lossy()
                        .starts_with("nsrp_xcz_")
                }));
            }
        }
        Ok(())
    }

    #[test]
    fn stage8701_opaque_raw_members_cannot_bypass_known_cnmt() -> Result<()> {
        for root_leaf in [false, true] {
            for mixed in [false, true] {
                let temp = tempfile::tempdir()?;
                let raw = vec![0x62; NCZ_HEADER_SIZE + 4096];
                let raw_path = temp.path().join("opaque.nca");
                fs::write(&raw_path, &raw)?;
                let mut root_members = Vec::new();
                let mut secure_members = Vec::new();
                if root_leaf {
                    root_members.push(("opaque.nca".into(), raw_path));
                } else {
                    let nested = temp.path().join("nested.hfs0");
                    hfs0::build_from_paths_layout(
                        &[("opaque.nca".into(), raw_path)],
                        &nested,
                        0x200,
                        1,
                    )?;
                    secure_members.push(("nested".into(), nested));
                }
                if mixed {
                    let ncz = temp.path().join("direct.ncz");
                    fs::write(
                        &ncz,
                        build_streaming(
                            &raw[..NCZ_HEADER_SIZE],
                            &raw[NCZ_HEADER_SIZE..],
                            &[NczSection {
                                offset: NCZ_HEADER_SIZE as u64,
                                size: 4096,
                                crypto_type: ENC_NONE,
                                crypto_key: [0; 16],
                                crypto_counter: [0; 16],
                            }],
                            3,
                        )?,
                    )?;
                    secure_members.push(("direct.ncz".into(), ncz));
                }
                if !secure_members.is_empty() {
                    let secure = temp.path().join("secure.hfs0");
                    hfs0::build_from_paths_layout(&secure_members, &secure, 0x200, 1)?;
                    root_members.push(("secure".into(), secure));
                }
                let root = temp.path().join("root.hfs0");
                hfs0::build_from_paths_layout(&root_members, &root, 0x200, 1)?;
                let mut bytes = vec![0; 0x200];
                bytes[0x100..0x104].copy_from_slice(b"HEAD");
                bytes[0x130..0x138].copy_from_slice(&0x200u64.to_le_bytes());
                bytes.extend_from_slice(&fs::read(root)?);
                let input = temp.path().join("source.xcz");
                fs::write(&input, &bytes)?;
                let output = temp.path().join("output.xci");
                let record = ExpectedNca {
                    hash: Sha256::digest(&raw).into(),
                    size: raw.len() as u64,
                    title_id: None,
                };
                for staged in [false, true] {
                    let cancel = AtomicBool::new(false);
                    let run = |expected: &ExpectedNcas| {
                        if staged {
                            transform_xci_staged(
                                &input,
                                &output,
                                None,
                                Some((expected, None)),
                                &cancel,
                                &mut |_| {},
                                &mut |_| {},
                            )
                        } else {
                            streaming::transform_xci_streamed(
                                &input,
                                &output,
                                None,
                                Some((expected, None)),
                                &cancel,
                                &mut |_| {},
                                &mut |_| {},
                            )
                        }
                    };
                    let expected = ExpectedNcas::from([("opaque.nca".into(), record.clone())]);
                    run(&expected)?;
                    assert_eq!(read_member(&output, "opaque.nca")?, raw);
                    if mixed {
                        assert_eq!(read_member(&output, "direct.nca")?, raw);
                    }
                    let previous = fs::read(&output)?;
                    for wrong in [
                        ExpectedNca {
                            size: record.size + 1,
                            ..record.clone()
                        },
                        ExpectedNca {
                            hash: [0x71; 32],
                            ..record.clone()
                        },
                    ] {
                        let err = run(&ExpectedNcas::from([("opaque.nca".into(), wrong)]))
                            .expect_err("Opaque raw CNMT mismatch must not publish");
                        assert!(crate::integrity::is_mismatch(&err));
                        assert_eq!(fs::read(&output)?, previous);
                    }
                    assert_eq!(fs::read(&input)?, bytes);
                }
            }
        }
        Ok(())
    }

    #[test]
    fn xcz_raw_cnmt_validation_covers_mixed_and_unchanged_writers() -> Result<()> {
        for mixed in [false, true] {
            for staged in [false, true] {
                let temp = tempfile::tempdir()?;
                let original = vec![0x42; NCZ_HEADER_SIZE + 4096];
                let input = make_package(temp.path(), &original, mixed)?;
                let output = temp.path().join("output.xci");
                let record = ExpectedNca {
                    hash: Sha256::digest(&original).into(),
                    size: original.len() as u64,
                    title_id: None,
                };
                let mut expected = ExpectedNcas::from([("program.nca".into(), record.clone())]);
                let cancel = AtomicBool::new(false);
                let run = |expected: &ExpectedNcas| {
                    if staged {
                        transform_xci_staged(
                            &input,
                            &output,
                            None,
                            Some((expected, None)),
                            &cancel,
                            &mut |_| {},
                            &mut |_| {},
                        )
                    } else {
                        streaming::transform_xci_streamed(
                            &input,
                            &output,
                            None,
                            Some((expected, None)),
                            &cancel,
                            &mut |_| {},
                            &mut |_| {},
                        )
                    }
                };
                run(&expected)?;
                assert_eq!(read_member(&output, "Program.NCA")?, original);
                if mixed {
                    assert_eq!(read_member(&output, "packed.nca")?, original);
                } else if !staged {
                    assert_eq!(fs::read(&output)?, fs::read(&input)?);
                }
                let previous = fs::read(&output)?;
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
                    let error = run(&expected).expect_err("Invalid raw metadata must be rejected");
                    assert!(crate::integrity::is_mismatch(&error));
                    assert_eq!(fs::read(&output)?, previous);
                }
                expected.insert("program.nca".into(), record);
                let mut corrupted = original.clone();
                *corrupted.last_mut().unwrap() ^= 0x80;
                make_package(temp.path(), &corrupted, mixed)?;
                let error =
                    run(&expected).expect_err("Known raw content must match its CNMT digest");
                assert!(crate::integrity::is_mismatch(&error));
                assert_eq!(fs::read(&output)?, previous);
                expected.clear();
                run(&expected)?;
                assert_eq!(read_member(&output, "Program.NCA")?, corrupted);
                assert!(fs::read_dir(temp.path())?.all(|entry| {
                    !entry
                        .unwrap()
                        .file_name()
                        .to_string_lossy()
                        .starts_with("nsrp_xcz_")
                }));
            }
        }
        Ok(())
    }
}
