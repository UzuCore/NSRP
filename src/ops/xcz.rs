use crate::{
    formats::{
        hfs0::{self, Hfs0Index},
        nca::{NCA_NCZ_HEADER_SIZE, make_ncz_plan_from_reader},
        ncz_stream::{decompress_ncz_region_to_nca, write_nca_region_to_ncz_unhashed},
    },
    keys::KeySet,
    ops::ncz_integrity::{
        ExpectedNcas, NczVerification, copy_raw_member_verified, discover_expected_ncas,
        verify_decoded_ncz,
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
    let repaired = crate::ops::compress::repair_legacy_container_headers_count(
        &staged,
        true,
        hactool,
        prod_keys,
        cancel,
        &mut |p| progress(0.92 + p * 0.075),
        log,
    )?;
    // The historical XCI conversion header covers the entire root.
    // Recompute it after any verified header repair, before publication.
    if repaired > 0
        && let Some(base) = hfs0::find_xci_root_with_header_base(&staged)?.1
    {
        refresh_repaired_root_hash(&staged, base, cancel)?;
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

/// Recompute the existing converter's root digest after a staged header
/// repair. The header's declared hash extent, not physical file length,
/// determines the exact bytes to hash.
fn refresh_repaired_root_hash(path: &Path, header: u64, cancel: &AtomicBool) -> Result<()> {
    use byteorder::ReadBytesExt;
    let mut file = fs::OpenOptions::new().read(true).write(true).open(path)?;
    file.seek(SeekFrom::Start(header + 0x130))?;
    let _declared_root = file.read_u64::<LittleEndian>()?;
    let root_at = hfs0::find_xci_root(path)?.base;
    let mut left = file.read_u64::<LittleEndian>()?;
    anyhow::ensure!(
        root_at
            .checked_add(left)
            .is_some_and(|end| end <= file.metadata().map(|m| m.len()).unwrap_or(0)),
        "XCI root hash range invalid"
    );
    file.seek(SeekFrom::Start(root_at))?;
    let mut hash = Sha256::new();
    let mut buf = vec![0; 2 * 1024 * 1024];
    while left > 0 {
        anyhow::ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
        let n = left.min(buf.len() as u64) as usize;
        file.read_exact(&mut buf[..n])?;
        hash.update(&buf[..n]);
        left -= n as u64;
    }
    file.seek(SeekFrom::Start(header + 0x140))?;
    file.write_all(&hash.finalize())?;
    file.sync_all()?;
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
/// exactly which leaf extents they visit and refuse compressed leaves
/// outside that depth. Opaque raw leaves still need their known digest.
struct RestoreInventory {
    leaves: Vec<crate::ops::container::ContainerEntry>,
    direct: std::collections::HashSet<(u64, u64)>,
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
        let absolute = root
            .data_start
            .checked_add(partition.offset)
            .context("XCI partition offset overflow")?;
        if let Some(sub) =
            Hfs0Index::read_partition_index(source, absolute, partition.size, input_size)?
        {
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
    if let Some(entry) = leaves.iter().find(|entry| {
        crate::formats::name::ends_with_ascii_case(&entry.name, ".ncz")
            && !direct.contains(&(entry.offset, entry.size))
    }) {
        bail!(
            "Unsupported nested NCZ member cannot be restored safely: {}",
            entry.name
        );
    }
    Ok(RestoreInventory { leaves, direct })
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
    let (root, header_base) = hfs0::find_xci_root_with_header_base(input)?;
    let mut source = BufReader::with_capacity(8 * 1024 * 1024, file);
    if compress.is_none() {
        let inventory = validated_restore_entries(&mut source, input_size, &root, cancel)?;
        verify_opaque_restore_members(&mut source, &inventory, verification, cancel, log)?;
    }
    let out_parent = output.parent().unwrap_or_else(|| Path::new("."));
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
        match Hfs0Index::read_partition_index(&mut source, abs, entry.size, input_size)? {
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
                        let mut out =
                            BufWriter::with_capacity(8 * 1024 * 1024, File::create(&path)?);
                        let base_root = root_done;
                        let base_sub = sub_done;
                        let decoded = decompress_ncz_region_to_nca(
                            &mut source,
                            file_abs,
                            file_entry.size,
                            &mut out,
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
                        drop(out);
                        if let Some((expected, keys)) = verification
                            && let Some(record) = expected.get(&name.to_ascii_lowercase())
                        {
                            let mut stage =
                                fs::OpenOptions::new().read(true).write(true).open(&path)?;
                            let result = verify_decoded_ncz(
                                &mut source,
                                file_abs,
                                file_entry.size,
                                &mut stage,
                                0,
                                decoded,
                                record,
                                keys,
                                cancel,
                            )?;
                            if result != NczVerification::Exact {
                                log(format!("Verified historical NCZ: {name} ({result:?})"));
                            }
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
    let root_hash = sha256_file(&new_root)?;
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
        std::io::copy(&mut root_file, &mut out)?;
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
        let abs = root.data_start + partition.offset;
        let Some(sub) = Hfs0Index::read_partition_index(source, abs, partition.size, file_size)?
        else {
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
    let mut buffer = vec![0u8; 8 * 1024 * 1024];
    while remaining > 0 {
        if cancel.load(Ordering::Relaxed) {
            bail!("작업이 중단되었습니다");
        }
        let take = remaining.min(buffer.len() as u64) as usize;
        source.read_exact(&mut buffer[..take])?;
        output.write_all(&buffer[..take])?;
        remaining -= take as u64;
    }
    Ok(())
}

fn sha256_file(path: &Path) -> Result<[u8; 32]> {
    let mut file = BufReader::new(File::open(path)?);
    let mut hash = Sha256::new();
    let mut buffer = vec![0u8; 4 * 1024 * 1024];
    loop {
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
    fn xcz_restore_rejects_unreachable_ncz_in_both_writers_before_copying() -> Result<()> {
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
            let root = temp.path().join("root.hfs0");
            if placement == "root_leaf" {
                hfs0::build_from_paths_layout(
                    &[("root.ncz".into(), packed.clone())],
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
                let mut members = Vec::new();
                if placement == "direct_and_deep" {
                    // A direct NCZ would take the transform path, so the
                    // guard must cover more than unchanged-container copies.
                    members.push(("direct.ncz".into(), packed.clone()));
                }
                members.push(("nested".into(), nested));
                let secure = temp.path().join("secure.hfs0");
                hfs0::build_from_paths_layout(&members, &secure, 0x200, 1)?;
                hfs0::build_from_paths_layout(&[("secure".into(), secure)], &root, 0x200, 1)?;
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
            for staged in [false, true] {
                fs::write(&output, previous)?;
                let cancel = AtomicBool::new(false);
                let mut progressed = false;
                let result = if staged {
                    transform_xci_staged(
                        &input,
                        &output,
                        None,
                        None,
                        &cancel,
                        &mut |_| progressed = true,
                        &mut |_| {},
                    )
                } else {
                    streaming::transform_xci_streamed(
                        &input,
                        &output,
                        None,
                        None,
                        &cancel,
                        &mut |_| progressed = true,
                        &mut |_| {},
                    )
                };
                let error = result.expect_err("Unsupported NCZ was preserved in restored XCI");
                assert!(error.to_string().contains("Unsupported nested NCZ"));
                assert!(!progressed, "Unsupported layout started a payload copy");
                assert_eq!(fs::read(&output)?, previous);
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
