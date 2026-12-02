//! Direct nested HFS0 writer for XCI/XCZ conversion.
//! Only the final, automatically cleaned temporary output is materialized.
//! NCA/NCZ files and nested partitions are never staged separately.

use super::{XczOptions, XczStats, collect_xci_ticket_keys, replace_extension};
use crate::{
    formats::{
        hfs0::{self, Hfs0Index},
        nca::{NCA_NCZ_HEADER_SIZE, NczPlan, make_ncz_plan_from_reader},
        ncz_stream::{decompress_ncz_region_to_nca, write_nca_region_to_ncz_unhashed},
    },
    keys::KeySet,
    ops::ncz_integrity::{
        ExpectedNca, ExpectedNcas, NczVerification, copy_raw_member_verified,
        copy_raw_member_verified_with_progress, verify_decoded_ncz,
    },
};
use anyhow::{Context, Result, bail};
use byteorder::{LittleEndian, WriteBytesExt};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

const COPY_BUFFER: usize = 2 * 1024 * 1024;

fn copy_region<R: Read + Seek, W: Write>(
    source: &mut R,
    offset: u64,
    mut size: u64,
    output: &mut W,
    buffer: &mut [u8],
    cancel: &AtomicBool,
) -> Result<()> {
    source.seek(SeekFrom::Start(offset))?;
    while size > 0 {
        if cancel.load(Ordering::Relaxed) {
            bail!("작업이 중단되었습니다");
        }
        let count = size.min(buffer.len() as u64) as usize;
        source.read_exact(&mut buffer[..count])?;
        output.write_all(&buffer[..count])?;
        size -= count as u64;
    }
    Ok(())
}

fn sha256_range(
    file: &mut File,
    start: u64,
    size: u64,
    buffer: &mut [u8],
    cancel: &AtomicBool,
) -> Result<[u8; 32]> {
    let mut digest = Sha256::new();
    let mut remaining = size;
    file.seek(SeekFrom::Start(start))?;
    while remaining > 0 {
        if cancel.load(Ordering::Relaxed) {
            bail!("작업이 중단되었습니다");
        }
        let count = remaining.min(buffer.len() as u64) as usize;
        file.read_exact(&mut buffer[..count])?;
        digest.update(&buffer[..count]);
        remaining -= count as u64;
    }
    Ok(digest.finalize().into())
}

struct RawMemberCheck<'a> {
    offset: u64,
    size: u64,
    name: &'a str,
    record: &'a ExpectedNca,
}

/// Copy an unchanged container in physical order. Only its known NCA
/// regions are hashed; every prefix, gap and trailing byte stays intact.
/// Exact verification needs one payload read and one output write, rather
/// than rebuilding all partitions and then copying the original again.
#[allow(clippy::too_many_arguments)]
fn copy_unchanged_verified<R: Read + Seek, W: Read + Write + Seek>(
    source: &mut R,
    input_size: u64,
    out: &mut W,
    checks: &[RawMemberCheck<'_>],
    keys: Option<&KeySet>,
    scratch: &mut [u8],
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(f32),
    log: &mut dyn FnMut(String),
) -> Result<()> {
    let mut previous_end = 0;
    for check in checks {
        let end = check
            .offset
            .checked_add(check.size)
            .context("Unchanged XCI verification range overflow")?;
        anyhow::ensure!(
            check.offset >= previous_end && end <= input_size,
            "Unchanged XCI verification ranges overlap or exceed source"
        );
        previous_end = end;
    }
    let mut direct = BufWriter::with_capacity(0, out);
    let mut copied = 0u64;
    for check in checks {
        copy_raw_member_verified_with_progress(
            source,
            copied,
            check.offset - copied,
            &mut direct,
            None,
            None,
            scratch,
            cancel,
            &mut |done, _| progress((copied + done) as f32 / input_size.max(1) as f32 * 0.99),
        )?;
        let result = copy_raw_member_verified_with_progress(
            source,
            check.offset,
            check.size,
            &mut direct,
            Some(check.record),
            keys,
            scratch,
            cancel,
            &mut |done, _| progress((check.offset + done) as f32 / input_size.max(1) as f32 * 0.99),
        )?;
        if let Some(result) = result
            && result != NczVerification::Exact
        {
            log(format!(
                "Verified historical NCA: {} ({result:?})",
                check.name
            ));
        }
        copied = check.offset + check.size;
    }
    copy_raw_member_verified_with_progress(
        source,
        copied,
        input_size - copied,
        &mut direct,
        None,
        None,
        scratch,
        cancel,
        &mut |done, _| progress((copied + done) as f32 / input_size.max(1) as f32 * 0.99),
    )?;
    direct.flush()?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn transform_xci_streamed(
    input: &Path,
    output: &Path,
    mut compress: Option<(&mut KeySet, &XczOptions)>,
    verification: Option<(&ExpectedNcas, Option<&KeySet>)>,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(f32),
    log: &mut dyn FnMut(String),
) -> Result<XczStats> {
    anyhow::ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
    anyhow::ensure!(
        !crate::atomic_file::same_file(input, output)?,
        "XCI output aliases source"
    );
    let file = crate::atomic_file::open_stable_input(input)?;
    let stamp = crate::atomic_file::SourceStamp::capture(&file)?;
    let input_size = stamp.length;
    let (root, header_base) = hfs0::find_xci_root_with_header_base(input)?;
    let mut source = BufReader::with_capacity(COPY_BUFFER, file);
    let restore_inventory = if compress.is_none() {
        Some(super::validated_restore_entries(
            &mut source,
            input_size,
            &root,
            cancel,
        )?)
    } else {
        None
    };
    if let Some(inventory) = restore_inventory.as_ref()
        && inventory.requires_recursive
    {
        return restore_recursive(
            input,
            output,
            &mut source,
            &stamp,
            &root,
            header_base,
            inventory,
            verification,
            cancel,
            progress,
            log,
        );
    }
    let output_parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(output_parent)?;
    let mut temporary = tempfile::Builder::new()
        .prefix("nsrp_xcz_stream_")
        .tempfile_in(output_parent)
        .context("XCI 스트리밍 출력 임시파일 생성 실패")?;
    let mut scratch = vec![0u8; COPY_BUFFER];
    if let Some((keys, _)) = compress.as_mut() {
        collect_xci_ticket_keys(&mut source, input_size, &root, keys)?;
    }

    let mut stats = XczStats {
        input_size,
        ..Default::default()
    };
    // A gamecard can have no NCA that is compressible with the available
    // keys (or an XCZ can contain no NCZ). Rebuilding such a file would
    // normalize otherwise untouched headers, and then copying again would
    // waste multiple GiB of I/O. Inspect only the small nested headers first.
    let mut planned_changes = false;
    let mut inspected_ncas = 0usize;
    'partitions: for partition in &root.entries {
        if cancel.load(Ordering::Relaxed) {
            bail!("작업이 중단되었습니다");
        }
        let partition_abs = root
            .data_start
            .checked_add(partition.offset)
            .context("XCI partition offset overflow")?;
        let Some(sub) = Hfs0Index::read_partition_index(
            &mut source,
            partition_abs,
            partition.size,
            input_size,
        )?
        else {
            continue;
        };
        for entry in &sub.entries {
            if cancel.load(Ordering::Relaxed) {
                bail!("작업이 중단되었습니다");
            }
            let lower = entry.name.to_ascii_lowercase();
            if let Some((keys, _)) = compress.as_mut() {
                if !lower.ends_with(".nca") {
                    continue;
                }
                inspected_ncas += 1;
                if entry.size < NCA_NCZ_HEADER_SIZE as u64 {
                    continue;
                }
                let abs = sub
                    .data_start
                    .checked_add(entry.offset)
                    .context("XCI NCA offset overflow")?;
                let mut header = vec![0u8; NCA_NCZ_HEADER_SIZE];
                source.seek(SeekFrom::Start(abs))?;
                source.read_exact(&mut header)?;
                if make_ncz_plan_from_reader(&mut source, abs, entry.size, &header, keys).is_ok() {
                    planned_changes = true;
                    break 'partitions;
                }
            } else if lower.ends_with(".ncz") {
                planned_changes = true;
                break 'partitions;
            }
        }
    }
    if !planned_changes {
        let mut raw_checks = Vec::new();
        if let Some((expected, _)) = verification
            && !expected.is_empty()
        {
            // Use the same bounded leaf traversal as CNMT discovery. Raw
            // content inside a deeper HFS0 must not evade its known digest
            // merely because the direct transformer keeps that partition.
            for entry in restore_inventory
                .as_ref()
                .into_iter()
                .flat_map(|i| &i.leaves)
            {
                if let Some((name, record)) =
                    expected.get_key_value(&entry.name.to_ascii_lowercase())
                {
                    crate::ops::ncz_integrity::planned_decoded_size(
                        &mut source,
                        entry.offset,
                        entry.size,
                        false,
                        Some(record),
                        cancel,
                    )?;
                    raw_checks.push(RawMemberCheck {
                        offset: entry.offset,
                        size: entry.size,
                        name,
                        record,
                    });
                }
            }
        }
        crate::disk_space::ensure_disk_space(output_parent, input_size)?;
        let out = temporary.as_file_mut();
        raw_checks.sort_unstable_by_key(|check| check.offset);
        copy_unchanged_verified(
            &mut source,
            input_size,
            out,
            &raw_checks,
            verification.and_then(|(_, keys)| keys),
            &mut scratch,
            cancel,
            progress,
            log,
        )?;
        out.flush()?;
        if out.metadata()?.len() != input_size {
            bail!("Unchanged XCI copy size mismatch");
        }
        if cancel.load(Ordering::Relaxed) {
            bail!("작업이 중단되었습니다");
        }
        out.sync_all()?;
        crate::atomic_file::check_stable_input(input, source.get_ref(), &stamp)?;
        crate::atomic_file::ensure_distinct_output([input], output)?;
        anyhow::ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
        temporary
            .persist(output)
            .context("Unchanged XCI atomic output persistence failed")?;
        stats.nca_count = inspected_ncas;
        stats.output_size = fs::metadata(output)?.len();
        log("No NCA/NCZ was transformed; original XCI bytes preserved".to_owned());
        progress(1.0);
        return Ok(stats);
    }
    if let Some(inventory) = restore_inventory {
        super::verify_opaque_restore_members(&mut source, &inventory, verification, cancel, log)?;
    }
    let payload = root.entries.iter().map(|e| e.size).sum::<u64>().max(1);
    let mut root_done = 0u64;
    let root_names = root
        .entries
        .iter()
        .map(|entry| entry.name.clone())
        .collect::<Vec<_>>();
    // The decoder knows every output extent before it writes. Reserve the
    // exact nested HFS0 geometry (including the gamecard prefix) without
    // retaining every block table or allocating any reconstructed payload.
    let planned_root = if compress.is_none() {
        let mut partition_sizes = Vec::with_capacity(root.entries.len());
        for partition in &root.entries {
            anyhow::ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
            let absolute = root
                .data_start
                .checked_add(partition.offset)
                .context("XCI partition offset overflow")?;
            let size = match Hfs0Index::read_partition_index(
                &mut source,
                absolute,
                partition.size,
                input_size,
            )? {
                Some(sub) if !sub.entries.is_empty() => {
                    let mut names = Vec::with_capacity(sub.entries.len());
                    let mut lengths = Vec::with_capacity(sub.entries.len());
                    for entry in &sub.entries {
                        let is_ncz = entry.name.to_ascii_lowercase().ends_with(".ncz");
                        let name = if is_ncz {
                            replace_extension(&entry.name, "nca")
                        } else {
                            entry.name.clone()
                        };
                        let expected =
                            verification.and_then(|(map, _)| map.get(&name.to_ascii_lowercase()));
                        lengths.push(crate::ops::ncz_integrity::planned_decoded_size(
                            &mut source,
                            sub.data_start
                                .checked_add(entry.offset)
                                .context("XCI entry offset overflow")?,
                            entry.size,
                            is_ncz,
                            expected,
                            cancel,
                        )?);
                        names.push(name);
                    }
                    hfs0::planned_stream_length(&names, &lengths, 0x200, 1)?
                }
                _ => partition.size,
            };
            partition_sizes.push(size);
        }
        let size = hfs0::planned_stream_length(&root_names, &partition_sizes, 0x200, 1)?;
        crate::disk_space::ensure_disk_space(
            output_parent,
            root.base
                .checked_add(size)
                .context("XCI output length overflow")?,
        )?;
        Some(size)
    } else {
        None
    };
    let out = temporary.as_file_mut();
    // Keep the gamecard prefix unchanged. Only the root HFS0 and the three
    // gamecard size/hash fields are rewritten, as in the legacy packager.
    copy_region(&mut source, 0, root.base, out, &mut scratch, cancel)?;
    let root_size = hfs0::build_to_stream(
        &root_names,
        out,
        0x200,
        1,
        cancel,
        |partition_index, out| {
            let partition = &root.entries[partition_index];
            let partition_abs = root
                .data_start
                .checked_add(partition.offset)
                .context("XCI 파티션 오프셋 오버플로")?;
            match Hfs0Index::read_partition_index(
                &mut source,
                partition_abs,
                partition.size,
                input_size,
            )? {
                Some(sub) if !sub.entries.is_empty() => {
                    let mut plans = Vec::<Option<NczPlan>>::with_capacity(sub.entries.len());
                    let mut names = Vec::with_capacity(sub.entries.len());
                    for entry in &sub.entries {
                        if cancel.load(Ordering::Relaxed) {
                            bail!("작업이 중단되었습니다");
                        }
                        let mut name = entry.name.clone();
                        let mut plan = None;
                        let lower = entry.name.to_ascii_lowercase();
                        if let Some((keys, _)) = compress.as_mut() {
                            if lower.ends_with(".nca") {
                                stats.nca_count += 1;
                                let absolute = sub
                                    .data_start
                                    .checked_add(entry.offset)
                                    .context("XCI NCA 오프셋 오버플로")?;
                                let mut header =
                                    vec![0u8; entry.size.min(NCA_NCZ_HEADER_SIZE as u64) as usize];
                                source.seek(SeekFrom::Start(absolute))?;
                                source.read_exact(&mut header)?;
                                if header.len() >= NCA_NCZ_HEADER_SIZE
                                    && let Ok(candidate) = make_ncz_plan_from_reader(
                                        &mut source,
                                        absolute,
                                        entry.size,
                                        &header,
                                        keys,
                                    )
                                {
                                    name = replace_extension(&entry.name, "ncz");
                                    plan = Some(candidate);
                                }
                            }
                        } else if lower.ends_with(".ncz") {
                            name = replace_extension(&entry.name, "nca");
                        }
                        names.push(name);
                        plans.push(plan);
                    }
                    let sub_total = sub.entries.iter().map(|e| e.size).sum::<u64>().max(1);
                    let mut sub_done = 0u64;
                    hfs0::build_to_stream(&names, out, 0x200, 1, cancel, |entry_index, out| {
                        let entry = &sub.entries[entry_index];
                        let file_abs = sub
                            .data_start
                            .checked_add(entry.offset)
                            .context("XCI 파일 오프셋 오버플로")?;
                        let base_root = root_done;
                        let base_sub = sub_done;
                        if let Some(plan) = plans[entry_index].as_ref() {
                            let (_, options) = compress
                                .as_ref()
                                .context("NCZ plan present without compression options")?;
                            write_nca_region_to_ncz_unhashed(
                                &mut source,
                                file_abs,
                                entry.size,
                                plan,
                                out,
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
                                    let sub_progress = base_sub as f32 + entry.size as f32 * frac;
                                    let overall = base_root as f32
                                        + partition.size as f32
                                            * (sub_progress / sub_total as f32).min(1.0);
                                    progress((overall / payload as f32) * 0.95);
                                },
                            )?;
                            stats.ncz_count += 1;
                            log(format!("NCZ 압축: {}", entry.name));
                        } else if compress.is_none()
                            && entry.name.to_ascii_lowercase().ends_with(".ncz")
                        {
                            let start = out.stream_position()?;
                            let decoded = decompress_ncz_region_to_nca(
                                &mut source,
                                file_abs,
                                entry.size,
                                out,
                                cancel,
                                |cur, total| {
                                    let frac = if total == 0 {
                                        1.0
                                    } else {
                                        cur as f32 / total as f32
                                    };
                                    let sub_progress =
                                        base_sub as f32 + entry.size as f32 * frac.min(1.0);
                                    let overall = base_root as f32
                                        + partition.size as f32
                                            * (sub_progress / sub_total as f32).min(1.0);
                                    progress((overall / payload as f32) * 0.95);
                                },
                            )?;
                            if let Some((expected, keys)) = verification
                                && let Some(record) =
                                    expected.get(&names[entry_index].to_ascii_lowercase())
                            {
                                let result = verify_decoded_ncz(
                                    &mut source,
                                    file_abs,
                                    entry.size,
                                    out,
                                    start,
                                    decoded,
                                    record,
                                    keys,
                                    cancel,
                                )?;
                                if result != NczVerification::Exact {
                                    log(format!(
                                        "Verified historical NCZ: {} ({result:?})",
                                        entry.name
                                    ));
                                }
                            }
                            stats.ncz_count += 1;
                            log(format!("NCZ 해제: {}", entry.name));
                        } else if compress.is_none()
                            && let Some((expected, keys)) = verification
                            && let Some(record) =
                                expected.get(&names[entry_index].to_ascii_lowercase())
                        {
                            // Reuse the shared verifier without adding a
                            // second payload buffer to the direct writer.
                            let mut direct = BufWriter::with_capacity(0, &mut *out);
                            let result = copy_raw_member_verified(
                                &mut source,
                                file_abs,
                                entry.size,
                                &mut direct,
                                Some(record),
                                keys,
                                &mut scratch,
                                cancel,
                            )?;
                            direct.flush()?;
                            if let Some(result) = result
                                && result != NczVerification::Exact
                            {
                                log(format!(
                                    "Verified historical NCA: {} ({result:?})",
                                    entry.name
                                ));
                            }
                        } else {
                            copy_region(
                                &mut source,
                                file_abs,
                                entry.size,
                                out,
                                &mut scratch,
                                cancel,
                            )?;
                        }
                        sub_done = sub_done.saturating_add(entry.size);
                        Ok(())
                    })?;
                }
                _ => {
                    // Preserve opaque gamecard partitions byte-for-byte.
                    copy_region(
                        &mut source,
                        partition_abs,
                        partition.size,
                        out,
                        &mut scratch,
                        cancel,
                    )?;
                }
            }
            root_done = root_done.saturating_add(partition.size);
            progress((root_done as f32 / payload as f32) * 0.95);
            Ok(())
        },
    )?;
    anyhow::ensure!(
        planned_root.is_none_or(|size| size == root_size),
        "XCZ decoded HFS0 length differs from plan"
    );
    let root_hash = sha256_range(out, root.base, root_size, &mut scratch, cancel)?;
    if let Some(base) = header_base {
        out.seek(SeekFrom::Start(base + 0x138))?;
        out.write_u64::<LittleEndian>(root_size)?;
        out.seek(SeekFrom::Start(base + 0x118))?;
        let pages = (root.base + root_size) / 0x200;
        out.write_u32::<LittleEndian>(pages.min(u32::MAX as u64) as u32)?;
        out.seek(SeekFrom::Start(base + 0x140))?;
        out.write_all(&root_hash)?;
    }
    out.flush()?;
    if cancel.load(Ordering::Relaxed) {
        bail!("작업이 중단되었습니다");
    }
    let expected_length = root
        .base
        .checked_add(root_size)
        .context("XCI 크기 오버플로")?;
    if out.metadata()?.len() != expected_length {
        bail!("XCI 최종 길이 검증 실패");
    }
    if stats.ncz_count == 0 {
        // No NCA/NCZ payload changed. Rebuilding the HFS0 layout otherwise
        // normalizes existing hashes, padding and gamecard geometry fields,
        // making an unchanged XCI different even after an XCZ round trip.
        // Preserve *all* original bytes when there was no transformation.
        out.set_len(0)?;
        out.seek(SeekFrom::Start(0))?;
        copy_region(&mut source, 0, input_size, out, &mut scratch, cancel)?;
        out.flush()?;
        if out.metadata()?.len() != input_size {
            bail!("Unchanged XCI byte-preservation length mismatch");
        }
        log("No NCA/NCZ was transformed; original XCI bytes preserved".to_owned());
    }
    // Persist replaces an existing target atomically. Do not remove the old
    // output first: a failed rename (e.g. sharing violation) must leave it
    // intact. Temporary output is deleted automatically on earlier errors.
    out.sync_all()?;
    crate::atomic_file::check_stable_input(input, source.get_ref(), &stamp)?;
    crate::atomic_file::ensure_distinct_output([input], output)?;
    anyhow::ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
    temporary
        .persist(output)
        .context("XCI 결과파일 확정 실패")?;
    stats.output_size = fs::metadata(output)?.len();
    progress(1.0);
    Ok(stats)
}

#[path = "xcz_recursive.rs"]
mod recursive;
pub(super) use recursive::restore_recursive;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unchanged_verified_copy_preserves_gaps_and_reads_each_source_byte_once() -> Result<()> {
        use std::io::{self, Cursor};

        struct CountedReader {
            inner: Cursor<Vec<u8>>,
            bytes: usize,
        }
        impl Read for CountedReader {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                let count = self.inner.read(buffer)?;
                self.bytes += count;
                Ok(count)
            }
        }
        impl Seek for CountedReader {
            fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
                self.inner.seek(position)
            }
        }

        let title = "01006d901dbc6800";
        let mut keys = KeySet::default();
        keys.prod.insert("header_key".into(), (0..32u8).collect());
        let mut plain = vec![0u8; crate::formats::nca::NCA_XTS_HEADER_SIZE];
        plain[0x200..0x204].copy_from_slice(b"NCA3");
        plain[0x206] = 1;
        plain[0x300..0x340].fill(0x44);
        let mut raw = plain.clone();
        crate::crypto::nca_xts_transform(&mut raw, keys.prod_key("header_key").unwrap(), true)?;
        let mut retail = plain;
        retail[0x230..0x238].copy_from_slice(&hex::decode(title)?);
        retail[0x23f] = 1;
        retail[0x300..0x340].fill(0);
        crate::crypto::nca_xts_transform(&mut retail, keys.prod_key("header_key").unwrap(), true)?;
        let body: Vec<u8> = (0..64 * 1024 + 13).map(|i| (i % 251) as u8).collect();
        raw.extend_from_slice(&body);
        retail.extend_from_slice(&body);
        let another = vec![0x37u8; 8193];
        let prefix = [0xa5u8; 37];
        let mut input = prefix.to_vec();
        input.extend_from_slice(&raw);
        input.extend_from_slice(b"alignment gap");
        let second_at = input.len() as u64;
        input.extend_from_slice(&another);
        input.extend_from_slice(b"unrelated original tail");
        let second = ExpectedNca {
            hash: Sha256::digest(&another).into(),
            size: another.len() as u64,
            title_id: None,
        };
        for historical in [false, true] {
            let first = ExpectedNca {
                hash: Sha256::digest(if historical { &retail } else { &raw }).into(),
                size: raw.len() as u64,
                title_id: Some(title.into()),
            };
            let checks = [
                RawMemberCheck {
                    offset: prefix.len() as u64,
                    size: raw.len() as u64,
                    name: "first.nca",
                    record: &first,
                },
                RawMemberCheck {
                    offset: second_at,
                    size: another.len() as u64,
                    name: "second.nca",
                    record: &second,
                },
            ];
            let mut source = CountedReader {
                inner: Cursor::new(input.clone()),
                bytes: 0,
            };
            let mut output = Cursor::new(Vec::new());
            let cancel = AtomicBool::new(false);
            let mut values = Vec::new();
            let mut logs = Vec::new();
            copy_unchanged_verified(
                &mut source,
                input.len() as u64,
                &mut output,
                &checks,
                Some(&keys),
                &mut [0u8; 509],
                &cancel,
                &mut |value| values.push(value),
                &mut |line| logs.push(line),
            )?;
            assert_eq!(output.into_inner(), input);
            assert_eq!(source.bytes, input.len());
            assert!(values.windows(2).all(|pair| pair[0] <= pair[1]));
            assert_eq!(values.last().copied(), Some(0.99));
            assert_eq!(!logs.is_empty(), historical);

            source.inner.set_position(0);
            source.bytes = 0;
            let mut output = Cursor::new(Vec::new());
            assert!(
                copy_unchanged_verified(
                    &mut source,
                    input.len() as u64,
                    &mut output,
                    &checks,
                    Some(&keys),
                    &mut [0u8; 509],
                    &cancel,
                    &mut |value| {
                        if value > 0.2 {
                            cancel.store(true, Ordering::Relaxed);
                        }
                    },
                    &mut |_| {},
                )
                .is_err()
            );
            assert!(source.bytes < input.len());
        }
        Ok(())
    }

    #[test]
    fn unmodified_xci_xcz_roundtrip_retains_noncanonical_gamecard_header() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let payload = temp.path().join("payload.nca");
        fs::write(&payload, b"XCI payload remains byte-identical")?;
        let secure = temp.path().join("secure.hfs0");
        hfs0::build_from_paths_layout(&[("payload.nca".to_owned(), payload)], &secure, 0x200, 1)?;
        let root = temp.path().join("root.hfs0");
        hfs0::build_from_paths_layout(&[("secure".to_owned(), secure)], &root, 0x200, 1)?;

        let mut original = vec![0u8; 0x200];
        original[0x100..0x104].copy_from_slice(b"HEAD");
        original[0x118..0x11c].copy_from_slice(&0x5a1234u32.to_le_bytes());
        original[0x130..0x138].copy_from_slice(&0x200u64.to_le_bytes());
        original[0x138..0x140].copy_from_slice(&0x85u64.to_le_bytes());
        original[0x140..0x160].fill(0xa7);
        original.extend_from_slice(&fs::read(&root)?);
        let input = temp.path().join("source.xci");
        fs::write(&input, &original)?;

        let compressed = temp.path().join("source.xcz");
        let restored = temp.path().join("restored.xci");
        let cancel = AtomicBool::new(false);
        let mut keys = KeySet::default();
        let stats = transform_xci_streamed(
            &input,
            &compressed,
            Some((&mut keys, &XczOptions::default())),
            None,
            &cancel,
            &mut |_| {},
            &mut |_| {},
        )?;
        assert_eq!(stats.ncz_count, 0);
        assert_eq!(stats.nca_count, 1);
        assert_eq!(fs::read(&compressed)?, original);

        let stats = transform_xci_streamed(
            &compressed,
            &restored,
            None,
            None,
            &cancel,
            &mut |_| {},
            &mut |_| {},
        )?;
        assert_eq!(stats.ncz_count, 0);
        assert_eq!(fs::read(&restored)?, original);
        Ok(())
    }
}
