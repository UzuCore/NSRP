//! Fixed-layout Control NCA repack: no helper process or copied keys file.
//!
//! This module deliberately rejects changed file sizes, added/deleted files,
//! multiple NCA sections and uncommon crypto/layouts. Its narrow purpose is
//! native control.nacp edits; larger icon replacements and RomFS tree changes
//! go to the separate Rust full-rebuild path, which rejects unsupported
//! storage rather than invoking another program.

use crate::{
    crypto::{nca_ctr_xcrypt_range, nca_xts_transform},
    formats::nca::{NCA_XTS_HEADER_SIZE, decrypt_header, derive_section_key},
    keys::KeySet,
    memory_budget::{available_memory_bytes, try_zeroed},
    ops::native_fs::romfs_file_index,
};
use anyhow::{Context, Result, ensure};
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    fs,
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

pub(crate) const MAX_CONTROL_NCA: u64 = 64 * 1024 * 1024;
pub(crate) type IvfcLevel = (u64, u64, u32);

/// Build a new Control NCA with the same physical layout as the input.
/// Hash tables and encryption are updated; the original file is read-only.
/// A new output is atomically published only when all checks succeed.
pub fn repack_control_same_size(
    source: &Path,
    updated_romfs: &Path,
    output: &Path,
    keys: &KeySet,
    cancel: &AtomicBool,
) -> Result<usize> {
    let len = fs::metadata(source)?.len();
    ensure!(
        (NCA_XTS_HEADER_SIZE as u64..=MAX_CONTROL_NCA).contains(&len),
        "Control NCA is outside the native repack size limit"
    );
    ensure!(
        !output.exists(),
        "Native repack refuses to overwrite an NCA"
    );
    let mut contents = fs::read(source)?;
    let info = decrypt_header(&contents[..NCA_XTS_HEADER_SIZE], keys)?;
    ensure!(info.content_type == 2, "NCA is not Control content");
    ensure!(
        info.sections.len() == 1,
        "Multisection Control requires full repack"
    );
    let section = &info.sections[0];
    ensure!(section.encryption_type == 3, "Unsupported Control crypto");
    let start = usize::try_from(section.offset)?;
    let end = usize::try_from(
        section
            .offset
            .checked_add(section.size)
            .context("Control section overflow")?,
    )?;
    ensure!(end <= contents.len(), "Control section outside source NCA");

    let fs_offset = 0x400 + section.index * 0x200;
    let mut header = info.decrypted_header.clone();
    let mut fs_header = header[fs_offset..fs_offset + 0x200].to_vec();
    ensure!(
        (fs_header[2], fs_header[3], fs_header[4]) == (0, 3, 3)
            && &fs_header[8..12] == b"IVFC"
            && fs_header[5] == 0
            && fs_header[0x100..0x140].iter().all(|b| *b == 0)
            && fs_header[0x148..0x200].iter().all(|b| *b == 0),
        "Unsupported Control filesystem layout"
    );
    let hash_offset = 0x280 + section.index * 0x20;
    let old_fs_hash: [u8; 32] = Sha256::digest(&fs_header).into();
    ensure!(
        header[hash_offset..hash_offset + 32] == old_fs_hash,
        "Original filesystem header SHA-256 is invalid"
    );

    let key = derive_section_key(&info, keys)?;
    // Decrypt the private input buffer in place instead of retaining another
    // full-size copy of the Control section. No source file is modified.
    let plain = &mut contents[start..end];
    nca_ctr_xcrypt_range(plain, &key, &section.counter, section.offset)?;
    let levels = ivfc_levels(&fs_header, plain.len() as u64)?;
    ensure!(
        verify_ivfc(plain, &fs_header, &levels)?,
        "Original Control IVFC hashes are invalid"
    );
    let bottom = *levels.last().context("IVFC has no RomFS level")?;
    let files = romfs_file_index(plain, bottom.0, bottom.1)?;
    let mut allowed = HashSet::new();
    let mut modified_count = 0usize;
    let mut scratch = [0u8; 64 * 1024];
    for (relative, offset, size, _) in &files {
        ensure!(!cancel.load(Ordering::Relaxed), "작업이 중단되었습니다");
        allowed.insert(relative.to_string_lossy().replace('\\', "/").to_lowercase());
        let mut updated = fs::File::open(updated_romfs.join(relative))
            .with_context(|| format!("Control file missing: {}", relative.display()))?;
        ensure!(
            updated.metadata()?.len() == *size,
            "Control RomFS file size changed"
        );
        let start = usize::try_from(*offset)?;
        let end = start
            .checked_add(usize::try_from(*size)?)
            .context("Control file offset overflow")?;
        ensure!(end <= plain.len(), "Control file outside decrypted section");
        let mut changed = false;
        for chunk in plain[start..end].chunks_mut(scratch.len()) {
            ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
            let bytes = &mut scratch[..chunk.len()];
            updated.read_exact(bytes)?;
            if chunk != bytes {
                chunk.copy_from_slice(bytes);
                changed = true;
            }
        }
        ensure!(
            updated.read(&mut scratch[..1])? == 0,
            "Control RomFS file size changed"
        );
        modified_count += usize::from(changed);
    }
    let mut directory_files = 0usize;
    for entry in walkdir::WalkDir::new(updated_romfs).follow_links(false) {
        let entry = entry?;
        ensure!(
            !entry.file_type().is_symlink(),
            "Symlinks are forbidden in Control repack"
        );
        if !entry.file_type().is_file() {
            continue;
        }
        let relative = entry
            .path()
            .strip_prefix(updated_romfs)?
            .to_string_lossy()
            .replace('\\', "/")
            .to_lowercase();
        ensure!(
            allowed.contains(&relative),
            "Unexpected file in Control RomFS"
        );
        directory_files += 1;
    }
    ensure!(
        directory_files == files.len(),
        "Control RomFS entries differ from source"
    );
    ensure!(modified_count > 0, "No Control files changed");

    rebuild_ivfc(plain, &mut fs_header, &levels, cancel)?;
    let new_fs_hash: [u8; 32] = Sha256::digest(&fs_header).into();
    header[fs_offset..fs_offset + 0x200].copy_from_slice(&fs_header);
    header[hash_offset..hash_offset + 32].copy_from_slice(&new_fs_hash);
    let header_key = keys
        .prod_key("header_key")
        .context("header_key unavailable")?;
    nca_xts_transform(&mut header, header_key, true)?;
    nca_ctr_xcrypt_range(plain, &key, &section.counter, section.offset)?;
    contents[..NCA_XTS_HEADER_SIZE].copy_from_slice(&header);
    let parent = output.parent().context("NCA output parent missing")?;
    fs::create_dir_all(parent)?;
    let mut staged = tempfile::NamedTempFile::new_in(parent)?;
    staged.write_all(&contents)?;
    staged.flush()?;
    staged.persist_noclobber(output)?;
    Ok(modified_count)
}

fn u32le(data: &[u8], at: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        data.get(at..at + 4)
            .context("IVFC u32 truncated")?
            .try_into()?,
    ))
}
fn u64le(data: &[u8], at: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(
        data.get(at..at + 8)
            .context("IVFC u64 truncated")?
            .try_into()?,
    ))
}

pub(crate) fn ivfc_levels(header: &[u8], storage_len: u64) -> Result<Vec<IvfcLevel>> {
    let count = u32le(header, 0x14)?;
    ensure!((2..=7).contains(&count), "Unsupported IVFC level count");
    let mut levels = Vec::new();
    for i in 0..count - 1 {
        let at = 0x18 + (i as usize) * 0x18;
        let offset = u64le(header, at)?;
        let size = u64le(header, at + 8)?;
        let block_log = u32le(header, at + 16)?;
        ensure!(
            size > 0
                && (9..=20).contains(&block_log)
                && offset.checked_add(size).is_some_and(|v| v <= storage_len),
            "IVFC region geometry invalid"
        );
        levels.push((offset, size, block_log));
    }
    Ok(levels)
}

// LibHac IntegrityVerificationStorage pads the final partial IVFC block,
// but complete blocks need neither a copy nor zero-initialization.
fn ivfc_padded_digest(bytes: &[u8], block: usize) -> [u8; 32] {
    debug_assert!(bytes.len() <= block);
    if bytes.len() == block {
        return Sha256::digest(bytes).into();
    }
    const ZEROS: [u8; 4096] = [0; 4096];
    let mut hash = Sha256::new();
    hash.update(bytes);
    let mut remaining = block - bytes.len();
    while remaining != 0 {
        let n = remaining.min(ZEROS.len());
        hash.update(&ZEROS[..n]);
        remaining -= n;
    }
    hash.finalize().into()
}

pub(crate) fn verify_ivfc(section: &[u8], header: &[u8], levels: &[IvfcLevel]) -> Result<bool> {
    let top = levels[0];
    let off = usize::try_from(top.0)?;
    let end = usize::try_from(top.0 + top.1)?;
    let master: [u8; 32] = Sha256::digest(&section[off..end]).into();
    if header[0xc8..0xe8] != master {
        return Ok(false);
    }
    for i in 1..levels.len() {
        let (child_off, child_len, log) = levels[i];
        let (parent_off, parent_len, _) = levels[i - 1];
        let block = 1u64 << log;
        let count = child_len.div_ceil(block);
        if count.checked_mul(32).is_none_or(|size| size > parent_len) {
            return Ok(false);
        }
        for j in 0..count {
            let start = usize::try_from(child_off + j * block)?;
            let bytes = usize::try_from(block.min(child_len - j * block))?;
            let hash = ivfc_padded_digest(&section[start..start + bytes], block as usize);
            let at = usize::try_from(parent_off + j * 32)?;
            if section[at..at + 32] != hash {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

// Keep memory independent of the archive length. Reading a window of
// parent digests first allows the child data to be consumed sequentially;
// alternating between distant parent/child offsets every MiB invalidated
// buffered readers and their cursor-local crypto state.
const IVFC_READ_BATCH: usize = 2 * 1024 * 1024;
const IVFC_HASH_WINDOW: usize = 1024 * 1024;
const IVFC_PARALLEL_MIN_BYTES: u64 = 64 * 1024 * 1024;
const IVFC_BATCH_PARALLEL_MIN_BYTES: u64 = 512 * 1024 * 1024;

fn ivfc_batch_hash_enabled(bytes: u64, available: usize, cpus: usize) -> bool {
    bytes >= IVFC_BATCH_PARALLEL_MIN_BYTES && available >= 128 * 1024 * 1024 && cpus >= 4
}

// Keep one sequential source cursor and parallelize only independent digests
// within the already-read batch. No duplicate reads or source handles.
fn ivfc_batch_hash_workers(bytes: u64, available: usize, cpus: usize) -> usize {
    if !ivfc_batch_hash_enabled(bytes, available, cpus) {
        0
    } else if bytes >= (1u64 << 30) && available >= 512 * 1024 * 1024 && cpus >= 6 {
        4
    } else {
        2
    }
}

fn ivfc_batch_hash_pool(bytes: u64) -> Option<&'static rayon::ThreadPool> {
    // Most parent levels and small NCAs never use the digest pool.
    // Avoid querying system headroom and CPU count for every one.
    if bytes < IVFC_BATCH_PARALLEL_MIN_BYTES {
        return None;
    }
    static TWO: OnceLock<Option<rayon::ThreadPool>> = OnceLock::new();
    static FOUR: OnceLock<Option<rayon::ThreadPool>> = OnceLock::new();
    let workers = ivfc_batch_hash_workers(bytes, available_memory_bytes(), num_cpus::get());
    let pool = match workers {
        2 => &TWO,
        4 => &FOUR,
        _ => return None,
    };
    pool.get_or_init(|| {
        rayon::ThreadPoolBuilder::new()
            .num_threads(workers)
            .thread_name(move |i| format!("nsrp-ivfc-hash-{workers}-{i}"))
            .build()
            .ok()
    })
    .as_ref()
}

fn checked_ivfc_levels(header: &[u8], storage_len: u64) -> Result<Vec<IvfcLevel>> {
    ensure!(
        header.len() == 0x200 && &header[8..12] == b"IVFC",
        "Invalid IVFC header"
    );
    let levels = ivfc_levels(header, storage_len)?;
    let mut extents = levels
        .iter()
        .map(|(off, size, _)| (*off, off + size))
        .collect::<Vec<_>>();
    extents.sort_unstable();
    ensure!(
        extents.windows(2).all(|w| w[0].1 <= w[1].0),
        "Overlapping IVFC levels"
    );
    let master_size = u32le(header, 0x10)?;
    ensure!(
        matches!(master_size, 0 | 32) && header[0xc8..0xe8].iter().any(|&b| b != 0),
        "IVFC master hash unavailable"
    );
    // Check every parent before the first source read, including small
    // levels. The streaming verifier never consumes unchecked geometry.
    for pair in levels.windows(2) {
        let count = pair[1].1.div_ceil(1u64 << pair[1].2);
        ensure!(
            count.checked_mul(32).is_some_and(|n| n <= pair[0].1),
            "IVFC parent coverage incomplete"
        );
    }
    Ok(levels)
}

fn verify_ivfc_master<R: Read + Seek>(
    reader: &mut R,
    header: &[u8],
    top: IvfcLevel,
    cancel: &AtomicBool,
) -> Result<()> {
    let (offset, size, _) = top;
    let mut data =
        try_zeroed::<u8>(IVFC_READ_BATCH.min(usize::try_from(size).unwrap_or(IVFC_READ_BATCH)))?;
    let mut hash = Sha256::new();
    reader.seek(SeekFrom::Start(offset))?;
    let mut left = size;
    while left != 0 {
        ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
        let n = left.min(data.len() as u64) as usize;
        reader.read_exact(&mut data[..n])?;
        hash.update(&data[..n]);
        left -= n as u64;
    }
    crate::integrity::require_match(
        hash.finalize().as_slice() == &header[0xc8..0xe8],
        "IVFC master digest mismatch",
    )?;
    Ok(())
}

fn verify_ivfc_block_range<R: Read + Seek>(
    reader: &mut R,
    parent: IvfcLevel,
    child: IvfcLevel,
    start: u64,
    end: u64,
    cancel: &AtomicBool,
    peer_abort: Option<&AtomicBool>,
    batch_pool: Option<&rayon::ThreadPool>,
) -> Result<()> {
    // A peer failure is only an early exit from this worker; the
    // originating error is retained by the parent scope.
    let should_continue = || -> Result<bool> {
        ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
        Ok(!peer_abort.is_some_and(|flag| flag.load(Ordering::Relaxed)))
    };
    if !should_continue()? {
        return Ok(());
    }
    let (child_at, child_size, log) = child;
    let block = 1usize << log;
    let count = child_size.div_ceil(block as u64);
    ensure!(
        start <= end && end <= count,
        "IVFC verification range out of bounds"
    );
    if start == end {
        return Ok(());
    }
    // Only the dedicated bounded digest path for large child levels
    // gets a larger read batch. BKTR multi-reader and low-memory paths
    // retain the original bounded scratch.
    let read_batch = if batch_pool.is_some() && child_size >= IVFC_BATCH_PARALLEL_MIN_BYTES {
        IVFC_READ_BATCH * 2
    } else {
        IVFC_READ_BATCH
    };
    let per_batch = read_batch / block;
    let mut data = try_zeroed::<u8>((end - start).min(per_batch as u64) as usize * block)?;
    let max_hashes = (IVFC_HASH_WINDOW / 32) as u64;
    let mut expected = try_zeroed::<u8>((end - start).min(max_hashes) as usize * 32)?;
    let mut index = start;
    while index < end {
        if !should_continue()? {
            return Ok(());
        }
        let window = (end - index).min(max_hashes);
        reader.seek(SeekFrom::Start(parent.0 + index * 32))?;
        reader.read_exact(&mut expected[..window as usize * 32])?;
        reader.seek(SeekFrom::Start(child_at + index * block as u64))?;
        let mut local = 0u64;
        while local < window {
            if !should_continue()? {
                return Ok(());
            }
            let blocks = (window - local).min(per_batch as u64) as usize;
            let padded = blocks * block;
            let offset = (index + local) * block as u64;
            let n = (child_size - offset).min(padded as u64) as usize;
            reader.read_exact(&mut data[..n])?;
            if !should_continue()? {
                return Ok(());
            }
            data[n..padded].fill(0);
            let hash_begin = local as usize * 32;
            let digests = expected[hash_begin..hash_begin + blocks * 32]
                .as_chunks::<32>()
                .0;
            if let Some(pool) = batch_pool.filter(|_| padded >= 1024 * 1024 && blocks >= 2) {
                pool.install(|| {
                    data[..padded]
                        .par_chunks_exact(block)
                        .zip(digests.par_iter())
                        .try_for_each(|(bytes, digest)| -> Result<()> {
                            if !should_continue()? {
                                return Ok(());
                            }
                            crate::integrity::require_match(
                                Sha256::digest(bytes).as_slice() == digest,
                                "IVFC child block digest mismatch",
                            )?;
                            Ok(())
                        })
                })?;
            } else {
                for (bytes, digest) in data[..padded].chunks_exact(block).zip(digests) {
                    if !should_continue()? {
                        return Ok(());
                    }
                    crate::integrity::require_match(
                        Sha256::digest(bytes).as_slice() == digest,
                        "IVFC child block digest mismatch",
                    )?;
                }
            }
            local += blocks as u64;
        }
        index += window;
    }
    ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
    Ok(())
}

/// Authenticate every byte of the same unsalted hierarchy as before,
/// with bounded buffers and sequential child reads per digest window.
pub(crate) fn verify_ivfc_reader<R: Read + Seek>(
    reader: &mut R,
    header: &[u8],
    storage_len: u64,
    cancel: &AtomicBool,
) -> Result<()> {
    ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
    let levels = checked_ivfc_levels(header, storage_len)?;
    verify_ivfc_master(reader, header, levels[0], cancel)?;
    for pair in levels.windows(2) {
        verify_ivfc_block_range(
            reader,
            pair[0],
            pair[1],
            0,
            pair[1].1.div_ceil(1u64 << pair[1].2),
            cancel,
            None,
            ivfc_batch_hash_pool(pair[1].1),
        )?;
    }
    ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
    Ok(())
}

fn ivfc_worker_count(requested: usize, available: usize) -> usize {
    // Include scratch, reader buffering and crypto state in the estimate.
    const PER_WORKER: usize = IVFC_READ_BATCH + IVFC_HASH_WINDOW + 2 * 1024 * 1024;
    requested
        .clamp(1, 4)
        .min((available / 16 / PER_WORKER).max(1))
}

/// Independent cursors verify disjoint contiguous child-block ranges.
/// Keep each parent level fully verified before trusting its digests;
/// small levels remain serial and workers are bounded to four. This does
/// not change hash semantics, coverage, padding or publication rules.
pub(crate) fn verify_ivfc_reader_parallel<R, F>(
    reader: &mut R,
    header: &[u8],
    storage_len: u64,
    cancel: &AtomicBool,
    workers: usize,
    create_reader: F,
) -> Result<()>
where
    R: Read + Seek + Send,
    F: Fn() -> Result<R> + Sync,
{
    ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
    let levels = checked_ivfc_levels(header, storage_len)?;
    let workers = ivfc_worker_count(workers, available_memory_bytes());
    verify_ivfc_master(reader, header, levels[0], cancel)?;
    for pair in levels.windows(2) {
        let parent = pair[0];
        let child = pair[1];
        let count = child.1.div_ceil(1u64 << child.2);
        if workers < 2 || child.1 < IVFC_PARALLEL_MIN_BYTES {
            verify_ivfc_block_range(reader, parent, child, 0, count, cancel, None, None)?;
            continue;
        }
        let per_worker = count.div_ceil(workers as u64);
        let peer_abort = AtomicBool::new(false);
        std::thread::scope(|scope| -> Result<()> {
            let mut jobs = Vec::with_capacity(workers);
            let mut first_error = None;
            for i in 0..workers {
                let start = i as u64 * per_worker;
                let end = count.min(start + per_worker);
                if start >= end {
                    break;
                }
                let factory = &create_reader;
                let peer_abort = &peer_abort;
                let spawned = std::thread::Builder::new()
                    .name(format!("nsrp-ivfc-{i}"))
                    .spawn_scoped(scope, move || {
                        let result = (|| -> Result<()> {
                            if peer_abort.load(Ordering::Relaxed) {
                                return Ok(());
                            }
                            let mut local = factory()?;
                            verify_ivfc_block_range(
                                &mut local,
                                parent,
                                child,
                                start,
                                end,
                                cancel,
                                Some(peer_abort),
                                None,
                            )
                        })();
                        if result.is_err() {
                            peer_abort.store(true, Ordering::Relaxed);
                        }
                        result
                    });
                match spawned {
                    Ok(job) => jobs.push(job),
                    Err(error) => {
                        peer_abort.store(true, Ordering::Relaxed);
                        first_error =
                            Some(anyhow::Error::new(error).context("IVFC worker creation failed"));
                        break;
                    }
                }
            }
            for job in jobs {
                let result = job
                    .join()
                    .map_err(|_| anyhow::anyhow!("IVFC verification worker panicked"))
                    .and_then(|r| r);
                if let Err(error) = result
                    && first_error.is_none()
                {
                    first_error = Some(error);
                }
            }
            first_error.map_or(Ok(()), Err)
        })?;
    }
    ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
    Ok(())
}

pub(crate) fn rebuild_ivfc(
    section: &mut [u8],
    header: &mut [u8],
    levels: &[IvfcLevel],
    cancel: &AtomicBool,
) -> Result<()> {
    for i in (1..levels.len()).rev() {
        let (child_off, child_len, log) = levels[i];
        let (parent_off, parent_len, _) = levels[i - 1];
        let block = 1u64 << log;
        let count = child_len.div_ceil(block);
        ensure!(
            count.checked_mul(32).is_some_and(|v| v <= parent_len),
            "IVFC parent hash level is too small"
        );
        for j in 0..count {
            ensure!(!cancel.load(Ordering::Relaxed), "작업이 중단되었습니다");
            let start = usize::try_from(child_off + j * block)?;
            let bytes = usize::try_from(block.min(child_len - j * block))?;
            let hash = ivfc_padded_digest(&section[start..start + bytes], block as usize);
            let at = usize::try_from(parent_off + j * 32)?;
            section[at..at + 32].copy_from_slice(&hash);
        }
    }
    let top = levels[0];
    let start = usize::try_from(top.0)?;
    let end = usize::try_from(top.0 + top.1)?;
    let master: [u8; 32] = Sha256::digest(&section[start..end]).into();
    header[0xc8..0xe8].copy_from_slice(&master);
    Ok(())
}

#[cfg(test)]
mod stage399_tests {
    use super::*;
    use std::{
        fs::File,
        io,
        sync::{Arc, atomic::AtomicU64},
        time::Instant,
    };

    #[test]
    fn stage5050_ivfc_pressure_and_peer_abort_do_not_read_unverified_storage() -> Result<()> {
        assert_eq!(ivfc_worker_count(16, usize::MAX), 4);
        assert_eq!(ivfc_worker_count(16, 32 * 1024 * 1024), 1);
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("data.bin");
        fs::write(&path, vec![0; 1024])?;
        let counts = Arc::new(Counters::default());
        let mut reader = Counted::open(&path, counts.clone(), None)?;
        let peer = AtomicBool::new(true);
        let cancel = AtomicBool::new(false);
        verify_ivfc_block_range(
            &mut reader,
            (0, 32, 9),
            (512, 512, 9),
            0,
            1,
            &cancel,
            Some(&peer),
            None,
        )?;
        assert_eq!(counts.bytes.load(Ordering::Relaxed), 0);
        assert_eq!(counts.seeks.load(Ordering::Relaxed), 0);
        assert!(
            verify_ivfc_block_range(
                &mut reader,
                (0, 32, 9),
                (512, 512, 9),
                0,
                1,
                &cancel,
                None,
                None
            )
            .is_err()
        );
        cancel.store(true, Ordering::Relaxed);
        assert!(
            verify_ivfc_block_range(
                &mut reader,
                (0, 32, 9),
                (512, 512, 9),
                0,
                1,
                &cancel,
                Some(&peer),
                None,
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn stage5580_ivfc_batch_hash_policy_and_corruption() -> Result<()> {
        const MIB: usize = 1024 * 1024;
        assert!(!ivfc_batch_hash_enabled(512 * MIB as u64 - 1, 128 * MIB, 4));
        assert!(!ivfc_batch_hash_enabled(512 * MIB as u64, 128 * MIB - 1, 4));
        assert!(!ivfc_batch_hash_enabled(512 * MIB as u64, 128 * MIB, 3));
        assert!(ivfc_batch_hash_enabled(512 * MIB as u64, 128 * MIB, 4));
        assert_eq!(ivfc_batch_hash_workers(512 * MIB as u64, 128 * MIB, 4), 2);
        assert_eq!(ivfc_batch_hash_workers(1024 * MIB as u64, 512 * MIB, 6), 4);
        assert_eq!(
            ivfc_batch_hash_workers(1024 * MIB as u64, 512 * MIB - 1, 6),
            2
        );
        assert_eq!(ivfc_batch_hash_workers(1024 * MIB as u64, 512 * MIB, 5), 2);
        assert_eq!(
            ivfc_batch_hash_workers(512 * MIB as u64 - 1, usize::MAX, 12),
            0
        );
        let block = 4096usize;
        let child_offset = 64 * 1024usize;
        let size = 2 * MIB + 123;
        let count = size.div_ceil(block);
        let mut image = vec![0; child_offset + size];
        for (i, b) in image[child_offset..].iter_mut().enumerate() {
            *b = ((i * 17 + i / 257) % 251) as u8;
        }
        for i in 0..count {
            let at = child_offset + i * block;
            let end = (at + block).min(image.len());
            let mut padded = vec![0; block];
            padded[..end - at].copy_from_slice(&image[at..end]);
            let digest = Sha256::digest(&padded);
            image[i * 32..(i + 1) * 32].copy_from_slice(&digest);
        }
        let parent = (0, (count * 32) as u64, 12);
        let child = (child_offset as u64, size as u64, 12);
        let cancel = AtomicBool::new(false);
        let pool = rayon::ThreadPoolBuilder::new().num_threads(2).build()?;
        for choice in [None, Some(&pool)] {
            verify_ivfc_block_range(
                &mut io::Cursor::new(&image),
                parent,
                child,
                0,
                count as u64,
                &cancel,
                None,
                choice,
            )?;
        }
        // A block in the full parallel batch and the final partial block
        // must both fail, with no weakening of digest or padding semantics.
        for at in [child_offset + 17, image.len() - 1, 7] {
            image[at] ^= 0xff;
            assert!(
                verify_ivfc_block_range(
                    &mut io::Cursor::new(&image),
                    parent,
                    child,
                    0,
                    count as u64,
                    &cancel,
                    None,
                    Some(&pool),
                )
                .is_err()
            );
            image[at] ^= 0xff;
        }
        cancel.store(true, Ordering::Relaxed);
        assert!(
            verify_ivfc_block_range(
                &mut io::Cursor::new(&image),
                parent,
                child,
                0,
                count as u64,
                &cancel,
                None,
                Some(&pool),
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn stage4244_ivfc_padded_digest_matches_full_zero_buffer() {
        for log in 9..=20 {
            let block = 1usize << log;
            for size in [0, 1, block / 2, block - 1, block] {
                let data = vec![0x53; size];
                let mut reference = data.clone();
                reference.resize(block, 0);
                assert_eq!(
                    ivfc_padded_digest(&data, block),
                    Sha256::digest(&reference)[..]
                );
            }
        }
    }

    #[derive(Default)]
    struct Counters {
        seeks: AtomicU64,
        bytes: AtomicU64,
    }
    struct Counted {
        file: File,
        counters: Arc<Counters>,
        fault: Option<u64>,
        position: u64,
    }
    impl Counted {
        fn open(path: &Path, counters: Arc<Counters>, fault: Option<u64>) -> Result<Self> {
            Ok(Self {
                file: File::open(path)?,
                counters,
                fault,
                position: 0,
            })
        }
    }
    impl Read for Counted {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.file.read(buf)?;
            self.counters.bytes.fetch_add(n as u64, Ordering::Relaxed);
            if let Some(at) = self.fault
                && at >= self.position
                && at - self.position < n as u64
            {
                buf[(at - self.position) as usize] ^= 1;
            }
            self.position += n as u64;
            Ok(n)
        }
    }
    impl Seek for Counted {
        fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
            self.counters.seeks.fetch_add(1, Ordering::Relaxed);
            self.position = self.file.seek(position)?;
            Ok(self.position)
        }
    }
    // Independent performance baseline for the previous alternating
    // parent/child 1 MiB read strategy. The exact same digests are checked.
    fn alternating<R: Read + Seek>(
        r: &mut R,
        h: &[u8],
        size: u64,
        cancel: &AtomicBool,
    ) -> Result<()> {
        let levels = checked_ivfc_levels(h, size)?;
        verify_ivfc_master(r, h, levels[0], cancel)?;
        for pair in levels.windows(2) {
            let (parent, _, _) = pair[0];
            let (child, len, log) = pair[1];
            let block = 1usize << log;
            let count = len.div_ceil(block as u64);
            let per = 1024 * 1024 / block;
            let mut data = vec![0; per * block];
            let mut hashes = vec![0; per * 32];
            let mut i = 0;
            while i < count {
                let n = (count - i).min(per as u64) as usize;
                let padded = n * block;
                let off = i * block as u64;
                let bytes = (len - off).min(padded as u64) as usize;
                r.seek(SeekFrom::Start(child + off))?;
                r.read_exact(&mut data[..bytes])?;
                data[bytes..padded].fill(0);
                r.seek(SeekFrom::Start(parent + i * 32))?;
                r.read_exact(&mut hashes[..n * 32])?;
                for (chunk, digest) in data[..padded]
                    .chunks_exact(block)
                    .zip(hashes[..n * 32].as_chunks::<32>().0)
                {
                    ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
                    crate::integrity::require_match(
                        Sha256::digest(chunk).as_slice() == digest,
                        "baseline digest mismatch",
                    )?;
                }
                i += n as u64;
            }
        }
        Ok(())
    }

    #[test]
    #[ignore = "independent 128 MiB synthetic IVFC benchmark"]
    fn stage399_ivfc_window_parallel_matches_independent_reference() -> Result<()> {
        let root = std::env::current_dir()?.join("_qa/stage399_ivfc_reference");
        let path = root.join("storage.bin");
        let h = fs::read(root.join("fs.bin"))?;
        let size = fs::metadata(&path)?.len();
        let cancel = AtomicBool::new(false);
        let levels = checked_ivfc_levels(&h, size)?;
        let mut results = Vec::new();
        for workers in [0, 1, 2, 4] {
            let c = Arc::new(Counters::default());
            let mut reader = Counted::open(&path, c.clone(), None)?;
            let t = Instant::now();
            if workers == 0 {
                alternating(&mut reader, &h, size, &cancel)?;
            } else if workers == 1 {
                verify_ivfc_reader(&mut reader, &h, size, &cancel)?;
            } else {
                verify_ivfc_reader_parallel(&mut reader, &h, size, &cancel, workers, || {
                    Counted::open(&path, c.clone(), None)
                })?;
            }
            let elapsed = t.elapsed().as_micros();
            let seeks = c.seeks.load(Ordering::Relaxed);
            let bytes = c.bytes.load(Ordering::Relaxed);
            println!(
                "STAGE399_IVFC workers={workers} seeks={seeks} bytes={bytes} elapsed_us={elapsed}"
            );
            results.push((seeks, bytes));
        }
        assert!(results[1].0 < results[0].0 / 8);
        assert!(
            results.iter().all(|r| r.1 == results[0].1),
            "Verification must read every digest/data byte"
        );
        let child = levels[1];
        for at in [0, child.0, child.0 + child.1 / 2, child.0 + child.1 - 1] {
            let c = Arc::new(Counters::default());
            let mut r = Counted::open(&path, c.clone(), Some(at))?;
            let err = verify_ivfc_reader_parallel(&mut r, &h, size, &cancel, 4, || {
                Counted::open(&path, c.clone(), Some(at))
            })
            .unwrap_err();
            assert!(crate::integrity::is_mismatch(&err));
        }
        let c = Arc::new(Counters::default());
        let mut r = Counted::open(&path, c.clone(), None)?;
        let cancelled = AtomicBool::new(true);
        assert!(
            verify_ivfc_reader_parallel(&mut r, &h, size, &cancelled, 4, || Counted::open(
                &path,
                c.clone(),
                None
            ))
            .is_err()
        );
        assert_eq!(c.bytes.load(Ordering::Relaxed), 0);
        println!("STAGE399_CORRUPTION rejected=4 precancel_read_bytes=0");
        Ok(())
    }
}
