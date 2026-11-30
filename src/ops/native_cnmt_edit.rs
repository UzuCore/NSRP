//! Same-size metadata edits for the ordinary, integrity-checked SHA256
//! PartitionFS layout. This reuses the existing NCA reader and crypto
//! primitives and does not issue, alter, or validate retail signatures.
//! Unrecognized layouts remain on the compatibility path.

use crate::{
    crypto::{nca_ctr_xcrypt_range, nca_xts_transform},
    formats::{
        nca::{
            NCA_XTS_HEADER_SIZE, derive_section_key, derive_xts_section_key,
            derive_xts_section_key_for_read, read_extraction_header,
        },
        pfs0::Pfs0Index,
    },
    keys::KeySet,
    ops::{
        cnmt::parse_cnmt,
        native_compressed::{
            CompressedBktrReader, encode_storage, validate_standalone_compressed_layout,
        },
        native_meta::{
            MAX_CNMT_SIZE, SectionReader, read_cnmt_from_nca_bytes_with_cancel,
            supports_xts_partition, validate_partitionfs_extents, verify_partitionfs_hashes,
        },
        native_sparse::{header_after_sparse, supports_sparse_rebuild, validate_region_for_read},
    },
};
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    io::{Cursor, Read, Seek, SeekFrom, Write},
    ops::Range,
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

const MAX_META_BYTES: u64 = 64 * 1024 * 1024;

fn range(header: &[u8], at: usize, limit: usize) -> Result<Range<usize>> {
    let start = usize::try_from(u64::from_le_bytes(header[at..at + 8].try_into()?))?;
    let size = usize::try_from(u64::from_le_bytes(header[at + 8..at + 16].try_into()?))?;
    let end = start
        .checked_add(size)
        .context("Metadata storage range overflow")?;
    ensure!(end <= limit, "Metadata storage is outside its section");
    Ok(start..end)
}

fn check(cancel: &AtomicBool) -> Result<()> {
    ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
    Ok(())
}

fn is_standard_partition(fs: &[u8], encryption: u8) -> bool {
    (fs[2], fs[3]) == (1, 2)
        && matches!(fs[4], 1..=3)
        && fs[4] == encryption
        && fs[5] == 0
        && fs[0x100..0x140].iter().all(|b| *b == 0)
        && fs[0x148..0x200].iter().all(|b| *b == 0)
        && u32::from_le_bytes(fs[0x2c..0x30].try_into().expect("fixed FS header")) == 2
}

/// Production PackagedContentMeta stores the digest of its development
/// counterpart, not necessarily a hash of the production payload. Only the
/// independently observed Application/Patch geometries are admitted here.
/// The caller must already have verified the complete outer PFS0 hash tree
/// and exact original CNMT bytes. Preserve the paired digest and all patch
/// history; permit only the existing version, Program and Application
/// Control content edits.
fn production_edit_is_supported(old: &[u8], new: &[u8], digest_at: usize) -> bool {
    if old.len() != new.len() || digest_at < 0x20 || old[digest_at..] != new[digest_at..] {
        return false;
    }
    if old[digest_at..].iter().all(|b| *b == 0) || old[..0x20] != new[..0x20] {
        return false;
    }
    let ext = usize::from(u16::from_le_bytes([old[0x0e], old[0x0f]]));
    let count = usize::from(u16::from_le_bytes([old[0x10], old[0x11]]));
    let meta_count = u16::from_le_bytes([old[0x12], old[0x13]]);
    if meta_count != 0 || count == 0 || 0x20 + ext > digest_at {
        return false;
    }
    let extended_data = match (old[0x0c], ext) {
        (0x80, 0x10) => 0,
        (0x81, 0x18) => u32::from_le_bytes(old[0x2c..0x30].try_into().unwrap()) as usize,
        _ => return false,
    };
    let start = 0x20 + ext;
    let Some(end) = count.checked_mul(0x38).and_then(|n| start.checked_add(n)) else {
        return false;
    };
    if end.checked_add(extended_data) != Some(digest_at)
        || old[0x20..0x28] != new[0x20..0x28]
        || old[0x2c..start] != new[0x2c..start]
        || old[end..digest_at] != new[end..digest_at]
    {
        return false;
    }
    let mut changed_contents = 0;
    for (before, after) in old[start..end]
        .as_chunks::<0x38>()
        .0
        .iter()
        .zip(new[start..end].as_chunks::<0x38>().0.iter())
    {
        if before == after {
            continue;
        }
        // Byte 0x35 is ContentAttributes on newer CNMTs. Do not modify
        // it, the content type, or the ID offset in this qualified path.
        if !(before[0x36] == 1 || (old[0x0c] == 0x80 && before[0x36] == 3))
            || before[0x35..] != after[0x35..]
            || after[..0x10] != after[0x20..0x30]
            || after[0x30..0x35].iter().all(|b| *b == 0)
        {
            return false;
        }
        changed_contents += 1;
    }
    changed_contents <= 1
}

/// The source payload must match the metadata selected by the caller. The
/// complete hash table and all data blocks are checked before editing.
/// Returns false for an unsupported layout, not for corrupt supported data.
pub(crate) fn try_repack_standard_cnmt(
    source: &Path,
    old_cnmt: &[u8],
    new_cnmt: &[u8],
    output: &Path,
    keys: &KeySet,
    cancel: &AtomicBool,
) -> Result<bool> {
    if try_repack_ordinary_cnmt(source, old_cnmt, new_cnmt, output, keys, cancel)? {
        return Ok(true);
    }
    try_repack_mapped_cnmt(source, old_cnmt, new_cnmt, output, keys, cancel)
}

fn prepare_replacement(old_cnmt: &[u8], new_cnmt: &[u8]) -> Result<Option<Vec<u8>>> {
    ensure!(old_cnmt.len() == new_cnmt.len(), "CNMT length changed");
    let old = parse_cnmt(old_cnmt, "source.cnmt.nca")?;
    let new = parse_cnmt(new_cnmt, "replacement.cnmt.nca")?;
    ensure!(
        old.title_id == new.title_id
            && old.version == new.version
            && old.meta_type == new.meta_type,
        "Metadata identity changed unexpectedly"
    );
    let mut replacement = new_cnmt.to_vec();
    // Self-hashed development/author-created payloads retain their prior
    // behavior. Production payloads instead preserve the paired digest;
    // this is not an integrity bypass: all outer hash layers were checked
    // above, and only known, tightly bounded edits are allowed.
    if old_cnmt != new_cnmt {
        let Some(digest_at) = old_cnmt.len().checked_sub(32) else {
            return Ok(None);
        };
        if digest_at < 0x20 {
            return Ok(None);
        }
        if Sha256::digest(&old_cnmt[..digest_at])[..] == old_cnmt[digest_at..] {
            let digest = Sha256::digest(&replacement[..digest_at]);
            replacement[digest_at..].copy_from_slice(&digest);
        } else if !production_edit_is_supported(old_cnmt, new_cnmt, digest_at) {
            return Ok(None);
        }
    }
    Ok(Some(replacement))
}

/// Rebuild authenticated mapped PartitionFS directly. Preserve compression
/// if beneficial; flatten qualified sparse input. Read back before publish.
fn try_repack_mapped_cnmt(
    source: &Path,
    old_cnmt: &[u8],
    new_cnmt: &[u8],
    output: &Path,
    keys: &KeySet,
    cancel: &AtomicBool,
) -> Result<bool> {
    use std::io::{Seek, SeekFrom};
    check(cancel)?;
    let mut input = crate::atomic_file::open_stable_input(source)?;
    let stamp = crate::atomic_file::SourceStamp::capture(&input)?;
    if !(NCA_XTS_HEADER_SIZE as u64..=MAX_META_BYTES).contains(&stamp.length) {
        return Ok(false);
    }
    let mut header_bytes = [0; NCA_XTS_HEADER_SIZE];
    input.read_exact(&mut header_bytes)?;
    let info = match read_extraction_header(&header_bytes, keys) {
        Ok(info) => info,
        Err(error) if crate::integrity::is_mismatch(&error) => return Err(error),
        Err(_) => return Ok(false),
    };
    if info.content_type != 1
        || info.sections.len() != 1
        || &info.decrypted_header[0x200..0x204] != b"NCA3"
    {
        return Ok(false);
    }
    validate_region_for_read(&info, stamp.length)?;
    ensure!(
        u64::from_le_bytes(info.decrypted_header[0x208..0x210].try_into()?) == stamp.length,
        "Compressed metadata declared file size mismatch"
    );
    let section = &info.sections[0];
    let at = 0x400 + section.index * 0x200;
    let hash_at = 0x280 + section.index * 32;
    let mut fs_header = info.decrypted_header[at..at + 0x200].to_vec();
    let sparse = supports_sparse_rebuild(&fs_header, section, &info, stamp.length);
    let mapped = sparse.then(|| header_after_sparse(&fs_header));
    let compression_fs = mapped
        .as_ref()
        .map_or(fs_header.as_slice(), |h| h.as_slice());
    let compressed = fs_header[0x178..0x1a0].iter().any(|b| *b != 0)
        && validate_standalone_compressed_layout(compression_fs, section.size).is_ok();
    if (fs_header[2], fs_header[3]) != (1, 2)
        || !matches!(section.encryption_type, 1..=3)
        || fs_header[4] != section.encryption_type
        || !(sparse || compressed)
    {
        return Ok(false);
    }
    ensure!(
        sparse || section.offset.checked_add(section.size) == Some(stamp.length),
        "Compressed metadata contains unknown trailing storage"
    );
    crate::integrity::require_match(
        info.decrypted_header[hash_at..hash_at + 32] == Sha256::digest(&fs_header)[..],
        "Compressed metadata filesystem header hash mismatch",
    )?;
    let block = u32::from_le_bytes(fs_header[0x28..0x2c].try_into()?) as usize;
    if !crate::ops::native_meta::supports_partitionfs_hash_block(block as u64) {
        return Ok(false);
    }
    let ctr = (section.encryption_type == 3)
        .then(|| derive_section_key(&info, keys))
        .transpose()?;
    let xts = (section.encryption_type == 2)
        .then(|| derive_xts_section_key(&info, keys))
        .transpose()?;
    let mut logical = {
        let mut reader = if sparse {
            let mut r = SectionReader::new_sparse(
                &mut input,
                0,
                stamp.length,
                section,
                &info,
                keys,
                Some(cancel),
            )?;
            verify_partitionfs_hashes(&mut r, &fs_header, section.size, Some(cancel))?;
            r
        } else if xts.is_some() {
            SectionReader::new_verified_xts_partition(
                &mut input,
                0,
                section,
                &info,
                keys,
                Some(cancel),
            )?
        } else {
            let mut r = SectionReader::new(&mut input, 0, section, ctr);
            verify_partitionfs_hashes(&mut r, &fs_header, section.size, Some(cancel))?;
            r
        };
        if !compressed {
            let extent = range(&fs_header, 0x40, usize::try_from(section.size)?)?;
            if !(16..=MAX_META_BYTES as usize).contains(&extent.len()) {
                return Ok(false);
            }
            reader.seek(SeekFrom::Start(extent.start as u64))?;
            let mut bytes = vec![0u8; extent.len()];
            for chunk in bytes.chunks_mut(1024 * 1024) {
                check(cancel)?;
                reader.read_exact(chunk)?;
            }
            bytes
        } else {
            let mut decoded =
                CompressedBktrReader::open_standalone(&mut reader, compression_fs, section.size)?;
            let len = usize::try_from(decoded.logical_size())?;
            if !(16..=MAX_META_BYTES as usize).contains(&len) {
                return Ok(false);
            }
            let mut bytes = vec![0u8; len];
            for chunk in bytes.chunks_mut(1024 * 1024) {
                check(cancel)?;
                decoded.read_exact(chunk)?;
            }
            bytes
        }
    };
    let index = Pfs0Index::parse_reader(&mut Cursor::new(&logical), 0, logical.len() as u64)?;
    let mut entries = index
        .entries
        .iter()
        .filter(|e| crate::formats::name::ends_with_ascii_case(e.name.as_ref(), ".cnmt"));
    let entry = entries.next().context("Compressed metadata has no CNMT")?;
    ensure!(
        entries.next().is_none() && entry.size == old_cnmt.len() as u64,
        "Ambiguous or mismatched compressed CNMT"
    );
    let start = usize::try_from(
        index
            .data_start
            .checked_add(entry.offset)
            .context("CNMT offset overflow")?,
    )?;
    let end = start
        .checked_add(old_cnmt.len())
        .context("CNMT payload end overflow")?;
    crate::integrity::require_match(
        logical.get(start..end) == Some(old_cnmt),
        "Compressed CNMT differs from selected source",
    )?;
    let Some(replacement) = prepare_replacement(old_cnmt, new_cnmt)? else {
        return Ok(false);
    };
    let parent = output.parent().context("Metadata output parent missing")?;
    let mut staged = tempfile::NamedTempFile::new_in(parent)?;
    if old_cnmt == new_cnmt {
        input.seek(SeekFrom::Start(0))?;
        let mut buf = vec![0u8; 1024 * 1024];
        let mut remaining = stamp.length;
        while remaining > 0 {
            check(cancel)?;
            let n = remaining.min(buf.len() as u64) as usize;
            input.read_exact(&mut buf[..n])?;
            staged.write_all(&buf[..n])?;
            remaining -= n as u64;
        }
    } else {
        logical[start..end].copy_from_slice(&replacement);
        let mut encoded = Vec::new();
        fs_header[0x148..0x178].fill(0);
        let compressed = if compressed {
            encode_storage(
                &mut Cursor::new(&logical),
                logical.len() as u64,
                &mut encoded,
                cancel,
            )?
        } else {
            None
        };
        let physical = if let Some(layout) = compressed {
            // Compare every byte of the new logical image, including all
            // auxiliary PFS0 files, before accepting the new index.
            layout.write_descriptor(&mut fs_header);
            let len = encoded.len() as u64;
            ensure!(len == layout.size, "Encoded metadata size mismatch");
            encoded
        } else {
            fs_header[0x178..0x1a0].fill(0);
            drop(encoded);
            std::mem::take(&mut logical)
        };
        let hash_len = physical
            .len()
            .div_ceil(block)
            .checked_mul(32)
            .context("Metadata hash overflow")?;
        if hash_len > 16 * 1024 * 1024 {
            return Ok(false);
        }
        let data_start = hash_len.div_ceil(512) * 512;
        let section_len = data_start
            .checked_add(physical.len())
            .context("Metadata section overflow")?
            .div_ceil(512)
            * 512;
        let total = section
            .offset
            .checked_add(section_len as u64)
            .context("Metadata archive overflow")?;
        if total > MAX_META_BYTES {
            return Ok(false);
        }
        let mut plain = vec![0u8; section_len];
        for (i, chunk) in physical.chunks(block).enumerate() {
            check(cancel)?;
            plain[i * 32..i * 32 + 32].copy_from_slice(&Sha256::digest(chunk));
        }
        plain[data_start..data_start + physical.len()].copy_from_slice(&physical);
        fs_header[8..40].copy_from_slice(&Sha256::digest(&plain[..hash_len]));
        for (pos, value) in [
            (0x30, 0),
            (0x38, hash_len as u64),
            (0x40, data_start as u64),
            (0x48, physical.len() as u64),
        ] {
            fs_header[pos..pos + 8].copy_from_slice(&value.to_le_bytes());
        }
        if fs_header[0x178..0x1a0].iter().any(|b| *b != 0) {
            let mut decoded = CompressedBktrReader::open_standalone(
                Cursor::new(&plain),
                &fs_header,
                section_len as u64,
            )?;
            ensure!(
                decoded.logical_size() == logical.len() as u64,
                "Rebuilt compressed logical length mismatch"
            );
            let mut verify = vec![0u8; 1024 * 1024];
            for chunk in logical.chunks(verify.len()) {
                check(cancel)?;
                decoded.read_exact(&mut verify[..chunk.len()])?;
                crate::integrity::require_match(
                    chunk == &verify[..chunk.len()],
                    "Rebuilt compressed metadata logical mismatch",
                )?;
            }
        }
        if let Some(key) = xts.as_ref() {
            nca_xts_transform(&mut plain, key, true)?;
        } else if let Some(key) = ctr.as_ref() {
            nca_ctr_xcrypt_range(&mut plain, key, &section.counter, section.offset)?;
        }
        let mut header = info.decrypted_header.clone();
        header[..0x200].fill(0);
        header[at..at + 0x200].copy_from_slice(&fs_header);
        header[hash_at..hash_at + 32].copy_from_slice(&Sha256::digest(&fs_header));
        header[0x208..0x210].copy_from_slice(&total.to_le_bytes());
        let end_at = 0x244 + section.index * 16;
        header[end_at..end_at + 4].copy_from_slice(&u32::try_from(total / 512)?.to_le_bytes());
        if header_bytes.get(0x200..0x204) != Some(b"NCA3") {
            nca_xts_transform(
                &mut header,
                keys.prod_key("header_key")
                    .context("Metadata header key unavailable")?,
                true,
            )?;
        }
        staged.write_all(&header)?;
        input.seek(SeekFrom::Start(NCA_XTS_HEADER_SIZE as u64))?;
        let gap = section
            .offset
            .checked_sub(NCA_XTS_HEADER_SIZE as u64)
            .context("Metadata section before header")?;
        ensure!(
            std::io::copy(&mut (&mut input).take(gap), staged.as_file_mut())? == gap,
            "Metadata header gap truncated"
        );
        staged.write_all(&plain)?;
    }
    staged.as_file_mut().sync_all()?;
    let len = staged.as_file().metadata()?.len();
    crate::integrity::require_match(
        crate::ops::native_meta::read_cnmt_from_nca_reader(
            staged.as_file_mut(),
            len,
            0,
            len,
            keys,
            Some(cancel),
        )? == replacement,
        "Rebuilt compressed CNMT readback mismatch",
    )?;
    crate::atomic_file::check_stable_input(source, &input, &stamp)?;
    check(cancel)?;
    staged.persist_noclobber(output)?;
    Ok(true)
}

fn try_repack_ordinary_cnmt(
    source: &Path,
    old_cnmt: &[u8],
    new_cnmt: &[u8],
    output: &Path,
    keys: &KeySet,
    cancel: &AtomicBool,
) -> Result<bool> {
    check(cancel)?;
    ensure!(old_cnmt.len() == new_cnmt.len(), "CNMT length changed");
    ensure!(!output.exists(), "Metadata output already exists");
    let mut file = crate::atomic_file::open_stable_input(source)?;
    let source_stamp = crate::atomic_file::SourceStamp::capture(&file)?;
    let size = source_stamp.length;
    if !(NCA_XTS_HEADER_SIZE as u64..=MAX_META_BYTES).contains(&size) {
        return Ok(false);
    }
    let mut bytes = Vec::with_capacity(size as usize);
    (&mut file)
        .take(MAX_META_BYTES + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 == size,
        "Metadata source changed during reading"
    );
    let info = match read_extraction_header(&bytes, keys) {
        Ok(info) => info,
        Err(error) if crate::integrity::is_mismatch(&error) => return Err(error),
        Err(_) => return Ok(false),
    };
    let legacy_nca2 = &info.decrypted_header[0x200..0x204] == b"NCA2";
    if info.validate_region_size(size).is_err()
        || info.content_type != 1
        || (!legacy_nca2 && &info.decrypted_header[0x200..0x204] != b"NCA3")
        || (legacy_nca2 && info.rights_id.iter().any(|&b| b != 0))
        || info.sections.is_empty()
    {
        return Ok(false);
    }
    // Select exactly one standard CNMT-bearing PartitionFS. Other standard
    // sections remain byte-identical, with their original offsets, and are
    // never mistaken for the selected metadata. Unknown storage is refused.
    ensure!(
        u64::from_le_bytes(info.decrypted_header[0x208..0x210].try_into()?) == size,
        "Metadata declared file size mismatch"
    );
    let unchanged = old_cnmt == new_cnmt;
    let mut ordered = info.sections.iter().collect::<Vec<_>>();
    ordered.sort_by_key(|section| section.offset);
    let mut previous_end = NCA_XTS_HEADER_SIZE as u64;
    let mut selected = None;
    for section in ordered {
        check(cancel)?;
        let end = section
            .offset
            .checked_add(section.size)
            .context("Metadata section overflow")?;
        ensure!(
            section.offset >= previous_end && end <= size,
            "Metadata sections overlap or exceed the file"
        );
        previous_end = end;
        let fs_at = 0x400 + section.index * 0x200;
        let fs = &info.decrypted_header[fs_at..fs_at + 0x200];
        if !is_standard_partition(fs, section.encryption_type)
            || (section.encryption_type == 2 && !supports_xts_partition(fs, section))
        {
            return Ok(false);
        }
        let hash_at = 0x280 + section.index * 32;
        ensure!(
            info.decrypted_header[hash_at..hash_at + 32] == Sha256::digest(fs)[..],
            "Metadata filesystem header integrity mismatch"
        );
        let pfs = range(fs, 0x40, usize::try_from(section.size)?)?;
        let key = (section.encryption_type == 3)
            .then(|| derive_section_key(&info, keys))
            .transpose()?;
        let mut cursor = Cursor::new(&bytes);
        let mut reader = if section.encryption_type == 2 {
            SectionReader::new_verified_xts_partition(
                &mut cursor,
                0,
                section,
                &info,
                keys,
                Some(cancel),
            )?
        } else {
            SectionReader::new(&mut cursor, 0, section, key)
        };
        if section.encryption_type != 2 {
            verify_partitionfs_hashes(&mut reader, fs, section.size, Some(cancel))?;
        }
        // The complete physical hash tree has already been verified.
        // A canonical empty companion is valid and must survive metadata edits.
        let index =
            Pfs0Index::parse_verified_partition(&mut reader, pfs.start as u64, pfs.len() as u64)?;
        let mut candidates = index.entries.iter().filter(|entry| {
            crate::formats::name::ends_with_ascii_case(entry.name.as_ref(), ".cnmt")
        });
        if let Some(entry) = candidates.next() {
            ensure!(
                candidates.next().is_none() && selected.is_none(),
                "Ambiguous CNMT across metadata sections"
            );
            // A byte-identical edit can publish the already authenticated
            // snapshot without decrypting, rehashing and encrypting it
            // a second time. Still prove exact requested payload identity.
            if unchanged {
                crate::integrity::require_match(
                    (0x20..=MAX_CNMT_SIZE).contains(&entry.size),
                    "CNMT size is outside the accepted range",
                )?;
                ensure!(
                    entry.size == old_cnmt.len() as u64,
                    "Metadata CNMT payload length mismatch"
                );
                reader.seek(SeekFrom::Start(
                    index
                        .data_start
                        .checked_add(entry.offset)
                        .context("Metadata payload offset overflow")?,
                ))?;
                let mut buffer = vec![0; old_cnmt.len().min(1024 * 1024)];
                for chunk in old_cnmt.chunks(1024 * 1024) {
                    check(cancel)?;
                    reader.read_exact(&mut buffer[..chunk.len()])?;
                    crate::integrity::require_match(
                        &buffer[..chunk.len()] == chunk,
                        "Metadata source payload does not match the selected CNMT",
                    )?;
                }
            }
            selected = Some(section);
        }
    }
    ensure!(
        previous_end == size,
        "Metadata contains unknown trailing storage"
    );
    let section = selected.context("Metadata CNMT payload is absent")?;
    if unchanged {
        ensure!(
            prepare_replacement(old_cnmt, new_cnmt)?.is_some(),
            "Invalid unchanged CNMT"
        );
        return publish_ordinary_cnmt(source, output, &file, &source_stamp, &bytes, cancel);
    }
    let fs_at = 0x400 + section.index * 0x200;
    let mut fs = info.decrypted_header[fs_at..fs_at + 0x200].to_vec();
    let start = usize::try_from(section.offset)?;
    let end = usize::try_from(
        section
            .offset
            .checked_add(section.size)
            .context("Metadata section overflow")?,
    )?;
    ensure!(
        start >= NCA_XTS_HEADER_SIZE && end <= bytes.len() && start < end,
        "Metadata section has invalid geometry"
    );
    let hash_at = 0x280 + section.index * 32;
    ensure!(
        info.decrypted_header[hash_at..hash_at + 32] == Sha256::digest(&fs)[..],
        "Metadata filesystem header integrity mismatch"
    );
    let block = u32::from_le_bytes(fs[0x28..0x2c].try_into()?) as usize;
    if !crate::ops::native_meta::supports_partitionfs_hash_block(block as u64) {
        return Ok(false);
    }
    let hashes = range(&fs, 0x30, end - start)?;
    let pfs = range(&fs, 0x40, end - start)?;
    validate_partitionfs_extents(
        hashes.start as u64,
        hashes.len() as u64,
        pfs.start as u64,
        pfs.len() as u64,
        (end - start) as u64,
    )?;
    ensure!(
        pfs.len() >= 16
            && hashes.len()
                >= pfs
                    .len()
                    .div_ceil(block)
                    .checked_mul(32)
                    .context("Metadata hash size overflow")?,
        "Metadata hash/data layout is invalid"
    );
    let key = (section.encryption_type == 3)
        .then(|| derive_section_key(&info, keys))
        .transpose()?;
    let xts_key = (section.encryption_type == 2)
        .then(|| derive_xts_section_key_for_read(&info, keys))
        .transpose()?;
    let plain = &mut bytes[start..end];
    if let Some(key) = xts_key.as_ref() {
        nca_xts_transform(plain, key, false)?;
    } else if let Some(key) = key.as_ref() {
        nca_ctr_xcrypt_range(plain, key, &section.counter, section.offset)?;
    }
    crate::integrity::require_match(
        Sha256::digest(&plain[hashes.clone()])[..] == fs[0x08..0x28],
        "Metadata master hash mismatch",
    )?;
    for (i, chunk) in plain[pfs.clone()].chunks(block).enumerate() {
        check(cancel)?;
        let at = hashes.start + i * 32;
        crate::integrity::require_match(
            plain[at..at + 32] == Sha256::digest(chunk)[..],
            "Metadata data-block hash mismatch",
        )?;
    }
    let index = Pfs0Index::parse_reader(
        &mut Cursor::new(&*plain),
        pfs.start as u64,
        pfs.len() as u64,
    )?;
    let mut matches = index
        .entries
        .iter()
        .filter(|entry| crate::formats::name::ends_with_ascii_case(entry.name.as_ref(), ".cnmt"));
    let entry = matches.next().context("Metadata CNMT payload is absent")?;
    ensure!(
        matches.next().is_none(),
        "Ambiguous CNMT payloads in metadata NCA"
    );
    ensure!(
        entry.size == old_cnmt.len() as u64,
        "Metadata CNMT payload length mismatch"
    );
    let at = usize::try_from(
        index
            .data_start
            .checked_add(entry.offset)
            .context("Metadata payload offset overflow")?,
    )?;
    let payload_end = at
        .checked_add(old_cnmt.len())
        .context("Metadata payload range overflow")?;
    ensure!(
        payload_end <= pfs.end && plain[at..payload_end] == *old_cnmt,
        "Metadata source payload does not match the selected CNMT"
    );
    let Some(replacement) = prepare_replacement(old_cnmt, new_cnmt)? else {
        return Ok(false);
    };
    plain[at..payload_end].copy_from_slice(&replacement);
    // All original blocks were checked. Rehash only blocks intersecting
    // the changed payload, leaving unrelated integrity entries untouched.
    let first_changed = (at - pfs.start) / block;
    let last_changed = (payload_end - pfs.start).div_ceil(block);
    for i in first_changed..last_changed {
        check(cancel)?;
        let from = pfs.start + i * block;
        let to = (from + block).min(pfs.end);
        let digest = Sha256::digest(&plain[from..to]);
        let target = hashes.start + i * 32;
        plain[target..target + 32].copy_from_slice(&digest);
    }
    fs[0x08..0x28].copy_from_slice(&Sha256::digest(&plain[hashes]));
    if let Some(key) = xts_key.as_ref() {
        nca_xts_transform(plain, key, true)?;
    } else if let Some(key) = key.as_ref() {
        nca_ctr_xcrypt_range(plain, key, &section.counter, section.offset)?;
    }
    let mut header = info.decrypted_header;
    header[fs_at..fs_at + 0x200].copy_from_slice(&fs);
    header[hash_at..hash_at + 32].copy_from_slice(&Sha256::digest(&fs));
    // Preserve the representation of the source header. A plaintext
    // inspection fixture does not become an encrypted archive implicitly.
    if bytes.get(0x200..0x204) != Some(b"NCA3") {
        let header_key = keys
            .prod_key("header_key")
            .context("Metadata header key unavailable")?;
        if legacy_nca2 {
            // NCA2 main header uses continuous sector numbers, but each
            // filesystem descriptor is independently encrypted at sector 0.
            nca_xts_transform(&mut header[..0x400], header_key, true)?;
            for fs_header in header[0x400..].as_chunks_mut::<0x200>().0 {
                nca_xts_transform(fs_header, header_key, true)?;
            }
        } else {
            nca_xts_transform(&mut header, header_key, true)?;
        }
    }
    bytes[..NCA_XTS_HEADER_SIZE].copy_from_slice(&header);
    ensure!(
        read_cnmt_from_nca_bytes_with_cancel(&bytes, keys, Some(cancel))? == replacement,
        "Native metadata readback mismatch"
    );
    publish_ordinary_cnmt(source, output, &file, &source_stamp, &bytes, cancel)
}

fn publish_ordinary_cnmt(
    source: &Path,
    output: &Path,
    file: &std::fs::File,
    source_stamp: &crate::atomic_file::SourceStamp,
    bytes: &[u8],
    cancel: &AtomicBool,
) -> Result<bool> {
    check(cancel)?;
    let parent = output.parent().context("Metadata output parent missing")?;
    let mut staged = tempfile::NamedTempFile::new_in(parent)?;
    for chunk in bytes.chunks(1024 * 1024) {
        check(cancel)?;
        staged.write_all(chunk)?;
    }
    staged.as_file_mut().sync_all()?;
    crate::atomic_file::check_stable_input(source, file, source_stamp)?;
    check(cancel)?;
    staged.persist_noclobber(output)?;
    Ok(true)
}
