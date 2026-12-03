use crate::{
    crypto::{
        aes_ecb_decrypt_block, aes_ecb_encrypt_block, nca_ctr_xcrypt_range, nca_xts_transform,
        nca_xts_transform_range,
    },
    formats::{
        bktr::{aes_ctr_ex_counter, collect_from_reader},
        ncz::{ENC_AES_CTR, ENC_NONE, NczSection},
    },
    keys::KeySet,
};
use anyhow::{Context, Result, bail, ensure};
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::{BufReader, Read, Seek, SeekFrom, Write},
    path::Path,
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

pub const NCA_XTS_HEADER_SIZE: usize = 0xC00;
pub const NCA_NCZ_HEADER_SIZE: usize = 0x4000;
pub const MEDIA_UNIT: u64 = 0x200;

#[derive(Debug, Clone)]
pub struct NcaSection {
    pub index: usize,
    pub offset: u64,
    pub size: u64,
    pub encryption_type: u8,
    pub counter: [u8; 16],
}

#[derive(Debug, Clone)]
pub struct NcaInfo {
    pub decrypted_header: Vec<u8>,
    pub content_type: u8,
    pub key_generation: u8,
    pub key_area_index: u8,
    pub rights_id: [u8; 16],
    pub sections: Vec<NcaSection>,
}

impl NcaInfo {
    /// A declared NCA3 size may omit outer package alignment, but must
    /// never extend beyond the caller's bounded source region.
    pub(crate) fn validate_region_size(&self, region_size: u64) -> Result<()> {
        ensure!(
            region_size >= NCA_XTS_HEADER_SIZE as u64,
            "NCA header exceeds source region"
        );
        if &self.decrypted_header[0x200..0x204] == b"NCA3" {
            let declared = u64::from_le_bytes(self.decrypted_header[0x208..0x210].try_into()?);
            ensure!(
                declared == 0 || declared <= region_size,
                "NCA3 declared content size exceeds source region"
            );
        }
        ensure!(
            self.sections.iter().all(|s| s
                .offset
                .checked_add(s.size)
                .is_some_and(|end| end <= region_size)),
            "NCA section exceeds source region"
        );
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct NczPlan {
    pub original_bytes: Vec<u8>,
    pub decrypted_recrypted_header: Vec<u8>,
    pub section_key: [u8; 16],
    pub sections: Vec<NczSection>,
    pub crypto_spans: Vec<CryptoSpan>,
    pub content_type: u8,
}

#[derive(Debug, Clone)]
pub struct CryptoSpan {
    pub offset: u64,
    pub size: u64,
    pub key: [u8; 16],
    pub counter: [u8; 16],
}

pub fn decrypt_header(encrypted_header: &[u8], keys: &KeySet) -> Result<NcaInfo> {
    parse_decrypted_header(decode_header_bytes(encrypted_header, keys)?, false)
}

fn decode_header_bytes(encrypted_header: &[u8], keys: &KeySet) -> Result<Vec<u8>> {
    if encrypted_header.len() < NCA_XTS_HEADER_SIZE {
        bail!("NCA header is too short");
    }
    let header_key = keys
        .prod_key("header_key")
        .context("header_key is missing from prod.keys")?;
    if header_key.len() != 32 {
        bail!("header_key must be 32 bytes");
    }
    let mut header = encrypted_header[..NCA_XTS_HEADER_SIZE].to_vec();
    nca_xts_transform(&mut header, header_key, false)?;
    if !matches!(&header[0x200..0x204], b"NCA0" | b"NCA1" | b"NCA2" | b"NCA3") {
        bail!("NCA magic mismatch");
    }

    Ok(header)
}

/// Explicit read-only compatibility for already decrypted NCA3 headers.
/// Do not broaden the general encrypted-header reader: normalization and
/// repacking callers must know which header representation they received.
/// A clear header is accepted only when every present filesystem descriptor
/// has a matching nonzero digest and the declared extents are bounded.
pub(crate) fn read_extraction_header(data: &[u8], keys: &KeySet) -> Result<NcaInfo> {
    if data.get(0x200..0x204) != Some(b"NCA3") {
        ensure!(data.len() >= NCA_XTS_HEADER_SIZE, "NCA header is too short");
        let header_key = keys
            .prod_key("header_key")
            .context("header_key unavailable")?;
        let mut header = data[..NCA_XTS_HEADER_SIZE].to_vec();
        // LibHac NcaHeader.DecryptHeader: decrypt the common header
        // once, then select the correct FS-header tweak rule. NCA0
        // stores these descriptors inside its separately encrypted body.
        nca_xts_transform(&mut header[..0x400], header_key, false)?;
        match &header[0x200..0x204] {
            b"NCA2" => {
                for sector in header[0x400..].as_chunks_mut::<0x200>().0 {
                    nca_xts_transform(sector, header_key, false)?;
                }
            }
            b"NCA0" => header[0x400..].fill(0),
            b"NCA1" | b"NCA3" => {
                nca_xts_transform_range(&mut header[0x400..], header_key, 0x400, false)?
            }
            _ => bail!("NCA magic mismatch"),
        }
        let info = parse_decrypted_header(header, true)?;
        validate_extraction_fs_hashes(&info)?;
        if &info.decrypted_header[0x200..0x204] == b"NCA2" {
            ensure!(!info.sections.is_empty(), "Legacy NCA2 has no sections");
            for sec in &info.sections {
                let fs_at = 0x400 + sec.index * 0x200;
                let hash_at = 0x280 + sec.index * 32;
                let fs = &info.decrypted_header[fs_at..fs_at + 0x200];
                crate::integrity::require_match(
                    info.decrypted_header[hash_at..hash_at + 32] == Sha256::digest(fs)[..],
                    "NCA2 filesystem header digest mismatch",
                )?;
            }
        }
        return Ok(info);
    }
    ensure!(
        data.len() >= NCA_XTS_HEADER_SIZE,
        "Clear NCA3 header truncated"
    );
    let info = parse_decrypted_header(data[..NCA_XTS_HEADER_SIZE].to_vec(), true)?;
    ensure!(!info.sections.is_empty(), "Clear NCA3 has no sections");
    let declared = u64::from_le_bytes(info.decrypted_header[0x208..0x210].try_into()?);
    ensure!(
        declared >= NCA_XTS_HEADER_SIZE as u64,
        "Clear NCA3 size missing"
    );
    for section in &info.sections {
        let fs_at = 0x400 + section.index * 0x200;
        let hash_at = 0x280 + section.index * 32;
        let fs = &info.decrypted_header[fs_at..fs_at + 0x200];
        crate::integrity::require_match(
            u16::from_le_bytes(fs[..2].try_into()?) == 2
                && info.decrypted_header[hash_at..hash_at + 32] == Sha256::digest(fs)[..],
            "Clear NCA3 filesystem header digest mismatch",
        )?;
    }
    Ok(info)
}

/// Read-only NCA3 inspection checks declared descriptor digests before
/// filtering sections or deciding that a filesystem layout is unsupported.
pub(crate) fn validate_extraction_fs_hashes(info: &NcaInfo) -> Result<()> {
    if &info.decrypted_header[0x200..0x204] != b"NCA3" {
        return Ok(());
    }
    for section in &info.sections {
        let fs_at = 0x400 + section.index * 0x200;
        let hash_at = 0x280 + section.index * 32;
        let expected = &info.decrypted_header[hash_at..hash_at + 32];
        if expected.iter().any(|&b| b != 0) {
            crate::integrity::require_match(
                expected == Sha256::digest(&info.decrypted_header[fs_at..fs_at + 0x200]).as_slice(),
                "NCA3 filesystem header digest mismatch",
            )?;
        }
    }
    Ok(())
}

pub(crate) fn parse_decrypted_header(header: Vec<u8>, read_only_sparse: bool) -> Result<NcaInfo> {
    ensure!(
        header.len() == NCA_XTS_HEADER_SIZE,
        "NCA header view has invalid size"
    );
    let content_type = header[0x205];
    let key_area_index = header[0x207];
    let key_generation = header[0x206].max(header[0x220]);
    let mut rights_id = [0u8; 16];
    rights_id.copy_from_slice(&header[0x230..0x240]);

    let mut sections = Vec::new();
    for index in 0..4usize {
        let entry = 0x240 + index * 0x10;
        let start =
            u32::from_le_bytes(header[entry..entry + 4].try_into().unwrap()) as u64 * MEDIA_UNIT;
        let end = u32::from_le_bytes(header[entry + 4..entry + 8].try_into().unwrap()) as u64
            * MEDIA_UNIT;
        if start == 0 && end == 0 {
            continue;
        }
        if end <= start {
            bail!("NCA section {index} has an invalid range");
        }
        let fs = 0x400 + index * 0x200;
        let encryption_type = header[fs + 4];
        let raw_counter = &header[fs + 0x140..fs + 0x148];
        let mut counter = [0u8; 16];
        for i in 0..8 {
            counter[i] = raw_counter[7 - i];
        }
        sections.push(NcaSection {
            index,
            offset: start,
            size: end - start,
            encryption_type,
            counter,
        });
    }

    // NCA3 descriptors describe disjoint media-unit extents. Reject
    // header aliases and overlapping sections before any caller reads
    // or writes section data. Preserve historical zero-size descriptors,
    // but a nonzero declaration must cover all section extents.
    if &header[0x200..0x204] == b"NCA3" {
        let declared = u64::from_le_bytes(header[0x208..0x210].try_into()?);
        let mut extents = sections
            .iter()
            .map(|s| (s.offset, s.offset + s.size))
            .collect::<Vec<_>>();
        extents.sort_unstable();
        ensure!(
            extents
                .first()
                .is_none_or(|e| e.0 >= NCA_XTS_HEADER_SIZE as u64)
                && extents.windows(2).all(|w| w[0].1 <= w[1].0),
            "NCA3 sections overlap or alias the header"
        );
        // Sparse descriptors carry virtual section extents that can
        // exceed the physical archive length. Only the read-only header
        // entry point may defer this bound to the qualified sparse parser.
        // All raw-copy, normalization and repacking callers stay strict.
        let read_extent_fits = |section: &NcaSection| {
            if section.offset + section.size <= declared {
                return true;
            }
            if !read_only_sparse {
                return false;
            }
            let at = 0x400 + section.index * 0x200;
            let fs = &header[at..at + 0x200];
            let digest_at = 0x280 + section.index * 32;
            &fs[0x158..0x15c] == b"BKTR"
                && fs[0x170..0x172].iter().any(|&b| b != 0)
                && header[digest_at..digest_at + 32] == Sha256::digest(fs)[..]
        };
        ensure!(
            declared == 0
                || (declared >= NCA_XTS_HEADER_SIZE as u64
                    && sections.iter().all(read_extent_fits)),
            "NCA3 section exceeds declared content size"
        );
    }

    Ok(NcaInfo {
        decrypted_header: header,
        content_type,
        key_generation,
        key_area_index,
        rights_id,
        sections,
    })
}

pub fn derive_section_key(info: &NcaInfo, keys: &KeySet) -> Result<[u8; 16]> {
    let key_generation_index = info.key_generation.max(1) - 1;
    if info.rights_id.iter().any(|&byte| byte != 0) {
        let encrypted = keys
            .title_key(&info.rights_id)
            .context("no title key matches the NCA Rights ID")?;
        if encrypted.len() != 16 {
            bail!("title key must be 16 bytes");
        }

        let mut candidates = vec![key_generation_index];
        let rights_index = if info.rights_id[15] == 0 {
            0
        } else {
            info.rights_id[15].max(1) - 1
        };
        if rights_index != key_generation_index {
            candidates.push(rights_index);
        }
        for index in candidates {
            let name = format!("titlekek_{index:02x}");
            if let Some(titlekek) = keys.prod_key(&name)
                && titlekek.len() == 16
            {
                return aes_ecb_decrypt_block(encrypted, titlekek);
            }
        }
        bail!("titlekek_{key_generation_index:02x} is missing");
    }

    let kaek = get_kaek(keys, info.key_area_index, key_generation_index)?;
    let slot = &info.decrypted_header[0x320..0x330];
    if slot.iter().all(|&byte| byte == 0) {
        bail!("NCA key-area slot 2 is empty");
    }
    aes_ecb_decrypt_block(slot, kaek)
}

/// A rights-free NCA3 XTS section uses the first two key-area slots.
/// Title-rights storage and other header generations remain unsupported.
pub(crate) fn derive_xts_section_key(info: &NcaInfo, keys: &KeySet) -> Result<[u8; 32]> {
    derive_xts_section_key_impl(info, keys, false)
}

/// Historical NCA2 has the same rights-free section key slots.
/// Its filesystem header must already have passed the legacy header digest
/// checks. Only the authenticated same-size CNMT editor may also reuse this
/// read key; general archive writers continue to require NCA3.
pub(crate) fn derive_xts_section_key_for_read(info: &NcaInfo, keys: &KeySet) -> Result<[u8; 32]> {
    derive_xts_section_key_impl(info, keys, true)
}

fn derive_xts_section_key_impl(
    info: &NcaInfo,
    keys: &KeySet,
    legacy_read: bool,
) -> Result<[u8; 32]> {
    ensure!(
        (&info.decrypted_header[0x200..0x204] == b"NCA3"
            || (legacy_read && &info.decrypted_header[0x200..0x204] == b"NCA2"))
            && info.rights_id.iter().all(|&b| b == 0)
            && info.key_area_index <= 2,
        "unsupported XTS key-area layout"
    );
    let kaek = get_kaek(keys, info.key_area_index, info.key_generation.max(1) - 1)?;
    let mut key = [0; 32];
    for i in 0..2 {
        let slot = &info.decrypted_header[0x300 + 16 * i..0x310 + 16 * i];
        ensure!(slot.iter().any(|&b| b != 0), "XTS key-area slot is empty");
        key[16 * i..16 * (i + 1)].copy_from_slice(&aes_ecb_decrypt_block(slot, kaek)?);
    }
    ensure!(key[..16] != key[16..], "XTS key halves must be distinct");
    Ok(key)
}

pub fn recrypt_header(
    encrypted_header: &[u8],
    keys: &KeySet,
    new_key_generation: Option<u8>,
) -> Result<Vec<u8>> {
    let mut info = decrypt_header(encrypted_header, keys)?;
    let old_generation = info.key_generation;
    let new_generation = new_key_generation.unwrap_or(old_generation);
    let old_index = old_generation.max(1) - 1;
    let new_index = new_generation.max(1) - 1;
    let plain_section_key = derive_section_key(&info, keys)?;

    if new_generation <= 2 {
        info.decrypted_header[0x206] = new_generation;
        info.decrypted_header[0x220] = 0;
    } else {
        info.decrypted_header[0x206] = 2;
        info.decrypted_header[0x220] = new_generation;
    }

    let had_rights = info.rights_id.iter().any(|&byte| byte != 0);
    if had_rights {
        let new_kaek = get_kaek(keys, info.key_area_index, new_index)?;
        let encrypted_key = aes_ecb_encrypt_block(&plain_section_key, new_kaek)?;
        info.decrypted_header[0x230..0x240].fill(0);
        info.decrypted_header[0x300..0x340].fill(0);
        info.decrypted_header[0x320..0x330].copy_from_slice(&encrypted_key);
    } else {
        let old_kaek = get_kaek(keys, info.key_area_index, old_index)?;
        let new_kaek = get_kaek(keys, info.key_area_index, new_index)?;
        for slot_index in 0..4 {
            let offset = 0x300 + slot_index * 16;
            let slot = info.decrypted_header[offset..offset + 16].to_vec();
            if slot.iter().all(|&byte| byte == 0) {
                continue;
            }
            let plain = aes_ecb_decrypt_block(&slot, old_kaek)?;
            let encrypted = aes_ecb_encrypt_block(&plain, new_kaek)?;
            info.decrypted_header[offset..offset + 16].copy_from_slice(&encrypted);
        }
    }

    let header_key = keys
        .prod_key("header_key")
        .context("header_key is missing")?;
    let mut output = info.decrypted_header;
    nca_xts_transform(&mut output, header_key, true)?;
    Ok(output)
}

/// Only recover the retail Rights ID if the caller has a matching title key.
/// Legacy ticketless NCZ headers can be bootable as-is, but restoring a
/// retail Rights ID without its title key makes the merged NSP/NSZ fail to
/// launch. Packaging paths such as patching and splitting must only use this
/// policy when the corresponding title key is available.
pub fn restore_legacy_rights_header_region_if_key_available(
    path: &Path,
    offset: u64,
    size: u64,
    title_id: &str,
    expected_hash: &[u8; 32],
    keys: &KeySet,
) -> Result<bool> {
    restore_legacy_rights_header_region_cancelable(
        path,
        offset,
        size,
        title_id,
        expected_hash,
        keys,
        &AtomicBool::new(false),
    )
}

/// Packaging paths can cancel even while hashing a multi-GiB candidate.
pub(crate) fn restore_legacy_rights_header_region_cancelable(
    path: &Path,
    offset: u64,
    size: u64,
    title_id: &str,
    expected_hash: &[u8; 32],
    keys: &KeySet,
    cancel: &AtomicBool,
) -> Result<bool> {
    restore_legacy_rights_header_region_with_verified_digest(
        path,
        offset,
        size,
        title_id,
        expected_hash,
        keys,
        cancel,
        false,
    )
}

/// Reuse a verified exact digest only on the caller's own unchanged
/// private stage and identical CNMT record. Still validate header/keys.
#[allow(clippy::too_many_arguments)]
pub(crate) fn restore_legacy_rights_header_region_with_verified_digest(
    path: &Path,
    offset: u64,
    size: u64,
    title_id: &str,
    expected_hash: &[u8; 32],
    keys: &KeySet,
    cancel: &AtomicBool,
    already_exact: bool,
) -> Result<bool> {
    ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
    if size < NCA_XTS_HEADER_SIZE as u64 {
        return Ok(false);
    }
    // Exact/rights-managed entries usually need only one fixed header.
    // The full digest path already supplies its own bounded scratch buffer.
    let mut reader = File::open(path)?;
    let length = reader.metadata()?.len();
    ensure!(
        offset.checked_add(size).is_some_and(|end| end <= length),
        "Historical NCA region outside input"
    );
    crate::cancel_io::CancelIo::new(&mut reader, cancel).seek(SeekFrom::Start(offset))?;
    let mut encrypted_header = vec![0u8; NCA_XTS_HEADER_SIZE];
    crate::cancel_io::CancelIo::new(&mut reader, cancel).read_exact(&mut encrypted_header)?;
    let info = decrypt_header(&encrypted_header, keys)?;
    if info.rights_id.iter().any(|&byte| byte != 0) {
        return Ok(false);
    }

    // With no matching title key there is nothing we may write. Avoid
    // hashing an arbitrarily large rights-free body merely to return false.
    let mut candidates = legacy_retail_header_candidates(&info, title_id, keys, true)?;
    if candidates.is_empty() || already_exact {
        crate::cancel_io::check(cancel)?;
        return Ok(false);
    }
    let fuse = fuse_candidate_hashes(size);
    let mut scratch = crate::memory_budget::try_zeroed::<u8>(
        (size - NCA_XTS_HEADER_SIZE as u64).clamp(1, 1024 * 1024) as usize,
    )?;
    // Prefer the original header. A bounded pool lets large members share
    // one scan; small or CPU-constrained workloads retain exact-first.
    if fuse {
        candidates.insert(0, encrypted_header);
    } else if match_hash_headers(
        &mut reader,
        offset,
        size,
        std::slice::from_ref(&encrypted_header),
        expected_hash,
        cancel,
        &mut scratch,
    )?
    .is_some()
    {
        return Ok(false);
    }
    let Some(index) = match_hash_headers(
        &mut reader,
        offset,
        size,
        &candidates,
        expected_hash,
        cancel,
        &mut scratch,
    )?
    else {
        return Ok(false);
    };
    if fuse && index == 0 {
        return Ok(false);
    }
    ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
    let mut file = OpenOptions::new().write(true).open(path)?;
    // Do not abort in the middle of an in-place header rewrite.
    file.seek(SeekFrom::Start(offset))?;
    file.write_all(&candidates[index])?;
    file.flush()?;
    Ok(true)
}

/// Authenticate a previously ticketless NCZ/NCA without changing its
/// executable header. Some legacy NCZ writers replaced the original retail
/// rights header with working key-area crypto while retaining the retail NCA
/// hash in CNMT. Accept that format only if restoring the exact historical
/// header *in the hash calculation* reproduces the full CNMT SHA-256.
///
/// This is never a general SHA bypass. It returns false for corruption,
/// unrecognized headers, or candidate hashes that do not match CNMT. The
/// original input and the bootable rights-free output remain byte-identical.
pub fn validate_legacy_ticketless_nca_region_for_hash(
    path: &Path,
    offset: u64,
    size: u64,
    title_id: &str,
    expected_hash: &[u8; 32],
    keys: &KeySet,
    cancel: &std::sync::atomic::AtomicBool,
) -> Result<bool> {
    let mut reader = BufReader::with_capacity(1024 * 1024, File::open(path)?);
    validate_legacy_ticketless_nca_reader_for_hash(
        &mut reader,
        offset,
        size,
        title_id,
        expected_hash,
        keys,
        cancel,
    )
}

/// Read-only hash comparison for private staged files. Preserve the
/// caller's cursor and never rewrite a source header.
pub(crate) fn validate_legacy_ticketless_nca_reader_for_hash<R: Read + Seek>(
    reader: &mut R,
    offset: u64,
    size: u64,
    title_id: &str,
    expected_hash: &[u8; 32],
    keys: &KeySet,
    cancel: &std::sync::atomic::AtomicBool,
) -> Result<bool> {
    ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
    let position = reader.stream_position()?;
    let result = (|| -> Result<bool> {
        let candidates = legacy_hash_headers(reader, offset, size, title_id, keys)?;
        if candidates.is_empty() {
            return Ok(false);
        }
        let mut scratch = vec![0u8; 1024 * 1024];
        Ok(match_hash_headers(
            reader,
            offset,
            size,
            &candidates,
            expected_hash,
            cancel,
            &mut scratch,
        )?
        .is_some())
    })();
    reader.seek(SeekFrom::Start(position))?;
    result
}

/// Candidate historical headers for hash comparison only. The returned
/// bytes are not a license to publish a modified rights header.
pub(crate) fn legacy_hash_headers<R: Read + Seek>(
    reader: &mut R,
    offset: u64,
    size: u64,
    title_id: &str,
    keys: &KeySet,
) -> Result<Vec<Vec<u8>>> {
    Ok(
        legacy_hash_headers_with_original(reader, offset, size, title_id, keys)?
            .map_or_else(Vec::new, |(_, candidates)| candidates),
    )
}

pub(crate) type HistoricalHashHeaders = (Vec<u8>, Vec<Vec<u8>>);

pub(crate) fn legacy_hash_headers_with_original<R: Read + Seek>(
    reader: &mut R,
    offset: u64,
    size: u64,
    title_id: &str,
    keys: &KeySet,
) -> Result<Option<HistoricalHashHeaders>> {
    if size < NCA_XTS_HEADER_SIZE as u64 {
        return Ok(None);
    }
    reader.seek(SeekFrom::Start(offset))?;
    let mut original = vec![0u8; NCA_XTS_HEADER_SIZE];
    reader.read_exact(&mut original)?;
    let info = decrypt_header(&original, keys)?;
    if info.rights_id.iter().any(|&b| b != 0) {
        return Ok(None);
    }
    let candidates = legacy_retail_header_candidates(&info, title_id, keys, false)?;
    Ok(Some((original, candidates)))
}

fn legacy_retail_header_candidates(
    info: &NcaInfo,
    title_id: &str,
    keys: &KeySet,
    require_title_key: bool,
) -> Result<Vec<Vec<u8>>> {
    let title_bytes = hex::decode(title_id.trim()).context("CNMT Title ID hex 오류")?;
    if title_bytes.len() != 8 {
        bail!("CNMT Title ID 길이 오류: {title_id}");
    }
    let header_key = keys
        .prod_key("header_key")
        .context("header_key is missing from prod.keys")?;
    let mut rights_last_candidates = vec![info.key_generation, 0];
    rights_last_candidates.dedup();
    let mut candidates = Vec::new();
    for rights_last in rights_last_candidates {
        if require_title_key {
            let mut candidate_id = [0u8; 16];
            candidate_id[..8].copy_from_slice(&title_bytes);
            candidate_id[15] = rights_last;
            if keys.title_key(&candidate_id).is_none() {
                continue;
            }
        }
        let mut plain = info.decrypted_header.clone();
        plain[0x230..0x240].fill(0);
        plain[0x230..0x238].copy_from_slice(&title_bytes);
        plain[0x23f] = rights_last;
        plain[0x300..0x340].fill(0);
        nca_xts_transform(&mut plain, header_key, true)?;
        candidates.push(plain);
    }
    Ok(candidates)
}

// Independent SHA-256 states cannot share the SHA compression result, but
// they can consume the same immutable chunk concurrently. Reuse a small
// dedicated pool across all members; never create one pool per NCA or use
// the unrestricted global Rayon pool. If pool construction fails, the
// exact serial path remains available.
fn candidate_hash_pool() -> Option<&'static rayon::ThreadPool> {
    static POOL: OnceLock<Option<rayon::ThreadPool>> = OnceLock::new();
    POOL.get_or_init(|| {
        let workers = num_cpus::get().min(3);
        (workers >= 2)
            .then(|| {
                rayon::ThreadPoolBuilder::new()
                    .num_threads(workers)
                    .thread_name(|i| format!("nsrp-nca-hash-{i}"))
                    .build()
                    .ok()
            })
            .flatten()
    })
    .as_ref()
}

/// Fusing exact and speculative historical states trades extra CPU for a
/// saved read. Do not impose that tradeoff on small members or low-core
/// machines, and fall back if the reusable pool is unavailable.
pub(crate) fn fuse_candidate_hashes(size: u64) -> bool {
    size.saturating_sub(NCA_XTS_HEADER_SIZE as u64) >= 8 * 1024 * 1024
        && num_cpus::get() >= 3
        && candidate_hash_pool().is_some()
}

pub(crate) fn candidate_pool_for_body(
    body_size: u64,
    candidates: usize,
    scratch_len: usize,
) -> Option<&'static rayon::ThreadPool> {
    (candidates > 1 && body_size >= 8 * 1024 * 1024 && scratch_len >= 256 * 1024)
        .then(candidate_hash_pool)
        .flatten()
}

pub(crate) fn update_candidate_hashes(
    hashes: &mut [Sha256],
    bytes: &[u8],
    pool: Option<&rayon::ThreadPool>,
) {
    if let Some(pool) = pool.filter(|_| hashes.len() > 1 && bytes.len() >= 256 * 1024) {
        pool.install(|| hashes.par_iter_mut().for_each(|hash| hash.update(bytes)));
    } else {
        for hash in hashes {
            hash.update(bytes);
        }
    }
}

/// Hash one immutable body against multiple exact candidate headers.
/// Callers own the reader cursor; public wrappers restore it if required.
pub(crate) fn match_hash_headers<R: Read + Seek>(
    reader: &mut R,
    offset: u64,
    size: u64,
    headers: &[Vec<u8>],
    expected: &[u8; 32],
    cancel: &AtomicBool,
    scratch: &mut [u8],
) -> Result<Option<usize>> {
    ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
    if headers.is_empty() {
        return Ok(None);
    }
    ensure!(
        size >= NCA_XTS_HEADER_SIZE as u64 && offset.checked_add(size).is_some(),
        "Invalid NCA hash extent"
    );
    ensure!(
        !scratch.is_empty() && headers.iter().all(|h| h.len() == NCA_XTS_HEADER_SIZE),
        "Invalid candidate header or scratch size"
    );
    let mut reader = crate::cancel_io::CancelIo::new(reader, cancel);
    let mut hashes = headers
        .iter()
        .map(|header| {
            let mut h = Sha256::new();
            h.update(header);
            h
        })
        .collect::<Vec<_>>();
    reader.seek(SeekFrom::Start(offset + NCA_XTS_HEADER_SIZE as u64))?;
    let mut left = size - NCA_XTS_HEADER_SIZE as u64;
    // Small members are cheaper inline. Keep the pool bounded to three
    // workers even if a caller provides a larger candidate list.
    let pool = candidate_pool_for_body(left, hashes.len(), scratch.len());
    let trace = std::env::var_os("NSRP_STAGE14_PROFILE").is_some();
    let mut read_time = Duration::ZERO;
    let mut hash_time = Duration::ZERO;
    while left != 0 {
        ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
        let n = left.min(scratch.len() as u64) as usize;
        let started = trace.then(Instant::now);
        reader.read_exact(&mut scratch[..n])?;
        ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
        if let Some(started) = started {
            read_time += started.elapsed();
        }
        let started = trace.then(Instant::now);
        update_candidate_hashes(&mut hashes, &scratch[..n], pool);
        if let Some(started) = started {
            hash_time += started.elapsed();
        }
        left -= n as u64;
    }
    ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
    let matched = hashes
        .into_iter()
        .position(|h| h.finalize().as_slice() == expected);
    if trace {
        eprintln!(
            "STAGE4358_HEADER_HASH_PROFILE bytes={} candidates={} read_ms={} hash_ms={} matched={} parallel={}",
            size - NCA_XTS_HEADER_SIZE as u64,
            headers.len(),
            read_time.as_millis(),
            hash_time.as_millis(),
            matched.is_some(),
            pool.is_some()
        );
    }
    Ok(matched)
}

pub fn make_ncz_plan(nca_head_4000: &[u8], nca_size: u64, keys: &KeySet) -> Result<NczPlan> {
    if decrypt_header(nca_head_4000, keys)?
        .sections
        .iter()
        .any(|section| matches!(section.encryption_type, 4 | 6))
    {
        bail!("BKTR NCA requires a reader-aware NCZ plan");
    }
    let mut cursor = std::io::Cursor::new(nca_head_4000);
    make_ncz_plan_from_reader(&mut cursor, 0, nca_size, nca_head_4000, keys)
}

pub fn make_ncz_plan_from_reader<R: Read + Seek>(
    reader: &mut R,
    nca_base: u64,
    nca_size: u64,
    nca_head_4000: &[u8],
    keys: &KeySet,
) -> Result<NczPlan> {
    if nca_head_4000.len() < NCA_NCZ_HEADER_SIZE {
        bail!("NCA header for NCZ is shorter than 0x4000");
    }
    let original_info = decrypt_header(nca_head_4000, keys)?;
    if !matches!(original_info.content_type, 0 | 5) {
        bail!(
            "NCA is not compressible (ContentType={})",
            original_info.content_type
        );
    }
    if original_info.sections.iter().any(|section| {
        matches!(section.encryption_type, 2)
            || !matches!(section.encryption_type, 1 | 3 | 4 | 5 | 6)
    }) {
        bail!("NCA contains an unsupported section encryption type");
    }
    for section in &original_info.sections {
        if section
            .offset
            .checked_add(section.size)
            .context("NCA section range overflow")?
            > nca_size
        {
            bail!("NCA section {} is outside the file", section.index);
        }
    }

    let section_key = derive_section_key(&original_info, keys)?;

    // NCZ는 원본 NCA의 첫 0x4000 바이트를 그대로 보존해야 해제 시
    // CNMT content hash와 동일한 NCA를 재구성할 수 있다. 과거 구현은
    // rights-managed 헤더를 ticketless standard-crypto 헤더로 바꿔 저장해
    // 본문은 같아도 NCA SHA-256이 달라지는 문제가 있었다.
    let original_bytes = nca_head_4000[..NCA_NCZ_HEADER_SIZE].to_vec();

    let mut sections = Vec::new();
    let mut spans = Vec::new();
    for section in &original_info.sections {
        let original_section = section;

        if matches!(section.encryption_type, 4 | 6) {
            let fs_offset = 0x400 + section.index * 0x200;
            let fs_header = &original_info.decrypted_header[fs_offset..fs_offset + 0x200];
            let bktr = collect_from_reader(
                reader,
                nca_base,
                nca_size,
                original_section.offset,
                original_section.size,
                fs_header,
                &section_key,
            )?;

            for (index, entry) in bktr.entries.iter().enumerate() {
                let entry_end = bktr
                    .entries
                    .get(index + 1)
                    .map(|next| next.offset)
                    .unwrap_or(bktr.bktr_offset)
                    .min(bktr.bktr_offset);
                if entry_end <= entry.offset {
                    continue;
                }
                let offset = section.offset + entry.offset;
                let size = entry_end - entry.offset;
                let (crypto_type, key, counter) = if entry.encrypted {
                    (
                        ENC_AES_CTR,
                        section_key,
                        aes_ctr_ex_counter(bktr.secure_value, entry.generation),
                    )
                } else {
                    (ENC_NONE, [0u8; 16], [0u8; 16])
                };
                sections.push(NczSection {
                    offset,
                    size,
                    crypto_type,
                    crypto_key: key,
                    crypto_counter: counter,
                });
                if entry.encrypted {
                    spans.push(CryptoSpan {
                        offset,
                        size,
                        key: section_key,
                        counter,
                    });
                }
            }

            let metadata_offset = section.offset + bktr.bktr_offset;
            let metadata_size = section.size - bktr.bktr_offset;
            if metadata_size > 0 {
                sections.push(NczSection {
                    offset: metadata_offset,
                    size: metadata_size,
                    crypto_type: ENC_AES_CTR,
                    crypto_key: section_key,
                    crypto_counter: section.counter,
                });
                spans.push(CryptoSpan {
                    offset: metadata_offset,
                    size: metadata_size,
                    key: section_key,
                    counter: section.counter,
                });
            }
            continue;
        }

        let mut offset = section.offset;
        let mut size = section.size;
        if offset < NCA_NCZ_HEADER_SIZE as u64 {
            let overlap = NCA_NCZ_HEADER_SIZE as u64 - offset;
            if overlap >= size {
                continue;
            }
            offset = NCA_NCZ_HEADER_SIZE as u64;
            size -= overlap;
        }
        let (crypto_type, key, counter) = match section.encryption_type {
            1 => (ENC_NONE, [0u8; 16], [0u8; 16]),
            3 | 5 => (ENC_AES_CTR, section_key, section.counter),
            other => bail!("unsupported NCA encryption type: {other}"),
        };
        sections.push(NczSection {
            offset,
            size,
            crypto_type,
            crypto_key: key,
            crypto_counter: counter,
        });
        if matches!(section.encryption_type, 3 | 5) {
            spans.push(CryptoSpan {
                offset: section.offset,
                size: section.size,
                key: section_key,
                counter: section.counter,
            });
        }
    }

    if sections.is_empty() {
        bail!("no NCZ sections were generated");
    }
    sections.sort_by_key(|section| section.offset);
    spans.sort_by_key(|span| span.offset);
    // A plan must describe the complete reconstructible archive extent.
    // Unsupported trailing data stays raw via the callers' existing fallback.
    ensure!(
        crate::formats::ncz::validated_ncz_body_size(&sections)?
            .checked_add(NCA_NCZ_HEADER_SIZE as u64)
            == Some(nca_size),
        "NCA layout has unrepresentable NCZ trailing storage"
    );

    Ok(NczPlan {
        original_bytes,
        decrypted_recrypted_header: original_info.decrypted_header,
        section_key,
        sections,
        crypto_spans: spans,
        content_type: original_info.content_type,
    })
}

/// Validated view of a compression plan's immutable CTR extents. Generated
/// plans are sorted/nonoverlapping (including fragmented BKTR). Select only
/// intersecting extents in O(log n + k) per chunk, instead of scanning the
/// whole mapping table for every MiB of a large Program NCA.
#[derive(Clone, Copy)]
pub(crate) struct CryptoSpanIndex<'a> {
    spans: &'a [CryptoSpan],
    ordered: bool,
}
impl<'a> CryptoSpanIndex<'a> {
    pub(crate) fn new(spans: &'a [CryptoSpan], extent: u64) -> Result<Self> {
        let mut end = 0;
        let mut ordered = true;
        for span in spans {
            let next = span
                .offset
                .checked_add(span.size)
                .context("NCA crypto span overflow")?;
            ensure!(next <= extent, "NCA crypto span exceeds source");
            ordered &= span.offset >= end;
            end = next;
        }
        // Preserve the public helper's semantics for hand-built plans that
        // contain overlapping or unordered ranges. Real NCA plans use the
        // logarithmic path and do not allocate another table.
        Ok(Self { spans, ordered })
    }
    pub(crate) fn is_empty(&self) -> bool {
        self.spans.is_empty()
    }
    pub(crate) fn apply(self, chunk: &mut [u8], absolute: u64) -> Result<()> {
        let end = absolute
            .checked_add(chunk.len() as u64)
            .context("chunk range overflow")?;
        let spans = if self.ordered {
            let first = self
                .spans
                .partition_point(|span| span.offset + span.size <= absolute);
            let count = self.spans[first..].partition_point(|span| span.offset < end);
            &self.spans[first..first + count]
        } else {
            self.spans
        };
        decrypt_chunk_in_place(chunk, absolute, spans)
    }
}

pub fn decrypt_chunk_in_place(
    chunk: &mut [u8],
    absolute_offset: u64,
    spans: &[CryptoSpan],
) -> Result<()> {
    let chunk_end = absolute_offset
        .checked_add(chunk.len() as u64)
        .context("chunk range overflow")?;
    for span in spans {
        let span_end = span
            .offset
            .checked_add(span.size)
            .context("NCA crypto span overflow")?;
        let start = absolute_offset.max(span.offset);
        let end = chunk_end.min(span_end);
        if start >= end {
            continue;
        }
        let local_start = (start - absolute_offset) as usize;
        let local_end = (end - absolute_offset) as usize;
        nca_ctr_xcrypt_range(
            &mut chunk[local_start..local_end],
            &span.key,
            &span.counter,
            start,
        )?;
    }
    Ok(())
}

fn get_kaek(keys: &KeySet, key_area_index: u8, key_generation_index: u8) -> Result<&[u8]> {
    let kind = match key_area_index.min(2) {
        0 => "application",
        1 => "ocean",
        _ => "system",
    };
    let name = format!("key_area_key_{kind}_{key_generation_index:02x}");
    let key = keys
        .prod_key(&name)
        .with_context(|| format!("{name} is missing"))?;
    if key.len() != 16 {
        bail!("{name} must be 16 bytes");
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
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

    #[test]
    fn stage9351_indexed_crypto_matches_linear_fragmented_and_unordered() -> Result<()> {
        let spans = (0..8192u64)
            .map(|i| CryptoSpan {
                offset: 0x4000 + i * 97,
                size: 73,
                key: [i as u8; 16],
                counter: [((i / 3) % 251) as u8; 16],
            })
            .collect::<Vec<_>>();
        let extent = 0x4000 + 8192 * 97;
        let indexed = CryptoSpanIndex::new(&spans, extent)?;
        for (offset, len) in [
            (0, 0),
            (0x3ff1, 113),
            (0x4000 + 7000 * 97 + 17, 1111),
            (0x4000 + 4095 * 97 - 29, 5733),
            (extent - 101, 101),
            (extent, 17),
        ] {
            let mut actual = vec![0x5a; len];
            let mut reference = actual.clone();
            decrypt_chunk_in_place(&mut reference, offset, &spans)?;
            indexed.apply(&mut actual, offset)?;
            assert_eq!(actual, reference);
        }
        let unordered = vec![spans[10].clone(), spans[3].clone(), spans[10].clone()];
        let mut actual = [0x93; 4096];
        let mut reference = actual;
        decrypt_chunk_in_place(&mut reference, 0x4000, &unordered)?;
        CryptoSpanIndex::new(&unordered, extent)?.apply(&mut actual, 0x4000)?;
        assert_eq!(actual, reference);
        assert!(CryptoSpanIndex::new(&spans, 0x4000).is_err());
        Ok(())
    }

    #[test]
    #[ignore = "synthetic fragmented CTR lookup benchmark; separate from regression suite"]
    fn stage9352_indexed_crypto_lookup_benchmark() -> Result<()> {
        let spans = (0..32768u64)
            .map(|i| CryptoSpan {
                offset: i * 8192,
                size: 4096,
                key: [0x31; 16],
                counter: [i as u8; 16],
            })
            .collect::<Vec<_>>();
        let index = CryptoSpanIndex::new(&spans, 32768 * 8192)?;
        let mut expected = None;
        for indexed in [false, true, true, false] {
            let start = std::time::Instant::now();
            let mut digest = Sha256::new();
            for i in (0..32768u64).step_by(11) {
                let offset = i * 8192 + 3977;
                let mut data = [0x47; 256];
                if indexed {
                    index.apply(&mut data, offset)?;
                } else {
                    decrypt_chunk_in_place(&mut data, offset, &spans)?;
                }
                digest.update(data);
            }
            let hash: [u8; 32] = digest.finalize().into();
            if let Some(expected) = expected {
                assert_eq!(hash, expected);
            } else {
                expected = Some(hash);
            }
            println!(
                "STAGE9352_CRYPTO indexed={indexed} spans={} queries={} elapsed_us={} digest={}",
                spans.len(),
                32768u64.div_ceil(11),
                start.elapsed().as_micros(),
                hex::encode(hash)
            );
        }
        Ok(())
    }

    #[test]
    fn stage8502_overflowing_crypto_span_is_rejected() {
        let span = CryptoSpan {
            offset: u64::MAX - 3,
            size: 8,
            key: [0; 16],
            counter: [0; 16],
        };
        let mut bytes = [0x81; 16];
        assert!(decrypt_chunk_in_place(&mut bytes, 0, &[span]).is_err());
        assert_eq!(bytes, [0x81; 16]);
    }

    #[test]
    fn stage247_nca3_rejects_overlapping_header_and_declared_extents() -> Result<()> {
        let keys = synthetic_keys();
        let mut h = vec![0u8; NCA_XTS_HEADER_SIZE];
        h[0x200..0x204].copy_from_slice(b"NCA3");
        h[0x208..0x210].copy_from_slice(&0x8000u64.to_le_bytes());
        let set = |h: &mut [u8], i: usize, from: u32, to: u32| {
            let at = 0x240 + 0x10 * i;
            h[at..at + 4].copy_from_slice(&from.to_le_bytes());
            h[at + 4..at + 8].copy_from_slice(&to.to_le_bytes());
        };
        let decode = |h: &[u8]| -> Result<NcaInfo> {
            let mut encrypted = h.to_vec();
            nca_xts_transform(&mut encrypted, keys.prod_key("header_key").unwrap(), true)?;
            decrypt_header(&encrypted, &keys)
        };
        set(&mut h, 0, 0x20, 0x30);
        set(&mut h, 1, 0x30, 0x40);
        let valid = decode(&h)?;
        valid.validate_region_size(0x8000)?;
        assert!(valid.validate_region_size(0x7fff).is_err());
        set(&mut h, 1, 0x2f, 0x40);
        assert!(decode(&h).is_err());
        set(&mut h, 1, 0x30, 0x41);
        assert!(decode(&h).is_err());
        set(&mut h, 1, 1, 5);
        assert!(decode(&h).is_err());
        set(&mut h, 1, 0, 0);
        assert!(decode(&h).is_ok());
        Ok(())
    }

    #[test]
    fn standard_crypto_header_roundtrip_and_plan() -> Result<()> {
        let keys = synthetic_keys();
        let plain_section_key = [0x42u8; 16];
        let kaek = keys.prod_key("key_area_key_application_00").unwrap();
        let encrypted_slot = aes_ecb_encrypt_block(&plain_section_key, kaek)?;

        let mut header = vec![0u8; NCA_XTS_HEADER_SIZE];
        header[0x200..0x204].copy_from_slice(b"NCA3");
        header[0x205] = 0;
        header[0x206] = 1;
        header[0x207] = 0;
        header[0x320..0x330].copy_from_slice(&encrypted_slot);
        header[0x240..0x244].copy_from_slice(&(0x20u32).to_le_bytes());
        header[0x244..0x248].copy_from_slice(&(0x30u32).to_le_bytes());
        header[0x404] = 3;
        header[0x540..0x548].copy_from_slice(&0x1122334455667788u64.to_le_bytes());

        let mut encrypted = header.clone();
        nca_xts_transform(&mut encrypted, keys.prod_key("header_key").unwrap(), true)?;
        let info = decrypt_header(&encrypted, &keys)?;
        assert_eq!(derive_section_key(&info, &keys)?, plain_section_key);

        let mut head4000 = vec![0u8; NCA_NCZ_HEADER_SIZE];
        head4000[..NCA_XTS_HEADER_SIZE].copy_from_slice(&encrypted);
        let plan = make_ncz_plan(&head4000, 0x6000, &keys)?;
        assert_eq!(plan.sections.len(), 1);
        assert_eq!(plan.sections[0].offset, 0x4000);
        assert_eq!(
            &plan.original_bytes[..NCA_XTS_HEADER_SIZE],
            &encrypted[..],
            "NCZ must preserve the original NCA header verbatim"
        );
        Ok(())
    }

    #[test]
    fn ticketless_header_remains_bootable_without_matching_title_key() -> Result<()> {
        let keys = synthetic_keys();
        let title_id = "01006d901dbc6000";
        let mut plain = vec![0u8; NCA_XTS_HEADER_SIZE];
        plain[0x200..0x204].copy_from_slice(b"NCA3");
        plain[0x205] = 0;
        plain[0x206] = 1;
        plain[0x300..0x310].fill(0x44);
        let header_key = keys.prod_key("header_key").unwrap();

        let mut ticketless_header = plain.clone();
        nca_xts_transform(&mut ticketless_header, header_key, true)?;
        let mut retail_header = plain;
        retail_header[0x230..0x238].copy_from_slice(&hex::decode(title_id)?);
        retail_header[0x23f] = 1;
        retail_header[0x300..0x340].fill(0);
        nca_xts_transform(&mut retail_header, header_key, true)?;
        let expected_hash: [u8; 32] = Sha256::digest(&retail_header).into();

        let scratch = tempfile::tempdir()?;
        let target = scratch.path().join("base_program.nca");
        std::fs::write(&target, &ticketless_header)?;
        assert!(
            !restore_legacy_rights_header_region_if_key_available(
                &target,
                0,
                NCA_XTS_HEADER_SIZE as u64,
                title_id,
                &expected_hash,
                &keys,
            )?,
            "Do not restore Rights ID without a matching title key"
        );
        assert_eq!(std::fs::read(&target)?, ticketless_header);

        let mut with_title_key = keys;
        with_title_key
            .title
            .insert(title_id.to_ascii_uppercase(), vec![0x77; 16]);
        let exact: [u8; 32] = Sha256::digest(&ticketless_header).into();
        assert!(!restore_legacy_rights_header_region_with_verified_digest(
            &target,
            0,
            NCA_XTS_HEADER_SIZE as u64,
            title_id,
            &exact,
            &with_title_key,
            &AtomicBool::new(false),
            true,
        )?);
        assert_eq!(std::fs::read(&target)?, ticketless_header);
        assert!(
            restore_legacy_rights_header_region_cancelable(
                &target,
                0,
                NCA_XTS_HEADER_SIZE as u64,
                title_id,
                &expected_hash,
                &with_title_key,
                &AtomicBool::new(true),
            )
            .is_err()
        );
        assert_eq!(std::fs::read(&target)?, ticketless_header);
        assert!(restore_legacy_rights_header_region_if_key_available(
            &target,
            0,
            NCA_XTS_HEADER_SIZE as u64,
            title_id,
            &expected_hash,
            &with_title_key,
        )?);
        assert_eq!(std::fs::read(target)?, retail_header);
        Ok(())
    }

    #[test]
    fn stage4358_candidate_hashes_share_one_body_read_and_observe_cancellation() -> Result<()> {
        use std::io::Cursor;
        struct Counted<'a> {
            inner: Cursor<Vec<u8>>,
            read: usize,
            stop: Option<&'a AtomicBool>,
        }
        impl Read for Counted<'_> {
            fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
                // Simulate a partial read, then cancellation. read_exact
                // must not consume the rest of this chunk.
                let limit = if self.stop.is_some() {
                    bytes.len().min(1)
                } else {
                    bytes.len()
                };
                let n = self.inner.read(&mut bytes[..limit])?;
                self.read += n;
                if let Some(stop) = self.stop {
                    stop.store(true, Ordering::Relaxed);
                }
                Ok(n)
            }
        }
        impl Seek for Counted<'_> {
            fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
                self.inner.seek(pos)
            }
        }
        let offset = 37;
        let size = NCA_XTS_HEADER_SIZE + 64 * 1024 + 17;
        let body: Vec<u8> = (0..size - NCA_XTS_HEADER_SIZE)
            .map(|i| (i % 251) as u8)
            .collect();
        let mut source = vec![0xa5; offset + NCA_XTS_HEADER_SIZE];
        source.extend_from_slice(&body);
        source.extend_from_slice(b"outside member");
        let headers = vec![
            vec![0x31; NCA_XTS_HEADER_SIZE],
            vec![0x53; NCA_XTS_HEADER_SIZE],
        ];
        let mut wanted = Sha256::new();
        wanted.update(&headers[1]);
        wanted.update(&body);
        let wanted: [u8; 32] = wanted.finalize().into();
        let cancel = AtomicBool::new(false);
        let mut reader = Counted {
            inner: Cursor::new(source.clone()),
            read: 0,
            stop: None,
        };
        let mut scratch = vec![0; 4097];
        assert_eq!(
            match_hash_headers(
                &mut reader,
                offset as u64,
                size as u64,
                &headers,
                &wanted,
                &cancel,
                &mut scratch
            )?,
            Some(1)
        );
        assert_eq!(reader.read, body.len());
        reader.read = 0;
        assert_eq!(
            match_hash_headers(
                &mut reader,
                offset as u64,
                size as u64,
                &headers,
                &[0x19; 32],
                &cancel,
                &mut scratch
            )?,
            None
        );
        assert_eq!(reader.read, body.len());
        reader.read = 0;
        assert_eq!(
            match_hash_headers(
                &mut reader,
                offset as u64,
                size as u64,
                &[],
                &wanted,
                &cancel,
                &mut scratch
            )?,
            None
        );
        assert_eq!(reader.read, 0);
        reader.stop = Some(&cancel);
        assert!(
            match_hash_headers(
                &mut reader,
                offset as u64,
                size as u64,
                &headers,
                &wanted,
                &cancel,
                &mut scratch
            )
            .is_err()
        );
        assert_eq!(reader.read, 1);
        assert_eq!(reader.inner.get_ref(), &source);
        cancel.store(false, Ordering::Relaxed);
        reader.stop = None;
        assert!(
            match_hash_headers(
                &mut reader,
                offset as u64,
                size as u64 + 1000,
                &headers,
                &wanted,
                &cancel,
                &mut scratch
            )
            .is_err()
        );
        assert!(
            match_hash_headers(
                &mut reader,
                u64::MAX,
                size as u64,
                &headers,
                &wanted,
                &cancel,
                &mut scratch
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn stage4810_parallel_candidate_hashes_match_serial_and_reference() -> Result<()> {
        let pool = rayon::ThreadPoolBuilder::new().num_threads(3).build()?;
        let heads = [
            vec![0x1a; NCA_XTS_HEADER_SIZE],
            vec![0x4b; NCA_XTS_HEADER_SIZE],
            vec![0x8c; NCA_XTS_HEADER_SIZE],
        ];
        let body: Vec<u8> = (0..(3 * 1024 * 1024 + 37))
            .map(|i| ((i * 31 + i / 251) % 256) as u8)
            .collect();
        let seeds = || {
            heads
                .iter()
                .map(|header| {
                    let mut hash = Sha256::new();
                    hash.update(header);
                    hash
                })
                .collect::<Vec<_>>()
        };
        let mut serial = seeds();
        let mut parallel = seeds();
        for chunk in body.chunks(1024 * 1024 + 3) {
            update_candidate_hashes(&mut serial, chunk, None);
            update_candidate_hashes(&mut parallel, chunk, Some(&pool));
        }
        for ((a, b), header) in serial.into_iter().zip(parallel).zip(heads) {
            let mut independent = header;
            independent.extend_from_slice(&body);
            assert_eq!(a.finalize(), Sha256::digest(&independent));
            assert_eq!(b.finalize(), Sha256::digest(&independent));
        }
        // The first match must remain the original header if candidates
        // contain identical bytes; neither hashing path can write input.
        let mut source = heads_for_test(&body);
        let size = source.get_ref().len() as u64;
        let digest: [u8; 32] = Sha256::digest(source.get_ref()).into();
        let headers = vec![vec![0x1a; NCA_XTS_HEADER_SIZE]; 2];
        let mut scratch = vec![0; 1024 * 1024];
        assert_eq!(
            match_hash_headers(
                &mut source,
                0,
                size,
                &headers,
                &digest,
                &AtomicBool::new(false),
                &mut scratch
            )?,
            Some(0)
        );
        Ok(())
    }

    fn heads_for_test(body: &[u8]) -> std::io::Cursor<Vec<u8>> {
        let mut data = vec![0x1a; NCA_XTS_HEADER_SIZE];
        data.extend_from_slice(body);
        std::io::Cursor::new(data)
    }

    #[test]
    fn stage71_authenticates_legacy_ticketless_nca_without_mutating_it() -> Result<()> {
        use std::{fs, sync::atomic::AtomicBool};
        let keys = synthetic_keys();
        let title_id = "01006d901dbc6800";
        let mut plain = vec![0u8; NCA_XTS_HEADER_SIZE];
        plain[0x200..0x204].copy_from_slice(b"NCA3");
        plain[0x205] = 0;
        plain[0x206] = 1;
        plain[0x300..0x340].fill(0x44);
        let mut rights_free = plain.clone();
        let header_key = keys.prod_key("header_key").unwrap();
        nca_xts_transform(&mut rights_free, header_key, true)?;
        let mut retail = plain;
        retail[0x230..0x238].copy_from_slice(&hex::decode(title_id)?);
        retail[0x23f] = 1;
        retail[0x300..0x340].fill(0);
        nca_xts_transform(&mut retail, header_key, true)?;
        let mut body = vec![0u8; 0x25000];
        for (i, byte) in body.iter_mut().enumerate() {
            *byte = ((i * 13 + 23) % 251) as u8;
        }
        let mut full_retail = retail;
        full_retail.extend_from_slice(&body);
        let expected_hash: [u8; 32] = Sha256::digest(&full_retail).into();
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("parent_container.bin");
        let padding = vec![0xA5; 0x200];
        let mut input = padding.clone();
        input.extend_from_slice(&rights_free);
        input.extend_from_slice(&body);
        fs::write(&file, &input)?;
        let cancel = AtomicBool::new(false);
        let start = padding.len() as u64;
        let size = (rights_free.len() + body.len()) as u64;
        assert!(validate_legacy_ticketless_nca_region_for_hash(
            &file,
            start,
            size,
            title_id,
            &expected_hash,
            &keys,
            &cancel,
        )?);
        assert_eq!(fs::read(&file)?, input, "Verification must be read-only");

        // Wrong title and a single-byte body mutation must remain rejected.
        assert!(!validate_legacy_ticketless_nca_region_for_hash(
            &file,
            start,
            size,
            "01006d901dbc6000",
            &expected_hash,
            &keys,
            &cancel,
        )?);
        let flipped = start as usize + NCA_XTS_HEADER_SIZE + 0x101;
        input[flipped] ^= 0x42;
        fs::write(&file, &input)?;
        assert!(!validate_legacy_ticketless_nca_region_for_hash(
            &file,
            start,
            size,
            title_id,
            &expected_hash,
            &keys,
            &cancel,
        )?);
        assert!(
            validate_legacy_ticketless_nca_region_for_hash(
                &file,
                start,
                size,
                title_id,
                &expected_hash,
                &keys,
                &AtomicBool::new(true),
            )
            .is_err()
        );
        Ok(())
    }
}
