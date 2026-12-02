//! Small, independent NCA/PFS0 metadata reader for native CNMT inspection.
//!
//! This is an original Rust implementation using NSRP's existing format and
//! AES primitives; no code is imported from third-party ROM tools.
//! Unsupported section layouts are refused rather than sent to an external parser.

use crate::{
    crypto::nintendo_tweak,
    formats::{
        nca::{
            NCA_XTS_HEADER_SIZE, NcaInfo, NcaSection, derive_section_key,
            derive_xts_section_key_for_read,
        },
        pfs0::Pfs0Index,
    },
    keys::KeySet,
    ops::{
        native_compressed::CompressedBktrReader,
        native_legacy::{StandaloneStorage, read_standalone_info},
        native_sparse::{SparseMap, header_after_sparse, supports_sparse},
    },
};
use aes::{Aes128, cipher::KeyInit};
use anyhow::{Context, Result, bail, ensure};
use cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use ctr::Ctr128BE;
use sha2::{Digest, Sha256};
use std::{
    io::{Cursor, Read, Seek, SeekFrom},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};
use xts_mode::Xts128;

pub(crate) const MAX_CNMT_SIZE: u64 = 16 * 1024 * 1024;

/// Read only the CNMT payload from an NCA embedded in an NSP, XCI, or an
/// already extracted NCA. The entire NCA is never copied to a temporary file.
pub fn read_cnmt_from_nca_region(
    container: &Path,
    nca_offset: u64,
    nca_size: u64,
    keys: &KeySet,
) -> Result<Vec<u8>> {
    read_cnmt_from_nca_region_with_cancel(container, nca_offset, nca_size, keys, None)
}

pub(crate) fn read_cnmt_from_nca_region_with_cancel(
    container: &Path,
    nca_offset: u64,
    nca_size: u64,
    keys: &KeySet,
    cancel: Option<&AtomicBool>,
) -> Result<Vec<u8>> {
    let mut file = crate::atomic_file::open_stable_input(container)?;
    let stamp = crate::atomic_file::SourceStamp::capture(&file)?;
    let container_size = stamp.length;
    let result = read_cnmt_from_nca_reader(
        &mut file,
        container_size,
        nca_offset,
        nca_size,
        keys,
        cancel,
    )?;
    crate::atomic_file::check_stable_input(container, &file, &stamp)?;
    Ok(result)
}

/// Decode CNMT from an in-memory metadata NCA without a temporary file.
pub(crate) fn read_cnmt_from_nca_bytes(data: &[u8], keys: &KeySet) -> Result<Vec<u8>> {
    read_cnmt_from_nca_bytes_with_cancel(data, keys, None)
}

pub(crate) fn read_cnmt_from_nca_bytes_with_cancel(
    data: &[u8],
    keys: &KeySet,
    cancel: Option<&AtomicBool>,
) -> Result<Vec<u8>> {
    let mut reader = Cursor::new(data);
    read_cnmt_from_nca_reader(
        &mut reader,
        data.len() as u64,
        0,
        data.len() as u64,
        keys,
        cancel,
    )
}

pub(crate) fn read_cnmt_from_nca_reader<R: Read + Seek>(
    file: &mut R,
    container_size: u64,
    nca_offset: u64,
    nca_size: u64,
    keys: &KeySet,
    cancel: Option<&AtomicBool>,
) -> Result<Vec<u8>> {
    let check = || -> Result<()> {
        ensure!(
            !cancel.is_some_and(|c| c.load(Ordering::Relaxed)),
            "operation cancelled"
        );
        Ok(())
    };
    check()?;
    if nca_size < NCA_XTS_HEADER_SIZE as u64 {
        bail!("CNMT NCA header is truncated");
    }
    if nca_offset
        .checked_add(nca_size)
        .is_none_or(|end| end > container_size)
    {
        bail!("CNMT NCA region is outside the container");
    }
    file.seek(SeekFrom::Start(nca_offset))?;
    let mut header = [0u8; NCA_XTS_HEADER_SIZE];
    file.read_exact(&mut header)?;
    let (info, storage) = read_standalone_info(file, nca_offset, nca_size, &header, keys, cancel)?;
    let mut found = None;
    let mut authenticated_partitions = 0usize;
    let mut unqualified_partition = false;
    let mut unreadable_partition = false;
    for section in &info.sections {
        check()?;
        // Use the actual hierarchical SHA-256 PartitionFS data-layer
        // descriptor when present. Older simple metadata fixtures may
        // lack the descriptor, so retain their narrowly bounded probes.
        let fs_at = 0x400 + section.index * 0x200;
        let fs = &info.decrypted_header[fs_at..fs_at + 0x200];
        let hash_at = 0x280 + section.index * 32;
        let header_hash = &info.decrypted_header[hash_at..hash_at + 32];
        // CompressionStorage follows the authenticated physical PFS0 hash
        // layer. Never parse compressed bytes directly as a logical PFS0.
        let sparse = supports_sparse(fs, section, &info, nca_size);
        let compressed = (fs[2], fs[3]) == (1, 2)
            && (matches!(section.encryption_type, 1..=3)
                || (storage.is_legacy() && section.encryption_type == 5))
            && fs[0x178..0x1a0].iter().any(|b| *b != 0)
            && (sparse || fs[0x148..0x178].iter().all(|b| *b == 0))
            && fs[0x1a0..0x200].iter().all(|b| *b == 0);
        if !sparse
            && (fs[5] != 0
                || fs[0x100..0x140].iter().any(|b| *b != 0)
                || (!compressed && fs[0x148..0x200].iter().any(|b| *b != 0)))
        {
            unqualified_partition |= fs[2] == 1;
            unreadable_partition |= fs[2] == 1;
            continue;
        }
        if !matches!((fs[2], fs[3]), (1, 2) | (0, 0)) {
            unqualified_partition |= fs[2] == 1;
            unreadable_partition |= fs[2] == 1;
            continue;
        }
        let authenticated = partitionfs_integrity_required(fs, header_hash)?;
        if !storage.is_legacy()
            && !sparse
            && !matches!(section.encryption_type, 1 | 3)
            && !supports_xts_partition(fs, section)
        {
            unqualified_partition = true;
            unreadable_partition = true;
            continue;
        }
        let mut plaintext = SectionReader::open_standalone(
            &mut *file, nca_offset, nca_size, section, &info, keys, cancel, storage,
        )?;
        if authenticated {
            authenticated_partitions += 1;
        } else {
            unqualified_partition = true;
        }
        if authenticated && (storage.is_legacy() || section.encryption_type != 2) {
            verify_partitionfs_hashes(&mut plaintext, fs, section.size, cancel)?;
        }
        if compressed {
            ensure!(
                authenticated,
                "Compressed PartitionFS requires a complete verified hash tree"
            );
            let mapped = sparse.then(|| header_after_sparse(fs));
            let compression_fs = mapped.as_ref().map_or(fs, |h| h.as_slice());
            let mut reader =
                CompressedBktrReader::open_standalone(plaintext, compression_fs, section.size)?;
            let size = reader.logical_size();
            if let Some(payload) = read_cnmt_payload_region(&mut reader, 0, size, true, cancel)? {
                crate::integrity::require_match(
                    found.is_none(),
                    "Ambiguous CNMT across NCA sections",
                )?;
                found = Some(payload);
            }
            continue;
        }
        let declared_offset = u64::from_le_bytes(fs[0x40..0x48].try_into()?);
        let declared_size = u64::from_le_bytes(fs[0x48..0x50].try_into()?);
        let mut regions = [
            (0u64, section.size),
            (0x20, section.size.saturating_sub(0x20)),
        ];
        let region_count =
            if fs[2] == 1 && fs[3] == 2 && (declared_offset != 0 || declared_size != 0) {
                if declared_size < 16
                    || declared_offset
                        .checked_add(declared_size)
                        .is_none_or(|end| end > section.size)
                {
                    bail!("CNMT PartitionFS descriptor exceeds its NCA section");
                }
                regions[0] = (declared_offset, declared_size);
                1
            } else {
                2
            };
        for &(pfs_base, pfs_size) in &regions[..region_count] {
            check()?;
            if pfs_size < 16 {
                continue;
            }
            if let Some(payload) =
                read_cnmt_payload_region(&mut plaintext, pfs_base, pfs_size, authenticated, cancel)?
            {
                crate::integrity::require_match(
                    found.is_none(),
                    "Ambiguous CNMT across NCA sections",
                )?;
                found = Some(payload);
                break;
            }
        }
    }
    check()?;
    if found.is_none() && authenticated_partitions != 0 && !unqualified_partition {
        crate::integrity::require_match(
            false,
            "Authenticated PartitionFS contains no CNMT payload",
        )?;
    }
    if found.is_some() && unreadable_partition {
        crate::integrity::require_match(
            false,
            "CNMT uniqueness cannot be established across unsupported PartitionFS sections",
        )?;
    }
    found.context("No supported CNMT PartitionFS section was found")
}

fn read_cnmt_payload_region<R: Read + Seek>(
    reader: &mut R,
    base: u64,
    size: u64,
    authenticated: bool,
    cancel: Option<&AtomicBool>,
) -> Result<Option<Vec<u8>>> {
    let parsed = if authenticated {
        Pfs0Index::parse_verified_partition(reader, base, size)
    } else {
        Pfs0Index::parse_reader(reader, base, size)
    };
    let pfs = match parsed {
        Ok(index) => index,
        Err(error) if authenticated => {
            return Err(crate::integrity::require_match(
                false,
                "Authenticated PartitionFS index is invalid",
            )
            .unwrap_err()
            .context(error));
        }
        Err(_) => return Ok(None),
    };
    let mut candidates = pfs
        .entries
        .iter()
        .filter(|entry| crate::formats::name::ends_with_ascii_case(entry.name.as_ref(), ".cnmt"));
    let Some(entry) = candidates.next() else {
        return Ok(None);
    };
    crate::integrity::require_match(
        candidates.next().is_none(),
        "Ambiguous CNMT payloads in PartitionFS",
    )?;
    crate::integrity::require_match(
        (0x20..=MAX_CNMT_SIZE).contains(&entry.size),
        "CNMT size is outside the accepted range",
    )?;
    let data_start = pfs
        .data_start
        .checked_add(entry.offset)
        .context("CNMT payload offset overflow")?;
    reader.seek(SeekFrom::Start(data_start))?;
    let mut payload = vec![0u8; entry.size as usize];
    for chunk in payload.chunks_mut(1024 * 1024) {
        ensure!(
            !cancel.is_some_and(|c| c.load(Ordering::Relaxed)),
            "operation cancelled"
        );
        reader.read_exact(chunk)?;
    }
    Ok(Some(payload))
}

pub(crate) struct SectionReader<'a, R: Read + Seek> {
    file: &'a mut R,
    nca_base: u64,
    section: &'a NcaSection,
    ctr: Option<Box<Ctr128BE<Aes128>>>,
    ctr_at: Option<u64>,
    file_at: Option<u64>,
    plain_prefix: u64,
    sparse: Option<Box<SparseMap>>,
    sparse_hint: usize,
    xts: Option<Box<XtsSectionState>>,
    xts_body_origin: Option<u64>,
    position: u64,
}

pub(crate) struct XtsSectionState {
    cipher: Xts128<Aes128>,
    cached_sector: Option<u64>,
    file_at: Option<u64>,
    sector: [u8; 0x200],
}
impl XtsSectionState {
    pub(crate) fn new(key: &[u8; 32]) -> Result<Self> {
        Ok(Self {
            cipher: Xts128::new(
                Aes128::new_from_slice(&key[..16])?,
                Aes128::new_from_slice(&key[16..])?,
            ),
            cached_sector: None,
            file_at: None,
            sector: [0; 0x200],
        })
    }

    /// Section-relative XTS reads, sharing the same partial-sector cache
    /// and batched aligned decryption between standalone and BKTR storage.
    pub(crate) fn read_at<R: Read + Seek>(
        &mut self,
        file: &mut R,
        base: u64,
        mut position: u64,
        buf: &mut [u8],
    ) -> std::io::Result<()> {
        let mut done = 0usize;
        while done < buf.len() {
            let sector = position / 0x200;
            let intra = (position % 0x200) as usize;
            let absolute = base
                .checked_add(sector * 0x200)
                .ok_or_else(|| std::io::Error::other("XTS section offset overflow"))?;
            let left = buf.len() - done;
            let bytes = if intra == 0 && left >= 0x200 {
                let bytes = left & !0x1ff;
                if self.file_at.take() != Some(absolute) {
                    file.seek(SeekFrom::Start(absolute))?;
                }
                file.read_exact(&mut buf[done..done + bytes])?;
                self.file_at = absolute.checked_add(bytes as u64);
                self.cipher.decrypt_area(
                    &mut buf[done..done + bytes],
                    0x200,
                    sector as u128,
                    nintendo_tweak,
                );
                bytes
            } else {
                if self.cached_sector != Some(sector) {
                    self.cached_sector = None;
                    if self.file_at.take() != Some(absolute) {
                        file.seek(SeekFrom::Start(absolute))?;
                    }
                    file.read_exact(&mut self.sector)?;
                    self.file_at = absolute.checked_add(0x200);
                    self.cipher.decrypt_area(
                        &mut self.sector,
                        0x200,
                        sector as u128,
                        nintendo_tweak,
                    );
                    self.cached_sector = Some(sector);
                }
                let bytes = left.min(0x200 - intra);
                buf[done..done + bytes].copy_from_slice(&self.sector[intra..intra + bytes]);
                bytes
            };
            done += bytes;
            position += bytes as u64;
        }
        Ok(())
    }
}

/// Independently verified scope: rights-free NCA2/NCA3, two-layer SHA256 PFS0,
/// section-relative 512-byte XTS sectors. Unknown storage is not guessed.
pub(crate) fn supports_xts_partition(fs: &[u8], section: &NcaSection) -> bool {
    fs.len() == 0x200
        && fs[2..6] == [1, 2, 2, 0]
        && section.encryption_type == 2
        && section.offset >= NCA_XTS_HEADER_SIZE as u64
        && section.offset.is_multiple_of(0x200)
        && section.size.is_multiple_of(0x200)
        && qualified_xts_extensions(fs, section)
        && fs[0x2c..0x30] == 2u32.to_le_bytes()
}

/// Qualified XTS RomFS scope: standard unsalted IVFC, declared master
/// digest, optionally qualified compression storage. Full IVFC verification is
/// performed before extracting any file.
pub(crate) fn supports_xts_romfs(fs: &[u8], section: &NcaSection) -> bool {
    fs.len() == 0x200
        && fs[2..6] == [0, 3, 2, 0]
        && &fs[8..12] == b"IVFC"
        && fs[0x10..0x14] == 32u32.to_le_bytes()
        && fs[0xc8..0xe8].iter().any(|&b| b != 0)
        && section.encryption_type == 2
        && section.offset >= NCA_XTS_HEADER_SIZE as u64
        && section.offset.is_multiple_of(0x200)
        && section.size.is_multiple_of(0x200)
        && qualified_xts_extensions(fs, section)
}

fn qualified_xts_extensions(fs: &[u8], section: &NcaSection) -> bool {
    fs[0x100..0x178].iter().all(|&b| b == 0)
        && fs[0x1a0..0x200].iter().all(|&b| b == 0)
        && (fs[0x178..0x1a0].iter().all(|&b| b == 0)
            || crate::ops::native_compressed::validate_standalone_compressed_layout(
                fs,
                section.size,
            )
            .is_ok())
}

/// Source-qualified standalone AesCtrSkipLayerHash (type 5) IVFC
/// layout. The hash prefix is clear and the final data layer uses
/// ordinary absolute-offset CTR. No combined sparse, compressed or
/// indirect descriptors are accepted here.
pub(crate) fn skip_hash_romfs_prefix(fs: &[u8], section: &NcaSection) -> Option<u64> {
    if fs.len() != 0x200
        || fs[2..6] != [0, 3, 5, 0]
        || section.encryption_type != 5
        || &fs[8..12] != b"IVFC"
        || fs[0x10..0x14] != 32u32.to_le_bytes()
        || fs[0xc8..0xe8].iter().all(|&b| b == 0)
        || fs[0x100..0x140].iter().any(|&b| b != 0)
        || fs[0x148..0x200].iter().any(|&b| b != 0)
    {
        return None;
    }
    let count = u32::from_le_bytes(fs[0x14..0x18].try_into().ok()?);
    if !(3..=7).contains(&count) {
        return None;
    }
    let at = 0x18 + (count as usize - 2) * 0x18;
    let prefix = u64::from_le_bytes(fs[at..at + 8].try_into().ok()?);
    let len = u64::from_le_bytes(fs[at + 8..at + 16].try_into().ok()?);
    if prefix == 0
        || !prefix.is_multiple_of(16)
        || len < 0x50
        || prefix.checked_add(len)? > section.size
    {
        return None;
    }
    for i in 0..count as usize - 2 {
        let at = 0x18 + i * 0x18;
        let offset = u64::from_le_bytes(fs[at..at + 8].try_into().ok()?);
        let size = u64::from_le_bytes(fs[at + 8..at + 16].try_into().ok()?);
        if size == 0 || offset.checked_add(size)? > prefix {
            return None;
        }
    }
    Some(prefix)
}

impl<'a, R: Read + Seek> SectionReader<'a, R> {
    pub(crate) fn new(
        file: &'a mut R,
        nca_base: u64,
        section: &'a NcaSection,
        section_key: Option<[u8; 16]>,
    ) -> Self {
        Self {
            file,
            nca_base,
            section,
            ctr: section_key.map(|key| {
                let mut iv = section.counter;
                iv[8..].fill(0);
                Box::new(Ctr128BE::<Aes128>::new(&key.into(), &iv.into()))
            }),
            ctr_at: None,
            file_at: None,
            plain_prefix: 0,
            sparse: None,
            sparse_hint: 0,
            xts: None,
            xts_body_origin: None,
            position: 0,
        }
    }

    /// Resolve the qualified standalone storage stack exactly once for
    /// CNMT, normal extraction, and Program companion selection.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn open_standalone(
        file: &'a mut R,
        nca_base: u64,
        nca_size: u64,
        section: &'a NcaSection,
        info: &NcaInfo,
        keys: &KeySet,
        cancel: Option<&AtomicBool>,
        storage: StandaloneStorage,
    ) -> Result<Self> {
        let at = 0x400 + section.index * 0x200;
        let fs = &info.decrypted_header[at..at + 0x200];
        if supports_sparse(fs, section, info, nca_size) {
            let mut reader =
                Self::new_sparse(file, nca_base, nca_size, section, info, keys, cancel)?;
            // LibHac always decrypts the independently generated sparse
            // map, but a clear NCA does not decrypt the remapped data again.
            if storage.is_legacy() {
                reader.ctr = None;
            }
            return Ok(reader);
        }
        if storage.is_legacy() {
            return Self::new_legacy(file, nca_base, section, storage);
        }
        match section.encryption_type {
            1 => Ok(Self::new(file, nca_base, section, None)),
            3 => Ok(Self::new(
                file,
                nca_base,
                section,
                Some(derive_section_key(info, keys)?),
            )),
            2 if supports_xts_partition(fs, section) => {
                Self::new_verified_xts_partition(file, nca_base, section, info, keys, cancel)
            }
            2 if supports_xts_romfs(fs, section) => {
                Self::new_xts_romfs(file, nca_base, section, info, keys)
            }
            5 if skip_hash_romfs_prefix(fs, section).is_some() => {
                Self::new_skip_hash_romfs(file, nca_base, section, info, keys)
            }
            _ => bail!("Unsupported standalone NCA encryption/storage layout"),
        }
    }

    pub(crate) fn new_legacy(
        file: &'a mut R,
        nca_base: u64,
        section: &'a NcaSection,
        storage: StandaloneStorage,
    ) -> Result<Self> {
        let mut reader = Self::new(file, nca_base, section, None);
        match storage {
            StandaloneStorage::Plain => {}
            StandaloneStorage::Nca0BodyXts(key) => {
                ensure!(
                    section.offset >= 0x400 && section.offset.is_multiple_of(0x200),
                    "NCA0 XTS extent invalid"
                );
                reader.xts = Some(Box::new(XtsSectionState::new(&key)?));
                reader.xts_body_origin = Some(0x400);
            }
            StandaloneStorage::Native => {
                bail!("Native storage must use its declared crypto reader")
            }
        }
        Ok(reader)
    }

    pub(crate) fn new_sparse(
        file: &'a mut R,
        nca_base: u64,
        nca_size: u64,
        section: &'a NcaSection,
        info: &NcaInfo,
        keys: &KeySet,
        cancel: Option<&AtomicBool>,
    ) -> Result<Self> {
        let key = derive_section_key(info, keys)?;
        let sparse = SparseMap::open(file, nca_base, nca_size, section, info, &key, cancel)?;
        let mut reader = Self::new(
            file,
            nca_base,
            section,
            (section.encryption_type == 3).then_some(key),
        );
        reader.sparse = Some(Box::new(sparse));
        Ok(reader)
    }

    pub(crate) fn new_verified_xts_partition(
        file: &'a mut R,
        nca_base: u64,
        section: &'a NcaSection,
        info: &NcaInfo,
        keys: &KeySet,
        cancel: Option<&AtomicBool>,
    ) -> Result<Self> {
        let fs_at = 0x400 + section.index * 0x200;
        let fs = &info.decrypted_header[fs_at..fs_at + 0x200];
        ensure!(
            supports_xts_partition(fs, section),
            "unsupported XTS PartitionFS"
        );
        let mut reader = Self::new_xts_section(file, nca_base, section, info, keys)?;
        verify_partitionfs_hashes(&mut reader, fs, section.size, cancel)?;
        reader.position = 0;
        Ok(reader)
    }

    pub(crate) fn new_xts_romfs(
        file: &'a mut R,
        nca_base: u64,
        section: &'a NcaSection,
        info: &NcaInfo,
        keys: &KeySet,
    ) -> Result<Self> {
        let fs_at = 0x400 + section.index * 0x200;
        let fs = &info.decrypted_header[fs_at..fs_at + 0x200];
        ensure!(supports_xts_romfs(fs, section), "unsupported XTS RomFS");
        Self::new_xts_section(file, nca_base, section, info, keys)
    }

    pub(crate) fn new_skip_hash_romfs(
        file: &'a mut R,
        nca_base: u64,
        section: &'a NcaSection,
        info: &NcaInfo,
        keys: &KeySet,
    ) -> Result<Self> {
        let fs_at = 0x400 + section.index * 0x200;
        let hash_at = 0x280 + section.index * 32;
        let fs = &info.decrypted_header[fs_at..fs_at + 0x200];
        crate::integrity::require_match(
            info.decrypted_header[hash_at..hash_at + 32] == Sha256::digest(fs)[..],
            "Skip-layer RomFS header hash mismatch",
        )?;
        let prefix =
            skip_hash_romfs_prefix(fs, section).context("Unsupported skip-layer RomFS geometry")?;
        let mut reader = Self::new(
            file,
            nca_base,
            section,
            Some(derive_section_key(info, keys)?),
        );
        reader.plain_prefix = prefix;
        Ok(reader)
    }

    fn new_xts_section(
        file: &'a mut R,
        nca_base: u64,
        section: &'a NcaSection,
        info: &NcaInfo,
        keys: &KeySet,
    ) -> Result<Self> {
        let fs_at = 0x400 + section.index * 0x200;
        let fs = &info.decrypted_header[fs_at..fs_at + 0x200];
        let hash_at = 0x280 + section.index * 32;
        crate::integrity::require_match(
            info.decrypted_header[hash_at..hash_at + 32] == Sha256::digest(fs)[..],
            "XTS filesystem header digest mismatch",
        )?;
        let key = derive_xts_section_key_for_read(info, keys)?;
        let mut reader = Self::new(file, nca_base, section, None);
        reader.xts = Some(Box::new(XtsSectionState::new(&key)?));
        Ok(reader)
    }
}

/// Return true for a recognized two-layer SHA256 PartitionFS. Historical
/// descriptors with no integrity fields at all are not authenticated; keep
/// that narrow compatibility route but never treat partially specified
/// integrity data as a legacy descriptor.
pub(crate) fn partitionfs_integrity_required(fs: &[u8], header_hash: &[u8]) -> Result<bool> {
    ensure!(
        fs.len() == 0x200 && header_hash.len() == 32,
        "Invalid filesystem header geometry"
    );
    if (fs[2], fs[3]) != (1, 2) {
        return Ok(false);
    }
    let layers = u32::from_le_bytes(fs[0x2c..0x30].try_into()?);
    if header_hash.iter().any(|&b| b != 0) {
        crate::integrity::require_match(
            header_hash == Sha256::digest(fs).as_slice(),
            "PartitionFS filesystem header digest mismatch",
        )?;
    }
    if layers == 0 && fs[8..0x40].iter().all(|&b| b == 0) {
        return Ok(false);
    }
    ensure!(
        layers == 2 && header_hash.iter().any(|&b| b != 0),
        "Unsupported or incomplete PartitionFS integrity hierarchy"
    );
    Ok(true)
}

/// Independently read back with LibHac for plaintext and CTR storage.
/// SHA-256 digest sized blocks are the minimum. Large blocks are streamed
/// in at most 1 MiB windows, rather than allocating the declared block.
pub(crate) fn supports_partitionfs_hash_block(block: u64) -> bool {
    block.is_power_of_two() && (32..=64 * 1024 * 1024).contains(&block)
}

/// Hash and data layers are independently addressed; neither layer has to
/// precede the other. Reject malformed extents before seeking or allocating.
pub(crate) fn validate_partitionfs_extents(
    hash_at: u64,
    hash_len: u64,
    data_at: u64,
    data_len: u64,
    section_size: u64,
) -> Result<()> {
    let valid = hash_at
        .checked_add(hash_len)
        .zip(data_at.checked_add(data_len))
        .is_some_and(|(hash_end, data_end)| {
            hash_len != 0
                && data_len != 0
                && hash_end <= section_size
                && data_end <= section_size
                && (hash_end <= data_at || data_end <= hash_at)
        });
    crate::integrity::require_match(
        valid,
        "PartitionFS hash/data extents overlap or exceed section",
    )
}

fn partitionfs_data_capacity(block: usize, data_len: u64) -> usize {
    const DATA_WINDOW: usize = 1024 * 1024;
    if block > DATA_WINDOW {
        data_len.min(DATA_WINDOW as u64) as usize
    } else {
        let blocks = data_len.div_ceil(block as u64);
        ((DATA_WINDOW / block) as u64).min(blocks) as usize * block
    }
}

pub(crate) fn verify_partitionfs_hashes<R: Read + Seek>(
    reader: &mut R,
    fs: &[u8],
    section_size: u64,
    cancel: Option<&AtomicBool>,
) -> Result<()> {
    ensure!(
        fs.len() == 0x200,
        "Invalid PartitionFS filesystem header size"
    );
    let check = || -> Result<()> {
        ensure!(
            !cancel.is_some_and(|c| c.load(Ordering::Relaxed)),
            "operation cancelled"
        );
        Ok(())
    };
    check()?;
    let read64 = |at| -> Result<u64> { Ok(u64::from_le_bytes(fs[at..at + 8].try_into()?)) };
    let block = u32::from_le_bytes(fs[0x28..0x2c].try_into()?) as u64;
    let hash_at = read64(0x30)?;
    let hash_len = read64(0x38)?;
    let data_at = read64(0x40)?;
    let data_len = read64(0x48)?;
    validate_partitionfs_extents(hash_at, hash_len, data_at, data_len, section_size)?;
    ensure!(
        supports_partitionfs_hash_block(block)
            && (32..=16 * 1024 * 1024).contains(&hash_len)
            && data_len >= 16
            && data_len
                .div_ceil(block)
                .checked_mul(32)
                .is_some_and(|n| n <= hash_len),
        "PartitionFS hash geometry is unsupported"
    );
    // Authenticate all digest bytes, including unused hash-table padding,
    // in bounded windows. Each window's data is checked before advancing;
    // no caller sees extracted files until the final master hash passes.
    // Keep the small-table path at one hash read plus batched data reads.
    const HASH_WINDOW: usize = 256 * 1024;
    let block = block as usize;
    let blocks = data_len.div_ceil(block as u64);
    let mut hashes = vec![0u8; HASH_WINDOW.min(hash_len as usize)];
    const DATA_WINDOW: usize = 1024 * 1024;
    let capacity = partitionfs_data_capacity(block, data_len);
    let mut data = vec![0u8; capacity];
    let mut master = Sha256::new();
    let mut index = 0u64;
    let mut table_read = 0u64;
    let mut data_read = 0u64;
    while index < blocks {
        check()?;
        let window = (blocks - index).min((HASH_WINDOW / 32) as u64);
        let used = (window * 32) as usize;
        let remaining = hash_len - table_read;
        // When the final window has room, include its padding in the
        // same read; otherwise hash the remainder in the bounded loop.
        let n = if index + window == blocks {
            remaining.min(HASH_WINDOW as u64) as usize
        } else {
            used
        };
        reader.seek(SeekFrom::Start(hash_at + table_read))?;
        reader.read_exact(&mut hashes[..n])?;
        master.update(&hashes[..n]);
        table_read += n as u64;
        reader.seek(SeekFrom::Start(data_at + data_read))?;
        if block > DATA_WINDOW {
            // Qualified larger PFS hash blocks are streamed in <=1 MiB
            // fragments. Do not allocate a full multi-megabyte block.
            for digest in hashes[..used].as_chunks::<32>().0 {
                check()?;
                let length = (data_len - data_read).min(block as u64);
                let mut remaining = length;
                let mut actual = Sha256::new();
                while remaining != 0 {
                    check()?;
                    let take = remaining.min(data.len() as u64) as usize;
                    reader.read_exact(&mut data[..take])?;
                    actual.update(&data[..take]);
                    remaining -= take as u64;
                }
                crate::integrity::require_match(
                    actual.finalize().as_slice() == digest,
                    "PartitionFS data digest mismatch",
                )?;
                data_read += length;
            }
            index += window;
            continue;
        }
        let mut local = 0usize;
        while local < window as usize {
            check()?;
            let count = (window as usize - local).min(data.len() / block);
            let n = (data_len - data_read).min((count * block) as u64) as usize;
            reader.read_exact(&mut data[..n])?;
            for (chunk, digest) in data[..n]
                .chunks(block)
                .zip(hashes[local * 32..(local + count) * 32].as_chunks::<32>().0)
            {
                check()?;
                crate::integrity::require_match(
                    Sha256::digest(chunk).as_slice() == digest,
                    "PartitionFS data digest mismatch",
                )?;
            }
            local += count;
            data_read += n as u64;
        }
        index += window;
    }
    while table_read < hash_len {
        check()?;
        let n = (hash_len - table_read).min(hashes.len() as u64) as usize;
        reader.seek(SeekFrom::Start(hash_at + table_read))?;
        reader.read_exact(&mut hashes[..n])?;
        master.update(&hashes[..n]);
        table_read += n as u64;
    }
    crate::integrity::require_match(
        master.finalize().as_slice() == &fs[8..40],
        "PartitionFS master digest mismatch",
    )?;
    check()?;

    Ok(())
}

impl<R: Read + Seek> Read for SectionReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.position >= self.section.size || buf.is_empty() {
            return Ok(0);
        }
        let count = (self.section.size - self.position).min(buf.len() as u64) as usize;
        if let Some(xts) = self.xts.as_mut() {
            let origin = self.xts_body_origin.unwrap_or(self.section.offset);
            let base = self
                .nca_base
                .checked_add(origin)
                .ok_or_else(|| std::io::Error::other("XTS section offset overflow"))?;
            let position = self
                .section
                .offset
                .checked_sub(origin)
                .and_then(|o| o.checked_add(self.position))
                .ok_or_else(|| std::io::Error::other("XTS relative offset overflow"))?;
            xts.read_at(self.file, base, position, &mut buf[..count])?;
            self.position += count as u64;
            return Ok(count);
        }
        let nca_position = self
            .section
            .offset
            .checked_add(self.position)
            .ok_or_else(|| std::io::Error::other("NCA section read offset overflow"))?;
        let file_position = self
            .nca_base
            .checked_add(nca_position)
            .ok_or_else(|| std::io::Error::other("NCA read offset overflow"))?;
        let actual = if let Some(map) = self.sparse.as_ref() {
            map.read_raw(
                self.file,
                &mut self.file_at,
                &mut self.sparse_hint,
                self.nca_base,
                self.position,
                &mut buf[..count],
            )?
        } else {
            let contiguous = self.file_at.take() == Some(file_position);
            if !contiguous {
                self.file.seek(SeekFrom::Start(file_position))?;
            }
            let actual = self.file.read(&mut buf[..count])?;
            self.file_at = file_position.checked_add(actual as u64);
            actual
        };
        if let Some(cipher) = self.ctr.as_mut() {
            let clear = self
                .plain_prefix
                .saturating_sub(self.position)
                .min(actual as u64) as usize;
            if clear < actual {
                let absolute = nca_position
                    .checked_add(clear as u64)
                    .ok_or_else(|| std::io::Error::other("CTR position overflow"))?;
                let end = absolute
                    .checked_add((actual - clear) as u64)
                    .ok_or_else(|| std::io::Error::other("CTR end overflow"))?;
                if self.ctr_at.take() != Some(absolute) {
                    cipher
                        .try_seek(absolute)
                        .map_err(|_| std::io::Error::other("CTR seek exceeds stream"))?;
                }
                cipher
                    .try_apply_keystream(&mut buf[clear..actual])
                    .map_err(|_| std::io::Error::other("CTR read exceeds stream"))?;
                self.ctr_at = Some(end);
            }
        }
        self.position += actual as u64;
        Ok(actual)
    }
}

impl<R: Read + Seek> Seek for SectionReader<'_, R> {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        let current = i128::from(self.position);
        let len = i128::from(self.section.size);
        let next = match pos {
            SeekFrom::Start(value) => i128::from(value),
            SeekFrom::End(value) => len + i128::from(value),
            SeekFrom::Current(value) => current + i128::from(value),
        };
        if !(0..=len).contains(&next) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "seek outside NCA section",
            ));
        }
        self.position = next as u64;
        Ok(self.position)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        crypto::{aes_ecb_encrypt_block, nca_ctr_xcrypt_range, nca_xts_transform},
        formats::pfs0::build_from_paths,
    };
    use std::{collections::HashMap, fs};

    #[test]
    fn stage1610_partitionfs_disjoint_geometry_and_malformed_extents() -> Result<()> {
        let data = vec![0x91; 4097];
        let table = data
            .chunks(64)
            .flat_map(|b| Sha256::digest(b).to_vec())
            .collect::<Vec<_>>();
        for (ha, da) in [(512u64, 4096u64), (8192, 512), (data.len() as u64, 0)] {
            let size = (ha + table.len() as u64).max(da + data.len() as u64);
            let mut bytes = vec![0x59; size as usize];
            bytes[ha as usize..ha as usize + table.len()].copy_from_slice(&table);
            bytes[da as usize..da as usize + data.len()].copy_from_slice(&data);
            let mut header = [0; 512];
            header[8..40].copy_from_slice(&Sha256::digest(&table));
            header[0x28..0x2c].copy_from_slice(&64u32.to_le_bytes());
            header[0x2c..0x30].copy_from_slice(&2u32.to_le_bytes());
            for (at, value) in [
                (0x30, ha),
                (0x38, table.len() as u64),
                (0x40, da),
                (0x48, data.len() as u64),
            ] {
                header[at..at + 8].copy_from_slice(&value.to_le_bytes());
            }
            verify_partitionfs_hashes(&mut Cursor::new(&bytes), &header, size, None)?;
            for bad_at in [ha as usize, da as usize + data.len() - 1] {
                let mut corrupt = bytes.clone();
                corrupt[bad_at] ^= 1;
                let error =
                    verify_partitionfs_hashes(&mut Cursor::new(corrupt), &header, size, None)
                        .unwrap_err();
                assert!(crate::integrity::is_mismatch(&error));
            }
            assert!(
                verify_partitionfs_hashes(
                    &mut Cursor::new(&bytes[..bytes.len() - 1]),
                    &header,
                    size,
                    None
                )
                .is_err()
            );
            assert!(
                verify_partitionfs_hashes(
                    &mut Cursor::new(&bytes),
                    &header,
                    size,
                    Some(&AtomicBool::new(true))
                )
                .is_err()
            );
            for (field, value) in [
                (0x30, da),
                (0x30, u64::MAX),
                (0x48, u64::MAX),
                (0x38, 0),
                (0x40, size),
            ] {
                let mut malformed = header;
                malformed[field..field + 8].copy_from_slice(&value.to_le_bytes());
                let err =
                    verify_partitionfs_hashes(&mut Cursor::new(&bytes), &malformed, size, None)
                        .unwrap_err();
                assert!(crate::integrity::is_mismatch(&err), "{err:#}");
            }
        }
        Ok(())
    }

    #[test]
    fn stage704_partitionfs_bounded_windows_cover_padding_and_late_corruption() -> Result<()> {
        let block = 512usize;
        let data = (0..(5 * 1024 * 1024 + 11))
            .map(|i| ((i * 11 + i / 91) % 251) as u8)
            .collect::<Vec<_>>();
        let mut table = data
            .chunks(block)
            .flat_map(|b| Sha256::digest(b).to_vec())
            .collect::<Vec<_>>();
        table.resize(2 * 1024 * 1024 + 7, 0x4d);
        let mut fs = [0u8; 0x200];
        fs[2..5].copy_from_slice(&[1, 2, 1]);
        fs[8..40].copy_from_slice(&Sha256::digest(&table));
        fs[0x28..0x2c].copy_from_slice(&(block as u32).to_le_bytes());
        fs[0x2c..0x30].copy_from_slice(&2u32.to_le_bytes());
        fs[0x38..0x40].copy_from_slice(&(table.len() as u64).to_le_bytes());
        fs[0x40..0x48].copy_from_slice(&(table.len() as u64).to_le_bytes());
        fs[0x48..0x50].copy_from_slice(&(data.len() as u64).to_le_bytes());
        let mut raw = table.clone();
        raw.extend_from_slice(&data);
        struct Counted<'a> {
            cursor: Cursor<&'a [u8]>,
            max_read: usize,
        }
        impl Read for Counted<'_> {
            fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
                self.max_read = self.max_read.max(b.len());
                self.cursor.read(b)
            }
        }
        impl Seek for Counted<'_> {
            fn seek(&mut self, p: SeekFrom) -> std::io::Result<u64> {
                self.cursor.seek(p)
            }
        }
        let mut reader = Counted {
            cursor: Cursor::new(&raw),
            max_read: 0,
        };
        verify_partitionfs_hashes(&mut reader, &fs, raw.len() as u64, None)?;
        assert!(reader.max_read <= 1024 * 1024);
        for at in [0, 256 * 1024 + 5, table.len() - 1, raw.len() - 1] {
            let mut bad = raw.clone();
            bad[at] ^= 1;
            let err =
                verify_partitionfs_hashes(&mut Cursor::new(&bad), &fs, bad.len() as u64, None)
                    .unwrap_err();
            assert!(crate::integrity::is_mismatch(&err), "{err:#}");
        }
        println!(
            "STAGE704 hash_table_bytes={} max_read={} corruption_rejected=4",
            table.len(),
            reader.max_read
        );
        Ok(())
    }

    #[test]
    fn stage4208_small_metadata_with_large_hash_block_uses_payload_sized_scratch() -> Result<()> {
        for block in [2 * 1024 * 1024usize, 8 * 1024 * 1024, 64 * 1024 * 1024] {
            for size in [16usize, 127, 4096, 128 * 1024] {
                assert_eq!(partitionfs_data_capacity(block, size as u64), size);
                let data = (0..size).map(|i| (i % 251) as u8).collect::<Vec<_>>();
                let table = Sha256::digest(&data);
                let mut fs = [0u8; 0x200];
                fs[8..40].copy_from_slice(&Sha256::digest(table));
                fs[0x28..0x2c].copy_from_slice(&(block as u32).to_le_bytes());
                fs[0x38..0x40].copy_from_slice(&32u64.to_le_bytes());
                fs[0x40..0x48].copy_from_slice(&32u64.to_le_bytes());
                fs[0x48..0x50].copy_from_slice(&(size as u64).to_le_bytes());
                let mut raw = table.to_vec();
                raw.extend_from_slice(&data);
                verify_partitionfs_hashes(&mut Cursor::new(&raw), &fs, raw.len() as u64, None)?;
                raw[32] ^= 1;
                assert!(crate::integrity::is_mismatch(
                    &verify_partitionfs_hashes(&mut Cursor::new(&raw), &fs, raw.len() as u64, None)
                        .unwrap_err()
                ));
            }
        }
        assert_eq!(partitionfs_data_capacity(64, 16), 64);
        assert_eq!(
            partitionfs_data_capacity(2 * 1024 * 1024, 4 * 1024 * 1024),
            1024 * 1024
        );
        Ok(())
    }

    #[test]
    fn stage764_large_partitionfs_blocks_stream_with_bounded_reads() -> Result<()> {
        struct Counted<'a> {
            cursor: Cursor<&'a [u8]>,
            max_read: usize,
        }
        impl Read for Counted<'_> {
            fn read(&mut self, data: &mut [u8]) -> std::io::Result<usize> {
                self.max_read = self.max_read.max(data.len());
                self.cursor.read(data)
            }
        }
        impl Seek for Counted<'_> {
            fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
                self.cursor.seek(pos)
            }
        }
        let data = (0..(5 * 1024 * 1024 + 33))
            .map(|i| (i % 251) as u8)
            .collect::<Vec<_>>();
        for block in [
            32usize,
            64,
            128,
            256,
            2 * 1024 * 1024,
            4 * 1024 * 1024,
            8 * 1024 * 1024,
            16 * 1024 * 1024,
            64 * 1024 * 1024,
        ] {
            let table = data
                .chunks(block)
                .flat_map(|b| Sha256::digest(b).to_vec())
                .collect::<Vec<_>>();
            let mut fs = [0u8; 0x200];
            fs[8..40].copy_from_slice(&Sha256::digest(&table));
            fs[0x28..0x2c].copy_from_slice(&(block as u32).to_le_bytes());
            fs[0x38..0x40].copy_from_slice(&(table.len() as u64).to_le_bytes());
            fs[0x40..0x48].copy_from_slice(&(table.len() as u64).to_le_bytes());
            fs[0x48..0x50].copy_from_slice(&(data.len() as u64).to_le_bytes());
            let mut raw = table;
            raw.extend_from_slice(&data);
            let mut reader = Counted {
                cursor: Cursor::new(&raw),
                max_read: 0,
            };
            verify_partitionfs_hashes(&mut reader, &fs, raw.len() as u64, None)?;
            assert!(reader.max_read <= 1024 * 1024);
            let last = raw.len() - 1;
            raw[last] ^= 1;
            let error =
                verify_partitionfs_hashes(&mut Cursor::new(&raw), &fs, raw.len() as u64, None)
                    .unwrap_err();
            assert!(crate::integrity::is_mismatch(&error));
        }
        Ok(())
    }

    #[test]
    fn stage2130_xts_reader_reuses_physical_cursor_and_recovers() -> Result<()> {
        let key: [u8; 32] = std::array::from_fn(|i| i as u8);
        let data = (0..65536).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        let mut encrypted = data.clone();
        nca_xts_transform(&mut encrypted, &key, true)?;
        let base = 37u64;
        let mut storage = vec![0; base as usize];
        storage.extend_from_slice(&encrypted);
        struct Counted {
            cursor: Cursor<Vec<u8>>,
            seeks: usize,
        }
        impl Read for Counted {
            fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
                self.cursor.read(b)
            }
        }
        impl Seek for Counted {
            fn seek(&mut self, p: SeekFrom) -> std::io::Result<u64> {
                self.seeks += 1;
                self.cursor.seek(p)
            }
        }
        let mut file = Counted {
            cursor: Cursor::new(storage),
            seeks: 0,
        };
        let mut reader = XtsSectionState::new(&key)?;
        let mut block = [0u8; 512];
        for (i, expected) in data.as_chunks::<512>().0.iter().enumerate() {
            reader.read_at(&mut file, base, (i * 512) as u64, &mut block)?;
            assert_eq!(&block, expected);
        }
        assert_eq!(file.seeks, 1);
        println!(
            "STAGE2130_XTS sectors={} physical_seeks={} legacy_seeks={}",
            data.len() / 512,
            file.seeks,
            data.len() / 512
        );
        for at in [13, 499, 512, 800, 65000, 7, 32761] {
            let mut b = [0u8; 127];
            reader.read_at(&mut file, base, at, &mut b)?;
            assert_eq!(&b, &data[at as usize..at as usize + b.len()]);
        }
        assert!(reader.read_at(&mut file, base, 65536, &mut block).is_err());
        reader.read_at(&mut file, base, 0, &mut block)?;
        assert_eq!(&block, &data[..512]);
        Ok(())
    }

    #[test]
    fn stage703_cached_ctr_random_and_contiguous_reads_match_reference() -> Result<()> {
        let key = [0x42; 16];
        let counter = [0x31; 16];
        let offset = 0x4000u64;
        let nca_base = 37u64;
        let data = (0..131087).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        let mut encrypted = data.clone();
        nca_ctr_xcrypt_range(&mut encrypted, &key, &counter, offset)?;
        let mut bytes = vec![0u8; (offset + nca_base) as usize];
        bytes.extend_from_slice(&encrypted);
        struct Counted {
            cursor: Cursor<Vec<u8>>,
            seeks: usize,
        }
        impl Read for Counted {
            fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
                self.cursor.read(b)
            }
        }
        impl Seek for Counted {
            fn seek(&mut self, p: SeekFrom) -> std::io::Result<u64> {
                self.seeks += 1;
                self.cursor.seek(p)
            }
        }
        let mut file = Counted {
            cursor: Cursor::new(bytes),
            seeks: 0,
        };
        let section = NcaSection {
            index: 0,
            offset,
            size: data.len() as u64,
            encryption_type: 3,
            counter,
        };
        {
            let mut reader = SectionReader::new(&mut file, nca_base, &section, Some(key));
            let mut got = Vec::new();
            for chunk in data.chunks(313) {
                let mut b = vec![0; chunk.len()];
                reader.read_exact(&mut b)?;
                got.extend_from_slice(&b);
            }
            assert_eq!(got, data);
        }
        assert_eq!(file.seeks, 1, "contiguous reads should not seek per chunk");
        let mut reader = SectionReader::new(&mut file, nca_base, &section, Some(key));
        for at in [11, 65535, 3, 131000, 17, 0, 1001] {
            let mut buf = [0u8; 71];
            reader.seek(SeekFrom::Start(at))?;
            reader.read_exact(&mut buf)?;
            assert_eq!(&buf, &data[at as usize..at as usize + 71]);
        }
        Ok(())
    }

    #[test]
    fn stage250_partitionfs_batched_verification_checks_every_hash_and_cancel() -> Result<()> {
        const BLOCK: usize = 0x200;
        let data = (0..(2 * 1024 * 1024 + 13))
            .map(|i| (i % 251) as u8)
            .collect::<Vec<_>>();
        let hashes = data
            .chunks(BLOCK)
            .flat_map(|chunk| Sha256::digest(chunk).to_vec())
            .collect::<Vec<_>>();
        let mut bytes = hashes.clone();
        bytes.extend_from_slice(&data);
        let mut fs = [0u8; 0x200];
        fs[2..6].copy_from_slice(&[1, 2, 1, 0]);
        fs[8..40].copy_from_slice(&Sha256::digest(&hashes));
        fs[0x28..0x2c].copy_from_slice(&(BLOCK as u32).to_le_bytes());
        fs[0x2c..0x30].copy_from_slice(&2u32.to_le_bytes());
        fs[0x38..0x40].copy_from_slice(&(hashes.len() as u64).to_le_bytes());
        fs[0x40..0x48].copy_from_slice(&(hashes.len() as u64).to_le_bytes());
        fs[0x48..0x50].copy_from_slice(&(data.len() as u64).to_le_bytes());
        let digest = Sha256::digest(fs);
        assert!(partitionfs_integrity_required(&fs, &digest)?);
        assert!(partitionfs_integrity_required(&fs, &[0; 32]).is_err());
        let mut corrupt_header = fs;
        corrupt_header[0x2c] = 0;
        assert!(
            partitionfs_integrity_required(&corrupt_header, &Sha256::digest(corrupt_header))
                .is_err()
        );
        struct Counted {
            cursor: Cursor<Vec<u8>>,
            reads: usize,
        }
        impl Read for Counted {
            fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
                self.reads += 1;
                self.cursor.read(out)
            }
        }
        impl Seek for Counted {
            fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
                self.cursor.seek(pos)
            }
        }
        let mut source = Counted {
            cursor: Cursor::new(bytes.clone()),
            reads: 0,
        };
        let size = bytes.len() as u64;
        verify_partitionfs_hashes(&mut source, &fs, size, None)?;
        assert_eq!(source.reads, 4, "hash table plus three batched data reads");
        for offset in [0, hashes.len(), bytes.len() - 1] {
            let mut bad = bytes.clone();
            bad[offset] ^= 1;
            assert!(verify_partitionfs_hashes(&mut Cursor::new(bad), &fs, size, None).is_err());
        }
        let cancel = AtomicBool::new(true);
        assert!(verify_partitionfs_hashes(&mut source, &fs, size, Some(&cancel)).is_err());
        Ok(())
    }

    fn verify_native_cnmt_with_pfs_offset(pfs_offset: usize, rights_managed: bool) -> Result<()> {
        let work = tempfile::tempdir()?;
        let cnmt_data = vec![0x19u8; 0x70];
        let payload = work.path().join("test.cnmt");
        fs::write(&payload, &cnmt_data)?;
        let pfs_file = work.path().join("section.bin");
        build_from_paths(&[("test.cnmt".into(), payload)], &pfs_file)?;
        let pfs_bytes = fs::read(&pfs_file)?;

        let mut prod = HashMap::new();
        prod.insert("header_key".into(), (0..32u8).collect());
        prod.insert("key_area_key_application_00".into(), vec![0x31u8; 16]);
        let mut keys = KeySet {
            prod,
            title: HashMap::new(),
        };
        let section_key = [0x42u8; 16];
        let encrypted_slot = aes_ecb_encrypt_block(
            &section_key,
            keys.prod_key("key_area_key_application_00").unwrap(),
        )?;
        let section_offset = 0x4000u64;
        let section_size = (pfs_bytes.len() as u64 + pfs_offset as u64).div_ceil(0x200) * 0x200;
        let mut header = [0u8; NCA_XTS_HEADER_SIZE];
        header[0x200..0x204].copy_from_slice(b"NCA3");
        header[0x205] = 1;
        header[0x206] = 1;
        header[0x240..0x244].copy_from_slice(&((section_offset / 0x200) as u32).to_le_bytes());
        header[0x244..0x248]
            .copy_from_slice(&(((section_offset + section_size) / 0x200) as u32).to_le_bytes());
        header[0x320..0x330].copy_from_slice(&encrypted_slot);
        if rights_managed {
            let rights_id = [0x5au8; 16];
            header[0x230..0x240].copy_from_slice(&rights_id);
            let titlekek = [0x67u8; 16];
            keys.prod.insert("titlekek_00".into(), titlekek.to_vec());
            keys.title.insert(
                hex::encode_upper(rights_id),
                aes_ecb_encrypt_block(&section_key, &titlekek)?.to_vec(),
            );
        }
        header[0x404] = 3;
        if pfs_offset > 0x20 {
            header[0x402] = 1;
            header[0x403] = 2;
            header[0x440..0x448].copy_from_slice(&(pfs_offset as u64).to_le_bytes());
            header[0x448..0x450].copy_from_slice(&(pfs_bytes.len() as u64).to_le_bytes());
        }
        header[0x540..0x548].copy_from_slice(&[0x12, 0x34, 0x56, 0x78, 0x90, 0xab, 0xcd, 0xef]);
        nca_xts_transform(&mut header, keys.prod_key("header_key").unwrap(), true)?;

        let mut section = vec![0u8; section_size as usize];
        section[pfs_offset..pfs_offset + pfs_bytes.len()].copy_from_slice(&pfs_bytes);
        let mut counter = [0u8; 16];
        counter[..8].copy_from_slice(&[0xef, 0xcd, 0xab, 0x90, 0x78, 0x56, 0x34, 0x12]);
        nca_ctr_xcrypt_range(&mut section, &section_key, &counter, section_offset)?;

        let output = work.path().join("embedded.bin");
        let mut bytes = vec![0x80; 0x200];
        bytes.extend_from_slice(&header);
        bytes.resize(0x200 + section_offset as usize, 0);
        bytes.extend_from_slice(&section);
        fs::write(&output, bytes)?;
        let got = read_cnmt_from_nca_region(&output, 0x200, section_offset + section_size, &keys)?;
        assert_eq!(got, cnmt_data);
        let on_disk = fs::read(&output)?;
        let from_ram = read_cnmt_from_nca_bytes(&on_disk[0x200..], &keys)?;
        assert_eq!(from_ram, cnmt_data);
        if rights_managed {
            let missing_title_key = KeySet {
                prod: keys.prod,
                title: HashMap::new(),
            };
            assert!(
                read_cnmt_from_nca_region(
                    &output,
                    0x200,
                    section_offset + section_size,
                    &missing_title_key
                )
                .is_err(),
                "Rights-managed metadata without its title key must not decrypt"
            );
        }
        Ok(())
    }

    #[test]
    fn reads_ctr_encrypted_cnmt_without_external_programs_or_temp_extraction() -> Result<()> {
        verify_native_cnmt_with_pfs_offset(0, false)
    }

    #[test]
    fn reads_sha256_partitionfs_cnmt_with_master_hash_prefix() -> Result<()> {
        verify_native_cnmt_with_pfs_offset(0x20, false)
    }

    #[test]
    fn stage88_reads_declared_partitionfs_data_layer_beyond_legacy_offsets() -> Result<()> {
        verify_native_cnmt_with_pfs_offset(0x1800, false)?;
        verify_native_cnmt_with_pfs_offset(0x4800, true)
    }

    #[test]
    fn reads_rights_managed_cnmt_with_key_and_rejects_missing_key() -> Result<()> {
        verify_native_cnmt_with_pfs_offset(0x20, true)
    }

    #[test]
    fn rejects_out_of_bounds_nca_region() -> Result<()> {
        let work = tempfile::tempdir()?;
        let path = work.path().join("truncated.nca");
        fs::write(&path, vec![0u8; NCA_XTS_HEADER_SIZE])?;
        assert!(read_cnmt_from_nca_region(&path, 0, u64::MAX, &KeySet::default()).is_err());
        Ok(())
    }
}

#[cfg(test)]
#[test]
fn stage294_partitionfs_hash_verification_cancellation_and_bounds() -> Result<()> {
    struct CancelAfterRead<'a> {
        cursor: Cursor<Vec<u8>>,
        cancel: &'a AtomicBool,
        reads: usize,
    }
    impl Read for CancelAfterRead<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            self.reads += 1;
            let n = self.cursor.read(buffer)?;
            if self.reads == 2 {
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
    let data = vec![0x31; 2 * 1024 * 1024];
    let hashes = data
        .chunks(0x1000)
        .flat_map(|chunk| Sha256::digest(chunk).to_vec())
        .collect::<Vec<_>>();
    let mut fs = vec![0; 512];
    fs[8..40].copy_from_slice(&Sha256::digest(&hashes));
    fs[0x28..0x2c].copy_from_slice(&0x1000u32.to_le_bytes());
    fs[0x2c..0x30].copy_from_slice(&2u32.to_le_bytes());
    fs[0x38..0x40].copy_from_slice(&(hashes.len() as u64).to_le_bytes());
    fs[0x40..0x48].copy_from_slice(&(hashes.len() as u64).to_le_bytes());
    fs[0x48..0x50].copy_from_slice(&(data.len() as u64).to_le_bytes());
    let mut bytes = hashes;
    bytes.extend_from_slice(&data);
    let len = bytes.len() as u64;
    let cancel = AtomicBool::new(false);
    let mut reader = CancelAfterRead {
        cursor: Cursor::new(bytes.clone()),
        cancel: &cancel,
        reads: 0,
    };
    let err = verify_partitionfs_hashes(&mut reader, &fs, len, Some(&cancel)).unwrap_err();
    assert!(err.to_string().contains("cancelled"));
    assert!(reader.cursor.position() < len);
    assert!(verify_partitionfs_hashes(&mut Cursor::new(&bytes), &fs[..64], len, None).is_err());
    verify_partitionfs_hashes(&mut Cursor::new(&bytes), &fs, len, None)?;
    Ok(())
}
