//! Original read-only NCA filesystem extraction.
//!
//! This module interprets NCA FS headers, PFS0 and Switch RomFS directly.
//! Verified BKTR Program overlays and metadata-only Manual updates are
//! supported, including bounded streaming NCZ-compressed Manual source NCAs. Unknown
//! BKTR, sparse, compressed or combined skip-layer-hash storage variants are rejected
//! in favor of the established external-tool fallback, never guessed.

use crate::disk_space::ensure_disk_space;
use crate::{
    formats::{
        bktr::{collect_relocations_from_reader, verify_patch_metadata_integrity},
        nca::{
            NCA_XTS_HEADER_SIZE, NcaInfo, NcaSection, derive_section_key, read_extraction_header,
        },
        ncz_stream::decompress_ncz_region_to_nca,
        pfs0::Pfs0Index,
    },
    keys::KeySet,
    ops::{
        container::{self, ContainerEntry},
        native_bktr::BktrVirtualReader,
        native_compressed::{CompressedBktrReader, validate_standalone_compressed_layout},
        native_legacy::{StandaloneStorage, read_pair_patch_info, read_standalone_info},
        native_meta::{
            SectionReader, partitionfs_integrity_required, skip_hash_romfs_prefix,
            supports_xts_partition, supports_xts_romfs, verify_partitionfs_hashes,
        },
        native_repack::{verify_ivfc_reader, verify_ivfc_reader_parallel},
        native_sparse::{
            header_after_sparse, supports_sparse, supports_sparse_patch_exefs,
            validate_region_for_read,
        },
    },
};
use anyhow::{Context, Result, bail, ensure};
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::{
    cell::RefCell,
    collections::HashSet,
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    time::Instant,
};

const MAX_TREE_ENTRIES: usize = 200_000;
const MAX_NAME_BYTES: u32 = 1024;
const MAX_PLAN_PATH_BYTES: usize = 128 * 1024 * 1024;
const MAX_RELATIVE_PATH_BYTES: usize = 32 * 1024;
const MAX_TABLE_SIZE: u64 = 256 * 1024 * 1024;
// Bound cache memory, but avoid one virtual BKTR seek per metadata field.
const MAX_PREFETCH_METADATA: u64 = 32 * 1024 * 1024;
const COPY_BUFFER: usize = 2 * 1024 * 1024;
const PARALLEL_FILE_CHUNK: u64 = 32 * 1024 * 1024;
const MAX_PARALLEL_TASKS: usize = 300_000;
const MAX_MANUAL_BKTR_VIRTUAL: u64 = 16 * 1024 * 1024;
// A 16 MiB IVFC mapping can be backed by a much larger NCA container.
// Keep an explicit ceiling on temporary disk writes without truncating
// otherwise valid >64 MiB Manual NCZ source candidates.
const MAX_MANUAL_BASE_NCA: u64 = 512 * 1024 * 1024;
const MAX_MANUAL_COMPRESSED_ENTRY: u64 = MAX_MANUAL_BASE_NCA + 32 * 1024 * 1024;
const MAX_MANUAL_CANDIDATES: usize = 4096;
const EMPTY_NODE: u32 = u32::MAX;

thread_local! {
    // A worker can extract dozens of files/chunks. Reuse its I/O buffer
    // rather than allocating and zeroing a new multi-megabyte Vec per task.
    static COPY_SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

#[derive(Debug, Clone, Copy, Default)]
pub struct NativeFsStats {
    pub romfs_files: usize,
    pub pfs0_files: usize,
}

/// A normal section's storage extensions must be interpreted explicitly.
/// Previously plain CTR extraction could attempt to parse the compressed
/// or sparse bytes as the logical filesystem. Only the independently
/// bounded CompressionStorage geometry below is accepted for standalone data.
fn validate_standard_storage(fs: &[u8], section: &NcaSection, header_hash: &[u8]) -> Result<()> {
    if header_hash.iter().any(|&b| b != 0) {
        crate::integrity::require_match(
            header_hash == Sha256::digest(fs).as_slice(),
            "Filesystem header digest mismatch",
        )?;
    }
    ensure!(
        fs[5] == 0
            && fs[0x100..0x140].iter().all(|&b| b == 0)
            && fs[0x148..0x178].iter().all(|&b| b == 0)
            && fs[0x1a0..0x200].iter().all(|&b| b == 0),
        "NCA section has unsupported sparse, indirect or metadata storage"
    );
    partitionfs_integrity_required(fs, header_hash)?;
    if (fs[2], fs[3]) == (0, 3) && fs[0x178..0x1a0].iter().all(|&b| b == 0) {
        // A declared digest is not optional. Retain the old all-zero
        // synthetic/legacy descriptor route without claiming authentication.
        if header_hash.iter().any(|&b| b != 0) {
            crate::integrity::require_match(
                header_hash == Sha256::digest(fs).as_slice(),
                "RomFS filesystem header digest mismatch",
            )?;
        }
        let master_size = read_u32(fs, 0x10)?;
        if master_size != 0 {
            ensure!(
                master_size == 32 && fs[0xc8..0xe8].iter().any(|&b| b != 0),
                "Unsupported or incomplete RomFS master hash"
            );
        }
    }

    if fs[0x178..0x1a0].iter().any(|&b| b != 0) {
        crate::integrity::require_match(
            header_hash == Sha256::digest(fs).as_slice(),
            "Compressed NCA filesystem header SHA256 mismatch",
        )?;
        validate_standalone_compressed_layout(fs, section.size)?;
    }
    Ok(())
}

impl NativeFsStats {
    pub fn total(self) -> usize {
        self.romfs_files + self.pfs0_files
    }
}

/// Extract standard RomFS, ExeFS, and PartitionFS sections from an existing
/// uncompressed NCA. Caller must supply a disposable, isolated output folder:
/// if an unsupported layout is encountered, the caller removes this folder
/// before trying its external-tool fallback.
pub fn unpack_nca(
    nca: &Path,
    output: &Path,
    keys: &KeySet,
    cancel: &AtomicBool,
) -> Result<NativeFsStats> {
    let nca_size = fs::metadata(nca)?.len();
    unpack_nca_region(nca, 0, nca_size, output, keys, cancel)
}

/// Extract a native NCA directly from its bounded byte range in an existing
/// NSP/XCI container. Control-title lookups can avoid materializing even the
/// isolated Control NCA. Any unsupported filesystem falls back unchanged.
pub(crate) fn unpack_nca_region(
    container: &Path,
    nca_base: u64,
    nca_size: u64,
    output: &Path,
    keys: &KeySet,
    cancel: &AtomicBool,
) -> Result<NativeFsStats> {
    unpack_nca_region_selected(
        container, nca_base, nca_size, output, keys, cancel, true, true, true,
    )
}

/// Extract only requested Program filesystems, avoiding a full RomFS copy
/// when the caller needs just ExeFS.
pub(crate) fn unpack_nca_selected(
    nca: &Path,
    output: &Path,
    keys: &KeySet,
    cancel: &AtomicBool,
    want_romfs: bool,
    want_exefs: bool,
) -> Result<NativeFsStats> {
    unpack_nca_region_selected(
        nca,
        0,
        fs::metadata(nca)?.len(),
        output,
        keys,
        cancel,
        want_romfs,
        want_exefs,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn unpack_nca_region_selected(
    container: &Path,
    nca_base: u64,
    nca_size: u64,
    output: &Path,
    keys: &KeySet,
    cancel: &AtomicBool,
    want_romfs: bool,
    want_exefs: bool,
    indexed_partitions: bool,
) -> Result<NativeFsStats> {
    ensure!(want_romfs || want_exefs, "No NCA filesystem requested");
    ensure_not_cancelled(cancel)?;
    let mut file = crate::atomic_file::open_stable_input(container)?;
    let source_stamp = crate::atomic_file::SourceStamp::capture(&file)?;
    let container_size = source_stamp.length;
    ensure!(
        nca_base
            .checked_add(nca_size)
            .is_some_and(|end| end <= container_size),
        "NCA region exceeds source container"
    );
    ensure!(
        nca_size >= NCA_XTS_HEADER_SIZE as u64,
        "NCA header truncated"
    );
    file.seek(SeekFrom::Start(nca_base))?;
    let mut header = [0u8; NCA_XTS_HEADER_SIZE];
    file.read_exact(&mut header)?;
    let (info, storage) =
        read_pair_patch_info(&mut file, nca_base, nca_size, &header, keys, cancel)?;
    // LibHac's missing-section NullStorage can support a self-contained
    // update. Never reinterpret inherited bytes as a complete RomFS.
    // For a whole file the paired reader can validate all relocation
    // spans against a zero-length base without materializing a dummy NCA.
    if want_romfs
        && info.sections.iter().any(|section| {
            let fs = &info.decrypted_header
                [0x400 + section.index * 0x200..0x600 + section.index * 0x200];
            qualified_indirect_overlay(fs, section)
        })
    {
        ensure!(
            nca_base == 0 && nca_size == container_size,
            "Indirect NCA region requires verified materialization"
        );
        return unpack_patched_nca_impl(
            container,
            None,
            output,
            keys,
            cancel,
            want_romfs,
            want_exefs,
            indexed_partitions,
        );
    }
    ensure!(!info.sections.is_empty(), "NCA has no filesystem sections");
    let multiple_pfs = info
        .sections
        .iter()
        .filter(|section| info.decrypted_header[0x402 + section.index * 0x200] == 1)
        .count()
        > 1;
    // Generic extraction preserves all slots. Selected Program extraction
    // may use only the verified primary ExeFS, never merge a logo companion.
    // Refuse unsupported mixed sections *before* extracting any files.
    // In update Programs, an ExeFS section often precedes a BKTR RomFS:
    // extracting ExeFS first would just waste time before fallback.
    for section in &info.sections {
        ensure_not_cancelled(cancel)?;
        let start = 0x400 + section.index * 0x200;
        let fs = &info.decrypted_header[start..start + 0x200];
        if (!want_romfs && fs[2] == 0) || (!want_exefs && fs[2] == 1) {
            continue;
        }
        ensure!(
            storage.is_legacy()
                || (matches!(fs[4], 1 | 3)
                    && fs[4] == section.encryption_type
                    && matches!((fs[2], fs[3]), (0, 3) | (1, 2)))
                || supports_xts_partition(fs, section)
                || supports_xts_romfs(fs, section)
                || skip_hash_romfs_prefix(fs, section).is_some(),
            "NCA has a filesystem section requiring legacy fallback"
        );
        let hash_at = 0x280 + section.index * 32;
        if !supports_sparse(fs, section, &info, nca_size) {
            validate_standard_storage(fs, section, &info.decrypted_header[hash_at..hash_at + 32])?;
        }
    }
    let selected_exefs = if want_exefs && multiple_pfs && !indexed_partitions {
        Some(select_verified_program_exefs_with_storage(
            &mut file, nca_base, nca_size, &info, keys, cancel, storage,
        )?)
    } else {
        None
    };
    let mut stats = NativeFsStats::default();
    let multiple_romfs = info
        .sections
        .iter()
        .filter(|s| info.decrypted_header[0x402 + s.index * 0x200] == 0)
        .count()
        > 1;
    for section in &info.sections {
        ensure_not_cancelled(cancel)?;
        let fs_offset = 0x400 + section.index * 0x200;
        let fs_header = &info.decrypted_header[fs_offset..fs_offset + 0x200];
        if (!want_romfs && fs_header[2] == 0) || (!want_exefs && fs_header[2] == 1) {
            continue;
        }
        if fs_header[2] == 1 && selected_exefs.is_some_and(|slot| slot != section.index) {
            continue;
        }
        let crypt_type = fs_header[4];
        // Type 5 uses an explicitly validated clear-prefix CTR reader.
        // Type 6 and other BKTR variants remain outside standalone scope.
        ensure!(
            storage.is_legacy()
                || (matches!(crypt_type, 1 | 3) && crypt_type == section.encryption_type)
                || supports_xts_partition(fs_header, section)
                || supports_xts_romfs(fs_header, section)
                || skip_hash_romfs_prefix(fs_header, section).is_some(),
            "NCA filesystem encryption requires legacy fallback"
        );
        let sparse = supports_sparse(fs_header, section, &info, nca_size);
        let mut reader = SectionReader::open_standalone(
            &mut file,
            nca_base,
            nca_size,
            section,
            &info,
            keys,
            Some(cancel),
            storage,
        )?;
        let partition_name = if multiple_pfs && indexed_partitions {
            Some(format!("section{}", section.index))
        } else {
            None
        };
        let mapped = (sparse && fs_header[0x178..0x1a0].iter().any(|b| *b != 0))
            .then(|| header_after_sparse(fs_header));
        let logical_fs = mapped.as_ref().map_or(fs_header, |h| h.as_slice());
        // Legacy plaintext and NCA0 XTS have not run the ordinary XTS
        // partition constructor's verification. Verify before publication.
        let legacy_partition = storage.is_legacy() && fs_header[2] == 1;
        if legacy_partition && selected_exefs != Some(section.index) {
            verify_partitionfs_hashes(&mut reader, fs_header, section.size, Some(cancel))?;
        }
        extract_section(
            &mut reader,
            logical_fs,
            section.size,
            output,
            partition_name.as_deref(),
            &if multiple_romfs {
                format!("romfs-section{}", section.index)
            } else {
                "romfs".to_owned()
            },
            cancel,
            &mut stats,
            want_romfs,
            want_exefs,
            legacy_partition || selected_exefs == Some(section.index),
        )?;
    }
    ensure!(stats.total() > 0, "native NCA produced no files");
    crate::atomic_file::check_stable_input(container, &file, &source_stamp)?;
    Ok(stats)
}

/// Primary Program ExeFS is always slot zero. Authenticate every
/// candidate PFS0, including XTS, sparse and compressed logical partitions, before
/// selecting it. Companions must not claim any executable filenames.
pub(crate) fn select_verified_program_exefs<R: Read + Seek>(
    file: &mut R,
    base: u64,
    nca_size: u64,
    info: &NcaInfo,
    keys: &KeySet,
    cancel: &AtomicBool,
) -> Result<usize> {
    select_verified_program_exefs_with_storage(
        file,
        base,
        nca_size,
        info,
        keys,
        cancel,
        StandaloneStorage::Native,
    )
}

fn select_verified_program_exefs_with_storage<R: Read + Seek>(
    file: &mut R,
    base: u64,
    nca_size: u64,
    info: &NcaInfo,
    keys: &KeySet,
    cancel: &AtomicBool,
    storage: StandaloneStorage,
) -> Result<usize> {
    let partitions = info
        .sections
        .iter()
        .filter(|s| info.decrypted_header[0x402 + s.index * 0x200] == 1)
        .collect::<Vec<_>>();
    ensure!(
        info.content_type == 0
            && (1..=3).contains(&partitions.len())
            && partitions.iter().all(|s| s.index <= 2)
            && partitions.iter().any(|s| s.index == 0)
            && partitions.iter().all(|s| matches!(s.encryption_type, 1..=3)
                || (storage.is_legacy() && s.encryption_type == 5)),
        "Multiple PartitionFS sections require indexed extraction"
    );
    for section in partitions {
        ensure_not_cancelled(cancel)?;
        let at = 0x400 + section.index * 0x200;
        let fs = &info.decrypted_header[at..at + 0x200];
        let hash_at = 0x280 + section.index * 32;
        let sparse = supports_sparse(fs, section, info, nca_size);
        if !sparse {
            validate_standard_storage(fs, section, &info.decrypted_header[hash_at..hash_at + 32])?;
        }
        ensure!(
            fs[2..6] == [1, 2, section.encryption_type, 0]
                && (sparse || fs[0x148..0x178].iter().all(|b| *b == 0))
                && fs[0x1a0..0x200].iter().all(|b| *b == 0)
                && partitionfs_integrity_required(
                    fs,
                    &info.decrypted_header[hash_at..hash_at + 32]
                )?,
            "Program companion selection requires authenticated PartitionFS"
        );
        let mut reader = SectionReader::open_standalone(
            &mut *file,
            base,
            nca_size,
            section,
            info,
            keys,
            Some(cancel),
            storage,
        )?;
        if storage.is_legacy() || section.encryption_type != 2 {
            verify_partitionfs_hashes(&mut reader, fs, section.size, Some(cancel))?;
        }
        let offset = read_u64(fs, 0x40)?;
        let size = read_u64(fs, 0x48)?;
        let parsed = if fs[0x178..0x1a0].iter().any(|b| *b != 0) {
            let mapped = sparse.then(|| header_after_sparse(fs));
            let compression_fs = mapped.as_ref().map_or(fs, |h| h.as_slice());
            let mut logical =
                CompressedBktrReader::open_standalone(reader, compression_fs, section.size)?;
            let size = logical.logical_size();
            Pfs0Index::parse_verified_partition(&mut logical, 0, size)
        } else {
            Pfs0Index::parse_verified_partition(&mut reader, offset, size)
        };
        let index = parsed.map_err(|error| {
            if error.downcast_ref::<io::Error>().is_some() {
                error
            } else {
                crate::integrity::require_match(
                    false,
                    "Authenticated Program partition index is invalid",
                )
                .unwrap_err()
                .context(error)
            }
        })?;
        let has = |name: &str| {
            index
                .entries
                .iter()
                .any(|e| e.name.eq_ignore_ascii_case(name))
        };
        if section.index == 0 {
            ensure!(
                has("main") && has("main.npdm"),
                "Primary Program ExeFS is not identified"
            );
        } else {
            crate::integrity::require_match(
                !["main", "main.npdm", "rtld", "sdk"]
                    .iter()
                    .any(|name| has(name)),
                "Multiple authenticated Program executable partitions",
            )?;
        }
    }
    Ok(0)
}

fn qualified_indirect_overlay(fs: &[u8], section: &NcaSection) -> bool {
    section.encryption_type == 4
        || (section.encryption_type == 1
            && crate::formats::bktr::plain_indirect_extent(fs, section.size).is_some())
        || (section.encryption_type == 6
            && crate::formats::bktr::supports_skip_hash_indirect(fs, section.size))
}

/// Base/update overlays are decoded on demand. The virtual IVFC image never
/// needs to be materialized to disk. Only qualified indirect and skip-layer
/// layouts are accepted; other combinations retain compatibility fallback.
pub fn unpack_patched_nca(
    patch_path: &Path,
    base_path: &Path,
    output: &Path,
    keys: &KeySet,
    cancel: &AtomicBool,
    want_romfs: bool,
    want_exefs: bool,
) -> Result<NativeFsStats> {
    unpack_patched_nca_impl(
        patch_path,
        Some(base_path),
        output,
        keys,
        cancel,
        want_romfs,
        want_exefs,
        false,
    )
}

/// Generic extraction can preserve independent RomFS trees. The rebuild
/// and Manual paths deliberately retain the single-overlay contract.
pub(crate) fn unpack_patched_nca_generic(
    patch_path: &Path,
    base_path: &Path,
    output: &Path,
    keys: &KeySet,
    cancel: &AtomicBool,
) -> Result<NativeFsStats> {
    unpack_patched_nca_impl(
        patch_path,
        Some(base_path),
        output,
        keys,
        cancel,
        true,
        true,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
fn unpack_patched_nca_impl(
    patch_path: &Path,
    base_path: Option<&Path>,
    output: &Path,
    keys: &KeySet,
    cancel: &AtomicBool,
    want_romfs: bool,
    want_exefs: bool,
    allow_multiple: bool,
) -> Result<NativeFsStats> {
    ensure!(
        want_romfs || want_exefs,
        "No patch filesystem was requested"
    );
    ensure_not_cancelled(cancel)?;
    // Ordinary update ExeFS does not depend on the base RomFS or BKTR map.
    if !want_romfs {
        return unpack_nca_selected(patch_path, output, keys, cancel, false, want_exefs);
    }
    let mut patch = crate::atomic_file::open_stable_input(patch_path)?;
    let patch_stamp = crate::atomic_file::SourceStamp::capture(&patch)?;
    let patch_size = patch_stamp.length;
    let mut patch_header = [0u8; NCA_XTS_HEADER_SIZE];
    patch.read_exact(&mut patch_header)?;
    let (patch_info, patch_storage) =
        read_pair_patch_info(&mut patch, 0, patch_size, &patch_header, keys, cancel)?;
    let sparse_patch = supports_sparse_patch_exefs(&patch_info, patch_size);
    // A complete replacement filesystem is independent of the base.
    if !patch_info.sections.iter().any(|section| {
        let fs = &patch_info.decrypted_header
            [0x400 + section.index * 0x200..0x600 + section.index * 0x200];
        qualified_indirect_overlay(fs, section)
    }) {
        return unpack_nca_region_selected(
            patch_path,
            0,
            patch_size,
            output,
            keys,
            cancel,
            want_romfs,
            want_exefs,
            allow_multiple,
        );
    }
    let has_base = base_path.is_some();
    // With no base archive, reuse a stable patch handle only as an
    // inert source. The zero-length base section prevents all reads.
    let base_path = base_path.unwrap_or(patch_path);
    let mut base = crate::atomic_file::open_stable_input(base_path)?;
    let base_stamp = crate::atomic_file::SourceStamp::capture(&base)?;
    let base_size = base_stamp.length;
    let (base_info, base_storage) = if has_base {
        let mut base_header = [0u8; NCA_XTS_HEADER_SIZE];
        base.read_exact(&mut base_header)?;
        read_standalone_info(&mut base, 0, base_size, &base_header, keys, Some(cancel))?
    } else {
        let mut empty = patch_info.clone();
        empty.sections.clear();
        (empty, StandaloneStorage::Native)
    };
    let nca0_base = has_base && &base_info.decrypted_header[0x200..0x204] == b"NCA0";
    let missing_base = NcaSection {
        index: usize::MAX,
        offset: 0,
        size: 0,
        encryption_type: 1,
        counter: [0; 16],
    };
    // Atmosphere NcaFileSystemDriver opens the original with the exact
    // patch filesystem index, not the first RomFS in the base NCA.
    let overlays = patch_info
        .sections
        .iter()
        .filter(|section| {
            let fs = &patch_info.decrypted_header
                [0x400 + section.index * 0x200..0x600 + section.index * 0x200];
            qualified_indirect_overlay(fs, section)
        })
        .collect::<Vec<_>>();
    let romfs_count = patch_info
        .sections
        .iter()
        .filter(|s| patch_info.decrypted_header[0x402 + s.index * 0x200] == 0)
        .count();
    let multiple = romfs_count > 1;
    ensure!(
        !overlays.is_empty() && romfs_count >= overlays.len() && (!multiple || allow_multiple),
        "Multiple RomFS sections require indexed extraction"
    );
    if romfs_count > overlays.len() {
        ensure!(
            allow_multiple,
            "Multiple RomFS sections require indexed extraction"
        );
        for section in &patch_info.sections {
            let at = 0x400 + section.index * 0x200;
            let fs = &patch_info.decrypted_header[at..at + 0x200];
            if fs[2] == 0 && !qualified_indirect_overlay(fs, section) {
                let hash_at = 0x280 + section.index * 32;
                crate::integrity::require_match(
                    patch_info.decrypted_header[hash_at..hash_at + 32] == Sha256::digest(fs)[..],
                    "Replacement RomFS header digest mismatch",
                )?;
                ensure!(
                    (fs[2], fs[3]) == (0, 3)
                        && fs[0xc8..0xe8].iter().any(|&b| b != 0)
                        && (patch_storage.is_legacy()
                            || matches!(section.encryption_type, 1 | 3)
                            || supports_xts_romfs(fs, section)
                            || skip_hash_romfs_prefix(fs, section).is_some()),
                    "Mixed RomFS replacement is not authenticated"
                );
            }
        }
    }
    let multiple_pfs = patch_info.sections.len() - romfs_count > 1;
    let mut bases = Vec::with_capacity(overlays.len());
    for overlay in &overlays {
        let original = base_info
            .sections
            .iter()
            .find(|section| section.index == overlay.index);
        let Some(original) = original else {
            let pfs = &patch_info.decrypted_header
                [0x400 + overlay.index * 0x200..0x600 + overlay.index * 0x200];
            ensure!(
                pfs[0xc8..0xe8].iter().any(|&b| b != 0),
                "Missing base requires authenticated complete overlay"
            );
            // Zero-length source. The reader must prove all relocations
            // are patch-only before the output can be created.
            bases.push((&missing_base, false, None));
            continue;
        };
        let original_fs = &base_info.decrypted_header
            [0x400 + original.index * 0x200..0x600 + original.index * 0x200];
        ensure!(
            (original_fs[2], original_fs[3]) == (0, 3)
                && (base_storage.is_legacy()
                    || matches!(original.encryption_type, 1 | 3)
                    || supports_xts_romfs(original_fs, original)),
            "Base Program has no matching supported RomFS section"
        );
        let at = 0x400 + original.index * 0x200;
        let fs = &base_info.decrypted_header[at..at + 0x200];
        let hash_at = 0x280 + original.index * 32;
        let sparse = supports_sparse(fs, original, &base_info, base_size);
        if !sparse {
            validate_standard_storage(
                fs,
                original,
                &base_info.decrypted_header[hash_at..hash_at + 32],
            )?;
            ensure!(
                original
                    .offset
                    .checked_add(original.size)
                    .is_some_and(|v| v <= base_size),
                "Base NCA RomFS exceeds the file"
            );
        }
        // Qualified mapped or XTS base data must be bound to a declared
        // overlay IVFC. Zero-digest legacy overlays are not sufficient.
        if sparse || original.encryption_type == 2 || base_storage.is_legacy() {
            let pfs = &patch_info.decrypted_header
                [0x400 + overlay.index * 0x200..0x600 + overlay.index * 0x200];
            ensure!(
                pfs[0xc8..0xe8].iter().any(|b| *b != 0),
                "Mapped/XTS base requires authenticated overlay"
            );
        }
        // Each indirect mapping addresses decrypted physical storage before
        // IVFC/CompressionStorage; qualify its own matching base section.
        let map = if sparse {
            let key = derive_section_key(&base_info, keys)?;
            Some(std::sync::Arc::new(
                crate::ops::native_sparse::SparseMap::open(
                    &mut base,
                    0,
                    base_size,
                    original,
                    &base_info,
                    &key,
                    Some(cancel),
                )?,
            ))
        } else {
            None
        };
        bases.push((original, fs[0x178..0x1a0].iter().any(|&b| b != 0), map));
    }
    for section in &patch_info.sections {
        ensure!(
            section
                .offset
                .checked_add(section.size)
                .is_some_and(|v| v <= patch_size),
            "Patch NCA section exceeds the file"
        );
        let fs = &patch_info.decrypted_header
            [0x400 + section.index * 0x200..0x600 + section.index * 0x200];
        let overlay = qualified_indirect_overlay(fs, section);
        ensure!(
            matches!((fs[2], fs[3]), (0, 3) | (1, 2))
                && fs[4] == section.encryption_type
                && (patch_storage.is_legacy()
                    || matches!(section.encryption_type, 1 | 3)
                    || overlay
                    || supports_xts_partition(fs, section)
                    || supports_xts_romfs(fs, section)
                    || skip_hash_romfs_prefix(fs, section).is_some()),
            "Patch NCA section type requires legacy fallback"
        );
        if sparse_patch && section.index == 0 {
            // Authenticate primary PFS even when only the overlay RomFS
            // was requested, before any output tree can be published.
            let mut reader = SectionReader::open_standalone(
                &mut patch,
                0,
                patch_size,
                section,
                &patch_info,
                keys,
                Some(cancel),
                patch_storage,
            )?;
            verify_partitionfs_hashes(&mut reader, fs, section.size, Some(cancel))?;
        } else if !overlay {
            let hash_at = 0x280 + section.index * 32;
            validate_standard_storage(
                fs,
                section,
                &patch_info.decrypted_header[hash_at..hash_at + 32],
            )?;
        }
        if overlay {
            ensure!(fs[2] == 0 && fs[3] == 3, "BKTR section is not RomFS IVFC");
            let hash_at = 0x280 + section.index * 0x20;
            crate::integrity::require_match(
                patch_info.decrypted_header[hash_at..hash_at + 32] == Sha256::digest(fs)[..],
                "BKTR filesystem header SHA256 does not match NCA section descriptor",
            )?;
        }
    }
    let patch_key = if !patch_storage.is_legacy()
        && patch_info
            .sections
            .iter()
            .any(|s| matches!(s.encryption_type, 3 | 4 | 6))
    {
        derive_section_key(&patch_info, keys)?
    } else {
        [0; 16]
    };
    let base_ctr_key = (!base_storage.is_legacy()
        && bases.iter().any(|(s, _, _)| s.encryption_type == 3))
    .then(|| derive_section_key(&base_info, keys))
    .transpose()?;

    // Open missing-base overlays before creating even an independent
    // companion ExeFS. Invalid references to NullStorage must fail in
    // preflight, as the former same-index check did. Reuse validated
    // readers, rather than parsing the relocation/crypto indexes twice.
    let mut missing_readers = Vec::new();
    for overlay in &overlays {
        if !base_info.sections.iter().any(|b| b.index == overlay.index) {
            ensure_not_cancelled(cancel)?;
            let fs = &patch_info.decrypted_header
                [0x400 + overlay.index * 0x200..0x600 + overlay.index * 0x200];
            let mut reader = BktrVirtualReader::open_with_storage(
                base_path,
                patch_path,
                &missing_base,
                overlay,
                fs,
                None,
                None,
                None,
                patch_key,
                patch_storage.is_legacy(),
                None,
            )?;
            if nca0_base {
                reader.slice_legacy_prefix(0x200)?;
            }
            missing_readers.push((overlay.index, reader));
        }
    }

    let selected_exefs = if want_exefs && multiple_pfs && !allow_multiple {
        Some(select_verified_program_exefs_with_storage(
            &mut patch,
            0,
            patch_size,
            &patch_info,
            keys,
            cancel,
            patch_storage,
        )?)
    } else {
        None
    };
    let mut stats = NativeFsStats::default();
    let mut section_order = patch_info.sections.iter().collect::<Vec<_>>();
    // For the newly qualified sparse pair, verify the mapped overlay
    // before creating the already authenticated primary ExeFS.
    if sparse_patch {
        section_order.sort_by_key(|s| s.index == 0);
    }
    for section in section_order {
        ensure_not_cancelled(cancel)?;
        let fs = &patch_info.decrypted_header
            [0x400 + section.index * 0x200..0x600 + section.index * 0x200];
        if qualified_indirect_overlay(fs, section) {
            if !want_romfs {
                continue;
            }
            let (base_romfs, compressed_base, sparse_base) = bases
                .iter()
                .find(|(s, _, _)| {
                    s.index == section.index
                        || (s.index == usize::MAX
                            && !base_info.sections.iter().any(|b| b.index == section.index))
                })
                .context("Missing preflighted base")?;
            let base_key = if base_romfs.encryption_type == 3 {
                base_ctr_key
            } else {
                None
            };
            let romfs_output = output.join(if multiple {
                format!("romfs-section{}", section.index)
            } else {
                "romfs".to_owned()
            });
            let mut raw_base = (*base_romfs).clone();
            if nca0_base && raw_base.size != 0 {
                // The indirect table addresses the raw local FS header
                // plus body, not the standalone reader's sliced IVFC.
                raw_base.offset = raw_base
                    .offset
                    .checked_sub(0x200)
                    .context("NCA0 raw section offset underflow")?;
                raw_base.size = raw_base
                    .size
                    .checked_add(0x200)
                    .context("NCA0 raw section size overflow")?;
            }
            let body_xts = if raw_base.size != 0 {
                match base_storage {
                    StandaloneStorage::Nca0BodyXts(key) => Some(key),
                    _ => None,
                }
            } else {
                None
            };
            if base_storage.is_legacy() {
                raw_base.encryption_type = if body_xts.is_some() { 2 } else { 1 };
            }
            let xts_key = if let Some(key) = body_xts {
                Some(key)
            } else {
                (raw_base.encryption_type == 2)
                    .then(|| crate::formats::nca::derive_xts_section_key_for_read(&base_info, keys))
                    .transpose()?
            };
            let (mut reader, already_sliced) = if let Some(i) = missing_readers
                .iter()
                .position(|(slot, _)| *slot == section.index)
            {
                (missing_readers.swap_remove(i).1, true)
            } else if patch_storage.is_legacy() || body_xts.is_some() {
                (
                    BktrVirtualReader::open_with_storage(
                        base_path,
                        patch_path,
                        &raw_base,
                        section,
                        fs,
                        base_key,
                        xts_key,
                        sparse_base.clone(),
                        patch_key,
                        patch_storage.is_legacy(),
                        body_xts.map(|_| 0x400),
                    )?,
                    false,
                )
            } else if xts_key.is_some() || sparse_base.is_some() {
                (
                    BktrVirtualReader::open_with_base_crypto(
                        base_path,
                        patch_path,
                        &raw_base,
                        section,
                        fs,
                        base_key,
                        xts_key,
                        sparse_base.clone(),
                        patch_key,
                    )?,
                    false,
                )
            } else {
                (
                    BktrVirtualReader::open(
                        base_path, patch_path, &raw_base, section, fs, base_key, patch_key,
                    )?,
                    false,
                )
            };
            if nca0_base && !already_sliced {
                reader.slice_legacy_prefix(0x200)?;
            }
            let virtual_size = reader.virtual_size();
            // All verification and extraction workers reuse the validated
            // immutable map with independent source handles.
            let reader_template = reader.shared_template(base_path, patch_path)?;
            // Ordinary Type4 overlays with a declared master digest must
            // authenticate their logical IVFC too. Never publish a mapped
            // payload merely because its relocation tables parsed.
            if multiple
                || base_romfs.size == 0
                || patch_storage.is_legacy()
                || base_storage.is_legacy()
                || *compressed_base
                || section.encryption_type != 4
                || fs[0xc8..0xe8].iter().any(|b| *b != 0)
            {
                ensure!(
                    fs[0xc8..0xe8].iter().any(|&b| b != 0),
                    "Qualified indirect overlay requires authenticated IVFC"
                );
                let workers = num_cpus::get().min(4);
                verify_ivfc_reader_parallel(&mut reader, fs, virtual_size, cancel, workers, || {
                    reader_template.open()
                })
                .context("Indirect overlay physical IVFC")?;
                reader_template.validate_sources()?;
            }
            if fs[0x178..0x1a0].iter().any(|byte| *byte != 0) {
                // The raw BKTR overlay contains the compressed physical
                // image. CompressionStorage maps the final IVFC data level
                // into the *logical* RomFS, so use its independent size.
                let mut compressed =
                    CompressedBktrReader::open_from_verified_bktr(reader, fs, virtual_size)?;
                let logical = compressed.logical_size();
                let compressed_index = compressed.shared_index();
                stats.romfs_files += extract_romfs_parallel(
                    &mut compressed,
                    0,
                    logical,
                    &romfs_output,
                    cancel,
                    || {
                        let overlay = reader_template.open()?;
                        if std::env::var("NSRP_BKTR_BENCH_COMPRESSED_INDEX")
                            .ok()
                            .as_deref()
                            == Some("reparse")
                        {
                            CompressedBktrReader::open_from_verified_bktr(overlay, fs, virtual_size)
                        } else {
                            CompressedBktrReader::open_shared(
                                overlay,
                                &compressed_index,
                                virtual_size,
                            )
                        }
                    },
                )?;
            } else {
                let (offset, size) = ivfc_image_bounds(fs, virtual_size)?;
                stats.romfs_files += extract_romfs_parallel(
                    &mut reader,
                    offset,
                    size,
                    &romfs_output,
                    cancel,
                    || reader_template.open(),
                )?;
            }
            reader_template.validate_sources()?;
        } else {
            // The patch can include a fully replaced XTS PartitionFS
            // alongside the BKTR RomFS. Reuse the standalone reader's
            // verified hash hierarchy and section-relative sector tweaks.
            if (!want_romfs && fs[2] == 0) || (!want_exefs && fs[2] == 1) {
                continue;
            }
            if fs[2] == 1 && selected_exefs.is_some_and(|slot| slot != section.index) {
                continue;
            }
            let mut reader = SectionReader::open_standalone(
                &mut patch,
                0,
                patch_size,
                section,
                &patch_info,
                keys,
                Some(cancel),
                patch_storage,
            )?;
            let legacy_partition = patch_storage.is_legacy() && fs[2] == 1;
            if legacy_partition && selected_exefs != Some(section.index) {
                verify_partitionfs_hashes(&mut reader, fs, section.size, Some(cancel))?;
            }
            let partition_name = if multiple_pfs && allow_multiple {
                Some(format!("section{}", section.index))
            } else {
                None
            };
            extract_section(
                &mut reader,
                fs,
                section.size,
                output,
                partition_name.as_deref(),
                &if multiple {
                    format!("romfs-section{}", section.index)
                } else {
                    "romfs".to_owned()
                },
                cancel,
                &mut stats,
                want_romfs,
                want_exefs,
                legacy_partition || selected_exefs == Some(section.index),
            )?;
        }
    }
    ensure!(
        stats.total() > 0,
        "Native BKTR extraction produced no files"
    );
    crate::atomic_file::check_stable_input(base_path, &base, &base_stamp)?;
    crate::atomic_file::check_stable_input(patch_path, &patch, &patch_stamp)?;
    Ok(stats)
}

/// Limit the *decompressed* output even when an untrusted NCZ header or
/// Zstandard stream claims a much larger Manual NCA than expected.
struct LimitedManualNcaWriter<'a> {
    target: &'a mut File,
    remaining: u64,
}

impl Write for LimitedManualNcaWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() as u64 > self.remaining {
            return Err(io::Error::other(
                "Manual NCZ decompressed size exceeds the configured safety ceiling",
            ));
        }
        let count = self.target.write(bytes)?;
        self.remaining -= count as u64;
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.target.flush()
    }
}

/// One source-independent verifier for normal NCA and NCZ-decoded Manual
/// candidates. The master hash is only a fast filter: accept the base only
/// after checking every IVFC hash level against the actual decrypted bytes.
#[allow(clippy::too_many_arguments)]
fn extract_verified_manual_base(
    reader: &mut File,
    nca_base: u64,
    nca_size: u64,
    info: &NcaInfo,
    section: &NcaSection,
    keys: &KeySet,
    fs: &[u8],
    virtual_size: u64,
    output: &Path,
    cancel: &AtomicBool,
) -> Result<Option<NativeFsStats>> {
    let at = 0x400 + section.index * 0x200;
    let base_fs = &info.decrypted_header[at..at + 0x200];
    let mut section_reader = if supports_sparse(base_fs, section, info, nca_size) {
        SectionReader::new_sparse(
            reader,
            nca_base,
            nca_size,
            section,
            info,
            keys,
            Some(cancel),
        )?
    } else if section.encryption_type == 2 {
        SectionReader::new_xts_romfs(reader, nca_base, section, info, keys)?
    } else {
        let key = (section.encryption_type == 3)
            .then(|| derive_section_key(info, keys))
            .transpose()?;
        SectionReader::new(reader, nca_base, section, key)
    };
    // The single relocation is required to start at source offset zero.
    // Verify the exact virtual extent without a full-size allocation.
    match verify_ivfc_reader(&mut section_reader, fs, virtual_size, cancel) {
        Ok(()) => {
            // Reuse the verified reader while the original package handle
            // is held stable. No raw NCA copy or second IVFC pass.
            let (offset, size) = ivfc_image_bounds(fs, virtual_size)?;
            let files = extract_romfs(&mut section_reader, offset, size, output, cancel)?;
            ensure!(files > 0, "Manual RomFS is empty");
            Ok(Some(NativeFsStats {
                romfs_files: files,
                pfs0_files: 0,
            }))
        }
        Err(error) if crate::integrity::is_mismatch(&error) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Select a Manual update's base NCA/NCZ by the complete IVFC hash
/// hierarchy, then extract the empty-patch BKTR overlay. Never pick a base
/// by directory order, filename, size, or the Program ID alone: a package
/// can contain multiple different Manual NCAs for the same title.
///
/// Qualified plain/CTR/XTS and sparse Manual sources (up to 512 MiB)
/// may be selected by the full merged IVFC. The zero-offset base-only
/// fast path streams the original package. Authenticated mixed type-4
/// overlays use bounded private candidate files and publish only a unique
/// fully verified tree. Other layouts retain the compatibility fallback.
#[allow(clippy::too_many_arguments)]
pub fn unpack_patched_manual_from_package(
    patch_path: &Path,
    package: &Path,
    entries: &[ContainerEntry],
    scratch: &Path,
    output: &Path,
    keys: &KeySet,
    cancel: &AtomicBool,
) -> Result<(NativeFsStats, String)> {
    ensure_not_cancelled(cancel)?;
    ensure!(
        entries.len() <= MAX_MANUAL_CANDIDATES,
        "Manual source package contains too many entries"
    );
    let mut patch = crate::atomic_file::open_stable_input(patch_path)?;
    let patch_stamp = crate::atomic_file::SourceStamp::capture(&patch)?;
    let patch_size = patch_stamp.length;
    ensure!(
        patch_size >= NCA_XTS_HEADER_SIZE as u64,
        "Manual patch NCA header is truncated"
    );
    let mut header = [0u8; NCA_XTS_HEADER_SIZE];
    patch.read_exact(&mut header)?;
    let patch_info = read_extraction_header(&header, keys)?;
    validate_region_for_read(&patch_info, patch_size)?;
    ensure!(
        patch_info.content_type == 3 && patch_info.sections.len() == 1,
        "NCA is not a supported Manual BKTR update"
    );
    let section = &patch_info.sections[0];
    let fs =
        &patch_info.decrypted_header[0x400 + section.index * 0x200..0x600 + section.index * 0x200];
    ensure!(
        (section.encryption_type == 4 && fs[2..5] == [0, 3, 4]
            || section.encryption_type == 6
                && crate::formats::bktr::supports_skip_hash_indirect(fs, section.size))
            && matches!(fs[5], 0 | 1)
            && &fs[8..12] == b"IVFC"
            && fs[0x148..0x178].iter().all(|byte| *byte == 0)
            && (fs[5] != 0 || fs[0x1a0..0x1d0].iter().all(|byte| *byte == 0))
            && fs[0x1d0..0x200].iter().all(|byte| *byte == 0)
            && section
                .offset
                .checked_add(section.size)
                .is_some_and(|end| end <= patch_size),
        "Manual BKTR storage is not a qualified type-4/type-6 variant"
    );
    let hash_offset = 0x280 + section.index * 0x20;
    crate::integrity::require_match(
        patch_info.decrypted_header[hash_offset..hash_offset + 32] == Sha256::digest(fs)[..],
        "Manual BKTR FS header SHA-256 mismatch",
    )?;
    let patch_key = derive_section_key(&patch_info, keys)?;
    verify_patch_metadata_integrity(
        &mut patch,
        0,
        patch_size,
        section.offset,
        section.size,
        fs,
        &patch_key,
    )?;
    let relocation = collect_relocations_from_reader(
        &mut patch,
        0,
        patch_size,
        section.offset,
        section.size,
        fs,
        &patch_key,
    )?;
    let compressed_overlay = fs[0x178..0x1a0].iter().any(|b| *b != 0);
    let base_only = relocation.entries.len() == 1
        && relocation.entries[0].virtual_offset == 0
        && !relocation.entries[0].from_patch
        && relocation.entries[0].source_offset == 0
        && fs[0x100..0x108].iter().all(|b| *b == 0)
        && !compressed_overlay
        && section.encryption_type == 4;
    let mixed = fs[0x100..0x108].iter().any(|b| *b != 0)
        && relocation.entries.iter().any(|e| e.from_patch)
        && relocation.entries.iter().any(|e| !e.from_patch);
    ensure!(
        (base_only || mixed) && (0x50..=MAX_MANUAL_BKTR_VIRTUAL).contains(&relocation.virtual_size),
        "Manual BKTR is not a bounded base-only or mixed virtual section"
    );
    if compressed_overlay {
        let _ =
            crate::ops::native_compressed::validate_compressed_bktr_layout_after_verified_patch(
                fs,
                relocation.virtual_size,
            )?;
    }
    let mut required_base_extent = 0u64;
    for (i, entry) in relocation.entries.iter().enumerate() {
        if !entry.from_patch {
            let end = relocation
                .entries
                .get(i + 1)
                .map_or(relocation.virtual_size, |e| e.virtual_offset);
            required_base_extent = required_base_extent.max(
                entry
                    .source_offset
                    .checked_add(
                        end.checked_sub(entry.virtual_offset)
                            .context("Manual relocation order invalid")?,
                    )
                    .context("Manual base extent overflow")?,
            );
        }
    }
    {
        // Validate the patch's crypto index before examining candidates,
        // even when the base-only fast path never reads patched spans.
        let crypto = crate::formats::bktr::collect_from_reader(
            &mut patch,
            0,
            patch_size,
            section.offset,
            section.size,
            fs,
            &patch_key,
        )?;
        ensure!(
            !crypto.entries.is_empty() && (!base_only || crypto.bktr_offset == 0),
            "Manual crypto lookup geometry mismatch"
        );
    }
    ensure!(
        fs[0xc8..0xe8].iter().any(|b| *b != 0),
        "Manual overlay has no master digest"
    );
    let program_id = &patch_info.decrypted_header[0x210..0x218];
    let mut source = crate::atomic_file::open_stable_input(package)?;
    let source_stamp = crate::atomic_file::SourceStamp::capture(&source)?;
    let package_size = source_stamp.length;
    let work = tempfile::Builder::new()
        .prefix("nsrp_manual_bktr_")
        .tempdir_in(scratch)?;
    let mut matched: Option<&ContainerEntry> = None;
    let mut matched_tree: Option<(tempfile::TempDir, NativeFsStats)> = None;
    let mut mixed_candidates = 0usize;
    for entry in entries.iter().filter(|entry| {
        (crate::formats::name::ends_with_ascii_case(&entry.name, ".nca")
            || crate::formats::name::ends_with_ascii_case(&entry.name, ".ncz"))
            && (NCA_XTS_HEADER_SIZE as u64..=MAX_MANUAL_COMPRESSED_ENTRY).contains(&entry.size)
    }) {
        ensure_not_cancelled(cancel)?;
        ensure!(
            entry
                .offset
                .checked_add(entry.size)
                .is_some_and(|end| end <= package_size),
            "Manual source NCA/NCZ exceeds container bounds"
        );
        source.seek(SeekFrom::Start(entry.offset))?;
        let mut candidate_header = [0u8; NCA_XTS_HEADER_SIZE];
        source.read_exact(&mut candidate_header)?;
        let Ok(info) = read_extraction_header(&candidate_header, keys) else {
            continue;
        };
        if info.content_type != 3
            || info.decrypted_header[0x210..0x218] != *program_id
            || info.sections.len() != 1
        {
            continue;
        }
        let base_section = &info.sections[0];
        let compressed = crate::formats::name::ends_with_ascii_case(entry.name.as_ref(), ".ncz");
        let declared_size = u64::from_le_bytes(info.decrypted_header[0x208..0x210].try_into()?);
        let base_fs = &info.decrypted_header
            [0x400 + base_section.index * 0x200..0x600 + base_section.index * 0x200];
        let raw_size = if compressed {
            declared_size
        } else {
            entry.size
        };
        let sparse = supports_sparse(base_fs, base_section, &info, raw_size);
        if (base_fs[2],base_fs[3])!=(0,3)
            || base_section.index!=section.index
            || !(matches!(base_section.encryption_type,1|3)||supports_xts_romfs(base_fs,base_section))
            || (!sparse && validate_standard_storage(base_fs,base_section,&info.decrypted_header[0x280+base_section.index*32..0x2a0+base_section.index*32]).is_err())
            || (base_only && base_fs[0x178..0x1a0].iter().any(|b|*b!=0))
            || validate_region_for_read(&info,raw_size).is_err()
            // A zero-offset base-only overlay maps the original IVFC root
            // unchanged. This cheap check avoids decrypting every unrelated
            // Manual NCA for the same title; full IVFC verification follows.
            || (base_only && base_fs[0xc8..0xe8] != fs[0xc8..0xe8])
            || (mixed && base_fs[0xc8..0xe8].iter().all(|b| *b == 0))
            || info.decrypted_header[0x280 + base_section.index * 0x20
                ..0x2a0 + base_section.index * 0x20] != Sha256::digest(base_fs)[..]
            || (!sparse && base_section.offset.checked_add(base_section.size).is_none_or(|end|end>raw_size))
            || !(0x4000..=MAX_MANUAL_BASE_NCA).contains(&declared_size)
            || (!compressed && entry.size > MAX_MANUAL_BASE_NCA)
            || required_base_extent > base_section.size
        {
            continue;
        }
        if mixed {
            mixed_candidates += 1;
            ensure!(
                mixed_candidates <= 16,
                "Too many matching Manual candidates for bounded mixed-overlay verification"
            );
        }
        // NCZ preserves the original encrypted 0x4000-byte NCA header.
        // Decompress only a *matching* Manual candidate, into a bounded
        // disposable file; no other NCA or multi-gigabyte game is copied.
        let mut staged = if compressed {
            // Preflight on the scratch volume, not the user's final output.
            // The stream decoder enforces the same ceiling while writing.
            ensure_disk_space(work.path(), declared_size)?;
            let mut temporary = tempfile::Builder::new()
                .prefix("ncz_manual_")
                .tempfile_in(work.path())?;
            let written = {
                let mut limited = LimitedManualNcaWriter {
                    target: temporary.as_file_mut(),
                    remaining: MAX_MANUAL_BASE_NCA,
                };
                let written = decompress_ncz_region_to_nca(
                    &mut source,
                    entry.offset,
                    entry.size,
                    &mut limited,
                    cancel,
                    |_, _| {},
                )?;
                limited.flush()?;
                written
            };
            ensure!(
                written == declared_size && temporary.as_file().metadata()?.len() == declared_size,
                "Manual NCZ decoded NCA size disagrees with its authenticated header"
            );
            ensure_not_cancelled(cancel)?;
            Some(temporary)
        } else {
            None
        };
        if mixed {
            let trial = tempfile::Builder::new()
                .prefix("manual_trial_")
                .tempdir_in(work.path())?;
            let staged_path = staged.take().map(tempfile::NamedTempFile::into_temp_path);
            let base_path = if let Some(path) = staged_path.as_ref() {
                path.to_path_buf()
            } else {
                ensure_disk_space(trial.path(), entry.size)?;
                let path = trial.path().join("base.nca");
                container::extract_entry(package, entry, &path, cancel)?;
                path
            };
            let tree = trial.path().join("verified");
            match unpack_patched_nca(patch_path, &base_path, &tree, keys, cancel, true, false) {
                Ok(stats) => {
                    ensure!(
                        stats.romfs_files > 0 && stats.pfs0_files == 0,
                        "Incomplete Manual result"
                    );
                    crate::integrity::require_match(
                        matched.is_none(),
                        "Multiple Manual NCAs match the BKTR IVFC hash; refusing ambiguous base",
                    )?;
                    // The verified tree no longer needs the private base copy.
                    if staged_path.is_none() {
                        fs::remove_file(&base_path)?;
                    }
                    matched = Some(entry);
                    matched_tree = Some((trial, stats));
                }
                Err(error) if crate::integrity::is_mismatch(&error) => {}
                Err(error) => return Err(error.context("Mixed Manual candidate verification")),
            }
            continue;
        }
        let trial = tempfile::Builder::new()
            .prefix("manual_base_")
            .tempdir_in(work.path())?;
        let tree = trial.path().join("verified/romfs");
        let verified = if let Some(temporary) = staged.as_mut() {
            extract_verified_manual_base(
                temporary.as_file_mut(),
                0,
                declared_size,
                &info,
                base_section,
                keys,
                fs,
                relocation.virtual_size,
                &tree,
                cancel,
            )?
        } else {
            extract_verified_manual_base(
                &mut source,
                entry.offset,
                entry.size,
                &info,
                base_section,
                keys,
                fs,
                relocation.virtual_size,
                &tree,
                cancel,
            )?
        };
        if let Some(stats) = verified {
            crate::integrity::require_match(
                matched.is_none(),
                "Multiple Manual NCAs match the BKTR IVFC hash; refusing ambiguous base",
            )?;
            matched = Some(entry);
            matched_tree = Some((trial, stats));
        }
    }
    if mixed && mixed_candidates > 0 && matched.is_none() {
        crate::integrity::require_match(
            false,
            "No qualified mixed Manual base matches the authenticated overlay",
        )?;
    }
    let base_entry = matched.context("No Manual base NCA matches the full BKTR IVFC hashes")?;
    let (trial, stats) = matched_tree.context("Verified Manual tree is missing")?;
    crate::atomic_file::check_stable_input(package, &source, &source_stamp)?;
    crate::atomic_file::check_stable_input(patch_path, &patch, &patch_stamp)?;
    ensure_not_cancelled(cancel)?;
    // The generic caller can supply an already created empty staging
    // directory. Never overwrite files, links, or another result.
    let existed = match fs::symlink_metadata(output) {
        Ok(meta) => {
            ensure!(
                meta.is_dir() && !meta.file_type().is_symlink(),
                "Invalid Manual destination"
            );
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                ensure!(
                    meta.file_attributes() & 0x400 == 0,
                    "Manual destination is a reparse point"
                );
            }
            ensure!(
                fs::read_dir(output)?.next().is_none(),
                "Manual destination is not empty"
            );
            fs::remove_dir(output)?;
            true
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => return Err(error.into()),
    };
    if let Err(error) = fs::rename(trial.path().join("verified"), output) {
        if existed && !output.exists() {
            let _ = fs::create_dir(output);
        }
        return Err(error.into());
    }
    Ok((stats, base_entry.name.clone()))
}

#[allow(clippy::too_many_arguments)]
fn extract_section<R: Read + Seek>(
    reader: &mut R,
    fs_header: &[u8],
    logical_size: u64,
    output: &Path,
    partition_name: Option<&str>,
    romfs_name: &str,
    cancel: &AtomicBool,
    stats: &mut NativeFsStats,
    want_romfs: bool,
    want_exefs: bool,
    preverified_partition: bool,
) -> Result<()> {
    let fs_type = fs_header[2];
    let hash_type = fs_header[3];
    if !want_romfs && fs_type == 0 || !want_exefs && fs_type == 1 {
        return Ok(());
    }
    let files = match (fs_type, hash_type) {
        (0, 3) => {
            if fs_header[0x178..0x1a0].iter().any(|&b| b != 0) {
                if fs_header[0xc8..0xe8].iter().any(|&b| b != 0) {
                    verify_ivfc_reader(reader, fs_header, logical_size, cancel)
                        .context("Compressed RomFS physical IVFC")?;
                }
                let mut compressed =
                    CompressedBktrReader::open_standalone(reader, fs_header, logical_size)?;
                let size = compressed.logical_size();
                stats.romfs_files +=
                    extract_romfs(&mut compressed, 0, size, &output.join(romfs_name), cancel)?;
            } else {
                if fs_header[0xc8..0xe8].iter().any(|&b| b != 0) {
                    verify_ivfc_reader(reader, fs_header, logical_size, cancel)?;
                }
                let (offset, size) = ivfc_image_bounds(fs_header, logical_size)?;
                stats.romfs_files +=
                    extract_romfs(reader, offset, size, &output.join(romfs_name), cancel)?;
            }
            return Ok(());
        }
        (1, 2) => {
            let pfs_offset = read_u64(fs_header, 0x40)?;
            let pfs_size = read_u64(fs_header, 0x48)?;
            ensure!(pfs_size >= 16, "PartitionFS is empty");
            check_region(pfs_offset, pfs_size, logical_size)?;
            // XTS was already verified before its reader was returned.
            // Plain and CTR use the same complete two-layer hash check.
            let authenticated = read_u32(fs_header, 0x2c)? == 2;
            if fs_header[4] != 2 && authenticated && !preverified_partition {
                verify_partitionfs_hashes(reader, fs_header, logical_size, Some(cancel))?;
            }
            if fs_header[0x178..0x1a0].iter().any(|b| *b != 0) {
                // Hash the compressed physical data and index before opening
                // any logical PartitionFS bytes, including remapped Meta.
                let mut compressed =
                    CompressedBktrReader::open_standalone(reader, fs_header, logical_size)?;
                let size = compressed.logical_size();
                extract_pfs0(
                    &mut compressed,
                    0,
                    size,
                    output,
                    partition_name,
                    authenticated,
                    cancel,
                )?
            } else {
                extract_pfs0(
                    reader,
                    pfs_offset,
                    pfs_size,
                    output,
                    partition_name,
                    authenticated,
                    cancel,
                )?
            }
        }
        _ => bail!("NCA filesystem type={fs_type} hash={hash_type} requires fallback"),
    };
    stats.pfs0_files += files;
    Ok(())
}

fn ivfc_image_bounds(header: &[u8], logical_size: u64) -> Result<(u64, u64)> {
    ensure!(
        header.get(0x08..0x0c) == Some(&b"IVFC"[..]),
        "RomFS IVFC magic mismatch"
    );
    let levels = read_u32(header, 0x14)?;
    // maxLayers includes one master-hash level; the last of maxLayers - 1
    // descriptors contains the plain RomFS image.
    ensure!((2..=7).contains(&levels), "invalid IVFC level count");
    let at = 0x18 + usize::try_from(levels - 2)? * 0x18;
    ensure!(at + 0x18 <= 0x100, "IVFC descriptor out of bounds");
    let offset = read_u64(header, at)?;
    let size = read_u64(header, at + 8)?;
    ensure!(size >= 0x50, "RomFS image too small");
    check_region(offset, size, logical_size)?;
    Ok((offset, size))
}

/// Return checked paths, offsets and sizes within a decrypted Control NCA
/// filesystem section, reusing the exact parser used by the extraction tab.
pub(crate) fn romfs_file_index(
    decrypted_section: &[u8],
    romfs_offset: u64,
    romfs_size: u64,
) -> Result<Vec<(PathBuf, u64, u64, u64)>> {
    let plan = scan_romfs(
        &mut std::io::Cursor::new(decrypted_section),
        romfs_offset,
        romfs_size,
        &AtomicBool::new(false),
    )?;
    plan.files
        .into_iter()
        .map(|f| {
            let absolute = romfs_offset
                .checked_add(f.offset)
                .context("Control RomFS file offset overflow")?;
            let table_record = romfs_offset
                .checked_add(f.table_record)
                .context("RomFS file record overflow")?;
            Ok((f.relative, absolute, f.size, table_record))
        })
        .collect()
}

fn extract_pfs0<R: Read + Seek>(
    reader: &mut R,
    offset: u64,
    size: u64,
    output: &Path,
    partition_name: Option<&str>,
    authenticated: bool,
    cancel: &AtomicBool,
) -> Result<usize> {
    let index = if authenticated {
        Pfs0Index::parse_verified_partition(reader, offset, size)
    } else {
        Pfs0Index::parse_reader(reader, offset, size)
    };
    let index = index.map_err(|error| {
        if authenticated && error.downcast_ref::<io::Error>().is_none() {
            crate::integrity::require_match(false, "Authenticated PartitionFS index is invalid")
                .unwrap_err()
                .context(error)
        } else {
            error
        }
    })?;
    let exefs = index
        .entries
        .iter()
        .any(|entry| matches!(entry.name.as_str(), "main" | "main.npdm" | "rtld" | "sdk"));
    let dest = output.join(partition_name.unwrap_or(if exefs { "exefs" } else { "section0" }));
    // Validate *all* names before creating a single output file.
    for entry in &index.entries {
        safe_name(&entry.name)?;
    }
    fs::create_dir_all(&dest)?;
    let total_bytes = index
        .entries
        .iter()
        .try_fold(0u64, |sum, entry| sum.checked_add(entry.size))
        .context("PFS0 output size overflow")?;
    ensure_disk_space(&dest, total_bytes)?;
    for entry in &index.entries {
        ensure_not_cancelled(cancel)?;
        reader.seek(SeekFrom::Start(
            index
                .data_start
                .checked_add(entry.offset)
                .context("PFS0 file offset overflow")?,
        ))?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dest.join(&entry.name))?;
        copy_exact(reader, &mut file, entry.size, cancel)?;
    }
    Ok(index.entries.len())
}

#[derive(Debug)]
#[cfg_attr(test, derive(PartialEq, Eq))]
struct RomfsPlan {
    dirs: Vec<PathBuf>,
    files: Vec<RomfsFile>,
}

#[derive(Debug)]
#[cfg_attr(test, derive(PartialEq, Eq))]
struct RomfsFile {
    relative: PathBuf,
    offset: u64,
    size: u64,
    /// File-table record offset, relative to the beginning of RomFS.
    table_record: u64,
}

#[derive(Debug)]
struct RomfsHeader {
    dir_table: u64,
    dir_size: u64,
    file_table: u64,
    file_size: u64,
    data: u64,
}

/// One verified RomFS file copy shared by the serial, BKTR serial fallback,
/// and independent-file worker strategies. A worker owns its source cursor
/// and output file for the entire operation; chunk tasks remain separate.
fn copy_romfs_entry<R: Read + Seek>(
    reader: &mut R,
    base: u64,
    entry: &RomfsFile,
    output: &Path,
    cancel: &AtomicBool,
) -> Result<()> {
    ensure_not_cancelled(cancel)?;
    let path = output.join(&entry.relative);
    // Serial and parallel extraction precreate all directories in the
    // checked RomFS plan. Avoid repeated CreateDirectoryW metadata I/O
    // for each of 10k+ files. A missing parent must fail closed instead.
    let absolute = base
        .checked_add(entry.offset)
        .context("RomFS file absolute offset overflow")?;
    if entry.size != 0 {
        reader.seek(SeekFrom::Start(absolute))?;
    }
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    copy_exact(reader, &mut file, entry.size, cancel)
}

// Large serial extracts benefit from physical-order reads without increasing
// per-worker copy scratch or opening another source handle. Preserve the
// established small-file traversal; ties use the validated table record.
fn order_large_romfs_for_read(files: &mut [RomfsFile], total_bytes: u64) {
    if total_bytes >= (1u64 << 30) && files.windows(2).any(|w| w[0].offset > w[1].offset) {
        files.sort_unstable_by_key(|entry| (entry.offset, entry.table_record));
    }
}

fn extract_romfs<R: Read + Seek>(
    reader: &mut R,
    base: u64,
    size: u64,
    output: &Path,
    cancel: &AtomicBool,
) -> Result<usize> {
    // Scan the complete directory/file tree before writing; malformed names,
    // cycles and out-of-bounds entries must not leave partial files behind.
    let mut plan = scan_romfs(reader, base, size, cancel)?;
    fs::create_dir_all(output)?;
    let total_bytes = plan
        .files
        .iter()
        .try_fold(0u64, |sum, file| sum.checked_add(file.size))
        .context("RomFS output size overflow")?;
    ensure_not_cancelled(cancel)?;
    order_large_romfs_for_read(&mut plan.files, total_bytes);
    ensure_not_cancelled(cancel)?;
    ensure_disk_space(output, total_bytes)?;
    for dir in &plan.dirs {
        ensure_not_cancelled(cancel)?;
        fs::create_dir_all(output.join(dir))?;
    }
    for entry in &plan.files {
        copy_romfs_entry(reader, base, entry, output, cancel)?;
    }
    Ok(plan.files.len())
}

/// Extract independent files without competing writes to the same file.
/// Large single-file RomFS assets still use disjoint 32 MiB chunk tasks.
/// Each worker owns its source reader to avoid shared file-position races.
fn prefer_whole_file_tasks(files: &[RomfsFile], total_size: u64, workers: usize) -> bool {
    // Leave enough independent tasks for work stealing. One dominant large
    // asset carrying over half the image should still use the proven
    // disjoint chunk path. A threshold of one third was too conservative:
    // the verified 61-file BKTR sample has one 36.7% asset.
    files.len() >= workers.saturating_mul(4)
        && files.iter().all(|entry| entry.size <= total_size / 2)
}

// Split only heavy assets, while ordinary and empty files still use a
// single create/write operation. Schedule heavy ranges first to avoid an
// idle worker tail without creating a separate task for every small file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RomfsHybridJob {
    file: usize,
    from: u64,
    length: u64,
    split: bool,
}

fn plan_hybrid_romfs(files: &[RomfsFile], cancel: &AtomicBool) -> Result<Vec<RomfsHybridJob>> {
    let mut jobs = Vec::new();
    for (file, entry) in files.iter().enumerate() {
        ensure_not_cancelled(cancel)?;
        let split = entry.size > PARALLEL_FILE_CHUNK * 2;
        let mut from = 0;
        loop {
            ensure!(
                jobs.len() < MAX_PARALLEL_TASKS,
                "BKTR hybrid task limit exceeded"
            );
            let length = if split {
                (entry.size - from).min(PARALLEL_FILE_CHUNK)
            } else {
                entry.size
            };
            jobs.push(RomfsHybridJob {
                file,
                from,
                length,
                split,
            });
            from += length;
            if from >= entry.size {
                break;
            }
        }
    }
    // Largest tasks first; equal-sized chunks preserve source-plan order.
    jobs.sort_by_key(|job| std::cmp::Reverse(job.length));
    Ok(jobs)
}

fn extract_romfs_hybrid<R, F>(
    plan: &RomfsPlan,
    base: u64,
    output: &Path,
    cancel: &AtomicBool,
    workers: usize,
    source_order: bool,
    create_reader: F,
) -> Result<(usize, u128)>
where
    R: Read + Seek + Send,
    F: Fn() -> Result<R> + Sync + Send,
{
    let started = Instant::now();
    let mut jobs = plan_hybrid_romfs(&plan.files, cancel)?;
    for entry in &plan.files {
        ensure_not_cancelled(cancel)?;
        if entry.size > PARALLEL_FILE_CHUNK * 2 {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(output.join(&entry.relative))?
                .set_len(entry.size)?;
        }
    }
    if source_order {
        jobs.sort_unstable_by_key(|j| plan.files[j.file].offset.saturating_add(j.from));
    }
    let setup_ms = started.elapsed().as_millis();
    let pool = romfs_worker_pool(workers)?;
    run_romfs_tasks(&pool, &jobs, cancel, create_reader, |worker, job| {
        let entry = &plan.files[job.file];
        if !job.split {
            return copy_romfs_entry(worker, base, entry, output, cancel);
        }
        ensure_not_cancelled(cancel)?;
        let offset = base
            .checked_add(entry.offset)
            .and_then(|v| v.checked_add(job.from))
            .context("BKTR hybrid task offset overflow")?;
        worker.seek(SeekFrom::Start(offset))?;
        let mut file = OpenOptions::new()
            .write(true)
            .open(output.join(&entry.relative))?;
        file.seek(SeekFrom::Start(job.from))?;
        copy_exact(worker, &mut file, job.length, cancel)
    })?;
    Ok((jobs.len(), setup_ms))
}

fn romfs_worker_count(requested: usize, available: usize) -> usize {
    // Reader buffers, crypto/decoded caches, and per-worker copy scratch.
    const ESTIMATED_WORKER_BYTES: usize = 8 * 1024 * 1024;
    requested
        .clamp(1, 4)
        .min((available / 8 / ESTIMATED_WORKER_BYTES).max(1))
}

fn romfs_worker_pool(workers: usize) -> Result<rayon::ThreadPool> {
    Ok(rayon::ThreadPoolBuilder::new()
        .num_threads(workers)
        .thread_name(|index| format!("nsrp-bktr-{index}"))
        .build()?)
}

/// Keep one reader per long-lived worker rather than per Rayon split job.
/// This preserves validated mappings, cipher schedules and decoded blocks
/// across adjacent work items. Stop admitting tasks after the first error.
fn run_romfs_tasks<R: Send, T: Sync>(
    pool: &rayon::ThreadPool,
    jobs: &[T],
    cancel: &AtomicBool,
    create_reader: impl Fn() -> Result<R> + Sync + Send,
    process: impl Fn(&mut R, &T) -> Result<()> + Sync + Send,
) -> Result<()> {
    ensure_not_cancelled(cancel)?;
    let next = AtomicUsize::new(0);
    let abort = AtomicBool::new(false);
    let result = pool.install(|| {
        (0..pool.current_num_threads().min(jobs.len()))
            .into_par_iter()
            .try_for_each(|_| -> Result<()> {
                let result = (|| {
                    // Claim work before opening a reader: a fast peer may
                    // finish the queue before this worker starts.
                    let mut worker = None;
                    loop {
                        ensure_not_cancelled(cancel)?;
                        if abort.load(Ordering::Acquire) {
                            break;
                        }
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        let Some(job) = jobs.get(i) else {
                            break;
                        };
                        let reader = match &mut worker {
                            Some(reader) => reader,
                            slot @ None => slot.insert(create_reader()?),
                        };
                        process(reader, job)?;
                    }
                    Ok(())
                })();
                if result.is_err() {
                    abort.store(true, Ordering::Release);
                }
                result
            })
    });
    result?;
    ensure_not_cancelled(cancel)
}

fn extract_romfs_parallel<R, F>(
    scanner: &mut R,
    base: u64,
    size: u64,
    output: &Path,
    cancel: &AtomicBool,
    create_reader: F,
) -> Result<usize>
where
    R: Read + Seek + Send,
    F: Fn() -> Result<R> + Sync + Send,
{
    let plan_start = Instant::now();
    let plan = scan_romfs(scanner, base, size, cancel)?;
    let scan_ms = plan_start.elapsed().as_millis();
    let extract_start = Instant::now();
    fs::create_dir_all(output)?;
    let total_size = plan
        .files
        .iter()
        .try_fold(0u64, |sum, f| sum.checked_add(f.size))
        .context("BKTR RomFS total output size overflow")?;
    ensure_disk_space(output, total_size)?;
    for dir in &plan.dirs {
        ensure_not_cancelled(cancel)?;
        fs::create_dir_all(output.join(dir))?;
    }
    let requested_workers = std::env::var("NSRP_BKTR_BENCH_WORKERS")
        .ok()
        .and_then(|raw| raw.parse::<usize>().ok())
        .filter(|n| (1..=4).contains(n))
        .unwrap_or_else(|| num_cpus::get().min(4));
    let workers = romfs_worker_count(
        requested_workers,
        crate::memory_budget::available_memory_bytes(),
    );
    let task_mode = std::env::var("NSRP_BKTR_BENCH_TASK_MODE").ok();
    let per_file = match task_mode.as_deref() {
        Some("files") => true,
        Some("chunks" | "hybrid") => false,
        _ => prefer_whole_file_tasks(&plan.files, total_size, workers),
    };
    // Benchmark-only until repeated real-workload A/B confirms the default.
    let hybrid = task_mode.as_deref() == Some("hybrid");
    let source_order = std::env::var("NSRP_BKTR_BENCH_IO_ORDER").ok().as_deref() == Some("source");
    let mut mode = "serial";
    let mut setup_ms = 0u128;
    let mut task_count = plan.files.len();
    if workers < 2 || total_size == 0 || (plan.files.len() < 32 && total_size < 32 * 1024 * 1024) {
        for entry in &plan.files {
            copy_romfs_entry(scanner, base, entry, output, cancel)?;
        }
    } else if hybrid {
        mode = "hybrid";
        (task_count, setup_ms) = extract_romfs_hybrid(
            &plan,
            base,
            output,
            cancel,
            workers,
            source_order,
            &create_reader,
        )?;
    } else if per_file && plan.files.len() >= workers {
        mode = "files";
        let pool = romfs_worker_pool(workers)?;
        // Source-order work submission is a benchmark opt-in until actual
        // BKTR A/B evidence supports making it the general default. Output
        // boundaries and authenticated mappings remain unchanged.
        if source_order {
            let mut jobs = plan.files.iter().collect::<Vec<_>>();
            jobs.sort_unstable_by_key(|entry| entry.offset);
            run_romfs_tasks(&pool, &jobs, cancel, &create_reader, |worker, &entry| {
                copy_romfs_entry(worker, base, entry, output, cancel)
            })?;
        } else {
            run_romfs_tasks(
                &pool,
                &plan.files,
                cancel,
                &create_reader,
                |worker, entry| copy_romfs_entry(worker, base, entry, output, cancel),
            )?;
        }
    } else {
        mode = "chunks";
        // Preallocate all output files before workers begin writing. Every
        // task writes a disjoint byte range within exactly one output file.
        // A task index is bounded so malicious overlapping records cannot
        // cause a massive work-queue allocation.
        let started = Instant::now();
        let mut tasks = Vec::new();
        for (file_index, entry) in plan.files.iter().enumerate() {
            ensure_not_cancelled(cancel)?;
            let path = output.join(&entry.relative);
            // Parent directories were already created from the validated
            // RomFS plan, just as for the whole-file worker strategy.
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)?
                .set_len(entry.size)?;
            let mut start = 0u64;
            while start < entry.size {
                ensure!(
                    tasks.len() < MAX_PARALLEL_TASKS,
                    "BKTR extraction task limit exceeded"
                );
                let length = (entry.size - start).min(PARALLEL_FILE_CHUNK);
                tasks.push((file_index, start, length));
                start += length;
            }
        }
        setup_ms = started.elapsed().as_millis();
        // Source-order scheduling did not outperform directory-tree ordering
        // consistently in the Stage 14 real BKTR A/B benchmark. Preserve
        // the established default and keep opt-in ordering for future tests.
        if source_order {
            tasks.sort_unstable_by_key(|&(file_index, from, _)| {
                plan.files[file_index].offset.saturating_add(from)
            });
        }
        let pool = romfs_worker_pool(workers)?;
        task_count = tasks.len();
        run_romfs_tasks(
            &pool,
            &tasks,
            cancel,
            create_reader,
            |worker, &(file_index, from, length)| {
                ensure_not_cancelled(cancel)?;
                let entry = &plan.files[file_index];
                let virtual_offset = base
                    .checked_add(entry.offset)
                    .and_then(|position| position.checked_add(from))
                    .context("BKTR parallel task offset overflow")?;
                worker.seek(SeekFrom::Start(virtual_offset))?;
                let mut file = OpenOptions::new()
                    .write(true)
                    .open(output.join(&entry.relative))?;
                file.seek(SeekFrom::Start(from))?;
                copy_exact(worker, &mut file, length, cancel)
            },
        )?;
    }
    if std::env::var_os("NSRP_STAGE14_PROFILE").is_some() {
        eprintln!(
            "STAGE14_BKTR_EXTRACT_PROFILE scan_ms={scan_ms} output_ms={} workers={workers} files={} tasks={task_count} bytes={total_size}",
            extract_start.elapsed().as_millis(),
            plan.files.len()
        );
    }
    if std::env::var_os("NSRP_STAGE16_PROFILE").is_some() {
        eprintln!(
            "STAGE16_BKTR_OUTPUT_PROFILE mode={mode} scan_ms={scan_ms} total_ms={} setup_ms={setup_ms} workers={workers} files={} tasks={task_count} bytes={total_size} max_file_bytes={}",
            extract_start.elapsed().as_millis(),
            plan.files.len(),
            plan.files.iter().map(|file| file.size).max().unwrap_or(0),
        );
    }
    Ok(plan.files.len())
}

fn scan_romfs<R: Read + Seek>(
    reader: &mut R,
    base: u64,
    size: u64,
    cancel: &AtomicBool,
) -> Result<RomfsPlan> {
    // Bound prefetch under pressure. A small page cache still avoids
    // two physical seeks per metadata record on large trees.
    let budget = (crate::memory_budget::available_memory_bytes() / 16) as u64;
    scan_romfs_with_cache_limit(
        reader,
        base,
        size,
        cancel,
        budget.min(MAX_PREFETCH_METADATA),
    )
}

fn scan_romfs_with_cache_limit<R: Read + Seek>(
    reader: &mut R,
    base: u64,
    size: u64,
    cancel: &AtomicBool,
    cache_limit: u64,
) -> Result<RomfsPlan> {
    ensure_not_cancelled(cancel)?;
    let mut head = [0u8; 0x50];
    read_bounded_into(reader, base, size, 0, &mut head)?;
    ensure!(read_u64(&head, 0)? == 0x50, "RomFS header size is not 0x50");
    let h = RomfsHeader {
        dir_table: read_u64(&head, 0x18)?,
        dir_size: read_u64(&head, 0x20)?,
        file_table: read_u64(&head, 0x38)?,
        file_size: read_u64(&head, 0x40)?,
        data: read_u64(&head, 0x48)?,
    };
    for (off, len) in [
        (read_u64(&head, 0x08)?, read_u64(&head, 0x10)?),
        (h.dir_table, h.dir_size),
        (read_u64(&head, 0x28)?, read_u64(&head, 0x30)?),
        (h.file_table, h.file_size),
    ] {
        ensure!(len <= MAX_TABLE_SIZE, "RomFS metadata table too large");
        check_region(off, len, size)?;
    }
    ensure!(
        h.dir_size >= 0x18 && h.data <= size,
        "RomFS layout is invalid"
    );
    let cache_limit = cache_limit.min(MAX_PREFETCH_METADATA);
    let prefetch = h
        .dir_size
        .checked_add(h.file_size)
        .is_some_and(|total| total <= cache_limit);
    let page_len = (cache_limit / 2).min(64 * 1024) as usize;
    let mut dir_cache = RomfsTableReader::new(
        reader,
        base,
        size,
        h.dir_table,
        h.dir_size,
        prefetch,
        page_len,
    )?;
    let mut file_cache = RomfsTableReader::new(
        reader,
        base,
        size,
        h.file_table,
        h.file_size,
        prefetch,
        page_len,
    )?;

    let mut seen_dirs = HashSet::new();
    let mut seen_files = HashSet::new();
    let mut seen_paths = HashSet::new();
    let mut dir_queue = vec![(0u32, PathBuf::new())];
    let mut dirs = Vec::new();
    let mut files = Vec::new();
    let mut path_bytes = 0usize;
    // Borrow cached records directly. On the no-cache path, reuse
    // the same stack records and name buffer for the entire scan.
    let mut dir_scratch = [0u8; 0x18];
    let mut file_scratch = [0u8; 0x20];
    let mut name_scratch = [0u8; MAX_NAME_BYTES as usize];

    while let Some((entry_offset, parent)) = dir_queue.pop() {
        ensure_not_cancelled(cancel)?;
        ensure!(
            seen_dirs.insert(entry_offset)
                && seen_dirs.len() + seen_files.len() <= MAX_TREE_ENTRIES,
            "RomFS directory cycle or excessive entry count"
        );
        let at = u64::from(entry_offset);
        check_region(at, 0x18, h.dir_size)?;
        let dir = dir_cache.read_record(reader, base, size, at, &mut dir_scratch)?;
        let sibling = read_u32(dir, 4)?;
        let child_dir = read_u32(dir, 8)?;
        let child_file = read_u32(dir, 12)?;
        let name_size = read_u32(dir, 20)?;
        ensure!(name_size <= MAX_NAME_BYTES, "RomFS directory name too long");
        check_region(at, 0x18 + u64::from(name_size), h.dir_size)?;
        let relative = if entry_offset == 0 {
            ensure!(name_size == 0, "RomFS root must have an empty name");
            parent.clone()
        } else {
            let name = decode_name(dir_cache.read_record(
                reader,
                base,
                size,
                at + 0x18,
                &mut name_scratch[..usize::try_from(name_size)?],
            )?)?;
            let relative = parent.join(name);
            charge_romfs_path(&relative, &mut path_bytes)?;
            let folded = relative.to_string_lossy().to_lowercase();
            ensure!(seen_paths.insert(folded), "RomFS duplicate path");
            dirs.push(relative.clone());
            relative
        };
        if sibling != EMPTY_NODE {
            dir_queue.push((sibling, parent));
        }
        if child_dir != EMPTY_NODE {
            dir_queue.push((child_dir, relative.clone()));
        }
        let mut current = child_file;
        while current != EMPTY_NODE {
            ensure_not_cancelled(cancel)?;
            ensure!(
                seen_files.insert(current)
                    && seen_files.len() + seen_dirs.len() <= MAX_TREE_ENTRIES,
                "RomFS file cycle or excessive entry count"
            );
            let entry_at = u64::from(current);
            check_region(entry_at, 0x20, h.file_size)?;
            let f = file_cache.read_record(reader, base, size, entry_at, &mut file_scratch)?;
            let next = read_u32(f, 4)?;
            let data_off = read_u64(f, 8)?;
            let data_size = read_u64(f, 0x10)?;
            let name_size = read_u32(f, 0x1c)?;
            ensure!(name_size <= MAX_NAME_BYTES, "RomFS filename too long");
            check_region(entry_at, 0x20 + u64::from(name_size), h.file_size)?;
            let name = decode_name(file_cache.read_record(
                reader,
                base,
                size,
                entry_at + 0x20,
                &mut name_scratch[..usize::try_from(name_size)?],
            )?)?;
            let path = relative.join(name);
            charge_romfs_path(&path, &mut path_bytes)?;
            ensure!(
                seen_paths.insert(path.to_string_lossy().to_lowercase()),
                "RomFS duplicate output name"
            );
            let file_offset = h
                .data
                .checked_add(data_off)
                .context("RomFS data overflow")?;
            check_region(file_offset, data_size, size)?;
            files.push(RomfsFile {
                relative: path,
                offset: file_offset,
                size: data_size,
                table_record: h.file_table + entry_at,
            });
            current = next;
        }
    }
    Ok(RomfsPlan { dirs, files })
}

fn charge_romfs_path(path: &Path, total: &mut usize) -> Result<()> {
    let bytes = path.as_os_str().len();
    ensure!(
        bytes <= MAX_RELATIVE_PATH_BYTES,
        "RomFS relative path exceeds native limit"
    );
    *total = total
        .checked_add(bytes)
        .context("RomFS path budget overflow")?;
    ensure!(
        *total <= MAX_PLAN_PATH_BYTES,
        "RomFS path plan exceeds memory limit"
    );
    Ok(())
}

/// Each table owns at most one bounded page (or its full prefetched
/// bytes). Page misses are bounded by the validated table, not the storage
/// extent. A failed or partial refill invalidates the previous page.
struct RomfsTableReader {
    table_offset: u64,
    table_size: u64,
    start: u64,
    valid: usize,
    bytes: Vec<u8>,
    page_len: usize,
}

impl RomfsTableReader {
    fn new<R: Read + Seek>(
        reader: &mut R,
        base: u64,
        size: u64,
        table_offset: u64,
        table_size: u64,
        prefetch: bool,
        page_len: usize,
    ) -> Result<Self> {
        let bytes = if prefetch {
            read_bounded(
                reader,
                base,
                size,
                table_offset,
                usize::try_from(table_size)?,
            )?
        } else {
            Vec::new()
        };
        let valid = bytes.len();
        Ok(Self {
            table_offset,
            table_size,
            start: 0,
            valid,
            bytes,
            page_len: if prefetch { 0 } else { page_len },
        })
    }

    fn read_record<'a, R: Read + Seek>(
        &'a mut self,
        reader: &mut R,
        base: u64,
        size: u64,
        at: u64,
        scratch: &'a mut [u8],
    ) -> Result<&'a [u8]> {
        check_region(at, scratch.len() as u64, self.table_size)?;
        let end = at
            .checked_add(scratch.len() as u64)
            .context("RomFS record overflow")?;
        if scratch.is_empty() {
            return Ok(scratch);
        }
        let cached_end = self.start + self.valid as u64;
        if at >= self.start && end <= cached_end {
            let from = (at - self.start) as usize;
            return Ok(&self.bytes[from..from + scratch.len()]);
        }
        if self.page_len != 0 && scratch.len() <= self.page_len {
            let mut start = at / self.page_len as u64 * self.page_len as u64;
            if end - start > self.page_len as u64 {
                // Handle an unaligned name spanning two pages in one read.
                start = at;
            }
            let len = (self.table_size - start).min(self.page_len as u64) as usize;
            self.valid = 0;
            if self.bytes.len() < len {
                self.bytes
                    .try_reserve_exact(len - self.bytes.len())
                    .context("RomFS page allocation failed")?;
                self.bytes.resize(len, 0);
            }
            let relative = self
                .table_offset
                .checked_add(start)
                .context("RomFS page address overflow")?;
            read_bounded_into(reader, base, size, relative, &mut self.bytes[..len])?;
            self.start = start;
            self.valid = len;
            let from = (at - start) as usize;
            return Ok(&self.bytes[from..from + scratch.len()]);
        }
        let relative = self
            .table_offset
            .checked_add(at)
            .context("RomFS record address overflow")?;
        read_bounded_into(reader, base, size, relative, scratch)?;
        Ok(scratch)
    }
}

fn decode_name(bytes: &[u8]) -> Result<&str> {
    let name = std::str::from_utf8(bytes).context("RomFS filename is not UTF-8")?;
    safe_name(name)?;
    Ok(name)
}

fn safe_name(name: &str) -> Result<()> {
    crate::formats::name::validate_container_filename(name)
}

fn read_bounded<R: Read + Seek>(
    reader: &mut R,
    base: u64,
    limit: u64,
    relative: u64,
    count: usize,
) -> Result<Vec<u8>> {
    check_region(relative, count as u64, limit)?;
    let absolute = base
        .checked_add(relative)
        .context("NCA read address overflow")?;
    // The metadata cache is bounded by its callers, but the system can
    // still be under memory pressure. Report an allocation failure instead
    // of aborting before the private extraction can be cleaned up.
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(count)
        .context("Filesystem table allocation failed")?;
    bytes.resize(count, 0u8);
    reader.seek(SeekFrom::Start(absolute))?;
    reader.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn read_bounded_into<R: Read + Seek>(
    reader: &mut R,
    base: u64,
    limit: u64,
    relative: u64,
    bytes: &mut [u8],
) -> Result<()> {
    check_region(relative, bytes.len() as u64, limit)?;
    let absolute = base
        .checked_add(relative)
        .context("NCA read address overflow")?;
    reader.seek(SeekFrom::Start(absolute))?;
    reader.read_exact(bytes)?;
    Ok(())
}

fn check_region(offset: u64, size: u64, limit: u64) -> Result<()> {
    ensure!(
        offset.checked_add(size).is_some_and(|end| end <= limit),
        "filesystem region exceeds its bounds"
    );
    Ok(())
}

fn read_u32(data: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        data.get(offset..offset + 4)
            .context("filesystem u32 outside header")?
            .try_into()?,
    ))
}

fn read_u64(data: &[u8], offset: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(
        data.get(offset..offset + 8)
            .context("filesystem u64 outside header")?
            .try_into()?,
    ))
}

fn ensure_not_cancelled(cancel: &AtomicBool) -> Result<()> {
    ensure!(!cancel.load(Ordering::Relaxed), "작업이 중단되었습니다");
    Ok(())
}

fn copy_exact<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    mut size: u64,
    cancel: &AtomicBool,
) -> Result<()> {
    ensure_not_cancelled(cancel)?;
    let mut reader = crate::cancel_io::CancelIo::new(reader, cancel);
    let mut writer = crate::cancel_io::CancelIo::new(writer, cancel);
    if size == 0 {
        writer.flush()?;
        return ensure_not_cancelled(cancel);
    }
    COPY_SCRATCH.with(|scratch| -> Result<()> {
        let mut buf = scratch.borrow_mut();
        // A worker handling tiny/empty files should not allocate a full
        // 2 MiB buffer. Grow on demand and reuse for subsequent tasks.
        let wanted = size.min(COPY_BUFFER as u64) as usize;
        if buf.len() < wanted {
            let additional = wanted - buf.len();
            if buf.capacity() < wanted {
                buf.try_reserve_exact(additional)
                    .context("File copy buffer allocation failed")?;
            }
            buf.resize(wanted, 0);
        }
        while size > 0 {
            ensure_not_cancelled(cancel)?;
            let take = size.min(buf.len() as u64) as usize;
            reader.read_exact(&mut buf[..take])?;
            ensure_not_cancelled(cancel)?;
            writer.write_all(&buf[..take])?;
            size -= take as u64;
        }
        Ok(())
    })?;
    ensure_not_cancelled(cancel)?;
    writer.flush()?;
    ensure_not_cancelled(cancel)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        crypto::{aes_ecb_encrypt_block, nca_ctr_xcrypt_range, nca_xts_transform},
        formats::{nca::decrypt_header, pfs0::build_from_paths},
        ops::native_repack::{ivfc_levels, verify_ivfc},
    };
    use sha2::{Digest, Sha256};
    use std::collections::HashMap;
    use std::io::Cursor;
    use std::sync::Arc;

    #[test]
    fn stage5490_romfs_workers_skip_idle_and_cancel_before_open() -> Result<()> {
        let pool = romfs_worker_pool(4)?;
        let cancel = AtomicBool::new(false);
        let opens = AtomicUsize::new(0);
        let create = || {
            opens.fetch_add(1, Ordering::Relaxed);
            Ok(())
        };
        run_romfs_tasks(&pool, &[] as &[usize], &cancel, create, |_, _| Ok(()))?;
        assert_eq!(opens.load(Ordering::Relaxed), 0);
        run_romfs_tasks(&pool, &[1], &cancel, create, |_, _| Ok(()))?;
        assert_eq!(opens.load(Ordering::Relaxed), 1);
        cancel.store(true, Ordering::Relaxed);
        assert!(run_romfs_tasks(&pool, &[1, 2, 3, 4], &cancel, create, |_, _| Ok(())).is_err());
        assert_eq!(opens.load(Ordering::Relaxed), 1);
        Ok(())
    }

    #[test]
    fn stage5510_romfs_copy_checks_cancellation_after_io() -> Result<()> {
        struct CancelOnRead<'a>(&'a AtomicBool);
        impl Read for CancelOnRead<'_> {
            fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
                bytes.fill(7);
                self.0.store(true, Ordering::Relaxed);
                Ok(bytes.len())
            }
        }
        struct CancelOnFlush<'a>(&'a AtomicBool, Vec<u8>);
        impl Write for CancelOnFlush<'_> {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.1.extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                self.0.store(true, Ordering::Relaxed);
                Ok(())
            }
        }
        let cancel = AtomicBool::new(false);
        let mut out = Vec::new();
        assert!(copy_exact(&mut CancelOnRead(&cancel), &mut out, 17, &cancel).is_err());
        assert!(out.is_empty());
        for bytes in [&[][..], &[1, 2, 3][..]] {
            cancel.store(false, Ordering::Relaxed);
            let mut out = CancelOnFlush(&cancel, Vec::new());
            assert!(
                copy_exact(
                    &mut Cursor::new(bytes),
                    &mut out,
                    bytes.len() as u64,
                    &cancel
                )
                .is_err()
            );
            assert_eq!(out.1, bytes);
        }
        Ok(())
    }

    #[test]
    fn stage5730_large_romfs_read_order_preserves_checked_entries() {
        let file = |relative: &str, offset, size, table_record| RomfsFile {
            relative: relative.into(),
            offset,
            size,
            table_record,
        };
        let mut files = vec![
            file("late", 900, 7, 100),
            file("empty", 10, 0, 20),
            file("first", 10, 9, 10),
            file("middle", 100, 13, 40),
        ];
        order_large_romfs_for_read(&mut files, (1u64 << 30) - 1);
        assert_eq!(files[0].relative, PathBuf::from("late"));
        order_large_romfs_for_read(&mut files, 1u64 << 30);
        assert_eq!(
            files,
            vec![
                file("first", 10, 9, 10),
                file("empty", 10, 0, 20),
                file("middle", 100, 13, 40),
                file("late", 900, 7, 100),
            ]
        );
    }

    #[test]
    fn stage3700_copy_scratch_grows_only_for_actual_payload() -> Result<()> {
        std::thread::spawn(|| -> Result<()> {
            let cancel = AtomicBool::new(false);
            let mut out = Vec::new();
            copy_exact(&mut Cursor::new([]), &mut out, 0, &cancel)?;
            COPY_SCRATCH.with(|b| assert_eq!(b.borrow().capacity(), 0));
            for size in [17, 8192, 1, 256 * 1024, 3 * 1024 * 1024, 31] {
                let source = (0..size).map(|i| (i % 251) as u8).collect::<Vec<_>>();
                out.clear();
                copy_exact(&mut Cursor::new(&source), &mut out, size as u64, &cancel)?;
                assert_eq!(out, source);
                COPY_SCRATCH.with(|b| assert!(b.borrow().len() <= COPY_BUFFER));
                if size == 17 {
                    COPY_SCRATCH.with(|b| assert_eq!(b.borrow().len(), 17));
                }
            }
            cancel.store(true, Ordering::Relaxed);
            assert!(copy_exact(&mut Cursor::new([]), &mut out, 0, &cancel).is_err());
            Ok(())
        })
        .join()
        .expect("worker test")?;
        Ok(())
    }

    #[test]
    #[ignore = "independently verified Stage2000 sparse companion fixtures"]
    fn stage1830_sparse_program_primary_and_companion_selection() -> Result<()> {
        let root = std::env::current_dir()?.join("_qa/stage2000/sparse_exefs_qualified");
        let keys = KeySet::load(&root.join("synthetic.keys"), None)?;
        let temp = tempfile::tempdir()?;
        let cancel = AtomicBool::new(false);
        for case in ["primary", "companion", "both", "both-ctr", "relocated"] {
            let source = root.join(format!("{case}.nca"));
            let original = fs::read(&source)?;
            let selected = temp.path().join(format!("{case}-selected"));
            let stats = unpack_nca_selected(&source, &selected, &keys, &cancel, false, true)?;
            assert_eq!(stats.pfs0_files, 3);
            assert!(!selected.join("section2").exists());
            let generic = temp.path().join(format!("{case}-generic"));
            assert_eq!(unpack_nca(&source, &generic, &keys, &cancel)?.pfs0_files, 5);
            for (section, files) in [
                ("section0", &["main", "main.npdm", "rtld"][..]),
                ("section2", &["NintendoLogo.png", "StartupMovie.gif"][..]),
            ] {
                for name in files {
                    let expected = fs::read(root.join(case).join(section).join(name))?;
                    assert_eq!(fs::read(generic.join(section).join(name))?, expected);
                    if section == "section0" {
                        assert_eq!(fs::read(selected.join("exefs").join(name))?, expected);
                    }
                }
            }
            // An unselected companion must still be fully authenticated.
            let info = read_extraction_header(&original, &keys)?;
            let companion = info.sections.iter().find(|s| s.index == 2).unwrap();
            let header = &info.decrypted_header[0x800..0xa00];
            let physical = if supports_sparse(header, companion, &info, original.len() as u64) {
                read_u64(header, 0x168)?
            } else {
                companion.offset
            };
            let mut bad = original.clone();
            bad[physical as usize + 16] ^= 1;
            let badpath = temp.path().join(format!("{case}-bad.nca"));
            fs::write(&badpath, bad)?;
            let out = temp.path().join(format!("{case}-bad"));
            let error =
                unpack_nca_selected(&badpath, &out, &keys, &cancel, false, true).unwrap_err();
            assert!(crate::integrity::is_mismatch(&error), "{error:#}");
            assert!(!out.exists());
            let edited = temp.path().join(format!("{case}-edited.nca"));
            fs::write(
                selected.join("exefs/main"),
                b"Stage2000 sparse Program edit",
            )?;
            crate::ops::native_nca_builder::repack_nca(
                &source,
                None,
                Some(&selected.join("exefs")),
                &edited,
                &keys,
                &cancel,
            )?;
            let rebuilt = temp.path().join(format!("{case}-rebuilt"));
            assert_eq!(unpack_nca(&edited, &rebuilt, &keys, &cancel)?.pfs0_files, 5);
            assert_eq!(
                fs::read(rebuilt.join("section0/main"))?,
                b"Stage2000 sparse Program edit"
            );
            for (section, names) in [
                ("section0", &["main.npdm", "rtld"][..]),
                ("section2", &["NintendoLogo.png", "StartupMovie.gif"][..]),
            ] {
                for name in names {
                    assert_eq!(
                        fs::read(rebuilt.join(section).join(name))?,
                        fs::read(root.join(case).join(section).join(name))?
                    );
                }
            }
            let header = read_extraction_header(&fs::read(&edited)?, &keys)?;
            assert!(header.sections.iter().all(|s| {
                header.decrypted_header[0x548 + s.index * 0x200..0x578 + s.index * 0x200]
                    .iter()
                    .all(|&b| b == 0)
            }));
            let failed = temp.path().join(format!("{case}-bad-edit.nca"));
            assert!(
                crate::ops::native_nca_builder::repack_nca(
                    &badpath,
                    None,
                    Some(&selected.join("exefs")),
                    &failed,
                    &keys,
                    &cancel
                )
                .is_err()
            );
            assert!(!failed.exists());
            if let Some(path) = std::env::var_os("NSRP_STAGE1830_OUTPUT") {
                let dst = PathBuf::from(path).join(format!("{case}.nca"));
                assert!(!dst.exists());
                fs::copy(&edited, dst)?;
            }
            assert_eq!(fs::read(&source)?, original);
            println!(
                "STAGE1830 {case} selected_exact=true generic_exact=true rebuilt_exact=true corrupt_companion_rejected=true"
            );
        }
        let out = temp.path().join("ambiguous");
        let error = unpack_nca_selected(
            &root.join("ambiguous.nca"),
            &out,
            &keys,
            &cancel,
            false,
            true,
        )
        .unwrap_err();
        assert!(crate::integrity::is_mismatch(&error), "{error:#}");
        assert!(!out.exists());
        let out = temp.path().join("cancelled");
        assert!(
            unpack_nca_selected(
                &root.join("both-ctr.nca"),
                &out,
                &keys,
                &AtomicBool::new(true),
                false,
                true
            )
            .is_err()
        );
        assert!(!out.exists());
        Ok(())
    }

    #[test]
    #[ignore = "local synthetic primary ExeFS and verified companion fixture"]
    fn stage725_select_primary_exefs_keep_companion() -> Result<()> {
        let root = std::env::current_dir()?.join("_qa/stage740/selected");
        let keys = KeySet::load(&root.join("synthetic.keys"), None)?;
        let source = root.join("normal.nca");
        let original = fs::read(&source)?;
        let temp = tempfile::tempdir()?;
        let cancel = AtomicBool::new(false);
        let selected = temp.path().join("selected");
        let stats = unpack_nca_selected(&source, &selected, &keys, &cancel, true, true)?;
        assert_eq!((stats.romfs_files, stats.pfs0_files), (4, 3));
        assert!(!selected.join("section2").exists());
        for name in ["main", "main.npdm", "rtld"] {
            assert_eq!(
                fs::read(selected.join("exefs").join(name))?,
                fs::read(root.join("reference/exefs").join(name))?
            );
        }
        let generic = temp.path().join("generic");
        assert_eq!(unpack_nca(&source, &generic, &keys, &cancel)?.pfs0_files, 5);
        for name in ["NintendoLogo.png", "StartupMovie.gif"] {
            assert_eq!(
                fs::read(generic.join("section2").join(name))?,
                fs::read(root.join("reference/section2").join(name))?
            );
        }
        let error = unpack_nca_selected(
            &root.join("ambiguous.nca"),
            &temp.path().join("ambiguous"),
            &keys,
            &cancel,
            false,
            true,
        )
        .unwrap_err();
        assert!(crate::integrity::is_mismatch(&error), "{error:#}");
        let info = decrypt_header(&original, &keys)?;
        let companion = info.sections.iter().find(|sec| sec.index == 2).unwrap();
        let mut bad = original.clone();
        bad[companion.offset as usize + 512] ^= 1;
        let badpath = temp.path().join("bad.nca");
        fs::write(&badpath, bad)?;
        let error = unpack_nca_selected(
            &badpath,
            &temp.path().join("bad"),
            &keys,
            &cancel,
            false,
            true,
        )
        .unwrap_err();
        assert!(crate::integrity::is_mismatch(&error), "{error:#}");
        let edited = temp.path().join("edited.nca");
        fs::write(selected.join("exefs/main"), b"modified main")?;
        crate::ops::native_nca_builder::repack_nca(
            &source,
            None,
            Some(&selected.join("exefs")),
            &edited,
            &keys,
            &cancel,
        )?;
        let rebuilt = temp.path().join("rebuilt");
        unpack_nca(&edited, &rebuilt, &keys, &cancel)?;
        assert_eq!(fs::read(rebuilt.join("section0/main"))?, b"modified main");
        for name in ["NintendoLogo.png", "StartupMovie.gif"] {
            assert_eq!(
                fs::read(rebuilt.join("section2").join(name))?,
                fs::read(generic.join("section2").join(name))?
            );
        }
        assert_eq!(fs::read(&source)?, original);
        Ok(())
    }

    #[test]
    #[ignore = "authorized local sample packages; independent LibHac"]
    fn stage726_real_selected_base_exefs_reference() -> Result<()> {
        use crate::ops::{
            cnmt::{
                ContentMetaType, is_cnmt_container_entry, read_cnmt_from_container_entry,
                resolve_content_entry,
            },
            ncz_integrity::{expected_ncas, materialize_entry_verified},
        };
        use std::process::{Command, Stdio};
        let root = std::env::current_dir()?;
        let prod = root.join("prod.keys");
        let keys = KeySet::load_with_local_title_keys(&prod)?;
        let cancel = AtomicBool::new(false);
        for case in ["picross", "mob"] {
            let prefix = if case == "picross" {
                "picross"
            } else {
                "mob control"
            };
            let package = fs::read_dir(root.join("sample"))?
                .filter_map(|entry| entry.ok())
                .map(|entry| entry.path())
                .find(|path| {
                    path.file_name().is_some_and(|name| {
                        name.to_string_lossy().to_lowercase().starts_with(prefix)
                    }) && path
                        .extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("nsz"))
                })
                .context("Missing authorized NSZ sample")?;
            let package_file = crate::atomic_file::open_stable_input(&package)?;
            let package_stamp = crate::atomic_file::SourceStamp::capture(&package_file)?;
            let entries = container::list_entries(&package, true)?;
            let infos = entries
                .iter()
                .filter(|e| is_cnmt_container_entry(&e.name))
                .map(|e| read_cnmt_from_container_entry(&package, e, &keys, &cancel))
                .collect::<Result<Vec<_>>>()?;
            let expected = expected_ncas(&infos)?;
            let base = infos
                .iter()
                .find(|i| i.meta_type == ContentMetaType::Base)
                .context("Missing base metadata")?;
            let program = base
                .contents
                .iter()
                .find(|c| c.content_type == 1)
                .context("Missing base Program")?;
            let name = format!("{}.nca", program.nca_id);
            let entry = resolve_content_entry(&entries, &name).context("Missing Program entry")?;
            let temp = tempfile::tempdir()?;
            let source = temp.path().join("base.nca");
            materialize_entry_verified(
                &package,
                entry,
                &source,
                expected.get(&name.to_ascii_lowercase()),
                Some(&keys),
                &cancel,
            )?;
            let file = crate::atomic_file::open_stable_input(&source)?;
            let stamp = crate::atomic_file::SourceStamp::capture(&file)?;
            let out = temp.path().join("native");
            let timer = Instant::now();
            let stats = unpack_nca_selected(&source, &out, &keys, &cancel, false, true)?;
            let ms = timer.elapsed().as_millis();
            assert!(stats.pfs0_files > 0);
            assert!(!out.join("section2").exists());
            let reference = temp.path().join("reference");
            let profile = temp.path().join("profile");
            fs::create_dir_all(&profile)?;
            let status = Command::new(crate::process::test_reference_libhac()?)
                .args(["-k"])
                .arg(&prod)
                .args([
                    "--disablekeywarns",
                    "--enablehash",
                    "-t",
                    "nca",
                    "--exefsdir",
                ])
                .arg(&reference)
                .arg(&source)
                .current_dir(temp.path())
                .env("HOME", &profile)
                .env("USERPROFILE", &profile)
                .env("APPDATA", &profile)
                .env("LOCALAPPDATA", &profile)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()?;
            ensure!(status.success(), "Independent real ExeFS extraction failed");
            let digest_tree =
                |dir: &Path| -> Result<std::collections::BTreeMap<PathBuf, [u8; 32]>> {
                    let mut result = std::collections::BTreeMap::new();
                    for e in walkdir::WalkDir::new(dir) {
                        let e = e?;
                        if e.file_type().is_file() {
                            let mut f = File::open(e.path())?;
                            let mut h = Sha256::new();
                            io::copy(&mut f, &mut h)?;
                            result.insert(
                                e.path().strip_prefix(dir)?.to_path_buf(),
                                h.finalize().into(),
                            );
                        }
                    }
                    Ok(result)
                };
            let native = digest_tree(&out.join("exefs"))?;
            assert_eq!(native, digest_tree(&reference)?);
            crate::atomic_file::check_stable_input(&source, &file, &stamp)?;
            crate::atomic_file::check_stable_input(&package, &package_file, &package_stamp)?;
            println!(
                "STAGE726_SELECTED_BASE {case} exefs={} native_ms={ms} exact=true",
                native.len()
            );
        }
        Ok(())
    }

    #[test]
    #[ignore = "independently generated and extracted Stage1800 geometry fixtures"]
    fn stage1640_disjoint_partitionfs_reference_matrix() -> Result<()> {
        let root = std::env::current_dir()?.join("_qa/stage1800/qualified_geometry");
        let keys = KeySet::load(
            &root.join("../../stage1600/independent/synthetic.keys"),
            None,
        )?;
        let refs = root.join("../../stage334_metadata_edit_reference");
        let requested = fs::read(refs.join("requested.cnmt"))?;
        let expected = fs::read(refs.join("expected.cnmt"))?;
        let temp = tempfile::tempdir()?;
        let cancel = AtomicBool::new(false);
        for block in [64, 4096] {
            for layout in ["reverse", "gapped"] {
                for crypto in [1, 2, 3] {
                    for kind in ["meta", "meta2", "program"] {
                        let meta = kind.starts_with("meta");
                        let name = format!("{kind}-{block}-{layout}-{crypto}");
                        let source = root.join(format!("{name}.nca"));
                        let original = fs::read(&source)?;
                        let out = temp.path().join(&name);
                        assert_eq!(unpack_nca(&source, &out, &keys, &cancel)?.pfs0_files, 2);
                        let section = if meta { "section0" } else { "exefs" };
                        let files = if meta {
                            ["fixture.cnmt", "payload.bin"]
                        } else {
                            ["main", "rtld"]
                        };
                        for file in files {
                            assert_eq!(
                                fs::read(out.join(section).join(file))?,
                                fs::read(root.join(&name).join(file))?
                            );
                        }
                        let modified = temp.path().join(format!("{name}-edited.nca"));
                        if meta {
                            let cnmt = crate::ops::native_meta::read_cnmt_from_nca_bytes(
                                &original, &keys,
                            )?;
                            assert_eq!(cnmt, fs::read(root.join(&name).join("fixture.cnmt"))?);
                            let unchanged = temp.path().join(format!("{name}-unchanged.nca"));
                            assert!(crate::ops::native_cnmt_edit::try_repack_standard_cnmt(
                                &source, &cnmt, &cnmt, &unchanged, &keys, &cancel
                            )?);
                            assert_eq!(fs::read(&unchanged)?, original);
                            let wrong = temp.path().join(format!("{name}-wrong.nca"));
                            let mut wrong_cnmt = cnmt.clone();
                            wrong_cnmt[0] ^= 1;
                            assert!(
                                crate::ops::native_cnmt_edit::try_repack_standard_cnmt(
                                    &source,
                                    &wrong_cnmt,
                                    &wrong_cnmt,
                                    &wrong,
                                    &keys,
                                    &cancel
                                )
                                .is_err()
                            );
                            assert!(!wrong.exists());
                            assert!(crate::ops::native_cnmt_edit::try_repack_standard_cnmt(
                                &source, &cnmt, &requested, &modified, &keys, &cancel
                            )?);
                            assert_eq!(
                                crate::ops::native_meta::read_cnmt_from_nca_bytes(
                                    &fs::read(&modified)?,
                                    &keys
                                )?,
                                expected
                            );
                            assert!(
                                crate::ops::native_cnmt_edit::try_repack_standard_cnmt(
                                    &source, &cnmt, &requested, &unchanged, &keys, &cancel
                                )
                                .is_err()
                            );
                            assert_eq!(fs::read(&unchanged)?, original);
                            let cancelled = temp.path().join(format!("{name}-cancelled.nca"));
                            assert!(
                                crate::ops::native_cnmt_edit::try_repack_standard_cnmt(
                                    &source,
                                    &cnmt,
                                    &requested,
                                    &cancelled,
                                    &keys,
                                    &AtomicBool::new(true)
                                )
                                .is_err()
                            );
                            assert!(!cancelled.exists());
                        } else {
                            let selected = temp.path().join(format!("{name}-selected"));
                            assert_eq!(
                                unpack_nca_selected(
                                    &source, &selected, &keys, &cancel, false, true
                                )?
                                .pfs0_files,
                                2
                            );
                            for file in files {
                                assert_eq!(
                                    fs::read(selected.join("exefs").join(file))?,
                                    fs::read(root.join(&name).join(file))?
                                );
                            }
                            fs::write(
                                selected.join("exefs/main"),
                                b"Stage1640 modified executable fixture",
                            )?;
                            crate::ops::native_nca_builder::repack_nca(
                                &source,
                                None,
                                Some(&selected.join("exefs")),
                                &modified,
                                &keys,
                                &cancel,
                            )?;
                        }
                        let edited_out = temp.path().join(format!("{name}-edited"));
                        assert_eq!(
                            unpack_nca(&modified, &edited_out, &keys, &cancel)?.pfs0_files,
                            2
                        );
                        let edited_section = if meta { "section0" } else { "exefs" };
                        assert_eq!(
                            fs::read(edited_out.join(edited_section).join(files[1]))?,
                            fs::read(root.join(&name).join(files[1]))?
                        );
                        assert_eq!(
                            fs::read(edited_out.join(edited_section).join(files[0]))?,
                            if meta {
                                expected.clone()
                            } else {
                                b"Stage1640 modified executable fixture".to_vec()
                            }
                        );
                        if let Some(destination) = std::env::var_os("NSRP_STAGE1640_EDIT_OUTPUT") {
                            let dst = PathBuf::from(destination).join(format!("{name}-edited.nca"));
                            ensure!(!dst.exists(), "refusing to overwrite QA output");
                            fs::copy(&modified, dst)?;
                        }
                        let info = read_extraction_header(&original, &keys)?;
                        let section = &info.sections[0];
                        let fs_header = &info.decrypted_header[0x400..0x600];
                        let mut bad = original.clone();
                        bad[(section.offset + read_u64(fs_header, 0x40)?) as usize] ^= 1;
                        let badpath = temp.path().join(format!("{name}-bad.nca"));
                        fs::write(&badpath, bad)?;
                        let error = unpack_nca(
                            &badpath,
                            &temp.path().join(format!("{name}-bad")),
                            &keys,
                            &cancel,
                        )
                        .unwrap_err();
                        assert!(crate::integrity::is_mismatch(&error), "{error:#}");
                        assert_eq!(fs::read(&source)?, original);
                        println!(
                            "STAGE1640 {name} exact=true rebuilt=true corruption_rejected=true"
                        );
                    }
                }
            }
        }
        Ok(())
    }

    #[test]
    #[ignore = "independent Stage1600 LibHac fixtures"]
    fn stage1540_extended_partitionfs_reference_matrix() -> Result<()> {
        let root = std::env::current_dir()?.join("_qa/stage1600/independent");
        let keys = KeySet::load(&root.join("synthetic.keys"), None)?;
        let temp = tempfile::tempdir()?;
        let cancel = AtomicBool::new(false);
        for block in [32, 64, 8388608, 16777216, 33554432, 67108864] {
            for crypto in [1, 3] {
                let name = format!("pfs-{block}-{crypto}");
                let source = root.join(format!("{name}.nca"));
                let bytes = fs::read(&source)?;
                let out = temp.path().join(&name);
                let stats = unpack_nca(&source, &out, &keys, &cancel)?;
                assert_eq!(stats.pfs0_files, 2);
                for file in ["fixture.cnmt", "payload.bin"] {
                    assert_eq!(
                        fs::read(out.join("section0").join(file))?,
                        fs::read(root.join(&name).join(file))?
                    );
                }
                let cnmt = crate::ops::native_meta::read_cnmt_from_nca_bytes(&bytes, &keys)?;
                assert_eq!(cnmt, fs::read(root.join(&name).join("fixture.cnmt"))?);
                let unchanged = temp.path().join(format!("{name}-unchanged.nca"));
                assert!(crate::ops::native_cnmt_edit::try_repack_standard_cnmt(
                    &source, &cnmt, &cnmt, &unchanged, &keys, &cancel,
                )?);
                assert_eq!(fs::read(unchanged)?, bytes);
                let ref_root = root.join("../../stage334_metadata_edit_reference");
                let replacement = fs::read(ref_root.join("requested.cnmt"))?;
                let expected = fs::read(ref_root.join("expected.cnmt"))?;
                let modified = temp.path().join(format!("{name}-edited.nca"));
                assert!(crate::ops::native_cnmt_edit::try_repack_standard_cnmt(
                    &source,
                    &cnmt,
                    &replacement,
                    &modified,
                    &keys,
                    &cancel
                )?);
                assert_eq!(
                    crate::ops::native_meta::read_cnmt_from_nca_bytes(
                        &fs::read(&modified)?,
                        &keys
                    )?,
                    expected
                );
                let edit_dir = temp.path().join(format!("{name}-edited"));
                assert_eq!(
                    unpack_nca(&modified, &edit_dir, &keys, &cancel)?.pfs0_files,
                    2
                );
                assert_eq!(
                    fs::read(edit_dir.join("section0/payload.bin"))?,
                    fs::read(out.join("section0/payload.bin"))?
                );
                if let Some(destination) = std::env::var_os("NSRP_STAGE1540_EDIT_OUTPUT") {
                    let destination = PathBuf::from(destination);
                    ensure!(destination.is_dir(), "expected private QA destination");
                    let dst = destination.join(format!("{name}-edited.nca"));
                    ensure!(!dst.exists(), "refusing to overwrite QA output");
                    fs::copy(&modified, dst)?;
                }
                let mut corrupt = bytes.clone();
                let info = decrypt_header(&bytes, &keys)?;
                let sec = &info.sections[0];
                let fs = &info.decrypted_header[0x400..0x600];
                let end = sec.offset + read_u64(fs, 0x40)? + read_u64(fs, 0x48)?;
                corrupt[(end - 1) as usize] ^= 1;
                let error =
                    crate::ops::native_meta::read_cnmt_from_nca_bytes(&corrupt, &keys).unwrap_err();
                assert!(crate::integrity::is_mismatch(&error));
                assert_eq!(fs::read(&source)?, bytes);
                println!(
                    "STAGE1540 block={block} crypto={crypto} exact=true corrupt_rejected=true"
                );
            }
        }
        Ok(())
    }

    #[test]
    #[ignore = "independent LibHac hash-block fixtures under _qa/stage770"]
    fn stage752_partitionfs_block_reference_matrix() -> Result<()> {
        let root = std::env::current_dir()?.join("_qa/stage770/hash_block_probe");
        let keys = KeySet::load(&root.join("synthetic.keys"), None)?;
        let temp = tempfile::tempdir()?;
        let cancel = AtomicBool::new(false);
        for block in [128, 256, 512, 1048576, 2097152, 4194304] {
            let source = root.join(format!("{block}.nca"));
            let bytes = fs::read(&source)?;
            let out = temp.path().join(block.to_string());
            let stats = unpack_nca(&source, &out, &keys, &cancel)?;
            assert_eq!(stats.pfs0_files, 2);
            for name in ["fixture.cnmt", "payload.bin"] {
                assert_eq!(
                    fs::read(out.join("section0").join(name))?,
                    fs::read(root.join(block.to_string()).join(name))?
                );
            }
            assert_eq!(
                crate::ops::native_meta::read_cnmt_from_nca_bytes(&bytes, &keys)?,
                fs::read(out.join("section0/fixture.cnmt"))?
            );
            let info = decrypt_header(&bytes, &keys)?;
            let sec = &info.sections[0];
            let desc = &info.decrypted_header[0x400..0x600];
            let end = sec.offset + read_u64(desc, 0x40)? + read_u64(desc, 0x48)?;
            let mut damaged = bytes.clone();
            damaged[(end - 1) as usize] ^= 1;
            let error =
                crate::ops::native_meta::read_cnmt_from_nca_bytes(&damaged, &keys).unwrap_err();
            assert!(crate::integrity::is_mismatch(&error), "{error:#}");
            println!("STAGE752 block={block} exact=true corrupt_rejected=true");
        }
        Ok(())
    }

    #[test]
    #[ignore = "independent LibHac fixtures under _qa/stage740/program"]
    fn stage721_verified_empty_partition_reference() -> Result<()> {
        let root = std::env::current_dir()?.join("_qa/stage740/program");
        let keys = KeySet::load(&root.join("synthetic.keys"), None)?;
        let temp = tempfile::tempdir()?;
        let cancel = AtomicBool::new(false);
        for (case, empty_slot, full_slot) in [("empty_first", 0, 1), ("empty_last", 1, 0)] {
            let source = root.join(format!("{case}.nca"));
            let original = fs::read(&source)?;
            let output = temp.path().join(case);
            let stats = unpack_nca(&source, &output, &keys, &cancel)?;
            assert_eq!(stats.pfs0_files, 2);
            assert_eq!(
                fs::read_dir(output.join(format!("section{empty_slot}")))?.count(),
                0
            );
            for name in ["fixture.cnmt", "payload.bin"] {
                let relative = PathBuf::from(format!("section{full_slot}")).join(name);
                assert_eq!(
                    fs::read(output.join(&relative))?,
                    fs::read(root.join(case).join(&relative))?
                );
            }
            assert_eq!(
                crate::ops::native_meta::read_cnmt_from_nca_bytes(&original, &keys)?,
                fs::read(
                    root.join(case)
                        .join(format!("section{full_slot}/fixture.cnmt"))
                )?
            );
            let info = decrypt_header(&original, &keys)?;
            let mut bad = original.clone();
            bad[info.sections[empty_slot].offset as usize + 512] ^= 1;
            let badpath = temp.path().join(format!("{case}-corrupt.nca"));
            fs::write(&badpath, &bad)?;
            let error = unpack_nca(
                &badpath,
                &temp.path().join(format!("{case}-bad")),
                &keys,
                &cancel,
            )
            .unwrap_err();
            assert!(crate::integrity::is_mismatch(&error), "{error:#}");
            let error = crate::ops::native_meta::read_cnmt_from_nca_bytes(&bad, &keys).unwrap_err();
            assert!(crate::integrity::is_mismatch(&error), "{error:#}");
            assert_eq!(fs::read(&source)?, original);
        }
        Ok(())
    }

    #[test]
    fn stage720_empty_pfs_is_scoped_to_verified_partitions() -> Result<()> {
        let mut data = [0u8; 16];
        data[..4].copy_from_slice(b"PFS0");
        assert!(Pfs0Index::parse_reader(&mut Cursor::new(data), 0, 16).is_err());
        assert!(
            Pfs0Index::parse_verified_partition(&mut Cursor::new(data), 0, 16)?
                .entries
                .is_empty()
        );
        for at in [8, 12] {
            let mut bad = data;
            bad[at] = 1;
            assert!(Pfs0Index::parse_verified_partition(&mut Cursor::new(bad), 0, 16).is_err());
        }
        assert!(Pfs0Index::parse_verified_partition(&mut Cursor::new(data), 0, 17).is_err());
        Ok(())
    }

    #[test]
    #[ignore = "independent synthetic Program with two PFS0 partitions"]
    fn stage694_indexed_program_partitions_match_libhac() -> Result<()> {
        let root = std::env::current_dir()?.join("_qa/stage710/multi_pfs_program");
        let source = root.join("multi.nca");
        let original = fs::read(&source)?;
        let keys = KeySet::load(&root.join("synthetic.keys"), None)?;
        let temp = tempfile::tempdir()?;
        let out = temp.path().join("generic");
        let cancel = AtomicBool::new(false);
        assert_eq!(unpack_nca(&source, &out, &keys, &cancel)?.pfs0_files, 4);
        for i in 0..2 {
            let name = format!("section{i}");
            for f in ["fixture.cnmt", "payload.bin"] {
                assert_eq!(
                    fs::read(out.join(&name).join(f))?,
                    fs::read(root.join(&name).join(f))?
                );
            }
            assert_eq!(fs::read_dir(out.join(&name))?.count(), 2);
        }
        assert!(!out.join("exefs").exists());
        let strict = temp.path().join("strict");
        assert!(unpack_nca_selected(&source, &strict, &keys, &cancel, true, true).is_err());
        assert!(!strict.exists());
        let error =
            crate::ops::native_meta::read_cnmt_from_nca_bytes(&original, &keys).unwrap_err();
        assert!(crate::integrity::is_mismatch(&error));
        let info = decrypt_header(&original, &keys)?;
        let mut bad = original.clone();
        bad[info.sections[1].offset as usize] ^= 1;
        let badpath = temp.path().join("bad.nca");
        fs::write(&badpath, &bad)?;
        let err = unpack_nca(&badpath, &temp.path().join("bad"), &keys, &cancel).unwrap_err();
        assert!(crate::integrity::is_mismatch(&err));
        assert_eq!(fs::read(&source)?, original);
        println!(
            "STAGE694 indexed_pfs=2 exact_files=4 ambiguous_metadata_rejected=true corrupted_second_partition_rejected=true"
        );
        Ok(())
    }

    #[test]
    #[ignore = "independent LibHac compound Program reference with two PFS companions"]
    fn stage697_compound_bktr_partition_slots_match_libhac() -> Result<()> {
        let root = std::env::current_dir()?.join("_qa/stage710/compound_pfs");
        let keys = KeySet::load(&root.join("synthetic.keys"), None)?;
        let patch = root.join("patch.nca");
        let base = root.join("base.nca");
        let temp = tempfile::tempdir()?;
        let cancel = AtomicBool::new(false);
        let original = fs::read(&patch)?;
        let base_original = fs::read(&base)?;
        let out = temp.path().join("indexed");
        let stats = unpack_patched_nca_generic(&patch, &base, &out, &keys, &cancel)?;
        assert_eq!((stats.romfs_files, stats.pfs0_files), (4, 5));
        for (actual, expected) in [
            ("section0", "section0"),
            ("romfs", "section1"),
            ("section2", "section2"),
        ] {
            let reference = root.join("reference").join(expected);
            let dest = out.join(actual);
            let files = |dir: &Path| -> Result<std::collections::BTreeMap<PathBuf, [u8; 32]>> {
                let mut result = std::collections::BTreeMap::new();
                for entry in walkdir::WalkDir::new(dir) {
                    let e = entry?;
                    if e.file_type().is_file() {
                        result.insert(
                            e.path().strip_prefix(dir)?.to_path_buf(),
                            Sha256::digest(fs::read(e.path())?).into(),
                        );
                    }
                }
                Ok(result)
            };
            assert_eq!(files(&dest)?, files(&reference)?);
        }
        let strict = temp.path().join("strict");
        assert!(unpack_patched_nca(&patch, &base, &strict, &keys, &cancel, true, true).is_err());
        assert!(!strict.exists());
        assert_eq!(fs::read(&patch)?, original);
        assert_eq!(fs::read(&base)?, base_original);
        println!(
            "STAGE697 compound_program slots=3 files=9 independent_exact=true strict_rebuild_guard=true"
        );
        Ok(())
    }

    #[test]
    #[ignore = "independent synthetic base-only Manual fixture; raw LibHac base reference"]
    fn stage698_manual_mapped_base_streaming_and_ambiguity() -> Result<()> {
        let qa = std::env::current_dir()?.join("_qa");
        let root = qa.join("stage710/manual");
        let reference = qa.join("stage311_ivfc_reference/plain_libhac");
        let keys = KeySet::load(&root.join("synthetic.keys"), None)?;
        let cancel = AtomicBool::new(false);
        let temp = tempfile::tempdir()?;
        let patch = root.join("patch.nca");
        let patch_original = fs::read(&patch)?;
        for case in ["plain", "xts", "sparse"] {
            let source = root.join(format!("{case}.nca"));
            let original = fs::read(&source)?;
            let work = temp.path().join(case);
            fs::create_dir(&work)?;
            let package = work.join("source.nsp");
            build_from_paths(
                &[
                    ("base.nca".into(), source.clone()),
                    ("patch.nca".into(), patch.clone()),
                ],
                &package,
            )?;
            let entries = container::list_entries(&package, true)?;
            let out = work.join("out");
            let (stats, selected) = unpack_patched_manual_from_package(
                &patch, &package, &entries, &work, &out, &keys, &cancel,
            )?;
            assert_eq!(selected, "base.nca");
            assert_eq!((stats.romfs_files, stats.pfs0_files), (4, 0));
            for f in ["a.txt", "empty.bin", "nested/b.bin", "nested/short.txt"] {
                assert_eq!(
                    fs::read(out.join("romfs").join(f))?,
                    fs::read(reference.join(f))?
                );
            }
            let hashed = root.join("hashed_patch.nca");
            let hashed_original = fs::read(&hashed)?;
            let out = work.join("hashed");
            let (stats, selected) = unpack_patched_manual_from_package(
                &hashed, &package, &entries, &work, &out, &keys, &cancel,
            )?;
            assert_eq!(selected, "base.nca");
            assert_eq!(stats.romfs_files, 4);
            for f in ["a.txt", "empty.bin", "nested/b.bin", "nested/short.txt"] {
                assert_eq!(
                    fs::read(out.join("romfs").join(f))?,
                    fs::read(reference.join(f))?
                );
            }
            let bad_lookup = work.join("bad_lookup.nca");
            let mut corrupted = hashed_original.clone();
            corrupted[0x4000 + 0xc000] ^= 1;
            fs::write(&bad_lookup, corrupted)?;
            let bad_out = work.join("bad_lookup");
            let err = unpack_patched_manual_from_package(
                &bad_lookup,
                &package,
                &entries,
                &work,
                &bad_out,
                &keys,
                &cancel,
            )
            .unwrap_err();
            assert!(crate::integrity::is_mismatch(&err), "{err:#}");
            assert!(!bad_out.exists());
            assert_eq!(fs::read(&hashed)?, hashed_original);
            let dup = work.join("duplicate.nsp");
            build_from_paths(
                &[
                    ("base.nca".into(), source.clone()),
                    ("other.nca".into(), source.clone()),
                ],
                &dup,
            )?;
            let entries = container::list_entries(&dup, true)?;
            let dest = work.join("ambiguous");
            let err = unpack_patched_manual_from_package(
                &patch, &dup, &entries, &work, &dest, &keys, &cancel,
            )
            .unwrap_err();
            assert!(crate::integrity::is_mismatch(&err), "{err:#}");
            assert!(!dest.exists());
            let bad = work.join("bad.nca");
            let mut corrupt = original.clone();
            for b in &mut corrupt[0x4000..] {
                *b ^= 0x5a;
            }
            fs::write(&bad, corrupt)?;
            let pkg = work.join("bad.nsp");
            build_from_paths(&[("bad.nca".into(), bad)], &pkg)?;
            let entries = container::list_entries(&pkg, true)?;
            assert!(
                unpack_patched_manual_from_package(
                    &patch,
                    &pkg,
                    &entries,
                    &work,
                    &work.join("bad"),
                    &keys,
                    &cancel
                )
                .is_err()
            );
            assert!(!work.join("bad").exists());
            assert_eq!(fs::read(&source)?, original);
            println!(
                "STAGE698 {case} files=4 exact=true hashed_files=4 hashed_lookup_rejected=true ambiguous_rejected=true corrupt_rejected=true"
            );
        }
        assert_eq!(fs::read(&patch)?, patch_original);
        Ok(())
    }

    #[test]
    #[ignore = "independent compressed Type4/6 Manual fixtures under _qa/stage900"]
    fn stage835_compressed_manual_overlay_matrix() -> Result<()> {
        use crate::formats::ncz::{ENC_NONE, NCZ_HEADER_SIZE, NczSection, build_streaming};
        let root = std::env::current_dir()?.join("_qa/stage900");
        let keys = KeySet::load(&root.join("synthetic.keys"), None)?;
        let temp = tempfile::tempdir()?;
        let base = root.join("manual/base.nca");
        let original = fs::read(&base)?;
        let raw = &original[NCZ_HEADER_SIZE..];
        let ncz = build_streaming(
            &original[..NCZ_HEADER_SIZE],
            raw,
            &[NczSection {
                offset: NCZ_HEADER_SIZE as u64,
                size: raw.len() as u64,
                crypto_type: ENC_NONE,
                crypto_key: [0; 16],
                crypto_counter: [0; 16],
            }],
            3,
        )?;
        let compressed = temp.path().join("base.ncz");
        fs::write(&compressed, &ncz)?;
        let cancel = AtomicBool::new(false);
        for typ in [4, 6] {
            let patch = root.join(format!("manual/patch{typ}.nca"));
            let patch_before = fs::read(&patch)?;
            for (name, source) in [("base.nca", &base), ("base.ncz", &compressed)] {
                let pkg = temp.path().join(format!("{typ}-{name}.nsp"));
                build_from_paths(
                    &[
                        (name.into(), source.clone()),
                        ("patch.nca".into(), patch.clone()),
                    ],
                    &pkg,
                )?;
                let entries = container::list_entries(&pkg, true)?;
                let out = temp.path().join(format!("{typ}-{name}"));
                let (stats, chosen) = unpack_patched_manual_from_package(
                    &patch,
                    &pkg,
                    &entries,
                    temp.path(),
                    &out,
                    &keys,
                    &cancel,
                )?;
                assert_eq!((stats.romfs_files, stats.pfs0_files), (4, 0));
                assert_eq!(chosen, name);
                for f in ["a.txt", "empty.bin", "nested/b.bin", "nested/short.txt"] {
                    assert_eq!(
                        fs::read(out.join("romfs").join(f))?,
                        fs::read(root.join("manual/reference/romfs").join(f))?
                    );
                }
                println!("STAGE835 type={typ} base={name} exact=true");
            }
            assert_eq!(fs::read(&patch)?, patch_before);
        }
        assert_eq!(fs::read(&base)?, original);
        assert_eq!(fs::read(&compressed)?, ncz);
        Ok(())
    }

    #[test]
    #[ignore = "independent LibHac mixed Manual reference under _qa/stage800"]
    fn stage782_mixed_manual_raw_and_ncz_unique_base() -> Result<()> {
        use crate::formats::ncz::{ENC_NONE, NCZ_HEADER_SIZE, NczSection, build_streaming};
        let root = std::env::current_dir()?.join("_qa/stage800/manual");
        let keys = KeySet::load(&root.join("synthetic.keys"), None)?;
        let manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(root.join("manifest.json"))?)?;
        assert_eq!(manifest["exit"], 0);
        assert_eq!(manifest["exact"], true);
        let temp = tempfile::tempdir()?;
        let base = root.join("base.nca");
        let patch = root.join("patch.nca");
        let original = fs::read(&base)?;
        let original_patch = fs::read(&patch)?;
        let mut wrong = original.clone();
        for b in &mut wrong[NCZ_HEADER_SIZE..] {
            *b ^= 0x5a;
        }
        let wrong_path = temp.path().join("wrong.nca");
        fs::write(&wrong_path, &wrong)?;
        let compressed = temp.path().join("base.ncz");
        let payload = &original[NCZ_HEADER_SIZE..];
        let ncz = build_streaming(
            &original[..NCZ_HEADER_SIZE],
            payload,
            &[NczSection {
                offset: NCZ_HEADER_SIZE as u64,
                size: payload.len() as u64,
                crypto_type: ENC_NONE,
                crypto_key: [0; 16],
                crypto_counter: [0; 16],
            }],
            3,
        )?;
        fs::write(&compressed, &ncz)?;
        let cancel = AtomicBool::new(false);
        for (name, input) in [("base.nca", &base), ("base.ncz", &compressed)] {
            let pkg = temp.path().join(format!("{name}.nsp"));
            build_from_paths(
                &[
                    ("wrong.nca".into(), wrong_path.clone()),
                    (name.into(), input.clone()),
                    ("patch.nca".into(), patch.clone()),
                ],
                &pkg,
            )?;
            let entries = container::list_entries(&pkg, true)?;
            let before = fs::read(&pkg)?;
            let dest = temp.path().join(format!("{name}-result"));
            fs::create_dir(&dest)?;
            let (stats, chosen) = unpack_patched_manual_from_package(
                &patch,
                &pkg,
                &entries,
                temp.path(),
                &dest,
                &keys,
                &cancel,
            )?;
            assert_eq!(chosen, name);
            assert_eq!((stats.romfs_files, stats.pfs0_files), (4, 0));
            for file in ["a.txt", "empty.bin", "nested/b.bin", "nested/short.txt"] {
                assert_eq!(
                    fs::read(dest.join("romfs").join(file))?,
                    fs::read(root.join("reference").join(file))?
                );
            }
            assert!(
                unpack_patched_manual_from_package(
                    &patch,
                    &pkg,
                    &entries,
                    temp.path(),
                    &dest,
                    &keys,
                    &cancel
                )
                .is_err()
            );
            assert_eq!(fs::read(&pkg)?, before);
            let stopped = temp.path().join(format!("{name}-cancelled"));
            assert!(
                unpack_patched_manual_from_package(
                    &patch,
                    &pkg,
                    &entries,
                    temp.path(),
                    &stopped,
                    &keys,
                    &AtomicBool::new(true)
                )
                .is_err()
            );
            assert!(!stopped.exists());
        }
        let duplicate = temp.path().join("duplicate.nsp");
        build_from_paths(
            &[
                ("base.nca".into(), base.clone()),
                ("duplicate.ncz".into(), compressed.clone()),
            ],
            &duplicate,
        )?;
        let entries = container::list_entries(&duplicate, true)?;
        let dest = temp.path().join("ambiguous");
        let err = unpack_patched_manual_from_package(
            &patch,
            &duplicate,
            &entries,
            temp.path(),
            &dest,
            &keys,
            &cancel,
        )
        .unwrap_err();
        assert!(crate::integrity::is_mismatch(&err), "{err:#}");
        assert!(!dest.exists());
        let no_base = temp.path().join("wrong.nsp");
        build_from_paths(&[("wrong.nca".into(), wrong_path)], &no_base)?;
        let entries = container::list_entries(&no_base, true)?;
        let dest = temp.path().join("wrong");
        assert!(
            unpack_patched_manual_from_package(
                &patch,
                &no_base,
                &entries,
                temp.path(),
                &dest,
                &keys,
                &cancel
            )
            .is_err()
        );
        assert!(!dest.exists());
        assert_eq!(fs::read(&base)?, original);
        assert_eq!(fs::read(&patch)?, original_patch);
        assert_eq!(fs::read(&compressed)?, ncz);
        println!(
            "STAGE782 manual_raw_ncz_exact=2 wrong_base_rejected=true ambiguous_rejected=true existing_preserved=true"
        );
        Ok(())
    }

    #[test]
    #[ignore = "independent base-only Manual fixture wrapped as NCZ"]
    fn stage699_manual_ncz_reopen_stable_reader() -> Result<()> {
        use crate::formats::ncz::{ENC_NONE, NCZ_HEADER_SIZE, NczSection, build_streaming};
        let root = std::env::current_dir()?.join("_qa/stage710/manual");
        let keys = KeySet::load(&root.join("synthetic.keys"), None)?;
        let base = fs::read(root.join("plain.nca"))?;
        let raw = &base[NCZ_HEADER_SIZE..];
        let encoded = build_streaming(
            &base[..NCZ_HEADER_SIZE],
            raw,
            &[NczSection {
                offset: NCZ_HEADER_SIZE as u64,
                size: raw.len() as u64,
                crypto_type: ENC_NONE,
                crypto_key: [0; 16],
                crypto_counter: [0; 16],
            }],
            3,
        )?;
        let temp = tempfile::tempdir()?;
        let compressed = temp.path().join("manual.ncz");
        fs::write(&compressed, &encoded)?;
        let patch = root.join("hashed_patch.nca");
        let package = temp.path().join("source.nsp");
        build_from_paths(
            &[
                ("manual.ncz".into(), compressed.clone()),
                ("patch.nca".into(), patch.clone()),
            ],
            &package,
        )?;
        let entries = container::list_entries(&package, true)?;
        let out = temp.path().join("extracted");
        let (stats, name) = unpack_patched_manual_from_package(
            &patch,
            &package,
            &entries,
            temp.path(),
            &out,
            &keys,
            &AtomicBool::new(false),
        )?;
        assert_eq!(name, "manual.ncz");
        assert_eq!(stats.romfs_files, 4);
        let reference = std::env::current_dir()?.join("_qa/stage311_ivfc_reference/plain_libhac");
        for f in ["a.txt", "empty.bin", "nested/b.bin", "nested/short.txt"] {
            assert_eq!(
                fs::read(out.join("romfs").join(f))?,
                fs::read(reference.join(f))?
            );
        }
        assert_eq!(fs::read(compressed)?, encoded);
        assert!(
            !fs::read_dir(temp.path())?
                .filter_map(|e| e.ok())
                .any(|e| e.file_name().to_string_lossy().starts_with("manual_bktr_"))
        );
        println!("STAGE699 manual_ncz exact_files=4 stable_reopen=true");
        Ok(())
    }

    #[test]
    fn bounded_manual_ncz_writer_rejects_output_overflow() -> Result<()> {
        let mut temp = tempfile::NamedTempFile::new()?;
        {
            let mut writer = LimitedManualNcaWriter {
                target: temp.as_file_mut(),
                remaining: 8,
            };
            assert_eq!(writer.write(&[0x23; 5])?, 5);
            assert!(
                writer.write_all(&[0x88; 4]).is_err(),
                "A decompression stream cannot write past its declared size limit"
            );
            assert_eq!(writer.write(&[0x45; 3])?, 3);
            assert!(
                writer.write_all(&[0x46]).is_err(),
                "Remaining bytes must not wrap or become unbounded"
            );
            writer.flush()?;
        }
        assert_eq!(temp.as_file().metadata()?.len(), 8);
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn stage53_injected_disk_full_write_fails_without_touching_previous_file() -> Result<()> {
        // Simulated Windows ERROR_DISK_FULL, not real quota exhaustion.
        // A verified prior output is not the worker's writer: it must remain
        // intact if the staged copy fails after a short WriteFile.
        struct QuotaWriter {
            remaining: usize,
            written: Vec<u8>,
        }
        impl Write for QuotaWriter {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                if self.remaining == 0 {
                    return Err(io::Error::from_raw_os_error(112));
                }
                let take = data.len().min(self.remaining);
                self.written.extend_from_slice(&data[..take]);
                self.remaining -= take;
                Ok(take)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let root = tempfile::tempdir()?;
        let previous = root.path().join("verified_before.xci");
        fs::write(&previous, b"unchanged verified output")?;
        let mut input = std::io::Cursor::new(b"new output that exceeds quota");
        let mut target = QuotaWriter {
            remaining: 8,
            written: Vec::new(),
        };
        let error = copy_exact(&mut input, &mut target, 29, &AtomicBool::new(false))
            .expect_err("Disk-full injected writer must fail instead of publishing partial output");
        let os_error = error
            .root_cause()
            .downcast_ref::<io::Error>()
            .and_then(io::Error::raw_os_error);
        assert_eq!(os_error, Some(112));
        assert_eq!(target.written.len(), 8);
        assert_eq!(fs::read(&previous)?, b"unchanged verified output");
        assert_eq!(fs::read_dir(root.path())?.count(), 1);
        Ok(())
    }

    fn sample_image(name: &str, size_override: Option<u64>) -> Vec<u8> {
        let mut image = vec![0u8; 0x120];
        image[0..8].copy_from_slice(&0x50u64.to_le_bytes());
        for (at, value) in [
            (0x08, 0x50u64),
            (0x10, 4),
            (0x18, 0x60),
            (0x20, 0x18),
            (0x28, 0x78),
            (0x30, 4),
            (0x38, 0x80),
            (0x40, 0x20 + name.len() as u64),
            (0x48, 0x100),
        ] {
            image[at..at + 8].copy_from_slice(&value.to_le_bytes());
        }
        for pos in [0x60usize, 0x64, 0x68, 0x70] {
            image[pos..pos + 4].copy_from_slice(&EMPTY_NODE.to_le_bytes());
        }
        // Root directory has exactly one child file at table offset 0.
        image[0x6c..0x70].copy_from_slice(&0u32.to_le_bytes());
        image[0x80..0x84].copy_from_slice(&0u32.to_le_bytes());
        image[0x84..0x88].copy_from_slice(&EMPTY_NODE.to_le_bytes());
        image[0x88..0x90].copy_from_slice(&0u64.to_le_bytes());
        image[0x90..0x98].copy_from_slice(&size_override.unwrap_or(5).to_le_bytes());
        image[0x98..0x9c].copy_from_slice(&EMPTY_NODE.to_le_bytes());
        image[0x9c..0xa0].copy_from_slice(&(name.len() as u32).to_le_bytes());
        image[0xa0..0xa0 + name.len()].copy_from_slice(name.as_bytes());
        image[0x100..0x105].copy_from_slice(b"hello");
        image
    }

    fn many_file_image(file_count: usize) -> Vec<u8> {
        const FILE_BYTES: usize = 1024;
        const FILE_RECORD: usize = 0x28;
        let data_start = (0x80 + file_count * FILE_RECORD).next_multiple_of(0x1000);
        let mut image = vec![0u8; data_start + file_count * FILE_BYTES];
        for (at, value) in [
            (0usize, 0x50u64),
            (0x08, 0x50),
            (0x10, 4),
            (0x18, 0x60),
            (0x20, 0x18),
            (0x28, 0x78),
            (0x30, 4),
            (0x38, 0x80),
            (0x40, (file_count * FILE_RECORD) as u64),
            (0x48, data_start as u64),
        ] {
            image[at..at + 8].copy_from_slice(&value.to_le_bytes());
        }
        for pos in [0x60, 0x64, 0x68, 0x70] {
            image[pos..pos + 4].copy_from_slice(&EMPTY_NODE.to_le_bytes());
        }
        image[0x6c..0x70].copy_from_slice(&0u32.to_le_bytes());
        for i in 0..file_count {
            let record = 0x80 + i * FILE_RECORD;
            let next = if i + 1 == file_count {
                EMPTY_NODE
            } else {
                ((i + 1) * FILE_RECORD) as u32
            };
            image[record + 4..record + 8].copy_from_slice(&next.to_le_bytes());
            image[record + 8..record + 16]
                .copy_from_slice(&((i * FILE_BYTES) as u64).to_le_bytes());
            image[record + 16..record + 24].copy_from_slice(&(FILE_BYTES as u64).to_le_bytes());
            image[record + 24..record + 28].copy_from_slice(&EMPTY_NODE.to_le_bytes());
            image[record + 28..record + 32].copy_from_slice(&8u32.to_le_bytes());
            image[record + 32..record + 40].copy_from_slice(format!("f{i:03}.bin").as_bytes());
            for (j, byte) in image[data_start + i * FILE_BYTES..data_start + (i + 1) * FILE_BYTES]
                .iter_mut()
                .enumerate()
            {
                *byte = (i ^ j) as u8;
            }
        }
        image
    }

    #[test]
    fn stage5350_romfs_window_cache_matches_direct_and_bounds_io() -> Result<()> {
        struct Counted<'a> {
            inner: Cursor<&'a [u8]>,
            reads: usize,
        }
        impl Read for Counted<'_> {
            fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
                self.reads += 1;
                self.inner.read(out)
            }
        }
        impl Seek for Counted<'_> {
            fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
                self.inner.seek(pos)
            }
        }
        let image = many_file_image(900);
        let cancel = AtomicBool::new(false);
        let mut direct = Counted {
            inner: Cursor::new(&image),
            reads: 0,
        };
        let mut paged = Counted {
            inner: Cursor::new(&image),
            reads: 0,
        };
        let a = scan_romfs_with_cache_limit(&mut direct, 0, image.len() as u64, &cancel, 0)?;
        let b = scan_romfs_with_cache_limit(&mut paged, 0, image.len() as u64, &cancel, 4096)?;
        assert_eq!(a, b);
        assert!(
            paged.reads * 10 < direct.reads,
            "{} vs {}",
            paged.reads,
            direct.reads
        );
        println!(
            "STAGE5350_ROMFS_CACHE direct_reads={} paged_reads={}",
            direct.reads, paged.reads
        );
        let bytes: Vec<u8> = (0..8192).map(|i| (i % 251) as u8).collect();
        let mut reader = Cursor::new(&bytes);
        let mut cache =
            RomfsTableReader::new(&mut reader, 0, bytes.len() as u64, 13, 8000, false, 1024)?;
        let mut scratch = [0u8; 96];
        for at in [0, 1000, 2050, 30, 7904] {
            assert_eq!(
                cache.read_record(&mut reader, 0, bytes.len() as u64, at, &mut scratch)?,
                &bytes[13 + at as usize..13 + at as usize + 96]
            );
            assert!(cache.bytes.len() <= 1024);
        }
        assert!(
            cache
                .read_record(&mut reader, 0, bytes.len() as u64, 7905, &mut scratch)
                .is_err()
        );
        let mut short = Cursor::new(&bytes[..14]);
        assert!(
            cache
                .read_record(&mut short, 0, bytes.len() as u64, 0, &mut scratch)
                .is_err()
        );
        assert_eq!(cache.valid, 0);
        Ok(())
    }

    #[test]
    fn stage4203_romfs_cached_and_streamed_records_match() -> Result<()> {
        let cancel = AtomicBool::new(false);
        let qa = tempfile::tempdir()?;
        let input = qa.path().join("input");
        let nested = input.join("\u{AC00}\u{B098}").join("nested");
        fs::create_dir_all(&nested)?;
        fs::write(input.join("base.bin"), [1, 2, 3])?;
        fs::write(nested.join("empty"), [])?;
        fs::write(nested.join("\u{65E5}\u{672C}.bin"), [4, 5, 6, 7])?;
        let built = qa.path().join("sample.romfs");
        crate::ops::native_romfs::build_romfs(&input, &built, &cancel)?;
        for image in [many_file_image(40), fs::read(built)?] {
            let size = image.len() as u64;
            let cached = scan_romfs_with_cache_limit(
                &mut Cursor::new(&image),
                0,
                size,
                &cancel,
                MAX_PREFETCH_METADATA,
            )?;
            let streamed =
                scan_romfs_with_cache_limit(&mut Cursor::new(&image), 0, size, &cancel, 0)?;
            assert_eq!(cached, streamed);
            let paged =
                scan_romfs_with_cache_limit(&mut Cursor::new(&image), 0, size, &cancel, 512)?;
            assert_eq!(cached, paged);
            assert!(!cached.files.is_empty());
        }
        let mut bad = vec![
            sample_image("CON", None),
            sample_image("ok.bin", Some(u64::MAX)),
        ];
        let mut cycle = sample_image("ok.bin", None);
        cycle[0x84..0x88].copy_from_slice(&0u32.to_le_bytes());
        bad.push(cycle);
        let mut overlong = sample_image("ok.bin", None);
        overlong[0x9c..0xa0].copy_from_slice(&(MAX_NAME_BYTES + 1).to_le_bytes());
        bad.push(overlong);
        let mut invalid_utf8 = sample_image("ok.bin", None);
        invalid_utf8[0xa0] = 0xff;
        bad.push(invalid_utf8);
        for image in bad {
            for limit in [0, 64, MAX_PREFETCH_METADATA] {
                assert!(
                    scan_romfs_with_cache_limit(
                        &mut Cursor::new(&image),
                        0,
                        image.len() as u64,
                        &cancel,
                        limit,
                    )
                    .is_err()
                );
            }
        }
        cancel.store(true, Ordering::Relaxed);
        for limit in [0, MAX_PREFETCH_METADATA] {
            let image = many_file_image(40);
            assert!(
                scan_romfs_with_cache_limit(
                    &mut Cursor::new(&image),
                    0,
                    image.len() as u64,
                    &cancel,
                    limit,
                )
                .is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn stage160_standalone_compressed_romfs_native_extraction() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let image = sample_image("hello.txt", None);
        let data_offset = 0x200usize;
        let index_offset = 0x200usize;
        let index_at = data_offset + index_offset;
        let section_len = index_at + 0x8000;
        let mut section = vec![0u8; section_len];
        section[data_offset..data_offset + 0x100].copy_from_slice(&image[..0x100]);
        let mut encoded = vec![0xf0, 17];
        encoded.extend_from_slice(&image[0x100..]);
        section[data_offset + 0x100..data_offset + 0x100 + encoded.len()].copy_from_slice(&encoded);
        section[index_at + 4..index_at + 8].copy_from_slice(&1u32.to_le_bytes());
        section[index_at + 8..index_at + 16].copy_from_slice(&(image.len() as u64).to_le_bytes());
        let leaf = index_at + 0x4000;
        section[leaf + 4..leaf + 8].copy_from_slice(&2u32.to_le_bytes());
        section[leaf + 8..leaf + 16].copy_from_slice(&(image.len() as u64).to_le_bytes());
        let first = leaf + 0x10;
        section[first + 20..first + 24].copy_from_slice(&(-1i32).to_le_bytes());
        let second = first + 0x18;
        section[second..second + 8].copy_from_slice(&0x100u64.to_le_bytes());
        section[second + 8..second + 16].copy_from_slice(&0x100u64.to_le_bytes());
        section[second + 16] = 3;
        section[second + 20..second + 24].copy_from_slice(&(encoded.len() as i32).to_le_bytes());
        let mut head = vec![0u8; NCA_XTS_HEADER_SIZE];
        head[0x200..0x204].copy_from_slice(b"NCA3");
        head[0x205] = 2;
        head[0x240..0x244].copy_from_slice(&((NCA_XTS_HEADER_SIZE / 0x200) as u32).to_le_bytes());
        head[0x244..0x248]
            .copy_from_slice(&(((NCA_XTS_HEADER_SIZE + section_len) / 0x200) as u32).to_le_bytes());
        let fs_header = &mut head[0x400..0x600];
        fs_header[2..6].copy_from_slice(&[0, 3, 1, 0]);
        fs_header[8..12].copy_from_slice(b"IVFC");
        fs_header[0x14..0x18].copy_from_slice(&3u32.to_le_bytes());
        fs_header[0x30..0x38].copy_from_slice(&(data_offset as u64).to_le_bytes());
        fs_header[0x38..0x40].copy_from_slice(&((section_len - data_offset) as u64).to_le_bytes());
        fs_header[0x178..0x180].copy_from_slice(&(index_offset as u64).to_le_bytes());
        fs_header[0x180..0x188].copy_from_slice(&0x8000u64.to_le_bytes());
        fs_header[0x188..0x18c].copy_from_slice(b"BKTR");
        fs_header[0x18c..0x190].copy_from_slice(&1u32.to_le_bytes());
        fs_header[0x190..0x194].copy_from_slice(&2u32.to_le_bytes());
        let digest = Sha256::digest(fs_header);
        head[0x280..0x2a0].copy_from_slice(&digest);
        let mut keys = KeySet::default();
        keys.prod.insert("header_key".into(), (0..32u8).collect());
        let input = temp.path().join("standalone.nca");
        let mut encrypted = head.clone();
        crate::crypto::nca_xts_transform(
            &mut encrypted,
            keys.prod_key("header_key").unwrap(),
            true,
        )?;
        encrypted.extend_from_slice(&section);
        fs::write(&input, &encrypted)?;
        let out = temp.path().join("output");
        let stats = unpack_nca_selected(&input, &out, &keys, &AtomicBool::new(false), true, false)?;
        assert_eq!(stats.romfs_files, 1);
        assert_eq!(fs::read(out.join("romfs/hello.txt"))?, b"hello");
        assert_eq!(fs::read(&input)?, encrypted);
        // An unknown sparse extension must never enter the plain reader.
        head[0x548] = 1;
        let digest = Sha256::digest(&head[0x400..0x600]);
        head[0x280..0x2a0].copy_from_slice(&digest);
        crate::crypto::nca_xts_transform(&mut head, keys.prod_key("header_key").unwrap(), true)?;
        head.extend_from_slice(&section);
        let invalid = temp.path().join("unsupported.nca");
        fs::write(&invalid, &head)?;
        let rejected = temp.path().join("rejected");
        assert!(
            unpack_nca_selected(
                &invalid,
                &rejected,
                &keys,
                &AtomicBool::new(false),
                true,
                false
            )
            .is_err()
        );
        assert!(!rejected.exists());
        Ok(())
    }

    #[test]
    fn extracts_small_romfs_without_external_tools() -> Result<()> {
        let bytes = sample_image("hello.txt", None);
        let temp = tempfile::tempdir()?;
        let n = extract_romfs(
            &mut Cursor::new(&bytes),
            0,
            bytes.len() as u64,
            temp.path(),
            &AtomicBool::new(false),
        )?;
        assert_eq!(n, 1);
        assert_eq!(fs::read(temp.path().join("hello.txt"))?, b"hello");
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn refuses_impossible_disk_requirement_before_creating_game_files() -> Result<()> {
        let root = tempfile::tempdir()?;
        let output = root.path().join("extract");
        fs::create_dir_all(&output)?;
        ensure_disk_space(&output, 1024)?;
        assert!(ensure_disk_space(&output, u64::MAX).is_err());
        assert_eq!(fs::read_dir(&output)?.count(), 0);
        Ok(())
    }

    #[test]
    fn cancelled_romfs_extract_does_not_create_partial_game_files() -> Result<()> {
        let bytes = sample_image("hello.txt", None);
        let temp = tempfile::tempdir()?;
        let output = temp.path().join("cancelled");
        let cancelled = AtomicBool::new(true);
        assert!(
            extract_romfs(
                &mut Cursor::new(&bytes),
                0,
                bytes.len() as u64,
                &output,
                &cancelled
            )
            .is_err()
        );
        assert!(!output.join("hello.txt").exists());
        Ok(())
    }

    #[test]
    fn stage5210_empty_romfs_entries_do_not_seek_and_worker_budget_is_bounded() -> Result<()> {
        use std::io::{self, Read, Seek};
        struct NoRead;
        impl Read for NoRead {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                panic!("empty RomFS file must not read");
            }
        }
        impl Seek for NoRead {
            fn seek(&mut self, _: SeekFrom) -> io::Result<u64> {
                panic!("empty RomFS file must not seek");
            }
        }
        let temp = tempfile::tempdir()?;
        let entry = RomfsFile {
            relative: PathBuf::from("empty"),
            offset: 42,
            size: 0,
            table_record: 0,
        };
        let cancel = AtomicBool::new(false);
        copy_romfs_entry(&mut NoRead, 0, &entry, temp.path(), &cancel)?;
        assert_eq!(fs::metadata(temp.path().join("empty"))?.len(), 0);
        assert!(copy_romfs_entry(&mut NoRead, 0, &entry, temp.path(), &cancel).is_err());
        assert_eq!(romfs_worker_count(16, usize::MAX), 4);
        assert_eq!(romfs_worker_count(4, 64 * 1024 * 1024), 1);
        assert_eq!(romfs_worker_count(4, 128 * 1024 * 1024), 2);
        assert_eq!(romfs_worker_count(4, 0), 1);
        Ok(())
    }

    #[test]
    fn stage536_worker_reader_reuse_is_bounded_and_complete() -> Result<()> {
        let pool = romfs_worker_pool(4)?;
        let starts = AtomicUsize::new(0);
        let jobs = (0..1024usize).collect::<Vec<_>>();
        let counts = (0..jobs.len())
            .map(|_| AtomicUsize::new(0))
            .collect::<Vec<_>>();
        let cancel = AtomicBool::new(false);
        run_romfs_tasks(
            &pool,
            &jobs,
            &cancel,
            || {
                starts.fetch_add(1, Ordering::Relaxed);
                Ok(0usize)
            },
            |reader, &job| {
                *reader += 1;
                counts[job].fetch_add(1, Ordering::Relaxed);
                Ok(())
            },
        )?;
        assert!((1..=4).contains(&starts.load(Ordering::Relaxed)));
        assert!(counts.iter().all(|n| n.load(Ordering::Relaxed) == 1));
        assert!(
            run_romfs_tasks(
                &pool,
                &jobs,
                &cancel,
                || Ok(()),
                |_, &job| {
                    ensure!(job != 8, "synthetic worker failure");
                    Ok(())
                }
            )
            .is_err()
        );
        cancel.store(true, Ordering::Relaxed);
        assert!(run_romfs_tasks(&pool, &jobs, &cancel, || Ok(()), |_, _| Ok(())).is_err());
        Ok(())
    }

    #[test]
    fn stage2700_hybrid_romfs_mixed_large_small_empty_and_collision() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let size = PARALLEL_FILE_CHUNK * 2 + 37;
        let source = tmp.path().join("source");
        // Small repeated pattern; a sparse file is enough for independently
        // checking both nonzero sentinels and untouched zero-filled ranges.
        let mut data = File::create(&source)?;
        data.set_len(size + 4096)?;
        for (offset, marker) in [
            (0, 1u8),
            (PARALLEL_FILE_CHUNK - 1, 2),
            (PARALLEL_FILE_CHUNK, 3),
            (PARALLEL_FILE_CHUNK * 2, 4),
            (size - 1, 5),
            (size + 1024, 6),
        ] {
            data.seek(SeekFrom::Start(offset))?;
            data.write_all(&[marker])?;
        }
        drop(data);
        let plan = RomfsPlan {
            dirs: vec![],
            files: vec![
                RomfsFile {
                    relative: "large.bin".into(),
                    offset: 0,
                    size,
                    table_record: 0,
                },
                RomfsFile {
                    relative: "small.bin".into(),
                    offset: size,
                    size: 4096,
                    table_record: 1,
                },
                RomfsFile {
                    relative: "empty.bin".into(),
                    offset: 0,
                    size: 0,
                    table_record: 2,
                },
            ],
        };
        let cancel = AtomicBool::new(false);
        let jobs = plan_hybrid_romfs(&plan.files, &cancel)?;
        assert_eq!(jobs.len(), 5);
        let mut large = jobs
            .iter()
            .filter(|j| j.split)
            .map(|j| (j.from, j.length))
            .collect::<Vec<_>>();
        large.sort_unstable();
        assert_eq!(
            large,
            vec![
                (0, PARALLEL_FILE_CHUNK),
                (PARALLEL_FILE_CHUNK, PARALLEL_FILE_CHUNK),
                (PARALLEL_FILE_CHUNK * 2, 37)
            ]
        );
        let out = tmp.path().join("out");
        fs::create_dir(&out)?;
        assert_eq!(
            extract_romfs_hybrid(&plan, 0, &out, &cancel, 4, false, || Ok(File::open(
                &source
            )?))?
            .0,
            5
        );
        assert_eq!(fs::metadata(out.join("large.bin"))?.len(), size);
        assert_eq!(fs::metadata(out.join("empty.bin"))?.len(), 0);
        let mut actual = File::open(out.join("large.bin"))?;
        let mut reference = File::open(&source)?.take(size);
        let mut a = Sha256::new();
        let mut b = Sha256::new();
        std::io::copy(&mut actual, &mut a)?;
        std::io::copy(&mut reference, &mut b)?;
        assert_eq!(a.finalize(), b.finalize());
        assert_eq!(fs::read(out.join("small.bin"))?[1024], 6);
        assert!(
            extract_romfs_hybrid(&plan, 0, &out, &cancel, 4, false, || Ok(File::open(
                &source
            )?))
            .is_err()
        );
        cancel.store(true, Ordering::Relaxed);
        assert!(plan_hybrid_romfs(&plan.files, &cancel).is_err());
        println!("STAGE2700_HYBRID exact=true jobs=5 large_ranges=3 small=1 empty=1");
        Ok(())
    }

    #[test]
    fn parallel_romfs_large_single_file_disjoint_chunks_match_source() -> Result<()> {
        // A single large asset must be split among workers rather than
        // leaving AES-CTR decryption serialized on just one Rayon worker.
        let length = 48 * 1024 * 1024usize;
        let mut image = sample_image("big.bin", Some(length as u64));
        image.resize(0x100 + length, 0);
        for (index, byte) in image[0x100..].iter_mut().enumerate() {
            *byte = (index % 251) as u8;
        }
        let shared: Arc<[u8]> = Arc::from(image);
        let mut scanner = Cursor::new(shared.clone());
        let temp = tempfile::tempdir()?;
        let extracted = extract_romfs_parallel(
            &mut scanner,
            0,
            shared.len() as u64,
            temp.path(),
            &AtomicBool::new(false),
            || Ok(Cursor::new(shared.clone())),
        )?;
        assert_eq!(extracted, 1);
        let actual = fs::read(temp.path().join("big.bin"))?;
        assert_eq!(actual.len(), length);
        assert_eq!(
            Sha256::digest(&actual)[..],
            Sha256::digest(&shared[0x100..])[..]
        );
        Ok(())
    }

    #[test]
    fn many_independent_romfs_files_roundtrip_and_auto_select() -> Result<()> {
        let shared: Arc<[u8]> = Arc::from(many_file_image(40));
        let mut scanner = Cursor::new(shared.clone());
        let plan = scan_romfs(
            &mut scanner,
            0,
            shared.len() as u64,
            &AtomicBool::new(false),
        )?;
        assert_eq!(plan.files.len(), 40);
        assert!(prefer_whole_file_tasks(&plan.files, 40 * 1024, 4));
        let temp = tempfile::tempdir()?;
        let count = extract_romfs_parallel(
            &mut scanner,
            0,
            shared.len() as u64,
            temp.path(),
            &AtomicBool::new(false),
            || Ok(Cursor::new(shared.clone())),
        )?;
        assert_eq!(count, 40);
        for i in 0..40 {
            let content = fs::read(temp.path().join(format!("f{i:03}.bin")))?;
            assert_eq!(content.len(), 1024);
            for (j, byte) in content.iter().enumerate() {
                assert_eq!(*byte, (i ^ j) as u8);
            }
        }
        let mut dominant = plan.files;
        dominant[0].size = 64 * 1024 * 1024;
        assert!(!prefer_whole_file_tasks(
            &dominant,
            dominant.iter().map(|file| file.size).sum(),
            4,
        ));
        Ok(())
    }

    #[test]
    fn stage52_romfs_file_workers_require_precreated_directories() -> Result<()> {
        let root = tempfile::tempdir()?;
        let source = b"stage52 validated file payload";
        let entry = RomfsFile {
            relative: PathBuf::from("nested").join("inside.bin"),
            offset: 0,
            size: source.len() as u64,
            table_record: 0,
        };
        let cancelled = AtomicBool::new(false);
        let mut input = Cursor::new(source);
        assert!(
            copy_romfs_entry(&mut input, 0, &entry, root.path(), &cancelled).is_err(),
            "A worker must not create an unplanned parent directory"
        );
        assert!(!root.path().join("nested").exists());
        fs::create_dir_all(root.path().join("nested"))?;
        copy_romfs_entry(&mut input, 0, &entry, root.path(), &cancelled)?;
        assert_eq!(fs::read(root.path().join("nested/inside.bin"))?, source);
        Ok(())
    }

    #[test]
    fn parallel_multi_file_cancel_rejects_before_creating_files() -> Result<()> {
        let shared: Arc<[u8]> = Arc::from(many_file_image(40));
        let mut scanner = Cursor::new(shared.clone());
        let temp = tempfile::tempdir()?;
        let cancelled = AtomicBool::new(true);
        let result = extract_romfs_parallel(
            &mut scanner,
            0,
            shared.len() as u64,
            temp.path(),
            &cancelled,
            || Ok(Cursor::new(shared.clone())),
        );
        assert!(result.is_err());
        assert_eq!(fs::read_dir(temp.path())?.count(), 0);
        Ok(())
    }

    #[test]
    #[ignore = "requires independent synthetic Stage232 plaintext RomFS reference"]
    fn stage232_independent_plain_romfs_reference() -> Result<()> {
        let root = std::env::current_dir()?.join("_qa/stage232_plain_romfs_reference");
        let bytes = fs::read(root.join("fixture.romfs"))?;
        assert_eq!(
            hex::encode(Sha256::digest(&bytes)),
            "2011ecabf898855610eceb695a5de2c42e09b59f77d14cf4d1a7828b09c57022"
        );
        let output = tempfile::tempdir()?;
        assert_eq!(
            extract_romfs(
                &mut Cursor::new(&bytes),
                0,
                bytes.len() as u64,
                output.path(),
                &AtomicBool::new(false)
            )?,
            4
        );
        for name in ["a.txt", "empty.bin", "nested/b.bin", "nested/short.txt"] {
            let actual = fs::read(output.path().join(name))?;
            for reference in ["expected", "hactool_isolated", "hactoolnet_isolated"] {
                assert_eq!(
                    actual,
                    fs::read(root.join(reference).join(name))?,
                    "{reference}/{name}"
                );
            }
        }
        assert!(output.path().join("emptydir").is_dir());
        Ok(())
    }

    #[test]
    fn stage233_romfs_scan_cancellation_and_windows_reserved_names() -> Result<()> {
        for name in [
            "NUL .txt", "CONIN$", "CONOUT$", "LPT1.bin", "COM1.txt", "a:stream",
        ] {
            let image = sample_image(name, None);
            let temp = tempfile::tempdir()?;
            assert!(
                extract_romfs(
                    &mut Cursor::new(&image),
                    0,
                    image.len() as u64,
                    temp.path(),
                    &AtomicBool::new(false)
                )
                .is_err(),
                "{name}"
            );
            assert_eq!(fs::read_dir(temp.path())?.count(), 0);
        }
        assert!(safe_name(&"a".repeat(256)).is_err());
        assert!(safe_name("ordinary.bin").is_ok());
        let mut path_bytes = MAX_PLAN_PATH_BYTES - 1;
        assert!(charge_romfs_path(Path::new("two"), &mut path_bytes).is_err());
        struct CancelOnRead<'a> {
            source: Cursor<Vec<u8>>,
            cancel: &'a AtomicBool,
            reads: usize,
        }
        impl Read for CancelOnRead<'_> {
            fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
                self.reads += 1;
                if self.reads >= 2 {
                    self.cancel.store(true, Ordering::Relaxed);
                }
                self.source.read(out)
            }
        }
        impl Seek for CancelOnRead<'_> {
            fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
                self.source.seek(from)
            }
        }
        let image = many_file_image(40);
        let length = image.len() as u64;
        let cancel = AtomicBool::new(false);
        let mut reader = CancelOnRead {
            source: Cursor::new(image),
            cancel: &cancel,
            reads: 0,
        };
        let temp = tempfile::tempdir()?;
        assert!(extract_romfs(&mut reader, 0, length, temp.path(), &cancel).is_err());
        assert_eq!(fs::read_dir(temp.path())?.count(), 0);
        Ok(())
    }

    #[test]
    fn stage234_native_romfs_collision_does_not_truncate_existing_file() -> Result<()> {
        let image = sample_image("hello.txt", None);
        let temp = tempfile::tempdir()?;
        let output = temp.path().join("hello.txt");
        fs::write(&output, b"previous complete file")?;
        assert!(
            extract_romfs(
                &mut Cursor::new(&image),
                0,
                image.len() as u64,
                temp.path(),
                &AtomicBool::new(false)
            )
            .is_err()
        );
        assert_eq!(fs::read(output)?, b"previous complete file");
        Ok(())
    }

    #[test]
    fn rejects_unsafe_romfs_names_before_writing() -> Result<()> {
        let bytes = sample_image("..\\evil", None);
        let temp = tempfile::tempdir()?;
        assert!(
            extract_romfs(
                &mut Cursor::new(&bytes),
                0,
                bytes.len() as u64,
                temp.path(),
                &AtomicBool::new(false)
            )
            .is_err()
        );
        assert_eq!(fs::read_dir(temp.path())?.count(), 0);
        Ok(())
    }

    #[test]
    fn rejects_out_of_bounds_romfs_file() -> Result<()> {
        let bytes = sample_image("good.bin", Some(0xffff_ffff));
        let temp = tempfile::tempdir()?;
        assert!(
            extract_romfs(
                &mut Cursor::new(&bytes),
                0,
                bytes.len() as u64,
                temp.path(),
                &AtomicBool::new(false)
            )
            .is_err()
        );
        assert_eq!(fs::read_dir(temp.path())?.count(), 0);
        Ok(())
    }

    #[test]
    #[ignore = "requires Stage246 independently generated synthetic NCA references"]
    fn stage249_partitionfs_plain_ctr_xts_match_independent_libhac_and_reject_corruption()
    -> Result<()> {
        let root = std::env::current_dir()?.join("_qa/stage246_nca_reference");
        let keys = KeySet::load(&root.join("synthetic.keys"), None)?;
        let expected_cnmt = fs::read(root.join("fixture.cnmt"))?;
        let expected_payload = fs::read(root.join("payload.bin"))?;
        let cancel = AtomicBool::new(false);
        for (case, hash) in [
            (
                "plain",
                "8518d49fa278331254761944f5e69bfd2a1d47441156bd8104fd583b125dea4b",
            ),
            (
                "ctr",
                "423cbf0f52b1f31a16d3e7199acdea1a4f6dedbf6b25bd6f266c3a65d5cc4c7e",
            ),
            (
                "xts",
                "bb2aadae4d165572cef2491b9d2a28b8840ff8c13d32fb938cfa82cff27fd9a4",
            ),
        ] {
            let input = root.join(format!("{case}.nca"));
            let bytes = fs::read(&input)?;
            assert_eq!(hex::encode(Sha256::digest(&bytes)), hash);
            assert_eq!(
                crate::ops::native_meta::read_cnmt_from_nca_bytes(&bytes, &keys)?,
                expected_cnmt
            );
            let qa = tempfile::tempdir()?;
            let out = qa.path().join("native");
            let stats = unpack_nca(&input, &out, &keys, &cancel)?;
            assert_eq!(stats.pfs0_files, 2);
            for (name, expected) in [
                ("fixture.cnmt", &expected_cnmt),
                ("payload.bin", &expected_payload),
            ] {
                assert_eq!(&fs::read(out.join("section0").join(name))?, expected);
                assert_eq!(
                    &fs::read(root.join(format!("{case}_hactoolnet")).join(name))?,
                    expected
                );
            }
            for at in [0x4000usize, 0x4000 + 2560 + 2000] {
                let mut bad = bytes.clone();
                bad[at] ^= 0x80;
                assert!(
                    crate::ops::native_meta::read_cnmt_from_nca_bytes(&bad, &keys).is_err(),
                    "{case} at {at:#x}"
                );
                let path = qa.path().join("corrupted.nca");
                fs::write(&path, bad)?;
                let dest = qa.path().join("bad-output");
                assert!(unpack_nca(&path, &dest, &keys, &cancel).is_err());
                assert!(!dest.exists());
            }
            assert_eq!(fs::read(input)?, bytes);
        }
        assert!(
            crate::ops::native_meta::read_cnmt_from_nca_bytes(
                &fs::read(root.join("xts_le_header.nca"))?,
                &keys
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    #[ignore = "independent Stage336 type-5 IVFC fixture; no retail data"]
    fn stage365_skip_layer_romfs_independent_bytes_and_corruption() -> Result<()> {
        let root = std::env::current_dir()?.join("_qa");
        let reference = root.join("stage336_skip_hash_reference");
        let keys = KeySet::load(&reference.join("synthetic.keys"), None)?;
        let source = reference.join("romfs.nca");
        let original = fs::read(&source)?;
        let info = decrypt_header(&original, &keys)?;
        let sec = &info.sections[0];
        let fs_header = &info.decrypted_header[0x400..0x600];
        let prefix =
            skip_hash_romfs_prefix(fs_header, sec).context("type 5 fixture unsupported")?;
        let decoded = fs::read(root.join("stage311_ivfc_reference/section.bin"))?;
        let mut cursor = std::io::Cursor::new(&original);
        let mut reader = SectionReader::new_skip_hash_romfs(&mut cursor, 0, sec, &info, &keys)?;
        for (offset, len) in [
            (0, 31),
            (prefix - 17, 39),
            (prefix + 7, 117),
            (sec.size - 19, 19),
        ] {
            reader.seek(SeekFrom::Start(offset))?;
            let mut b = vec![0; len];
            reader.read_exact(&mut b)?;
            assert_eq!(b, decoded[offset as usize..offset as usize + len]);
        }
        let cancel = AtomicBool::new(false);
        let tmp = tempfile::tempdir()?;
        let out = tmp.path().join("good");
        assert_eq!(
            unpack_nca_selected(&source, &out, &keys, &cancel, true, false)?.romfs_files,
            4
        );
        let ref_dir = root.join("stage311_ivfc_reference/ctr_libhac");
        for name in ["a.txt", "empty.bin", "nested/b.bin", "nested/short.txt"] {
            assert_eq!(
                fs::read(out.join("romfs").join(name))?,
                fs::read(ref_dir.join(name))?
            );
        }
        for (i, offset) in [sec.offset, sec.offset + prefix + 9, sec.offset + prefix - 1]
            .into_iter()
            .enumerate()
        {
            let mut bad = original.clone();
            bad[offset as usize] ^= 1;
            let bad_path = tmp.path().join(format!("bad-{i}.nca"));
            let dest = tmp.path().join(format!("rejected-{i}"));
            fs::write(&bad_path, &bad)?;
            assert!(unpack_nca_selected(&bad_path, &dest, &keys, &cancel, true, false).is_err());
            assert!(!dest.exists());
        }
        // Type-5 PartitionFS is not in this qualification.
        assert!(
            unpack_nca_selected(
                &reference.join("pfs.nca"),
                &tmp.path().join("unsupported"),
                &keys,
                &cancel,
                true,
                true
            )
            .is_err()
        );
        assert_eq!(fs::read(source)?, original);
        println!("STAGE365_SKIP_HASH clear_encrypted_boundary=4 extracted=4 corruption_rejected=3");
        Ok(())
    }

    #[test]
    #[ignore = "independently generated ordinary and compressed dual BKTR overlay"]
    fn stage548_generic_dual_overlay_extraction_matches_libhac() -> Result<()> {
        let root = std::env::current_dir()?.join("_qa/stage560/multi_v2");
        let keys = KeySet::load(&root.join("synthetic.keys"), None)?;
        let temp = tempfile::tempdir()?;
        let cancel = AtomicBool::new(false);
        let source = root.join("patch.nca");
        let base = root.join("base.nca");
        let original = fs::read(&source)?;
        let base_original = fs::read(&base)?;
        let strict = temp.path().join("strict");
        assert!(unpack_patched_nca(&source, &base, &strict, &keys, &cancel, true, true).is_err());
        assert!(!strict.exists());
        let missing = temp.path().join("missing");
        assert!(
            unpack_patched_nca_generic(&source, &root.join("wrong.nca"), &missing, &keys, &cancel)
                .is_err()
        );
        assert!(!missing.exists());
        let output = temp.path().join("generic");
        let stats = unpack_patched_nca_generic(&source, &base, &output, &keys, &cancel)?;
        assert_eq!((stats.romfs_files, stats.pfs0_files), (8, 3));
        for slot in [1, 2] {
            let reference = root.join("reference").join(format!("section{slot}"));
            let actual = output.join(format!("romfs-section{slot}"));
            for f in walkdir::WalkDir::new(&reference) {
                let f = f?;
                if f.file_type().is_file() {
                    assert_eq!(
                        fs::read(actual.join(f.path().strip_prefix(&reference)?))?,
                        fs::read(f.path())?
                    );
                }
            }
            assert_eq!(
                walkdir::WalkDir::new(actual)
                    .into_iter()
                    .filter_map(Result::ok)
                    .filter(|f| f.file_type().is_file())
                    .count(),
                4
            );
        }
        let exefs =
            std::env::current_dir()?.join("_qa/stage530/compound_no_npdm/patch_libhac/exefs");
        for f in fs::read_dir(exefs)? {
            let f = f?;
            assert_eq!(
                fs::read(output.join("exefs").join(f.file_name()))?,
                fs::read(f.path())?
            );
        }
        let info = read_extraction_header(&original[..NCA_XTS_HEADER_SIZE], &keys)?;
        for s in info
            .sections
            .iter()
            .filter(|s| s.index == 1 || s.index == 2)
        {
            let mut bad = original.clone();
            bad[s.offset as usize] ^= 1;
            let path = temp.path().join(format!("bad-{}.nca", s.index));
            fs::write(&path, bad)?;
            // Caller-owned scratch is never published if a later overlay fails.
            let stage = tempfile::tempdir()?;
            let error =
                unpack_patched_nca_generic(&path, &base, stage.path(), &keys, &cancel).unwrap_err();
            assert!(crate::integrity::is_mismatch(&error), "{error:#}");
        }
        assert_eq!(fs::read(source)?, original);
        assert_eq!(fs::read(base)?, base_original);
        println!(
            "STAGE548 two independent overlays: 8 RomFS + 3 ExeFS exact; strict rebuild and missing base rejected; both hash corruptions rejected"
        );
        Ok(())
    }

    #[test]
    #[ignore = "independent XTS compressed CNMT/Control references"]
    fn stage542_xts_compression_metadata_control_and_generic_parity() -> Result<()> {
        let root = std::env::current_dir()?.join("_qa/stage560/storage");
        let prod = root.join("synthetic.keys");
        let keys = KeySet::load(&prod, None)?;
        let temp = tempfile::tempdir()?;
        let helper = temp.path().join("hactoolnet.exe");
        fs::write(&helper, b"inert helper")?;
        let cancel = AtomicBool::new(false);
        for case in ["meta_xts", "meta_xts_nca2", "control_xts"] {
            let source = root.join(format!("{case}.nca"));
            let bytes = fs::read(&source)?;
            let reference = root.join(format!("{case}_libhac"));
            let is_meta = case.starts_with("meta");
            let out = temp.path().join(case);
            let stats = unpack_nca(&source, &out, &keys, &cancel)?;
            assert_eq!(
                (stats.romfs_files, stats.pfs0_files),
                if is_meta { (0, 2) } else { (3, 0) }
            );
            let actual = out.join(if is_meta { "section0" } else { "romfs" });
            for file in fs::read_dir(&reference)? {
                let file = file?;
                assert_eq!(
                    fs::read(actual.join(file.file_name()))?,
                    fs::read(file.path())?
                );
            }
            if is_meta {
                let meta = crate::ops::cnmt::parse_cnmt_nca_file(
                    &source,
                    "fixture.cnmt.nca",
                    &temp.path().join("meta"),
                    &helper,
                    &prod,
                    &cancel,
                )?;
                assert_eq!(meta.raw, fs::read(reference.join("fixture.cnmt"))?);
                let mut changed = meta.raw.clone();
                changed[8] ^= 1;
                let repacked = temp.path().join(format!("{case}-repacked.nca"));
                // Stage590 admits qualified NCA3 compressed metadata edits,
                // but a version-changing identity edit is still forbidden.
                assert!(!matches!(
                    crate::ops::native_cnmt_edit::try_repack_standard_cnmt(
                        &source, &meta.raw, &changed, &repacked, &keys, &cancel
                    ),
                    Ok(true)
                ));
                assert!(!repacked.exists());
            } else {
                let control = temp.path().join("control-wrapper");
                crate::ops::cnmt::extract_control_romfs(
                    &source, &control, &helper, &prod, &cancel,
                )?;
                for file in fs::read_dir(&reference)? {
                    let file = file?;
                    assert_eq!(
                        fs::read(control.join(file.file_name()))?,
                        fs::read(file.path())?
                    );
                }
            }
            let info = read_extraction_header(&bytes[..NCA_XTS_HEADER_SIZE], &keys)?;
            let sec = &info.sections[0];
            let fs_header = &info.decrypted_header[0x400..0x600];
            let at = if is_meta {
                read_u64(fs_header, 0x40)?
            } else {
                let (_, s) = ivfc_image_bounds(fs_header, sec.size)?;
                sec.size - s
            };
            for (i, pos) in [
                sec.offset,
                sec.offset + at,
                sec.offset + at + read_u64(fs_header, 0x178)?,
            ]
            .into_iter()
            .enumerate()
            {
                let mut bad = bytes.clone();
                bad[pos as usize] ^= 1;
                let bad_path = temp.path().join(format!("{case}-{i}.nca"));
                fs::write(&bad_path, bad)?;
                let rejected = temp.path().join(format!("{case}-reject-{i}"));
                let err = if is_meta {
                    crate::ops::cnmt::parse_cnmt_nca_file(
                        &bad_path,
                        "fixture.cnmt.nca",
                        &rejected,
                        &helper,
                        &prod,
                        &cancel,
                    )
                    .unwrap_err()
                } else {
                    crate::ops::cnmt::extract_control_romfs(
                        &bad_path, &rejected, &helper, &prod, &cancel,
                    )
                    .unwrap_err()
                };
                assert!(crate::integrity::is_mismatch(&err), "{err:#}");
                assert!(!rejected.exists());
            }
            assert_eq!(fs::read(source)?, bytes);
            println!(
                "STAGE542 {case} exact={} corruption_rejected=3",
                stats.total()
            );
        }
        assert_eq!(fs::read(helper)?, b"inert helper");
        Ok(())
    }

    #[test]
    #[ignore = "independent compressed PartitionFS references with plain/zero/LZ4 blocks"]
    fn stage506_compressed_partitionfs_metadata_and_generic_extraction() -> Result<()> {
        let root = std::env::current_dir()?.join("_qa/stage530/compressed_pfs");
        let prod = root.join("synthetic.keys");
        let keys = KeySet::load(&prod, None)?;
        let expected = fs::read(root.join("expected.cnmt"))?;
        let temp = tempfile::tempdir()?;
        let cancel = AtomicBool::new(false);
        let helper = temp.path().join("hactoolnet.exe");
        fs::write(&helper, b"inert compatibility executable")?;
        for case in ["plain", "ctr"] {
            let source = root.join(format!("{case}.nca"));
            let bytes = fs::read(&source)?;
            let meta = crate::ops::cnmt::parse_cnmt_nca_file(
                &source,
                "fixture.cnmt.nca",
                &temp.path().join("metadata"),
                &helper,
                &prod,
                &cancel,
            )?;
            assert_eq!(meta.raw, expected);
            let out = temp.path().join(case);
            let stats = unpack_nca(&source, &out, &keys, &cancel)?;
            assert_eq!((stats.romfs_files, stats.pfs0_files), (0, 2));
            for name in ["fixture.cnmt", "payload.bin"] {
                assert_eq!(
                    fs::read(out.join("section0").join(name))?,
                    fs::read(root.join(format!("{case}_libhac")).join(name))?
                );
            }
            let info = read_extraction_header(&bytes[..NCA_XTS_HEADER_SIZE], &keys)?;
            let sec = &info.sections[0];
            let fs_header = &info.decrypted_header[0x400..0x600];
            for (i, at) in [
                sec.offset,
                sec.offset + read_u64(fs_header, 0x40)? + 17,
                sec.offset + read_u64(fs_header, 0x40)? + read_u64(fs_header, 0x178)? + 32,
            ]
            .into_iter()
            .enumerate()
            {
                let mut bad = bytes.clone();
                bad[at as usize] ^= 1;
                let corrupt = temp.path().join(format!("{case}-bad-{i}.nca"));
                fs::write(&corrupt, bad)?;
                let error = crate::ops::cnmt::parse_cnmt_nca_file(
                    &corrupt,
                    "fixture.cnmt.nca",
                    &temp.path().join("bad-meta"),
                    &helper,
                    &prod,
                    &cancel,
                )
                .unwrap_err();
                assert!(crate::integrity::is_mismatch(&error));
                let rejected = temp.path().join(format!("{case}-reject-{i}"));
                let error = unpack_nca(&corrupt, &rejected, &keys, &cancel).unwrap_err();
                assert!(crate::integrity::is_mismatch(&error));
                assert!(!rejected.exists());
            }
            assert_eq!(fs::read(source)?, bytes);
            println!(
                "STAGE506 {case} native metadata + 2 extracted files exact; 3 corruptions rejected"
            );
        }
        assert_eq!(fs::read(helper)?, b"inert compatibility executable");
        Ok(())
    }

    #[test]
    #[ignore = "independently constructed compound XTS/BKTR NCA3 and NCA2 references"]
    fn stage514_compound_xts_bktr_and_same_index_base_match_libhac() -> Result<()> {
        let root = std::env::current_dir()?.join("_qa/stage530/compound_no_npdm");
        let keys = KeySet::load(&root.join("synthetic.keys"), None)?;
        let base = root.join("base.nca");
        let original_base = fs::read(&base)?;
        let temp = tempfile::tempdir()?;
        let cancel = AtomicBool::new(false);
        for name in ["patch", "patch_nca2"] {
            let source = root.join(format!("{name}.nca"));
            let bytes = fs::read(&source)?;
            let output = temp.path().join(name);
            let stats = unpack_patched_nca(&source, &base, &output, &keys, &cancel, true, true)?;
            assert_eq!((stats.romfs_files, stats.pfs0_files), (4, 3));
            let reference = root.join(format!("{name}_libhac"));
            for entry in walkdir::WalkDir::new(&reference) {
                let entry = entry?;
                if entry.file_type().is_file() {
                    assert_eq!(
                        fs::read(output.join(entry.path().strip_prefix(&reference)?))?,
                        fs::read(entry.path())?
                    );
                }
            }
            assert_eq!(
                walkdir::WalkDir::new(&output)
                    .into_iter()
                    .filter_map(Result::ok)
                    .filter(|e| e.file_type().is_file())
                    .count(),
                7
            );
            let rom_only = temp.path().join(format!("{name}-rom-only"));
            let stats = unpack_patched_nca(&source, &base, &rom_only, &keys, &cancel, true, false)?;
            assert_eq!((stats.romfs_files, stats.pfs0_files), (4, 0));
            assert!(!rom_only.join("exefs").exists());
            let mut corrupt = bytes.clone();
            let info = read_extraction_header(&bytes[..NCA_XTS_HEADER_SIZE], &keys)?;
            corrupt[info.sections[0].offset as usize] ^= 1;
            let bad = temp.path().join(format!("{name}-bad.nca"));
            fs::write(&bad, corrupt)?;
            let rejected = temp.path().join(format!("{name}-reject"));
            let error =
                unpack_patched_nca(&bad, &base, &rejected, &keys, &cancel, true, true).unwrap_err();
            assert!(crate::integrity::is_mismatch(&error));
            assert!(!rejected.exists());
            let wrong = temp.path().join(format!("{name}-wrong-index"));
            assert!(
                unpack_patched_nca(
                    &source,
                    &root.join("wrong_base_index.nca"),
                    &wrong,
                    &keys,
                    &cancel,
                    true,
                    true
                )
                .is_err()
            );
            assert!(!wrong.exists());
            assert_eq!(fs::read(source)?, bytes);
            println!(
                "STAGE514 {name} 7 files exact, invalid companion and wrong base index rejected"
            );
        }
        assert_eq!(fs::read(base)?, original_base);
        Ok(())
    }

    #[test]
    #[ignore = "independently built compressed Type-4 and Type-6 overlay fixtures"]
    fn stage448_compressed_type6_overlay_matrix() -> Result<()> {
        let qa = std::env::current_dir()?.join("_qa");
        let root = qa.join("stage445_type6_compressed");
        let keys = KeySet::load(&root.join("synthetic.keys"), None)?;
        let base = root.join("base_compressed.nca");
        let base_bytes = fs::read(&base)?;
        let base_info = decrypt_header(&base_bytes, &keys)?;
        let expected = fs::read(root.join("overlay.bin"))?;
        let cancel = AtomicBool::new(false);
        let temp = tempfile::tempdir()?;
        for typ in [4, 6] {
            let source = root.join(format!("type{typ}.nca"));
            let bytes = fs::read(&source)?;
            let patch_info = decrypt_header(&bytes, &keys)?;
            let sec = &patch_info.sections[0];
            let header = &patch_info.decrypted_header[0x400..0x600];
            let key = derive_section_key(&patch_info, &keys)?;
            let mut reader = BktrVirtualReader::open(
                &base,
                &source,
                &base_info.sections[0],
                sec,
                header,
                None,
                key,
            )?;
            let mut decoded = Vec::new();
            reader.read_to_end(&mut decoded)?;
            assert_eq!(decoded, expected);
            let out = temp.path().join(format!("out-{typ}"));
            let stats = unpack_patched_nca(&source, &base, &out, &keys, &cancel, true, false)?;
            assert_eq!(stats.romfs_files, 4);
            for name in ["a.txt", "empty.bin", "nested/b.bin", "nested/short.txt"] {
                let actual = fs::read(out.join("romfs").join(name))?;
                assert_eq!(
                    actual,
                    fs::read(qa.join("stage424_indirect_reference/expected").join(name))?
                );
                assert_eq!(actual, fs::read(root.join("type4_libhac").join(name))?);
            }
            for (i, at) in [
                sec.offset,
                sec.offset + read_u64(header, 0x48)? + 0x100,
                sec.offset + read_u64(header, 0x100)? + 4,
            ]
            .into_iter()
            .enumerate()
            {
                let mut bad = bytes.clone();
                bad[at as usize] ^= 1;
                let path = temp.path().join(format!("bad-{typ}-{i}.nca"));
                fs::write(&path, bad)?;
                let rejected = temp.path().join(format!("rejected-{typ}-{i}"));
                assert!(
                    unpack_patched_nca(&path, &base, &rejected, &keys, &cancel, true, false)
                        .is_err()
                );
                assert!(!rejected.exists());
            }
            assert_eq!(fs::read(&source)?, bytes);
            println!(
                "STAGE448_TYPE{typ} logical_exact=true files=4 corruptions_rejected=3 direct_helper_parity={}",
                typ == 4
            );
        }
        assert_eq!(fs::read(&base)?, base_bytes);
        Ok(())
    }

    #[test]
    #[ignore = "Stage2800 independent sparse primary plus compressed overlay pairs"]
    fn stage2680_sparse_primary_and_compressed_overlay_pair() -> Result<()> {
        use crate::ops::native_nca_builder::repack_nca;
        let root = std::env::current_dir()?.join("_qa/stage2800/pair");
        let rows: serde_json::Value =
            serde_json::from_slice(&fs::read(root.join("results.json"))?)?;
        let keys = KeySet::load(&root.join("synthetic.keys"), None)?;
        let cancel = AtomicBool::new(false);
        let tmp = tempfile::tempdir()?;
        let pairs = rows["pairs"].as_array().context("missing pairs")?;
        assert_eq!(pairs.len(), 4);
        for row in pairs {
            assert_eq!(row["exit"], 0);
            assert_eq!(row["exact"], true);
            let name = row["case"].as_str().context("case missing")?;
            let base = root.join(row["base"].as_str().context("base missing")?);
            let patch = root.join(row["patch"].as_str().context("patch missing")?);
            let raw = fs::read(&patch)?;
            let braw = fs::read(&base)?;
            let info = read_extraction_header(&raw, &keys)?;
            assert!(supports_sparse_patch_exefs(&info, raw.len() as u64));
            let reference = root.join(name);
            let out = tmp.path().join(name);
            let stats = unpack_patched_nca(&patch, &base, &out, &keys, &cancel, true, true)?;
            assert_eq!(stats.total(), 7);
            for item in walkdir::WalkDir::new(&reference) {
                let item = item?;
                if item.file_type().is_file() {
                    let rel = item.path().strip_prefix(&reference)?;
                    assert_eq!(fs::read(out.join(rel))?, fs::read(item.path())?);
                }
            }
            fs::write(out.join("romfs/stage2800.txt"), b"verified paired edit")?;
            let rebuilt = tmp.path().join(format!("{name}.nca"));
            repack_nca(
                &patch,
                Some(&out.join("romfs")),
                None,
                &rebuilt,
                &keys,
                &cancel,
            )?;
            let check = tmp.path().join(format!("{name}-check"));
            unpack_nca_selected(&rebuilt, &check, &keys, &cancel, true, true)?;
            for item in walkdir::WalkDir::new(&out) {
                let item = item?;
                if item.file_type().is_file() {
                    let rel = item.path().strip_prefix(&out)?;
                    assert_eq!(fs::read(check.join(rel))?, fs::read(item.path())?);
                }
            }
            if let Some(dir) = std::env::var_os("NSRP_STAGE2680_OUTPUT") {
                let dest = PathBuf::from(dir).join(format!("{name}.nca"));
                ensure!(!dest.exists(), "export already exists");
                fs::copy(&rebuilt, dest)?;
            }
            let pf = &info.decrypted_header[0x400..0x600];
            let physical = read_u64(pf, 0x168)?;
            for (i, offset) in [
                physical,
                physical + read_u64(pf, 0x148)?,
                info.sections.iter().find(|s| s.index == 1).unwrap().offset,
            ]
            .into_iter()
            .enumerate()
            {
                let mut bad = raw.clone();
                bad[offset as usize] ^= 0x80;
                let source = tmp.path().join(format!("{name}-bad-{i}.nca"));
                fs::write(&source, bad)?;
                let rejected = tmp.path().join(format!("{name}-reject-{i}"));
                assert!(
                    unpack_patched_nca(&source, &base, &rejected, &keys, &cancel, true, true)
                        .is_err()
                );
                assert!(!rejected.exists());
            }
            assert_eq!(fs::read(&base)?, braw);
            assert_eq!(fs::read(&patch)?, raw);
            println!("STAGE2680_PAIR {name} exact=true rebuilt=true corruptions_rejected=3");
        }
        Ok(())
    }

    #[test]
    #[ignore = "independent Stage424 synthetic full indirect/skip-layer references"]
    fn stage425_authenticated_indirect_and_type6_matrix() -> Result<()> {
        let qa = std::env::current_dir()?.join("_qa");
        let root = qa.join("stage424_indirect_reference");
        let keys = KeySet::load(&root.join("synthetic.keys"), None)?;
        let base = qa.join("stage311_ivfc_reference/plain.nca");
        let base_bytes = fs::read(&base)?;
        let cancel = AtomicBool::new(false);
        let temp = tempfile::tempdir()?;
        let logical = fs::read(root.join("logical.bin"))?;
        for (case, typ) in [
            ("ordinary_bktr", 4),
            ("plain_indirect", 1),
            ("skip_hash_type6", 6),
        ] {
            let source = root.join(format!("{case}.nca"));
            let bytes = fs::read(&source)?;
            let out = temp.path().join(case);
            let stats = unpack_patched_nca(&source, &base, &out, &keys, &cancel, true, false)?;
            assert_eq!(stats.romfs_files, 4);
            for name in ["a.txt", "empty.bin", "nested/b.bin", "nested/short.txt"] {
                assert_eq!(
                    fs::read(out.join("romfs").join(name))?,
                    fs::read(root.join("expected").join(name))?
                );
                if typ != 6 {
                    assert_eq!(
                        fs::read(out.join("romfs").join(name))?,
                        fs::read(root.join(format!("{case}_libhac")).join(name))?
                    );
                }
            }
            let base_info = decrypt_header(&base_bytes, &keys)?;
            let patch_info = decrypt_header(&bytes, &keys)?;
            let sec = &patch_info.sections[0];
            let fs_header = &patch_info.decrypted_header[0x400..0x600];
            let patch_key = if typ == 1 {
                [0; 16]
            } else {
                derive_section_key(&patch_info, &keys)?
            };
            let mut reader = BktrVirtualReader::open(
                &base,
                &source,
                &base_info.sections[0],
                sec,
                fs_header,
                None,
                patch_key,
            )?;
            let mut decoded = Vec::new();
            reader.read_to_end(&mut decoded)?;
            assert_eq!(decoded, logical);
            {
                for (i, offset) in [
                    sec.offset,
                    sec.offset + 0x3000,
                    sec.offset + read_u64(fs_header, 0x100)? + 4,
                ]
                .into_iter()
                .enumerate()
                {
                    let mut bad = bytes.clone();
                    bad[offset as usize] ^= 1;
                    let path = temp.path().join(format!("{case}-bad-{i}.nca"));
                    fs::write(&path, bad)?;
                    let dest = temp.path().join(format!("{case}-rejected-{i}"));
                    assert!(
                        unpack_patched_nca(&path, &base, &dest, &keys, &cancel, true, false)
                            .is_err()
                    );
                    assert!(!dest.exists());
                }
            }
            assert_eq!(fs::read(&source)?, bytes);
            println!(
                "STAGE425_INDIRECT case={case} files=4 logical_exact=true helper_parity={} corruption_rejected={}",
                typ != 6,
                3
            );
        }
        assert_eq!(fs::read(base)?, base_bytes);
        Ok(())
    }

    #[test]
    #[ignore = "independent Stage311 synthetic IVFC and LibHac reference"]
    fn stage313_independent_ivfc_romfs_and_corruption_matrix() -> Result<()> {
        let root = std::env::current_dir()?.join("_qa/stage311_ivfc_reference");
        let rows: serde_json::Value =
            serde_json::from_slice(&fs::read(root.join("manifest.json"))?)?;
        let keys = KeySet::load(&root.join("synthetic.keys"), None)?;
        let temp = tempfile::tempdir()?;
        let cancel = AtomicBool::new(false);
        for row in rows.as_array().context("missing IVFC references")? {
            let case = row["case"].as_str().unwrap();
            assert_eq!(row["libhac_matched"], 4);
            assert_eq!(row["libhac_exit"], 0);
            let path = root.join(format!("{case}.nca"));
            let original = fs::read(&path)?;
            assert_eq!(
                hex::encode(Sha256::digest(&original)),
                row["sha256"].as_str().unwrap()
            );
            let out = temp.path().join(case);
            assert_eq!(
                unpack_nca_selected(&path, &out, &keys, &cancel, true, false)?.romfs_files,
                4
            );
            for name in ["a.txt", "empty.bin", "nested/b.bin", "nested/short.txt"] {
                assert_eq!(
                    fs::read(out.join("romfs").join(name))?,
                    fs::read(root.join(format!("{case}_libhac")).join(name))?
                );
            }
            let base = row["section_offset"].as_u64().unwrap() as usize;
            let positions = row["hash_layer_offsets"]
                .as_array()
                .unwrap()
                .iter()
                .map(|n| base + n.as_u64().unwrap() as usize)
                .collect::<Vec<_>>();
            for (i, position) in positions
                .into_iter()
                .chain([base + 24576 + row["image_size"].as_u64().unwrap() as usize - 1])
                .enumerate()
            {
                let mut corrupt = original.clone();
                corrupt[position] ^= 1;
                let bad = temp.path().join(format!("{case}-{i}.nca"));
                fs::write(&bad, &corrupt)?;
                let output = temp.path().join(format!("{case}-rejected-{i}"));
                assert!(
                    unpack_nca_selected(&bad, &output, &keys, &cancel, true, false).is_err(),
                    "corrupt IVFC {case} {i}"
                );
                assert!(!output.exists());
            }
            assert_eq!(fs::read(path)?, original);
            println!("STAGE313_IVFC {case} matched=4 rejected_corruption=4");
        }
        let section = fs::read(root.join("section.bin"))?;
        let fs = fs::read(root.join("fs.bin"))?;
        let levels = ivfc_levels(&fs, section.len() as u64)?;
        assert!(verify_ivfc(&section, &fs, &levels)?);
        verify_ivfc_reader(
            &mut Cursor::new(&section),
            &fs,
            section.len() as u64,
            &cancel,
        )?;
        let mut overlap = fs.clone();
        overlap[0x30..0x38].copy_from_slice(&0u64.to_le_bytes());
        assert!(
            verify_ivfc_reader(
                &mut Cursor::new(&section),
                &overlap,
                section.len() as u64,
                &cancel
            )
            .is_err()
        );
        assert!(
            verify_ivfc_reader(
                &mut Cursor::new(&section),
                &fs,
                section.len() as u64,
                &AtomicBool::new(true)
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires independently generated Stage291 synthetic storage descriptors"]
    fn stage293_unknown_storage_descriptors_are_rejected_before_output() -> Result<()> {
        let root = std::env::current_dir()?.join("_qa/stage291_storage_reference");
        let rows: serde_json::Value =
            serde_json::from_slice(&fs::read(root.join("manifest.json"))?)?;
        let keys = KeySet::load(&root.join("synthetic.keys"), None)?;
        let temp = tempfile::tempdir()?;
        let cancel = AtomicBool::new(false);
        let expected = fs::read(
            root.parent()
                .unwrap()
                .join("stage246_nca_reference/fixture.cnmt"),
        )?;
        let mut checked = 0;
        for row in rows.as_array().context("missing storage matrix")? {
            let case = row["case"].as_str().context("missing case")?;
            let source = root.join(format!("{case}.nca"));
            let bytes = fs::read(&source)?;
            assert_eq!(
                hex::encode(sha2::Sha256::digest(&bytes)),
                row["sha256"].as_str().unwrap()
            );
            let out = temp.path().join(case);
            let meta = crate::ops::native_meta::read_cnmt_from_nca_bytes_with_cancel(
                &bytes,
                &keys,
                Some(&cancel),
            );
            let result = unpack_nca_selected(&source, &out, &keys, &cancel, false, true);
            if row["unsupported"] == true {
                assert!(meta.is_err(), "unsupported metadata: {case}");
                assert!(result.is_err(), "unsupported storage: {case}");
                assert!(!out.exists(), "unsupported storage published: {case}");
            } else {
                assert_eq!(meta?, expected);
                assert!(result?.pfs0_files >= 2);
            }
            assert_eq!(fs::read(&source)?, bytes);
            checked += 1;
            println!("STAGE293_STORAGE {case} PASS");
        }
        assert_eq!(checked, 7);
        Ok(())
    }

    #[test]
    fn stage188_xts_partitionfs_extracts_and_rejects_corruption() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let payload = (0..0x12035usize)
            .map(|i| (i * 7 % 251) as u8)
            .collect::<Vec<_>>();
        let src = temp.path().join("fixture.cnmt");
        fs::write(&src, &payload)?;
        let pfs_path = temp.path().join("pfs.bin");
        build_from_paths(&[("fixture.cnmt".into(), src)], &pfs_path)?;
        let pfs = fs::read(pfs_path)?;
        let block = 0x2000usize;
        let hashes = pfs
            .chunks(block)
            .flat_map(|b| Sha256::digest(b).to_vec())
            .collect::<Vec<_>>();
        let data_at = hashes.len().div_ceil(0x200) * 0x200;
        let mut section = vec![0; (data_at + pfs.len()).div_ceil(0x200) * 0x200];
        section[..hashes.len()].copy_from_slice(&hashes);
        section[data_at..data_at + pfs.len()].copy_from_slice(&pfs);
        let offset = 0x4000usize;
        let mut header = [0u8; NCA_XTS_HEADER_SIZE];
        header[0x200..0x204].copy_from_slice(b"NCA3");
        header[0x205] = 1;
        header[0x206] = 1;
        header[0x208..0x210].copy_from_slice(&((offset + section.len()) as u64).to_le_bytes());
        header[0x240..0x244].copy_from_slice(&((offset / 0x200) as u32).to_le_bytes());
        header[0x244..0x248]
            .copy_from_slice(&(((offset + section.len()) / 0x200) as u32).to_le_bytes());
        let key: Vec<u8> = (32..64).collect();
        let mut keys = KeySet::default();
        keys.prod.insert("header_key".into(), (0..32).collect());
        keys.prod
            .insert("key_area_key_application_00".into(), vec![0x31; 16]);
        for i in 0..2 {
            let encrypted = aes_ecb_encrypt_block(&key[i * 16..(i + 1) * 16], &[0x31; 16])?;
            header[0x300 + i * 16..0x310 + i * 16].copy_from_slice(&encrypted);
        }
        let fs = &mut header[0x400..0x600];
        fs[..2].copy_from_slice(&2u16.to_le_bytes());
        fs[2..6].copy_from_slice(&[1, 2, 2, 0]);
        fs[8..40].copy_from_slice(&Sha256::digest(&hashes));
        fs[0x28..0x2c].copy_from_slice(&(block as u32).to_le_bytes());
        fs[0x2c..0x30].copy_from_slice(&2u32.to_le_bytes());
        for (at, value) in [(0x38, hashes.len()), (0x40, data_at), (0x48, pfs.len())] {
            fs[at..at + 8].copy_from_slice(&(value as u64).to_le_bytes());
        }
        let digest = Sha256::digest(fs);
        header[0x280..0x2a0].copy_from_slice(&digest);
        nca_xts_transform(&mut header, keys.prod_key("header_key").unwrap(), true)?;
        nca_xts_transform(&mut section, &key, true)?;
        let mut nca = vec![0; offset];
        nca[..header.len()].copy_from_slice(&header);
        nca.extend_from_slice(&section);
        let source = temp.path().join("fixture.nca");
        fs::write(&source, &nca)?;
        let cancel = AtomicBool::new(false);
        let dest = temp.path().join("normal");
        assert_eq!(unpack_nca(&source, &dest, &keys, &cancel)?.pfs0_files, 1);
        assert_eq!(fs::read(dest.join("section0/fixture.cnmt"))?, payload);
        assert_eq!(
            crate::ops::native_meta::read_cnmt_from_nca_bytes(&nca, &keys)?,
            payload
        );
        let mut wrapped = vec![0x81; 37];
        wrapped.extend_from_slice(&nca);
        let container = temp.path().join("wrapped.bin");
        fs::write(&container, &wrapped)?;
        let dest = temp.path().join("region");
        assert_eq!(
            unpack_nca_region(&container, 37, nca.len() as u64, &dest, &keys, &cancel)?.pfs0_files,
            1
        );
        assert_eq!(fs::read(dest.join("section0/fixture.cnmt"))?, payload);
        assert_eq!(fs::read(&source)?, nca);
        for (idx, pos) in [offset, offset + data_at + 0x205, 0x400]
            .into_iter()
            .enumerate()
        {
            let mut corrupt = nca.clone();
            corrupt[pos] ^= 1;
            let bad = temp.path().join(format!("bad{idx}.nca"));
            fs::write(&bad, &corrupt)?;
            let rejected = temp.path().join(format!("rejected{idx}"));
            assert!(unpack_nca(&bad, &rejected, &keys, &cancel).is_err());
            assert!(!rejected.exists());
        }
        let rejected = temp.path().join("cancelled");
        assert!(unpack_nca(&source, &rejected, &keys, &AtomicBool::new(true)).is_err());
        assert!(!rejected.exists());
        Ok(())
    }

    #[test]
    #[ignore = "requires independently generated synthetic XTS fixture and LibHac reference"]
    fn stage189_xts_independent_libhac_reference() -> Result<()> {
        let root = PathBuf::from(std::env::var("NSRP_STAGE189_XTS_REFERENCE")?);
        let input = root.join("synthetic.nca");
        let bytes = fs::read(&input)?;
        assert_eq!(
            hex::encode(Sha256::digest(&bytes)),
            "3de6b533bafa4eddb66fa5df445a260d2711e6ee4b9f1f0648aa38e86caf052e"
        );
        let mut keys = KeySet::default();
        keys.prod.insert("header_key".into(), (0..32).collect());
        keys.prod
            .insert("key_area_key_application_00".into(), vec![0x31; 16]);
        let temp = tempfile::tempdir()?;
        let cancel = AtomicBool::new(false);
        let start = Instant::now();
        let stats = unpack_nca(&input, temp.path(), &keys, &cancel)?;
        let elapsed = start.elapsed();
        assert_eq!(stats.pfs0_files, 2);
        for name in ["fixture.cnmt", "payload.bin"] {
            assert_eq!(
                fs::read(temp.path().join("section0").join(name))?,
                fs::read(root.join("hactoolnet_verified").join(name))?
            );
        }
        assert_eq!(
            crate::ops::native_meta::read_cnmt_from_nca_bytes(&bytes, &keys)?,
            fs::read(root.join("fixture.cnmt"))?
        );
        assert_eq!(fs::read(&input)?, bytes);
        println!(
            "STAGE189_XTS_INDEPENDENT_PASS files=2 payload_bytes=524437 native_extract_us={}",
            elapsed.as_micros()
        );
        Ok(())
    }

    #[test]
    fn extracts_ctr_encrypted_exefs_from_nca() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let source = temp.path().join("main.npdm");
        fs::write(&source, b"native-exefs-test")?;
        let pfs_path = temp.path().join("pfs0.bin");
        build_from_paths(&[("main.npdm".into(), source)], &pfs_path)?;
        let pfs = fs::read(&pfs_path)?;
        let pfs_offset = 0x20usize;
        let section_offset = 0x4000usize;
        let section_size = (pfs_offset + pfs.len()).div_ceil(0x200) * 0x200;
        let section_key = [0x42u8; 16];
        let mut prod = HashMap::new();
        prod.insert("header_key".into(), (0..32u8).collect());
        prod.insert("key_area_key_application_00".into(), vec![0x31u8; 16]);
        let keys = KeySet {
            prod,
            title: HashMap::new(),
        };
        let enc_key = aes_ecb_encrypt_block(
            &section_key,
            keys.prod_key("key_area_key_application_00").unwrap(),
        )?;
        let mut header = [0u8; NCA_XTS_HEADER_SIZE];
        header[0x200..0x204].copy_from_slice(b"NCA3");
        header[0x205] = 0;
        header[0x206] = 1;
        header[0x240..0x244].copy_from_slice(&((section_offset as u32) / 0x200).to_le_bytes());
        header[0x244..0x248]
            .copy_from_slice(&(((section_offset + section_size) as u32) / 0x200).to_le_bytes());
        header[0x320..0x330].copy_from_slice(&enc_key);
        header[0x402] = 1;
        header[0x403] = 2;
        header[0x404] = 3;
        header[0x440..0x448].copy_from_slice(&(pfs_offset as u64).to_le_bytes());
        header[0x448..0x450].copy_from_slice(&(pfs.len() as u64).to_le_bytes());
        header[0x540..0x548].copy_from_slice(&[0x12, 0x34, 0x56, 0x78, 0x90, 0xab, 0xcd, 0xef]);
        nca_xts_transform(&mut header, keys.prod_key("header_key").unwrap(), true)?;
        let mut section = vec![0u8; section_size];
        section[pfs_offset..pfs_offset + pfs.len()].copy_from_slice(&pfs);
        let counter = [
            0xef, 0xcd, 0xab, 0x90, 0x78, 0x56, 0x34, 0x12, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        nca_ctr_xcrypt_range(&mut section, &section_key, &counter, section_offset as u64)?;
        let mut nca = vec![0u8; section_offset];
        nca[..NCA_XTS_HEADER_SIZE].copy_from_slice(&header);
        nca.extend_from_slice(&section);
        let nca_path = temp.path().join("program.nca");
        fs::write(&nca_path, nca)?;
        let dest = temp.path().join("out");
        let result = unpack_nca(&nca_path, &dest, &keys, &AtomicBool::new(false))?;
        assert_eq!(result.pfs0_files, 1);
        assert_eq!(
            fs::read(dest.join("exefs/main.npdm"))?,
            b"native-exefs-test"
        );
        let selected = temp.path().join("selected_exefs");
        let selected_stats = unpack_nca_selected(
            &nca_path,
            &selected,
            &keys,
            &AtomicBool::new(false),
            false,
            true,
        )?;
        assert_eq!(selected_stats.pfs0_files, 1);
        assert_eq!(
            fs::read(selected.join("exefs/main.npdm"))?,
            b"native-exefs-test"
        );
        assert!(!selected.join("romfs").exists());
        assert!(
            unpack_nca_selected(
                &nca_path,
                &temp.path().join("only_romfs"),
                &keys,
                &AtomicBool::new(false),
                true,
                false
            )
            .is_err()
        );
        assert!(!temp.path().join("only_romfs").exists());
        assert!(
            unpack_nca_selected(
                &nca_path,
                &temp.path().join("cancelled"),
                &keys,
                &AtomicBool::new(true),
                false,
                true
            )
            .is_err()
        );
        assert!(!temp.path().join("cancelled").exists());
        // The same encrypted NCA embedded inside another container must
        // decode with an explicit bounded base offset, without extracting it.
        let raw = fs::read(&nca_path)?;
        let mut wrapped = vec![0x89u8; 0x600];
        wrapped.extend_from_slice(&raw);
        let embedded = temp.path().join("embedded.nsp");
        fs::write(&embedded, wrapped)?;
        let region_output = temp.path().join("region_out");
        let region_stats = unpack_nca_region(
            &embedded,
            0x600,
            raw.len() as u64,
            &region_output,
            &keys,
            &AtomicBool::new(false),
        )?;
        assert_eq!(region_stats.pfs0_files, 1);
        assert_eq!(
            fs::read(region_output.join("exefs/main.npdm"))?,
            b"native-exefs-test"
        );
        assert!(
            unpack_nca_region(
                &embedded,
                0x600,
                raw.len() as u64 + 1,
                &temp.path().join("invalid_region"),
                &keys,
                &AtomicBool::new(false),
            )
            .is_err()
        );
        Ok(())
    }
}
