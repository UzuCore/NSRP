//! Bounded standalone SparseStorage for the independently qualified
//! NCA3 layouts. This is an original reader of the observed
//! packed mapping records, not an imported third-party implementation.
//! Physical remapping precedes ordinary section decryption; the caller
//! must authenticate the complete resulting PFS0/IVFC image before use.

use crate::{
    crypto::nca_ctr_xcrypt_range,
    formats::nca::{NCA_XTS_HEADER_SIZE, NcaInfo, NcaSection},
    integrity::require_match,
};
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    io::{self, Read, Seek, SeekFrom},
    sync::atomic::{AtomicBool, Ordering},
};

const NODE: usize = 0x4000;
const PER_LEAF: usize = (NODE - 16) / 20;
const MAX_ENTRIES: usize = 1_000_000;
const MAX_TREE_BYTES: usize = 64 * 1024 * 1024;
const MAX_VIRTUAL_BYTES: u64 = 64 * 1024 * 1024 * 1024;

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().expect("bounded record"))
}
fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().expect("bounded record"))
}
fn check_cancel(cancel: Option<&AtomicBool>) -> Result<()> {
    ensure!(
        !cancel.is_some_and(|c| c.load(Ordering::Relaxed)),
        "operation cancelled"
    );
    Ok(())
}

#[derive(Debug, Clone, Copy)]
struct Span {
    start: u64,
    end: u64,
    physical: Option<u64>,
}

#[derive(Debug)]
pub(crate) struct SparseMap {
    spans: Vec<Span>,
    size: u64,
    physical_base: u64,
}

#[derive(Debug, Clone, Copy)]
struct SparseLayout {
    offset: u64,
    bytes: usize,
    count: usize,
    generation: u16,
    physical_base: u64,
}

// Qualified Program geometry: primary ExeFS, RomFS, companion PFS.
// Qualified compound/rights-managed Program layouts have both primary
// ExeFS and RomFS and optionally a companion PFS. Every section is mapped
// and uses ordinary plain/CTR; compression may follow any mapped slot.
fn compound_program_geometry(info: &NcaInfo) -> bool {
    info.content_type == 0
        && matches!(info.sections.len(), 2 | 3)
        && info.sections.iter().any(|s| s.index == 0)
        && info.sections.iter().any(|s| s.index == 1)
        && info.sections.iter().all(|s| {
            let at = 0x400 + s.index * 0x200;
            let fs = &info.decrypted_header[at..at + 0x200];
            matches!(s.index, 0..=2)
                && (fs[2], fs[3]) == if s.index == 1 { (0, 3) } else { (1, 2) }
                && matches!(s.encryption_type, 1 | 3)
                && fs[5] == 0
                && fs[0x100..0x140].iter().all(|&b| b == 0)
                && &fs[0x158..0x15c] == b"BKTR"
                && fs[0x1a0..0x200].iter().all(|&b| b == 0)
        })
}

fn layout(fs: &[u8], section: &NcaSection, info: &NcaInfo, nca_size: u64) -> Option<SparseLayout> {
    if fs.len() != 0x200
        || &info.decrypted_header[0x200..0x204] != b"NCA3"
        // Independently verified title-rights sparse Meta/Control and
        // three-section Program. Map and CTR data use the resolved title
        // key, including plaintext data with an encrypted map.
        || (info.rights_id.iter().any(|&x| x != 0)
            && !(compound_program_geometry(info)
                || (matches!(info.content_type, 1 | 2)
                    && info.sections.len() == 1
                    && section.index == 0)))
        || fs[5] != 0
        || !matches!(fs[4], 1 | 3)
        || fs[4] != section.encryption_type
        || fs[0x100..0x140].iter().any(|&x| x != 0)
        || fs[0x172..0x178].iter().any(|&x| x != 0)
        || fs[0x1a0..0x200].iter().any(|&x| x != 0)
        || &fs[0x158..0x15c] != b"BKTR"
        || u32_at(fs, 0x15c) != 1
        || u32_at(fs, 0x164) != 0
    {
        return None;
    }
    // Compression may follow SparseStorage for independently exercised
    // Meta PFS, Control RomFS, and primary/companion Program PFS shapes.
    // Its physical storage is the remapped section, not the original file.
    if fs[0x178..0x1a0].iter().any(|&x| x != 0) {
        let single = info.sections.len() == 1 && section.index == 0;
        let qualified = (single
            && ((info.content_type == 1 && (fs[2], fs[3]) == (1, 2))
                || (info.content_type == 2 && (fs[2], fs[3]) == (0, 3))))
            || compound_program_geometry(info);
        if !qualified {
            return None;
        }
        let mapped = header_after_sparse(fs);
        crate::ops::native_compressed::validate_standalone_compressed_layout(&mapped, section.size)
            .ok()?;
    }
    // Only fully authenticated, independently exercised logical images.
    let integrity = match (fs[2], fs[3]) {
        (1, 2) => u32_at(fs, 0x2c) == 2 && fs[8..40].iter().any(|&x| x != 0),
        (0, 3) => {
            &fs[8..12] == b"IVFC"
                && u32_at(fs, 0x10) == 32
                && fs[0xc8..0xe8].iter().any(|&x| x != 0)
        }
        _ => false,
    };
    if !integrity {
        return None;
    }
    let hash_at = 0x280 + section.index * 32;
    if info.decrypted_header[hash_at..hash_at + 32] != Sha256::digest(fs)[..] {
        return None;
    }
    let count = u32_at(fs, 0x160) as usize;
    if !(1..=MAX_ENTRIES).contains(&count) {
        return None;
    }
    let leaves = count.div_ceil(PER_LEAF);
    if leaves > (NODE - 16) / 8 {
        return None;
    }
    let bytes = (1 + leaves).checked_mul(NODE)?;
    let offset = u64_at(fs, 0x148);
    let physical_base = u64_at(fs, 0x168);
    let generation = u16::from_le_bytes(fs[0x170..0x172].try_into().ok()?);
    let declared = u64_at(&info.decrypted_header, 0x208);
    let end = physical_base
        .checked_add(offset)?
        .checked_add(bytes as u64)?;
    if bytes > MAX_TREE_BYTES
        || u64_at(fs, 0x150) != bytes as u64
        || generation == 0
        || physical_base < NCA_XTS_HEADER_SIZE as u64
        || !physical_base.is_multiple_of(0x200)
        || !offset.is_multiple_of(16)
        || offset == 0
        || declared == 0
        || end > declared
        || declared > nca_size
        || end > nca_size
        || section.size == 0
        || section.size > MAX_VIRTUAL_BYTES
    {
        return None;
    }
    Some(SparseLayout {
        offset,
        bytes,
        count,
        generation,
        physical_base,
    })
}

/// The next storage layer sees only the already remapped section. Never
/// use this descriptor to select a raw physical reader or verify its hash.
pub(crate) fn header_after_sparse(fs: &[u8]) -> [u8; 0x200] {
    let mut mapped: [u8; 0x200] = fs.try_into().expect("bounded filesystem header");
    mapped[0x148..0x178].fill(0);
    mapped
}

pub(crate) fn supports_sparse(
    fs: &[u8],
    section: &NcaSection,
    info: &NcaInfo,
    nca_size: u64,
) -> bool {
    layout(fs, section, info, nca_size).is_some()
}

/// Physical extent of a qualified sparse descriptor, including its map.
/// Virtual section offsets cannot be used for raw-file copying.
pub(crate) fn sparse_physical_extent(
    fs: &[u8],
    section: &NcaSection,
    info: &NcaInfo,
    nca_size: u64,
) -> Option<(u64, u64)> {
    let l = layout(fs, section, info, nca_size)?;
    Some((
        l.physical_base,
        l.physical_base
            .checked_add(l.offset)?
            .checked_add(l.bytes as u64)?,
    ))
}

/// Independently qualified two-slot Program update: sparse primary PFS
/// followed logically by a compressed Type4 overlay. The sparse physical
/// storage follows the raw patch extent. No rights or unknown extensions
/// are admitted by this special-case predicate.
pub(crate) fn supports_sparse_patch_exefs(info: &NcaInfo, nca_size: u64) -> bool {
    if info.content_type != 0
        || info.sections.len() != 2
        || info.rights_id.iter().any(|&b| b != 0)
        || u64_at(&info.decrypted_header, 0x208) != nca_size
    {
        return false;
    }
    let Some(primary) = info.sections.iter().find(|s| s.index == 0) else {
        return false;
    };
    let Some(overlay) = info.sections.iter().find(|s| s.index == 1) else {
        return false;
    };
    let pf = &info.decrypted_header[0x400..0x600];
    let of = &info.decrypted_header[0x600..0x800];
    pf[2..4] == [1, 2]
        && matches!(primary.encryption_type, 1 | 3)
        && pf[0x178..0x1a0].iter().all(|&b| b == 0)
        && of[2..6] == [0, 3, 4, 0]
        && overlay.encryption_type == 4
        && of[0xc8..0xe8].iter().any(|&b| b != 0)
        && of[0x148..0x178].iter().all(|&b| b == 0)
        && of[0x178..0x1a0].iter().any(|&b| b != 0)
        && of[0x1a0..0x200].iter().all(|&b| b == 0)
        && primary
            .offset
            .checked_add(primary.size)
            .is_some_and(|end| end <= overlay.offset)
        && sparse_physical_extent(pf, primary, info, nca_size).is_some_and(|(start, end)| {
            end == nca_size
                && overlay
                    .offset
                    .checked_add(overlay.size)
                    .is_some_and(|oe| oe <= start)
        })
}

/// A single authenticated sparse section can be rebuilt without moving
/// unknown companion data. Require an exact physical end and common base.
pub(crate) fn supports_sparse_rebuild(
    fs: &[u8],
    section: &NcaSection,
    info: &NcaInfo,
    nca_size: u64,
) -> bool {
    info.sections.len() == 1
        && u64_at(&info.decrypted_header, 0x208) == nca_size
        && layout(fs, section, info, nca_size).is_some_and(|l| {
            l.physical_base == section.offset
                && l.physical_base
                    .checked_add(l.offset)
                    .and_then(|at| at.checked_add(l.bytes as u64))
                    == Some(nca_size)
        })
}

/// The ordinary raw-section bound is still mandatory everywhere else.
/// Sparse virtual addresses and physical archive extents are independent.
/// Validate every physical section (including maps) together before reads.
pub(crate) fn validate_region_for_read(info: &NcaInfo, nca_size: u64) -> Result<()> {
    if &info.decrypted_header[0x200..0x204] == b"NCA2" {
        let declared = u64_at(&info.decrypted_header, 0x208);
        let mut extents = info
            .sections
            .iter()
            .map(|s| (s.offset, s.offset + s.size))
            .collect::<Vec<_>>();
        extents.sort_unstable();
        ensure!(
            declared >= NCA_XTS_HEADER_SIZE as u64
                && declared <= nca_size
                && extents
                    .first()
                    .is_some_and(|e| e.0 >= NCA_XTS_HEADER_SIZE as u64)
                && extents.last().is_some_and(|e| e.1 <= declared)
                && extents.windows(2).all(|w| w[0].1 <= w[1].0),
            "Legacy NCA2 read extent invalid"
        );
    }
    let sparse_layouts = info
        .sections
        .iter()
        .map(|section| {
            let at = 0x400 + section.index * 0x200;
            layout(
                &info.decrypted_header[at..at + 0x200],
                section,
                info,
                nca_size,
            )
        })
        .collect::<Vec<_>>();
    if sparse_layouts.iter().any(Option::is_some) {
        let declared = u64_at(&info.decrypted_header, 0x208);
        let mut physical_extents = Vec::with_capacity(info.sections.len());
        for (section, sparse) in info.sections.iter().zip(sparse_layouts) {
            let (start, size) = if let Some(l) = sparse {
                (
                    l.physical_base,
                    l.offset
                        .checked_add(l.bytes as u64)
                        .context("Sparse physical extent overflow")?,
                )
            } else {
                let at = 0x400 + section.index * 0x200;
                let fs = &info.decrypted_header[at..at + 0x200];
                ensure!(
                    fs[0x148..0x178].iter().all(|&b| b == 0),
                    "Unqualified sparse companion section"
                );
                (section.offset, section.size)
            };
            let end = start
                .checked_add(size)
                .context("NCA physical extent overflow")?;
            ensure!(
                start >= NCA_XTS_HEADER_SIZE as u64 && end <= declared && end <= nca_size,
                "NCA physical section exceeds declared archive"
            );
            physical_extents.push((start, end));
        }
        physical_extents.sort_unstable();
        require_match(
            physical_extents.windows(2).all(|w| w[0].1 <= w[1].0),
            "NCA sparse physical sections overlap",
        )?;
        return Ok(());
    }
    info.validate_region_size(nca_size)
}

impl SparseMap {
    pub(crate) fn open<R: Read + Seek>(
        reader: &mut R,
        nca_base: u64,
        nca_size: u64,
        section: &NcaSection,
        info: &NcaInfo,
        key: &[u8; 16],
        cancel: Option<&AtomicBool>,
    ) -> Result<Self> {
        check_cancel(cancel)?;
        let at = 0x400 + section.index * 0x200;
        let fs = &info.decrypted_header[at..at + 0x200];
        let l =
            layout(fs, section, info, nca_size).context("Unsupported standalone sparse layout")?;
        let tree_at = l
            .physical_base
            .checked_add(l.offset)
            .context("Sparse tree position overflow")?;
        let absolute = nca_base
            .checked_add(tree_at)
            .context("Sparse input position overflow")?;
        absolute
            .checked_add(l.bytes as u64)
            .context("Sparse tree extent overflow")?;
        reader.seek(SeekFrom::Start(absolute))?;
        let mut counter = section.counter;
        counter[4..8].copy_from_slice(&(u32::from(l.generation) << 16).to_be_bytes());
        let mut position = tree_at;
        // Read and decrypt each fixed-size tree node once. The root is
        // retained for its leaf-start index, while one leaf buffer is
        // reused for the complete table. No whole-tree allocation.
        Self::parse_nodes(
            l.count,
            section.size,
            l.offset,
            l.physical_base,
            cancel,
            |node| {
                reader.read_exact(node)?;
                nca_ctr_xcrypt_range(node, key, &counter, position)?;
                position = position
                    .checked_add(node.len() as u64)
                    .context("Sparse node position overflow")?;
                Ok(())
            },
        )
    }

    #[cfg(test)]
    fn parse(
        tree: &[u8],
        count: usize,
        size: u64,
        physical_limit: u64,
        physical_base: u64,
        cancel: Option<&AtomicBool>,
    ) -> Result<Self> {
        let leaves = count.div_ceil(PER_LEAF);
        ensure!(
            leaves <= (NODE - 16) / 8 && tree.len() == (1 + leaves) * NODE,
            "Unsupported sparse tree extent"
        );
        let mut input = tree;
        Self::parse_nodes(count, size, physical_limit, physical_base, cancel, |node| {
            input.read_exact(node)?;
            Ok(())
        })
    }

    fn parse_nodes(
        count: usize,
        size: u64,
        physical_limit: u64,
        physical_base: u64,
        cancel: Option<&AtomicBool>,
        mut read_node: impl FnMut(&mut [u8]) -> Result<()>,
    ) -> Result<Self> {
        check_cancel(cancel)?;
        ensure!(
            (1..=MAX_ENTRIES).contains(&count) && size > 0 && size <= MAX_VIRTUAL_BYTES,
            "Invalid sparse mapping size"
        );
        let leaves = count.div_ceil(PER_LEAF);
        ensure!(
            leaves <= (NODE - 16) / 8 && (1 + leaves) * NODE <= MAX_TREE_BYTES,
            "Unsupported sparse tree extent"
        );
        let mut root = [0u8; NODE];
        read_node(&mut root)?;
        require_match(
            u32_at(&root, 0) == 0
                && u32_at(&root, 4) as usize == leaves
                && u64_at(&root, 8) == size,
            "Sparse mapping root extent mismatch",
        )?;
        let mut leaf_buffer = [0u8; NODE];
        let mut spans: Vec<Span> = Vec::new();
        let mut leaf_start = 0;
        for index in 0..leaves {
            check_cancel(cancel)?;
            read_node(&mut leaf_buffer)?;
            let leaf = &leaf_buffer[..];
            let n = (count - index * PER_LEAF).min(PER_LEAF);
            let leaf_end = u64_at(leaf, 8);
            require_match(
                u32_at(leaf, 0) as usize == index
                    && u32_at(leaf, 4) as usize == n
                    && leaf_end > leaf_start
                    && leaf_end <= size
                    && u64_at(&root, 16 + index * 8) == leaf_start,
                "Sparse mapping leaf extent mismatch",
            )?;
            for i in 0..n {
                check_cancel(cancel)?;
                let record = 16 + i * 20;
                let start = u64_at(leaf, record);
                let physical = u64_at(leaf, record + 8);
                let storage = u32_at(leaf, record + 16);
                let end = if i + 1 < n {
                    u64_at(leaf, record + 20)
                } else {
                    leaf_end
                };
                require_match(
                    (i != 0 || start == leaf_start)
                        && start < end
                        && end <= leaf_end
                        && spans.last().is_none_or(|p| p.end == start)
                        && storage <= 1
                        && physical <= i64::MAX as u64,
                    "Sparse mapping entry mismatch",
                )?;
                let physical = if storage == 0 {
                    require_match(
                        physical
                            .checked_add(end - start)
                            .is_some_and(|p| p <= physical_limit),
                        "Sparse mapping aliases metadata or exceeds data region",
                    )?;
                    Some(physical)
                } else {
                    None
                };
                // Coalesce contiguous physical spans and consecutive
                // holes. A read never needs to seek for every tiny record.
                if let Some(last) = spans.last_mut()
                    && last.end == start
                    && match (last.physical, physical) {
                        (None, None) => true,
                        (Some(p), Some(q)) => p.checked_add(last.end - last.start) == Some(q),
                        _ => false,
                    }
                {
                    last.end = end;
                } else {
                    // Allocate for the compacted spans actually needed,
                    // not the potentially million-record source table.
                    spans
                        .try_reserve(1)
                        .context("Sparse mapping allocation failed")?;
                    spans.push(Span {
                        start,
                        end,
                        physical,
                    });
                }
            }
            leaf_start = leaf_end;
        }
        require_match(
            leaf_start == size
                && spans.first().is_some_and(|s| s.start == 0)
                && spans.last().is_some_and(|s| s.end == size),
            "Sparse mapping coverage mismatch",
        )?;
        if spans.len() <= spans.capacity() / 2 {
            spans.shrink_to_fit();
        }
        Ok(Self {
            spans,
            size,
            physical_base,
        })
    }

    /// Read one validated raw span, zero-filling holes. The higher layer
    /// applies any ordinary section transform using the virtual position.
    pub(crate) fn read_raw<R: Read + Seek>(
        &self,
        reader: &mut R,
        reader_at: &mut Option<u64>,
        span_hint: &mut usize,
        nca_base: u64,
        position: u64,
        buf: &mut [u8],
    ) -> io::Result<usize> {
        if position >= self.size || buf.is_empty() {
            return Ok(0);
        }
        // Mapping tables are immutable and can be shared by workers. Each
        // reader owns its own hint; arbitrary seeks fall back to binary search.
        let i = crate::ops::native_bktr::span_index(
            &self.spans,
            position,
            self.size,
            span_hint,
            |span| span.start,
        )?;
        let span = &self.spans[i];
        if position >= span.end {
            return Err(io::Error::other("Sparse map gap"));
        }
        let n = (span.end - position).min(buf.len() as u64) as usize;
        if let Some(p) = span.physical {
            let at = nca_base
                .checked_add(self.physical_base)
                .and_then(|v| v.checked_add(p))
                .and_then(|v| v.checked_add(position - span.start))
                .ok_or_else(|| io::Error::other("Sparse read overflow"))?;
            // The caller owns this physical reader exclusively. Invalidate
            // on partial reads/errors, but do not seek for contiguous spans.
            if reader_at.take() != Some(at) {
                reader.seek(SeekFrom::Start(at))?;
            }
            reader.read_exact(&mut buf[..n])?;
            *reader_at = at.checked_add(n as u64);
        } else {
            buf[..n].fill(0);
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        formats::nca::read_extraction_header,
        keys::KeySet,
        ops::{
            native_fs::unpack_nca_selected,
            native_meta::{SectionReader, read_cnmt_from_nca_bytes, read_cnmt_from_nca_region},
        },
    };
    use std::{fs, io::Cursor, path::Path};
    fn compare_tree(out: &Path, reference: &Path) -> Result<usize> {
        fn tree(root: &Path) -> Result<std::collections::BTreeMap<std::path::PathBuf, [u8; 32]>> {
            let mut m = std::collections::BTreeMap::new();
            for f in walkdir::WalkDir::new(root).follow_links(false) {
                let f = f?;
                if f.file_type().is_file() {
                    let mut file = fs::File::open(f.path())?;
                    let mut digest = Sha256::new();
                    io::copy(&mut file, &mut digest)?;
                    m.insert(
                        f.path().strip_prefix(root)?.to_path_buf(),
                        digest.finalize().into(),
                    );
                }
            }
            Ok(m)
        }
        let expected = tree(reference)?;
        assert!(!expected.is_empty());
        assert_eq!(tree(out)?, expected);
        Ok(expected.len())
    }

    #[test]
    #[ignore = "Stage2200 independent compound sparse and title-rights fixtures"]
    fn stage2040_sparse_program_and_rights_managed_matrix() -> Result<()> {
        use crate::ops::{
            native_cnmt_edit::try_repack_standard_cnmt, native_fs::unpack_nca,
            native_nca_builder::repack_nca,
        };
        let qa = std::env::current_dir()?.join("_qa");
        let root = qa.join("stage2200");
        let program = root.join("sparse_program");
        let keys = KeySet::load(&program.join("synthetic.keys"), None)?;
        let cancel = AtomicBool::new(false);
        let tmp = tempfile::tempdir()?;
        let save = |path: &Path, name: &str| -> Result<()> {
            if let Some(dir) = std::env::var_os("NSRP_STAGE2040_OUTPUT") {
                let dst = std::path::PathBuf::from(dir).join(format!("{name}.nca"));
                ensure!(!dst.exists(), "Test export already exists");
                fs::copy(path, dst)?;
            }
            Ok(())
        };
        let mut outputs = 0;
        for name in [
            "rom-mapped",
            "primary-mapped",
            "companion-mapped",
            "all-mapped",
            "relocated",
            "mixed",
        ] {
            let source = program.join(format!("{name}.nca"));
            let original = fs::read(&source)?;
            let reference = program.join(name);
            let generic = tmp.path().join(format!("{name}-generic"));
            assert_eq!(unpack_nca(&source, &generic, &keys, &cancel)?.total(), 9);
            for part in ["section0", "romfs", "section2"] {
                compare_tree(&generic.join(part), &reference.join(part))?;
            }
            for (mode, rom, exe) in [
                ("rom", true, false),
                ("exe", false, true),
                ("both", true, true),
            ] {
                let selected = tmp.path().join(format!("{name}-{mode}-selected"));
                assert_eq!(
                    unpack_nca_selected(&source, &selected, &keys, &cancel, true, true)?.total(),
                    7
                );
                compare_tree(&selected.join("exefs"), &reference.join("section0"))?;
                compare_tree(&selected.join("romfs"), &reference.join("romfs"))?;
                if rom {
                    fs::write(selected.join("romfs/a.txt"), b"Stage2200 modified RomFS")?;
                }
                if exe {
                    fs::write(selected.join("exefs/main"), b"Stage2200 modified ExeFS")?;
                }
                let edited = tmp.path().join(format!("{name}-{mode}.nca"));
                repack_nca(
                    &source,
                    rom.then(|| selected.join("romfs")).as_deref(),
                    exe.then(|| selected.join("exefs")).as_deref(),
                    &edited,
                    &keys,
                    &cancel,
                )?;
                let verified = tmp.path().join(format!("{name}-{mode}-verified"));
                assert_eq!(unpack_nca(&edited, &verified, &keys, &cancel)?.total(), 9);
                compare_tree(&verified.join("romfs"), &selected.join("romfs"))?;
                compare_tree(&verified.join("section0"), &selected.join("exefs"))?;
                compare_tree(&verified.join("section2"), &reference.join("section2"))?;
                let info = read_extraction_header(&fs::read(&edited)?, &keys)?;
                assert!(info.sections.iter().all(|s| {
                    info.decrypted_header[0x548 + s.index * 0x200..0x578 + s.index * 0x200]
                        .iter()
                        .all(|&b| b == 0)
                }));
                assert_eq!(fs::read(&source)?, original);
                assert!(
                    repack_nca(
                        &source,
                        None,
                        Some(&selected.join("exefs")),
                        &edited,
                        &keys,
                        &cancel
                    )
                    .is_err()
                );
                save(&edited, &format!("{name}-{mode}"))?;
                outputs += 1;
            }
            let info = read_extraction_header(&original, &keys)?;
            for section in &info.sections {
                let at = 0x400 + section.index * 0x200;
                let header = &info.decrypted_header[at..at + 0x200];
                let mut bad = original.clone();
                let offset = if let Some((physical, _)) =
                    sparse_physical_extent(header, section, &info, original.len() as u64)
                {
                    physical + u64_at(header, 0x148)
                } else {
                    section.offset + u64_at(header, if section.index == 1 { 0x18 } else { 0x30 })
                };
                bad[offset as usize] ^= 1;
                let badpath = tmp.path().join(format!("{name}-bad-{}.nca", section.index));
                fs::write(&badpath, bad)?;
                let dest = tmp
                    .path()
                    .join(format!("{name}-bad-edit-{}.nca", section.index));
                assert!(
                    repack_nca(
                        &badpath,
                        None,
                        Some(&reference.join("section0")),
                        &dest,
                        &keys,
                        &cancel
                    )
                    .is_err()
                );
                assert!(!dest.exists());
            }
            println!("STAGE2040_PROGRAM {name} edited_modes=3 corrupt_slots_rejected=3");
        }
        let amb = tmp.path().join("ambiguous.nca");
        assert!(
            repack_nca(
                &program.join("ambiguous.nca"),
                None,
                Some(&program.join("ambiguous/section0")),
                &amb,
                &keys,
                &cancel
            )
            .is_err()
        );
        assert!(!amb.exists());
        let stopped = tmp.path().join("cancelled.nca");
        assert!(
            repack_nca(
                &program.join("all-mapped.nca"),
                None,
                Some(&program.join("all-mapped/section0")),
                &stopped,
                &keys,
                &AtomicBool::new(true)
            )
            .is_err()
        );
        assert!(!stopped.exists());
        let rights = root.join("rights_sparse");
        let inert = tmp.path().join("hactoolnet.exe");
        fs::write(&inert, b"inert test helper - must never execute")?;
        let keys = KeySet::load(
            &rights.join("synthetic.keys"),
            Some(&rights.join("title.keys")),
        )?;
        let mut wrong = keys.clone();
        for key in wrong.title.values_mut() {
            key.fill(0x99);
        }
        let missing = KeySet::load(&rights.join("synthetic.keys"), None)?;
        for (name, part) in [
            ("metadata_ctr-ctr", "section0"),
            ("metadata_plain-plain", "section0"),
            ("control_plain-ctr", "romfs"),
            ("control_plain-plain", "romfs"),
        ] {
            let source = rights.join(format!("{name}.nca"));
            let original = fs::read(&source)?;
            let reference = rights.join(name);
            let generic = tmp.path().join(format!("{name}-generic"));
            unpack_nca(&source, &generic, &keys, &cancel)?;
            compare_tree(&generic.join(part), &reference)?;
            // Exercise the production compatibility entry points too. The
            // intentionally non-executable helper proves the native route
            // is sufficient even when optional compatibility is enabled.
            let prod = rights.join("synthetic.keys");
            let wrapper = tmp.path().join(format!("{name}-wrapper"));
            if part == "section0" {
                let info = crate::ops::cnmt::parse_cnmt_nca_file(
                    &source,
                    "fixture.cnmt.nca",
                    &wrapper,
                    &inert,
                    &prod,
                    &cancel,
                )?;
                assert_eq!(info.raw, read_cnmt_from_nca_bytes(&original, &keys)?);
                assert!(!wrapper.exists());
            } else {
                crate::ops::cnmt::extract_control_romfs(&source, &wrapper, &inert, &prod, &cancel)?;
                compare_tree(&wrapper, &reference)?;
            }
            for (label, keyset) in [("wrong", &wrong), ("missing", &missing)] {
                let dest = tmp.path().join(format!("{name}-{label}"));
                assert!(unpack_nca(&source, &dest, keyset, &cancel).is_err());
                assert!(!dest.exists());
            }
            let edited = tmp.path().join(format!("{name}-edited.nca"));
            if part == "section0" {
                let cnmt = read_cnmt_from_nca_bytes(&original, &keys)?;
                let requested =
                    fs::read(qa.join("stage334_metadata_edit_reference/requested.cnmt"))?;
                let expected = fs::read(qa.join("stage334_metadata_edit_reference/expected.cnmt"))?;
                let unchanged = tmp.path().join(format!("{name}-unchanged.nca"));
                assert!(try_repack_standard_cnmt(
                    &source, &cnmt, &cnmt, &unchanged, &keys, &cancel
                )?);
                assert_eq!(fs::read(&unchanged)?, original);
                assert!(try_repack_standard_cnmt(
                    &source, &cnmt, &requested, &edited, &keys, &cancel
                )?);
                assert_eq!(
                    read_cnmt_from_nca_bytes(&fs::read(&edited)?, &keys)?,
                    expected
                );
            } else {
                let input = generic.join("romfs");
                fs::write(input.join("stage2200.txt"), b"Stage2200 Control edit")?;
                repack_nca(&source, Some(&input), None, &edited, &keys, &cancel)?;
                let out = tmp.path().join(format!("{name}-verified"));
                unpack_nca(&edited, &out, &keys, &cancel)?;
                compare_tree(&out.join("romfs"), &input)?;
            }
            let before = read_extraction_header(&original, &keys)?;
            let after = read_extraction_header(&fs::read(&edited)?, &keys)?;
            assert_eq!(before.rights_id, after.rights_id);
            assert_eq!(fs::read(&source)?, original);
            save(&edited, &format!("{name}-edited"))?;
            outputs += 1;
            println!(
                "STAGE2040_RIGHTS {name} exact=true edited=true wrong_and_missing_keys_rejected=true"
            );
        }
        assert_eq!(outputs, 22);
        Ok(())
    }

    #[test]
    #[ignore = "Stage2200 independently extracted compound Meta fixtures"]
    fn stage2080_sparse_compressed_metadata_reference() -> Result<()> {
        use crate::ops::{native_cnmt_edit::try_repack_standard_cnmt, native_fs::unpack_nca};
        let qa = std::env::current_dir()?.join("_qa");
        let root = qa.join("stage2200/compound_probe");
        let keys_path = root.join("synthetic.keys");
        let keys = KeySet::load(&keys_path, None)?;
        let tmp = tempfile::tempdir()?;
        let cancel = AtomicBool::new(false);
        let inert = tmp.path().join("hactoolnet.exe");
        fs::write(&inert, b"inert test helper - must never execute")?;
        let requested = fs::read(qa.join("stage334_metadata_edit_reference/requested.cnmt"))?;
        let expected = fs::read(qa.join("stage334_metadata_edit_reference/expected.cnmt"))?;
        for name in ["compound-plain", "compound-ctr"] {
            let source = root.join(format!("{name}.nca"));
            let original = fs::read(&source)?;
            let reference = root.join(name);
            let cnmt = fs::read(reference.join("fixture.cnmt"))?;
            let info = read_extraction_header(&original, &keys)?;
            let section = &info.sections[0];
            let fs_at = 0x400 + section.index * 0x200;
            let header = &info.decrypted_header[fs_at..fs_at + 0x200];
            assert!(supports_sparse_rebuild(
                header,
                section,
                &info,
                original.len() as u64
            ));
            assert!(
                crate::ops::native_compressed::validate_standalone_compressed_layout(
                    header,
                    section.size
                )
                .is_err()
            );
            assert_eq!(read_cnmt_from_nca_bytes(&original, &keys)?, cnmt);
            let wrapper = tmp.path().join(format!("{name}-wrapper"));
            let parsed = crate::ops::cnmt::parse_cnmt_nca_file(
                &source,
                "fixture.cnmt.nca",
                &wrapper,
                &inert,
                &keys_path,
                &cancel,
            )?;
            assert_eq!(parsed.raw, cnmt);
            assert!(!wrapper.exists());
            let unpack = tmp.path().join(format!("{name}-unpack"));
            assert_eq!(unpack_nca(&source, &unpack, &keys, &cancel)?.total(), 2);
            compare_tree(&unpack.join("section0"), &reference)?;
            let unchanged = tmp.path().join(format!("{name}-same.nca"));
            assert!(try_repack_standard_cnmt(
                &source, &cnmt, &cnmt, &unchanged, &keys, &cancel
            )?);
            assert_eq!(fs::read(&unchanged)?, original);
            let edited = tmp.path().join(format!("{name}-edited.nca"));
            assert!(try_repack_standard_cnmt(
                &source, &cnmt, &requested, &edited, &keys, &cancel
            )?);
            assert_eq!(
                read_cnmt_from_nca_bytes(&fs::read(&edited)?, &keys)?,
                expected
            );
            let verified = tmp.path().join(format!("{name}-verified"));
            unpack_nca(&edited, &verified, &keys, &cancel)?;
            assert_eq!(fs::read(verified.join("section0/fixture.cnmt"))?, expected);
            assert_eq!(
                fs::read(verified.join("section0/payload.bin"))?,
                fs::read(reference.join("payload.bin"))?
            );
            let map_at = u64_at(header, 0x168) + u64_at(header, 0x148);
            for (label, offset) in [("map", map_at), ("data", u64_at(header, 0x168))] {
                let mut damaged = original.clone();
                damaged[offset as usize] ^= 0x80;
                let bad = tmp.path().join(format!("{name}-{label}.nca"));
                fs::write(&bad, &damaged)?;
                assert!(read_cnmt_from_nca_bytes(&damaged, &keys).is_err());
                let dest = tmp.path().join(format!("{name}-{label}-edited.nca"));
                assert!(
                    try_repack_standard_cnmt(&bad, &cnmt, &requested, &dest, &keys, &cancel)
                        .is_err()
                );
                assert!(!dest.exists());
            }
            assert_eq!(fs::read(&source)?, original);
            if let Some(dir) = std::env::var_os("NSRP_STAGE2080_OUTPUT") {
                let dst = std::path::PathBuf::from(dir).join(format!("{name}.nca"));
                ensure!(!dst.exists(), "Test export already exists");
                fs::copy(&edited, dst)?;
            }
            println!(
                "STAGE2080_COMPOUND {name} exact=true edited=true unchanged=true corrupt_map_and_data_rejected=true"
            );
        }
        Ok(())
    }

    #[test]
    #[ignore = "Stage2400 independently generated compound Program/Control fixtures"]
    fn stage2240_compound_program_control_rights_matrix() -> Result<()> {
        use crate::ops::{native_fs::unpack_nca, native_nca_builder::repack_nca};
        let root = std::env::current_dir()?.join("_qa/stage2400/compound");
        let prod = root.join("synthetic.keys");
        let keys = KeySet::load(&prod, Some(&root.join("title.keys")))?;
        let missing = KeySet::load(&prod, None)?;
        let mut wrong = keys.clone();
        for key in wrong.title.values_mut() {
            key.fill(0x99);
        }
        let cancel = AtomicBool::new(false);
        let tmp = tempfile::tempdir()?;
        let inert = tmp.path().join("hactoolnet.exe");
        fs::write(&inert, b"inert test helper - never execute")?;
        let export = |path: &Path, name: &str| -> Result<()> {
            if let Some(dir) = std::env::var_os("NSRP_STAGE2240_OUTPUT") {
                let dst = std::path::PathBuf::from(dir).join(format!("{name}.nca"));
                ensure!(!dst.exists(), "Test export already exists");
                fs::copy(path, dst)?;
            }
            Ok(())
        };
        for name in [
            "control-free-plain",
            "control-free-ctr",
            "control-rights-plain",
            "control-rights-ctr",
        ] {
            let source = root.join(format!("{name}.nca"));
            let raw = fs::read(&source)?;
            let reference = root.join(name).join("romfs");
            let out = tmp.path().join(name);
            crate::ops::cnmt::extract_control_romfs(&source, &out, &inert, &prod, &cancel)?;
            assert_eq!(compare_tree(&out, &reference)?, 3);
            fs::write(out.join("stage2400.bin"), vec![0x6b; 160_003])?;
            let edited = tmp.path().join(format!("{name}.nca"));
            repack_nca(&source, Some(&out), None, &edited, &keys, &cancel)?;
            let verify = tmp.path().join(format!("{name}-verify"));
            assert_eq!(unpack_nca(&edited, &verify, &keys, &cancel)?.total(), 4);
            compare_tree(&verify.join("romfs"), &out)?;
            let original = read_extraction_header(&raw, &keys)?;
            let rebuilt = read_extraction_header(&fs::read(&edited)?, &keys)?;
            assert_eq!(original.rights_id, rebuilt.rights_id);
            assert!(
                rebuilt.decrypted_header[0x548..0x578]
                    .iter()
                    .all(|&b| b == 0)
            );
            let fs_header = &original.decrypted_header[0x400..0x600];
            for offset in [
                u64_at(fs_header, 0x168),
                u64_at(fs_header, 0x168) + u64_at(fs_header, 0x148),
            ] {
                let mut bad = raw.clone();
                bad[offset as usize] ^= 0x80;
                let badpath = tmp.path().join(format!("{name}-bad.nca"));
                fs::write(&badpath, bad)?;
                let dest = tmp.path().join(format!("{name}-reject.nca"));
                let err =
                    repack_nca(&badpath, Some(&out), None, &dest, &keys, &cancel).unwrap_err();
                assert!(crate::integrity::is_mismatch(&err), "{err:#}");
                assert!(!dest.exists());
            }
            if name.contains("-rights-") {
                for keyset in [&wrong, &missing] {
                    let dest = tmp.path().join(format!("{name}-key-reject.nca"));
                    assert!(repack_nca(&source, Some(&out), None, &dest, keyset, &cancel).is_err());
                    assert!(!dest.exists());
                }
            }
            assert_eq!(fs::read(&source)?, raw);
            export(&edited, name)?;
            println!("STAGE2240_CONTROL {name} exact=true edited=true corruption_rejected=2");
        }
        for name in [
            "program-rights-plain-normal",
            "program-rights-ctr-normal",
            "program-rights-plain-compressed",
            "program-rights-ctr-compressed",
            "program-free-plain-compressed",
            "program-free-ctr-compressed",
        ] {
            let source = root.join(format!("{name}.nca"));
            let raw = fs::read(&source)?;
            let reference = root.join(name);
            let generic = tmp.path().join(format!("{name}-generic"));
            assert_eq!(unpack_nca(&source, &generic, &keys, &cancel)?.total(), 11);
            for part in ["section0", "section2", "romfs"] {
                compare_tree(&generic.join(part), &reference.join(part))?;
            }
            let original = read_extraction_header(&raw, &keys)?;
            for (mode, rom, exe) in [
                ("rom", true, false),
                ("exe", false, true),
                ("both", true, true),
            ] {
                let work = tmp.path().join(format!("{name}-{mode}-selected"));
                assert_eq!(
                    unpack_nca_selected(&source, &work, &keys, &cancel, true, true)?.total(),
                    8
                );
                compare_tree(&work.join("exefs"), &reference.join("section0"))?;
                compare_tree(&work.join("romfs"), &reference.join("romfs"))?;
                if rom {
                    fs::write(work.join("romfs/a.txt"), b"Stage2400 RomFS edit")?;
                }
                if exe {
                    fs::write(work.join("exefs/main"), b"Stage2400 ExeFS edit")?;
                }
                let edited = tmp.path().join(format!("{name}-{mode}.nca"));
                repack_nca(
                    &source,
                    rom.then(|| work.join("romfs")).as_deref(),
                    exe.then(|| work.join("exefs")).as_deref(),
                    &edited,
                    &keys,
                    &cancel,
                )?;
                let verify = tmp.path().join(format!("{name}-{mode}-verify"));
                assert_eq!(unpack_nca(&edited, &verify, &keys, &cancel)?.total(), 11);
                compare_tree(&verify.join("section0"), &work.join("exefs"))?;
                compare_tree(&verify.join("romfs"), &work.join("romfs"))?;
                compare_tree(&verify.join("section2"), &reference.join("section2"))?;
                let rebuilt = read_extraction_header(&fs::read(&edited)?, &keys)?;
                assert_eq!(original.rights_id, rebuilt.rights_id);
                for section in &rebuilt.sections {
                    let at = 0x400 + section.index * 0x200;
                    assert!(
                        rebuilt.decrypted_header[at + 0x148..at + 0x178]
                            .iter()
                            .all(|&b| b == 0)
                    );
                }
                if name.ends_with("-compressed") {
                    assert_eq!(
                        &original.decrypted_header[0x978..0x9a0],
                        &rebuilt.decrypted_header[0x978..0x9a0],
                        "Untouched companion compression descriptor changed"
                    );
                }
                assert!(
                    repack_nca(
                        &source,
                        None,
                        Some(&work.join("exefs")),
                        &edited,
                        &keys,
                        &cancel
                    )
                    .is_err()
                );
                export(&edited, &format!("{name}-{mode}"))?;
            }
            for section in &original.sections {
                let at = 0x400 + section.index * 0x200;
                let f = &original.decrypted_header[at..at + 0x200];
                for offset in [u64_at(f, 0x168), u64_at(f, 0x168) + u64_at(f, 0x148)] {
                    let mut bad = raw.clone();
                    bad[offset as usize] ^= 0x80;
                    let badpath = tmp.path().join(format!("{name}-bad.nca"));
                    fs::write(&badpath, bad)?;
                    let dest = tmp.path().join(format!("{name}-rejected.nca"));
                    let err = repack_nca(
                        &badpath,
                        None,
                        Some(&reference.join("section0")),
                        &dest,
                        &keys,
                        &cancel,
                    )
                    .unwrap_err();
                    assert!(crate::integrity::is_mismatch(&err), "{err:#}");
                    assert!(!dest.exists());
                }
            }
            if name.contains("-rights-") {
                for keyset in [&wrong, &missing] {
                    let dest = tmp.path().join(format!("{name}-key-rejected.nca"));
                    assert!(
                        repack_nca(
                            &source,
                            None,
                            Some(&reference.join("section0")),
                            &dest,
                            keyset,
                            &cancel
                        )
                        .is_err()
                    );
                    assert!(!dest.exists());
                }
            }
            assert_eq!(fs::read(&source)?, raw);
            println!("STAGE2240_PROGRAM {name} exact=true edits=3 corrupt_sections_rejected=6");
        }
        assert_eq!(fs::read(&inert)?, b"inert test helper - never execute");
        Ok(())
    }

    #[test]
    #[ignore = "independent Stage2600 all-layer compressed sparse fixtures"]
    fn stage2480_compound_all_layers_and_rights_metadata() -> Result<()> {
        use crate::ops::{
            native_cnmt_edit::try_repack_standard_cnmt, native_fs::unpack_nca,
            native_nca_builder::repack_nca,
        };
        let qa = std::env::current_dir()?.join("_qa");
        let root = qa.join("stage2600/compound");
        let prod = root.join("synthetic.keys");
        let keys = KeySet::load(&prod, Some(&root.join("title.keys")))?;
        let missing = KeySet::load(&prod, None)?;
        let mut wrong = keys.clone();
        for key in wrong.title.values_mut() {
            key.fill(0x99);
        }
        let tmp = tempfile::tempdir()?;
        let cancel = AtomicBool::new(false);
        let inert = tmp.path().join("hactoolnet.exe");
        fs::write(&inert, b"inert - native must succeed")?;
        let export = |p: &Path, name: &str| -> Result<()> {
            if let Some(dir) = std::env::var_os("NSRP_STAGE2480_OUTPUT") {
                let dst = std::path::PathBuf::from(dir).join(format!("{name}.nca"));
                ensure!(!dst.exists(), "test export exists");
                fs::copy(p, dst)?;
            }
            Ok(())
        };
        for name in ["meta-rights-plain", "meta-rights-ctr"] {
            let source = root.join(format!("{name}.nca"));
            let raw = fs::read(&source)?;
            let reference = root.join(name).join("section0");
            let cnmt = fs::read(reference.join("fixture.cnmt"))?;
            let requested = fs::read(qa.join("stage334_metadata_edit_reference/requested.cnmt"))?;
            let expected = fs::read(qa.join("stage334_metadata_edit_reference/expected.cnmt"))?;
            assert_eq!(read_cnmt_from_nca_bytes(&raw, &keys)?, cnmt);
            let wrapper = tmp.path().join(format!("{name}-wrapper"));
            let parsed = crate::ops::cnmt::parse_cnmt_nca_file(
                &source,
                "fixture.cnmt.nca",
                &wrapper,
                &inert,
                &prod,
                &cancel,
            )?;
            assert_eq!(parsed.raw, cnmt);
            assert!(!wrapper.exists());
            let same = tmp.path().join(format!("{name}-same.nca"));
            assert!(try_repack_standard_cnmt(
                &source, &cnmt, &cnmt, &same, &keys, &cancel
            )?);
            assert_eq!(fs::read(same)?, raw);
            let edited = tmp.path().join(format!("{name}-edited.nca"));
            assert!(try_repack_standard_cnmt(
                &source, &cnmt, &requested, &edited, &keys, &cancel
            )?);
            let rebuilt = fs::read(&edited)?;
            assert_eq!(read_cnmt_from_nca_bytes(&rebuilt, &keys)?, expected);
            assert_eq!(
                read_extraction_header(&rebuilt, &keys)?.rights_id,
                read_extraction_header(&raw, &keys)?.rights_id
            );
            let out = tmp.path().join(format!("{name}-unpacked"));
            unpack_nca(&edited, &out, &keys, &cancel)?;
            assert_eq!(
                fs::read(out.join("section0/payload.bin"))?,
                fs::read(reference.join("payload.bin"))?
            );
            for keyset in [&wrong, &missing] {
                assert!(read_cnmt_from_nca_bytes(&raw, keyset).is_err());
                let reject = tmp.path().join(format!("{name}-reject.nca"));
                assert!(
                    try_repack_standard_cnmt(&source, &cnmt, &requested, &reject, keyset, &cancel)
                        .is_err()
                );
                assert!(!reject.exists());
            }
            let info = read_extraction_header(&raw, &keys)?;
            let f = &info.decrypted_header[0x400..0x600];
            for offset in [u64_at(f, 0x168), u64_at(f, 0x168) + u64_at(f, 0x148)] {
                let mut bad = raw.clone();
                bad[offset as usize] ^= 0x80;
                assert!(read_cnmt_from_nca_bytes(&bad, &keys).is_err());
            }
            assert_eq!(fs::read(&source)?, raw);
            export(&edited, name)?;
            println!(
                "STAGE2480_META {name} edited=true unchanged_exact=true keys_and_corruption_rejected=true"
            );
        }
        for slots in [2, 3] {
            for rights in ["free", "rights"] {
                for crypt in ["plain", "ctr"] {
                    let name = format!("program-{slots}-{rights}-{crypt}");
                    let source = root.join(format!("{name}.nca"));
                    let raw = fs::read(&source)?;
                    let original = read_extraction_header(&raw, &keys)?;
                    let reference = root.join(&name);
                    let generic = tmp.path().join(format!("{name}-generic"));
                    let stats = unpack_nca(&source, &generic, &keys, &cancel)?;
                    assert_eq!(stats.total(), if slots == 2 { 7 } else { 10 });
                    let primary = if slots == 2 { "exefs" } else { "section0" };
                    compare_tree(&generic.join(primary), &reference.join("section0"))?;
                    compare_tree(&generic.join("romfs"), &reference.join("romfs"))?;
                    if slots == 3 {
                        compare_tree(&generic.join("section2"), &reference.join("section2"))?;
                    }
                    for (mode, rom, exe) in [
                        ("rom", true, false),
                        ("exe", false, true),
                        ("both", true, true),
                    ] {
                        let work = tmp.path().join(format!("{name}-{mode}-selected"));
                        unpack_nca_selected(&source, &work, &keys, &cancel, true, true)?;
                        compare_tree(&work.join("romfs"), &reference.join("romfs"))?;
                        compare_tree(&work.join("exefs"), &reference.join("section0"))?;
                        if rom {
                            fs::write(work.join("romfs/stage2600.bin"), b"Stage2600 RomFS edit")?;
                        }
                        if exe {
                            fs::write(work.join("exefs/main"), b"Stage2600 ExeFS edit")?;
                        }
                        let edited = tmp.path().join(format!("{name}-{mode}.nca"));
                        repack_nca(
                            &source,
                            rom.then(|| work.join("romfs")).as_deref(),
                            exe.then(|| work.join("exefs")).as_deref(),
                            &edited,
                            &keys,
                            &cancel,
                        )?;
                        let verified = tmp.path().join(format!("{name}-{mode}-verified"));
                        unpack_nca(&edited, &verified, &keys, &cancel)?;
                        compare_tree(&verified.join(primary), &work.join("exefs"))?;
                        compare_tree(&verified.join("romfs"), &work.join("romfs"))?;
                        if slots == 3 {
                            compare_tree(&verified.join("section2"), &reference.join("section2"))?;
                        }
                        let rebuilt = read_extraction_header(&fs::read(&edited)?, &keys)?;
                        assert_eq!(rebuilt.rights_id, original.rights_id);
                        if !rom {
                            assert_eq!(
                                &original.decrypted_header[0x778..0x7a0],
                                &rebuilt.decrypted_header[0x778..0x7a0]
                            );
                        }
                        if slots == 3 {
                            assert_eq!(
                                &original.decrypted_header[0x978..0x9a0],
                                &rebuilt.decrypted_header[0x978..0x9a0]
                            );
                        }
                        // The normalized, non-sparse archive must remain
                        // editable: no one-shot write-only supported shape.
                        if mode == "exe" {
                            let second = tmp.path().join(format!("{name}-second.nca"));
                            fs::write(work.join("romfs/stage2600.bin"), b"Stage2600 RomFS edit")?;
                            repack_nca(
                                &edited,
                                Some(&work.join("romfs")),
                                None,
                                &second,
                                &keys,
                                &cancel,
                            )?;
                            let readback = tmp.path().join(format!("{name}-second-verify"));
                            unpack_nca(&second, &readback, &keys, &cancel)?;
                            compare_tree(&readback.join("romfs"), &work.join("romfs"))?;
                            compare_tree(&readback.join(primary), &work.join("exefs"))?;
                            export(&second, &format!("{name}-second"))?;
                        }
                        export(&edited, &format!("{name}-{mode}"))?;
                    }
                    for section in &original.sections {
                        let at = 0x400 + section.index * 0x200;
                        let f = &original.decrypted_header[at..at + 0x200];
                        for offset in [u64_at(f, 0x168), u64_at(f, 0x168) + u64_at(f, 0x148)] {
                            let mut bad = raw.clone();
                            bad[offset as usize] ^= 0x80;
                            let path = tmp.path().join(format!("{name}-bad.nca"));
                            fs::write(&path, bad)?;
                            let dest = tmp.path().join(format!("{name}-reject.nca"));
                            let err = repack_nca(
                                &path,
                                None,
                                Some(&reference.join("section0")),
                                &dest,
                                &keys,
                                &cancel,
                            )
                            .unwrap_err();
                            assert!(crate::integrity::is_mismatch(&err), "{err:#}");
                            assert!(!dest.exists());
                        }
                    }
                    if rights == "rights" {
                        for keyset in [&wrong, &missing] {
                            let dest = tmp.path().join(format!("{name}-key-reject.nca"));
                            assert!(
                                repack_nca(
                                    &source,
                                    None,
                                    Some(&reference.join("section0")),
                                    &dest,
                                    keyset,
                                    &cancel
                                )
                                .is_err()
                            );
                            assert!(!dest.exists());
                        }
                    }
                    assert_eq!(fs::read(&source)?, raw);
                    println!(
                        "STAGE2480_PROGRAM {name} three_edit_modes_and_second_edit=true corrupt_slots_rejected={}",
                        slots * 2
                    );
                }
            }
        }
        Ok(())
    }

    #[test]
    fn stage427_sparse_map_bounds_coalescing_and_zero_fill() -> Result<()> {
        let mut tree = vec![0u8; 2 * NODE];
        let put = |b: &mut [u8], at: usize, n: u64| b[at..at + 8].copy_from_slice(&n.to_le_bytes());
        tree[4..8].copy_from_slice(&1u32.to_le_bytes());
        put(&mut tree, 8, 12);
        tree[NODE + 4..NODE + 8].copy_from_slice(&4u32.to_le_bytes());
        put(&mut tree, NODE + 8, 12);
        for (i, (v, p, storage)) in [(0u64, 0u64, 0u32), (3, 3, 0), (6, 0, 1), (9, 6, 0)]
            .into_iter()
            .enumerate()
        {
            let at = NODE + 16 + i * 20;
            put(&mut tree, at, v);
            put(&mut tree, at + 8, p);
            tree[at + 16..at + 20].copy_from_slice(&storage.to_le_bytes());
        }
        let map = SparseMap::parse(&tree, 4, 12, 9, 0, None)?;
        assert_eq!(map.spans.len(), 3);
        let mut source = Cursor::new(b"abcdefghi");
        let mut actual = Vec::new();
        let mut pos = 0;
        let mut reader_at = None;
        let mut span_hint = 0;
        while pos < 12 {
            let mut buf = [0u8; 5];
            let n = map.read_raw(
                &mut source,
                &mut reader_at,
                &mut span_hint,
                0,
                pos,
                &mut buf,
            )?;
            actual.extend_from_slice(&buf[..n]);
            pos += n as u64;
        }
        assert_eq!(actual, b"abcdef\0\0\0ghi");
        // Exercise reverse/random seeks and independent reader hints,
        // including a hole between two contiguous physical source spans.
        let mut other_hint = 0;
        for pos in [11, 0, 8, 3, 10, 7, 1, 6, 5, 9, 2, 4] {
            let mut byte = [0u8; 1];
            assert_eq!(
                map.read_raw(
                    &mut source,
                    &mut reader_at,
                    &mut other_hint,
                    0,
                    pos,
                    &mut byte
                )?,
                1
            );
            assert_eq!(byte[0], actual[pos as usize]);
        }
        assert_eq!(span_hint, 2);
        let mut bad = tree.clone();
        put(&mut bad, NODE + 16 + 8, 9);
        assert!(SparseMap::parse(&bad, 4, 12, 9, 0, None).is_err());
        put(&mut tree, 16, 1);
        assert!(SparseMap::parse(&tree, 4, 12, 9, 0, None).is_err());
        Ok(())
    }

    #[test]
    fn stage11039_streamed_sparse_nodes_match_independent_encrypted_reference() -> Result<()> {
        // Synthetic four-leaf map with holes and relocated physical spans.
        // Independent Python struct + PyCryptodome AES-CTR reference hashes
        // are fixed here; no user keys, ROMs or external runtime required.
        let count = 2480usize;
        let leaves = count.div_ceil(PER_LEAF);
        let size = count as u64 * 32;
        let physical_base = 0x2000u64;
        let tree_offset = 0x40000u64;
        let tree_at = physical_base + tree_offset;
        let nca_base = 0x600u64;
        let put32 =
            |b: &mut [u8], at: usize, n: u32| b[at..at + 4].copy_from_slice(&n.to_le_bytes());
        let put64 =
            |b: &mut [u8], at: usize, n: u64| b[at..at + 8].copy_from_slice(&n.to_le_bytes());
        let mut tree = vec![0; (1 + leaves) * NODE];
        put32(&mut tree, 4, leaves as u32);
        put64(&mut tree, 8, size);
        let data = (0..tree_offset as usize)
            .map(|j| ((j * 17 + j / 97) % 251) as u8)
            .collect::<Vec<_>>();
        let mut expected = Vec::new();
        for index in 0..leaves {
            let first = index * PER_LEAF;
            let n = (count - first).min(PER_LEAF);
            put64(&mut tree, 16 + index * 8, first as u64 * 32);
            let leaf = &mut tree[(index + 1) * NODE..(index + 2) * NODE];
            put32(leaf, 0, index as u32);
            put32(leaf, 4, n as u32);
            put64(leaf, 8, (first + n) as u64 * 32);
            for i in 0..n {
                let k = first + i;
                let mode = (k / 137) % 4;
                let hole = mode == 1;
                let physical = if hole {
                    0
                } else {
                    k * 32 + if mode == 2 { 0x20000 } else { 0 }
                };
                let at = 16 + i * 20;
                put64(leaf, at, k as u64 * 32);
                put64(leaf, at + 8, physical as u64);
                put32(leaf, at + 16, u32::from(hole));
                if hole {
                    expected.extend_from_slice(&[0; 32]);
                } else {
                    expected.extend_from_slice(&data[physical..physical + 32]);
                }
            }
        }
        assert_eq!(
            hex::encode(Sha256::digest(&expected)),
            "cb0da82a0cdca39922e0e22e627129cce1c0a849b12d3e0bfd0646d1d867c779"
        );
        let key = std::array::from_fn(|i| i as u8);
        let mut counter = [0; 16];
        counter[..8].copy_from_slice(&[0x10, 0x20, 0x30, 0x40, 0xa1, 0xb2, 0xc3, 0xd4]);
        let mut map_counter = counter;
        map_counter[4..8].copy_from_slice(&0x12340000u32.to_be_bytes());
        nca_ctr_xcrypt_range(&mut tree, &key, &map_counter, tree_at)?;
        assert_eq!(
            hex::encode(Sha256::digest(&tree)),
            "bc534cddd5ca4b60f434ce14002bf72f82bd8dffe9911cedcd6e9dadbcc77810"
        );
        let nca_size = tree_at + tree.len() as u64;
        let section = NcaSection {
            index: 0,
            offset: 0x4000,
            size,
            encryption_type: 1,
            counter,
        };
        let mut header = vec![0; NCA_XTS_HEADER_SIZE];
        header[0x200..0x204].copy_from_slice(b"NCA3");
        put64(&mut header, 0x208, nca_size);
        let h = &mut header[0x400..0x600];
        h[2..5].copy_from_slice(&[1, 2, 1]);
        h[8..40].fill(0x7b);
        put32(h, 0x2c, 2);
        put64(h, 0x148, tree_offset);
        put64(h, 0x150, tree.len() as u64);
        h[0x158..0x15c].copy_from_slice(b"BKTR");
        put32(h, 0x15c, 1);
        put32(h, 0x160, count as u32);
        put64(h, 0x168, physical_base);
        h[0x170..0x172].copy_from_slice(&0x1234u16.to_le_bytes());
        let fs_hash = Sha256::digest(h);
        header[0x280..0x2a0].copy_from_slice(&fs_hash);
        let info = NcaInfo {
            decrypted_header: header,
            content_type: 1,
            key_generation: 0,
            key_area_index: 0,
            rights_id: [0; 16],
            sections: vec![section.clone()],
        };
        let mut blob = vec![0xa5; (nca_base + physical_base) as usize];
        blob.extend_from_slice(&data);
        blob.extend_from_slice(&tree);
        blob.extend_from_slice(&[0x63; 128]);
        let mut reader = Cursor::new(&blob);
        let cancel = AtomicBool::new(false);
        let map = SparseMap::open(
            &mut reader,
            nca_base,
            nca_size,
            &section,
            &info,
            &key,
            Some(&cancel),
        )?;
        assert_eq!(reader.position(), nca_base + nca_size);
        assert!(map.spans.len() < count / 16);
        let mut reader_at = None;
        let mut hint = 0;
        let mut actual = Vec::new();
        while actual.len() < expected.len() {
            let mut chunk = [0; 4111];
            let n = map.read_raw(
                &mut reader,
                &mut reader_at,
                &mut hint,
                nca_base,
                actual.len() as u64,
                &mut chunk,
            )?;
            assert_ne!(n, 0);
            actual.extend_from_slice(&chunk[..n]);
        }
        assert_eq!(actual, expected);
        for i in 0..513usize {
            let at = (i * 7927 + 171) % expected.len();
            let mut b = [0u8; 197];
            let n = map.read_raw(
                &mut reader,
                &mut reader_at,
                &mut hint,
                nca_base,
                at as u64,
                &mut b,
            )?;
            assert_eq!(&b[..n], &expected[at..at + n]);
        }
        assert!(
            SparseMap::open(
                &mut Cursor::new(&blob),
                nca_base,
                nca_size - 1,
                &section,
                &info,
                &key,
                Some(&cancel)
            )
            .is_err()
        );
        assert!(
            SparseMap::open(
                &mut Cursor::new(&blob[..(nca_base + nca_size - 1) as usize]),
                nca_base,
                nca_size,
                &section,
                &info,
                &key,
                Some(&cancel)
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn stage11040_million_sparse_records_use_two_nodes_and_actual_spans() -> Result<()> {
        let count = MAX_ENTRIES;
        let leaves = count.div_ceil(PER_LEAF);
        let size = count as u64 * 16;
        let cancel = AtomicBool::new(false);
        let put32 =
            |b: &mut [u8], at: usize, n: u32| b[at..at + 4].copy_from_slice(&n.to_le_bytes());
        let put64 =
            |b: &mut [u8], at: usize, n: u64| b[at..at + 8].copy_from_slice(&n.to_le_bytes());
        let make_node = |index: usize, b: &mut [u8]| {
            assert_eq!(b.len(), NODE);
            b.fill(0);
            if index == 0 {
                put32(b, 4, leaves as u32);
                put64(b, 8, size);
                for leaf in 0..leaves {
                    put64(b, 16 + leaf * 8, (leaf * PER_LEAF) as u64 * 16);
                }
            } else {
                let leaf = index - 1;
                let first = leaf * PER_LEAF;
                let n = (count - first).min(PER_LEAF);
                put32(b, 0, leaf as u32);
                put32(b, 4, n as u32);
                put64(b, 8, (first + n) as u64 * 16);
                for i in 0..n {
                    let at = 16 + i * 20;
                    let offset = (first + i) as u64 * 16;
                    put64(b, at, offset);
                    put64(b, at + 8, offset);
                }
            }
        };
        let mut read_count = 0;
        let map = SparseMap::parse_nodes(count, size, size, 0, Some(&cancel), |node| {
            make_node(read_count, node);
            read_count += 1;
            Ok(())
        })?;
        assert_eq!(read_count, leaves + 1);
        assert_eq!(map.spans.len(), 1);
        assert!(map.spans.capacity() <= 8);
        assert_eq!(map.spans[0].end, size);
        let mut read_count = 0;
        assert!(
            SparseMap::parse_nodes(count, size, size, 0, Some(&cancel), |node| {
                make_node(read_count, node);
                read_count += 1;
                if read_count == 3 {
                    cancel.store(true, Ordering::Relaxed);
                }
                Ok(())
            })
            .is_err()
        );
        assert_eq!(read_count, 3);
        cancel.store(false, Ordering::Relaxed);
        let mut read_count = 0;
        assert!(
            SparseMap::parse_nodes(count, size, size, 0, Some(&cancel), |node| {
                make_node(read_count, node);
                if read_count == 2 {
                    put64(node, 16, 1);
                }
                read_count += 1;
                Ok(())
            })
            .is_err()
        );
        assert_eq!(read_count, 3);
        println!(
            "STAGE11040_SPARSE_NODES records={count} old_tree_bytes={} node_bytes={} compacted_spans={} span_capacity={}",
            (leaves + 1) * NODE,
            2 * NODE,
            map.spans.len(),
            map.spans.capacity()
        );
        Ok(())
    }

    #[test]
    fn stage8005_compacted_bktr_keeps_sparse_hole_boundaries() -> Result<()> {
        use crate::ops::native_bktr::BktrVirtualReader;
        use std::sync::Arc;

        let dir = tempfile::tempdir()?;
        let base_path = dir.path().join("sparse-base.bin");
        let patch_path = dir.path().join("plain-patch.bin");
        fs::write(&base_path, b"abcdefghi")?;
        // A validated 12-byte virtual section stored in only nine bytes.
        let map = SparseMap {
            spans: vec![
                Span {
                    start: 0,
                    end: 6,
                    physical: Some(0),
                },
                Span {
                    start: 6,
                    end: 9,
                    physical: None,
                },
                Span {
                    start: 9,
                    end: 12,
                    physical: Some(6),
                },
            ],
            size: 12,
            physical_base: 0,
        };
        let put64 = |bytes: &mut [u8], at: usize, n: u64| {
            bytes[at..at + 8].copy_from_slice(&n.to_le_bytes());
        };
        let mut patch = vec![0u8; 0x200 + 2 * NODE];
        let tree = &mut patch[0x200..];
        tree[4..8].copy_from_slice(&1u32.to_le_bytes());
        put64(tree, 8, 12);
        tree[NODE + 4..NODE + 8].copy_from_slice(&12u32.to_le_bytes());
        put64(tree, NODE + 8, 12);
        for i in 0..12 {
            let record = NODE + 16 + i * 20;
            put64(tree, record, i as u64);
            put64(tree, record + 8, i as u64);
        }
        fs::write(&patch_path, &patch)?;
        let mut header = [0u8; 0x200];
        header[2..6].copy_from_slice(&[0, 3, 1, 0]);
        header[8..12].copy_from_slice(b"IVFC");
        header[0x10..0x14].copy_from_slice(&32u32.to_le_bytes());
        header[0xc8] = 1;
        put64(&mut header, 0x100, 0x200);
        put64(&mut header, 0x108, (2 * NODE) as u64);
        header[0x110..0x114].copy_from_slice(b"BKTR");
        header[0x114..0x118].copy_from_slice(&1u32.to_le_bytes());
        header[0x118..0x11c].copy_from_slice(&12u32.to_le_bytes());
        let base_section = NcaSection {
            index: 0,
            offset: 0,
            size: 12,
            encryption_type: 1,
            counter: [0; 16],
        };
        let patch_section = NcaSection {
            index: 0,
            offset: 0,
            size: patch.len() as u64,
            encryption_type: 1,
            counter: [0; 16],
        };
        let mut reader = BktrVirtualReader::open_with_storage(
            &base_path,
            &patch_path,
            &base_section,
            &patch_section,
            &header,
            None,
            None,
            Some(Arc::new(map)),
            [0; 16],
            false,
            None,
        )?;
        let mut actual = [0u8; 12];
        let mut filled = 0;
        let mut calls = 0;
        while filled < actual.len() {
            let read = reader.read(&mut actual[filled..])?;
            assert!(read > 0);
            filled += read;
            calls += 1;
        }
        assert_eq!(&actual, b"abcdef\0\0\0ghi");
        assert_eq!(
            calls, 3,
            "one compact relocation must retain three sparse spans"
        );
        reader.seek(SeekFrom::Start(5))?;
        let mut across = [0u8; 6];
        reader.read_exact(&mut across)?;
        assert_eq!(&across, b"f\0\0\0gh");
        let template = reader.shared_template(&base_path, &patch_path)?;
        let mut worker = template.open()?;
        let mut independent = [0u8; 12];
        worker.read_exact(&mut independent)?;
        assert_eq!(actual, independent);
        template.validate_sources()?;
        Ok(())
    }

    #[test]
    #[ignore = "independent Stage414/415 legacy header references"]
    fn stage416_legacy_nca2_reference_matrix() -> Result<()> {
        let qa = std::env::current_dir()?.join("_qa");
        let plain = qa.join("stage414_legacy_header_reference");
        let ctr = qa.join("stage415_legacy_ctr_reference");
        let keys = KeySet::load(&plain.join("synthetic.keys"), None)?;
        let cancel = AtomicBool::new(false);
        let tmp = tempfile::tempdir()?;
        let expected = fs::read(qa.join("stage334_metadata_edit_reference/old.cnmt"))?;
        let mut files = 0;
        for (root, case, part) in [
            (&plain, "meta_nca2_reset", "section0"),
            (&plain, "romfs_nca2_reset", "romfs"),
            (&ctr, "meta_nca2_ctr", "section0"),
            (&ctr, "romfs_nca2_ctr", "romfs"),
        ] {
            let path = root.join(format!("{case}.nca"));
            let original = fs::read(&path)?;
            let out = tmp.path().join(case);
            let stat = unpack_nca_selected(&path, &out, &keys, &cancel, true, true)?;
            let count = compare_tree(&out.join(part), &root.join(format!("{case}_libhac")))?;
            assert_eq!(stat.total(), count);
            files += count;
            if part == "section0" {
                assert_eq!(read_cnmt_from_nca_bytes(&original, &keys)?, expected);
            }
            assert_eq!(fs::read(&path)?, original);
            println!("STAGE416_NCA2 case={case} files={count} exact=true");
        }
        for case in ["meta_nca2_continuous", "romfs_nca2_continuous"] {
            let source = plain.join(format!("{case}.nca"));
            let dest = tmp.path().join(case);
            assert!(unpack_nca_selected(&source, &dest, &keys, &cancel, true, true).is_err());
            assert!(!dest.exists());
        }
        println!("STAGE416_NCA2_MATRIX cases=4 matched_files={files} bad_header_rejected=2");
        Ok(())
    }

    #[test]
    #[ignore = "independent Stage426 compact sparse fixture"]
    fn stage426_compact_sparse_virtual_extent_is_not_physical_extent() -> Result<()> {
        use crate::formats::nca::decrypt_header;
        let root = std::env::current_dir()?.join("_qa/stage426_compact_sparse");
        let path = root.join("compact.nca");
        let bytes = fs::read(&path)?;
        let keys = KeySet::load(&root.join("synthetic.keys"), None)?;
        let cancel = AtomicBool::new(false);
        let expected = fs::read(root.join("logical.bin"))?;
        // The write/repack header reader must still reject the out-of-file
        // logical extent; only the bounded read-only path may accept it.
        assert!(decrypt_header(&bytes, &keys).is_err());
        let info = read_extraction_header(&bytes, &keys)?;
        let sec = &info.sections[0];
        assert!(sec.offset + sec.size > bytes.len() as u64);
        assert!(info.validate_region_size(bytes.len() as u64).is_err());
        validate_region_for_read(&info, bytes.len() as u64)?;
        assert!(validate_region_for_read(&info, bytes.len() as u64 - 1).is_err());
        let mut source = Cursor::new(&bytes);
        let mut reader = SectionReader::new_sparse(
            &mut source,
            0,
            bytes.len() as u64,
            sec,
            &info,
            &keys,
            Some(&cancel),
        )?;
        let mut actual = Vec::new();
        reader.read_to_end(&mut actual)?;
        assert_eq!(actual, expected);
        let temp = tempfile::tempdir()?;
        let out = temp.path().join("direct");
        let stats = unpack_nca_selected(&path, &out, &keys, &cancel, true, false)?;
        assert_eq!(stats.romfs_files, 4);
        assert_eq!(compare_tree(&out.join("romfs"), &root.join("libhac"))?, 4);
        // The same NCA inside a larger container must not read its suffix
        // or treat a container's total size as the NCA's physical size.
        let embedded = temp.path().join("embedded.bin");
        let mut blob = vec![0xa5; 0x200];
        blob.extend_from_slice(&bytes);
        blob.extend([0x69; 0x1000]);
        fs::write(&embedded, &blob)?;
        let out = temp.path().join("embedded");
        let stats = crate::ops::native_fs::unpack_nca_region(
            &embedded,
            0x200,
            bytes.len() as u64,
            &out,
            &keys,
            &cancel,
        )?;
        assert_eq!(stats.romfs_files, 4);
        assert_eq!(compare_tree(&out.join("romfs"), &root.join("libhac"))?, 4);
        let rejected = temp.path().join("truncated");
        assert!(
            crate::ops::native_fs::unpack_nca_region(
                &embedded,
                0x200,
                bytes.len() as u64 - 1,
                &rejected,
                &keys,
                &cancel
            )
            .is_err()
        );
        assert!(!rejected.exists());
        assert_eq!(fs::read(&path)?, bytes);
        println!(
            "STAGE426_COMPACT physical_bytes={} virtual_bytes={} files=4 embedded_exact=true strict_writer_rejected=true truncated_rejected=true",
            bytes.len(),
            sec.size
        );
        Ok(())
    }

    #[test]
    #[ignore = "independent Stage441 mixed and relocated sparse archive references"]
    fn stage444_multi_section_sparse_physical_bounds_and_parity() -> Result<()> {
        let qa = std::env::current_dir()?.join("_qa");
        let root = qa.join("stage441_multisection_sparse");
        let keys = KeySet::load(&root.join("synthetic.keys"), None)?;
        let cancel = AtomicBool::new(false);
        let temp = tempfile::tempdir()?;
        let cnmt = fs::read(qa.join("stage334_metadata_edit_reference/old.cnmt"))?;
        let mut total = 0;
        for case in ["mixed", "two_sparse", "relocated"] {
            let path = root.join(format!("{case}.nca"));
            let bytes = fs::read(&path)?;
            let info = read_extraction_header(&bytes, &keys)?;
            assert_eq!(info.sections.len(), 2);
            assert!(info.sections[1].offset + info.sections[1].size > bytes.len() as u64);
            assert!(crate::formats::nca::decrypt_header(&bytes, &keys).is_err());
            validate_region_for_read(&info, bytes.len() as u64)?;
            assert!(validate_region_for_read(&info, bytes.len() as u64 - 1).is_err());
            let out = temp.path().join(case);
            let stats = unpack_nca_selected(&path, &out, &keys, &cancel, true, true)?;
            let matched = compare_tree(&out.join("section0"), &root.join(format!("{case}_exefs")))?
                + compare_tree(&out.join("romfs"), &root.join(format!("{case}_romfs")))?;
            assert_eq!(stats.total(), matched);
            assert_eq!(read_cnmt_from_nca_bytes(&bytes, &keys)?, cnmt);
            total += matched;
            assert_eq!(fs::read(&path)?, bytes);
            // Independently modify physical placement while leaving the
            // virtual ranges untouched, then refresh the descriptor digest.
            // All section extents must be checked before any extraction.
            let mut bad = info.clone();
            let at = 0x400 + bad.sections[1].index * 0x200;
            let hash_at = 0x280 + bad.sections[1].index * 32;
            let aliases = bad.sections[0].offset;
            bad.decrypted_header[at + 0x168..at + 0x170].copy_from_slice(&aliases.to_le_bytes());
            let digest = Sha256::digest(&bad.decrypted_header[at..at + 0x200]);
            bad.decrypted_header[hash_at..hash_at + 32].copy_from_slice(&digest);
            let error = validate_region_for_read(&bad, bytes.len() as u64).unwrap_err();
            assert!(crate::integrity::is_mismatch(&error));
            println!(
                "STAGE444_MULTISECTION case={case} files={matched} cnmt_exact=true physical_overlap_rejected=true"
            );
        }
        assert_eq!(total, 18);
        Ok(())
    }

    #[test]
    #[ignore = "independently generated synthetic sparse NCA references"]
    fn stage422_sparse_reference_native_parity_and_fail_closed() -> Result<()> {
        let qa = std::env::current_dir()?.join("_qa");
        let root = qa.join("stage420_sparse_reference");
        let extended = qa.join("stage422_sparse_extended");
        let keys = KeySet::load(&extended.join("synthetic.keys"), None)?;
        let cancel = AtomicBool::new(false);
        let temp = tempfile::tempdir()?;
        let mut total = 0;
        for (case, root, part) in [
            ("identity", &root, "romfs"),
            ("permuted", &root, "romfs"),
            ("holes", &root, "romfs"),
            ("metadata_plain", &extended, "section0"),
            ("metadata_ctr", &extended, "section0"),
            ("romfs_ctr", &extended, "romfs"),
            ("romfs_multileaf", &extended, "romfs"),
            ("control_plain", &extended, "romfs"),
        ] {
            let path = root.join(format!("{case}.nca"));
            let bytes = fs::read(&path)?;
            let info = read_extraction_header(&bytes[..NCA_XTS_HEADER_SIZE], &keys)?;
            let sec = &info.sections[0];
            let logical = if root == &extended {
                fs::read(root.join(format!("{case}.logical")))?
            } else {
                fs::read(qa.join("stage311_ivfc_reference/section.bin"))?
            };
            let mut source = Cursor::new(&bytes);
            let mut reader = SectionReader::new_sparse(
                &mut source,
                0,
                bytes.len() as u64,
                sec,
                &info,
                &keys,
                Some(&cancel),
            )?;
            let mut got = Vec::new();
            reader.read_to_end(&mut got)?;
            assert_eq!(got, logical);
            // Independent random access, including cross-span and end reads.
            let mut seed = 12345u64;
            for _ in 0..127 {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                let at = seed % sec.size;
                let n = (sec.size - at).min(777) as usize;
                reader.seek(SeekFrom::Start(at))?;
                let mut buf = vec![0; n];
                reader.read_exact(&mut buf)?;
                assert_eq!(buf, logical[at as usize..at as usize + n]);
            }
            let dest = temp.path().join(case);
            let stats = unpack_nca_selected(&path, &dest, &keys, &cancel, true, true)?;
            let files = compare_tree(&dest.join(part), &root.join(format!("{case}_libhac")))?;
            assert_eq!(stats.total(), files);
            total += files;
            if part == "section0" {
                let expected = fs::read(qa.join("stage334_metadata_edit_reference/old.cnmt"))?;
                assert_eq!(read_cnmt_from_nca_bytes(&bytes, &keys)?, expected);
                assert_eq!(
                    read_cnmt_from_nca_region(&path, 0, bytes.len() as u64, &keys)?,
                    expected
                );
            }
            assert_eq!(fs::read(&path)?, bytes);
            println!(
                "STAGE422_SPARSE case={case} files={files} logical_exact=true random_reads=127"
            );
        }
        // Flip mapped payload and encrypted mapping-root bytes. No output
        // may be published before the full authenticated image is verified.
        let path = root.join("identity.nca");
        let bytes = fs::read(path)?;
        let info = read_extraction_header(&bytes[..NCA_XTS_HEADER_SIZE], &keys)?;
        let sec = &info.sections[0];
        let f = &info.decrypted_header[0x400..0x600];
        let tree_at = sec.offset + u64_at(f, 0x148);
        for (i, at) in [
            sec.offset,
            sec.offset + 0x3000,
            tree_at + 4,
            tree_at + NODE as u64 + 16 + 8,
        ]
        .into_iter()
        .enumerate()
        {
            let mut corrupt = bytes.clone();
            corrupt[at as usize] ^= 1;
            let source = temp.path().join(format!("bad-{i}.nca"));
            fs::write(&source, corrupt)?;
            let dest = temp.path().join(format!("rejected-{i}"));
            let err = unpack_nca_selected(&source, &dest, &keys, &cancel, true, true).unwrap_err();
            assert!(crate::integrity::is_mismatch(&err));
            assert!(!dest.exists());
        }
        let canceled = AtomicBool::new(true);
        assert!(
            unpack_nca_selected(
                &root.join("identity.nca"),
                &temp.path().join("canceled"),
                &keys,
                &canceled,
                true,
                true
            )
            .is_err()
        );
        println!(
            "STAGE422_SPARSE_MATRIX cases=8 matched_files={total} corruption_rejected=4 precancel=true"
        );
        Ok(())
    }
}
