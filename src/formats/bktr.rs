use crate::crypto::nca_ctr_xcrypt_range;
use anyhow::{Context, Result, bail, ensure};
use byteorder::{ByteOrder, LittleEndian};
use sha2::{Digest, Sha256};
use std::io::{Read, Seek, SeekFrom};

const NODE_SIZE: usize = 0x4000;
const NODE_HEADER_SIZE: usize = 0x10;
const ENTRY_SIZE: usize = 0x10;
const PATCH_RELOC_OFFSET: usize = 0x100;
const PATCH_ENC_OFFSET: usize = 0x120;
const PATCH_ENC_SIZE: usize = 0x128;
const PATCH_ENC_HEADER: usize = 0x130;
const FS_COUNTER_OFFSET: usize = 0x140;
const PATCH_RELOC_SIZE: usize = 0x108;
const PATCH_RELOC_HEADER: usize = 0x110;
// The indirect record is packed: virtual u64 + physical u64 + storage u32.
const RELOC_ENTRY_SIZE: usize = 0x14;

/// Both BucketTree indexes occupy separate regions of the same BKTR NCA
/// section. Validate the shared layout before either parser reads metadata.
/// Gaps are permitted: some valid updates may not place the tables adjacent.
#[derive(Debug, Clone, Copy)]
struct BktrPatchTableRanges {
    relocation_offset: u64,
    relocation_size: u64,
    encryption_offset: u64,
    encryption_size: u64,
}

fn patch_table_ranges(fs: &[u8], section_size: u64) -> Result<BktrPatchTableRanges> {
    if fs.len() < 0x200 {
        bail!("BKTR filesystem header is truncated");
    }
    // All callers, including the NCZ planner which may inspect only the
    // crypto table, must refuse unsupported sparse/extension layouts.
    ensure!(
        matches!(fs[5], 0 | 1)
            && fs[0x148..0x178].iter().all(|&b| b == 0)
            && fs[0x1d0..0x200].iter().all(|&b| b == 0)
            && (fs[5] != 0 || fs[0x1a0..0x1d0].iter().all(|&b| b == 0)),
        "BKTR sparse or unsupported metadata layout"
    );
    let reloc_offset = read_i64(fs, PATCH_RELOC_OFFSET, "relocation offset")?;
    let reloc_size = read_i64(fs, PATCH_RELOC_SIZE, "relocation size")?;
    let enc_offset = read_i64(fs, PATCH_ENC_OFFSET, "encryption offset")?;
    let enc_size = read_i64(fs, PATCH_ENC_SIZE, "encryption size")?;
    // Empty physical patches have no AES-CTR-EX payload. Older verified
    // Manual updates have two 2-node tables. Newer metadata-hashed updates
    // may omit the encryption tree entirely: exactly one 2-node relocation
    // tree, its authenticated 0x4000 hash layer and 0xe8-byte metadata
    // trailer. Only these two *observed* zero-offset geometries are allowed;
    // relocation entries are separately required to reference the base.
    let empty_hashed = reloc_offset == 0
        && fs[5] == 1
        && reloc_size == (2 * NODE_SIZE) as i64
        && enc_offset == reloc_size
        && enc_size == 0
        && section_size == (3 * NODE_SIZE + 0x200) as u64
        && LittleEndian::read_u64(&fs[0x1a0..0x1a8]) == (3 * NODE_SIZE) as u64
        && LittleEndian::read_u64(&fs[0x1a8..0x1b0]) == 0xe8;
    let empty_legacy = reloc_offset == 0
        && reloc_size == (2 * NODE_SIZE) as i64
        && enc_offset == reloc_size
        && enc_size == (2 * NODE_SIZE) as i64
        && section_size == (4 * NODE_SIZE) as u64;
    if reloc_offset == 0 && !(empty_hashed || empty_legacy) {
        bail!("BKTR zero-offset layout is not an empty base-only patch");
    }
    if reloc_offset < 0 || reloc_size < NODE_SIZE as i64 {
        bail!("BKTR relocation offset/size invalid");
    }
    if enc_offset < 0 || (enc_size < NODE_SIZE as i64 && !empty_hashed) {
        bail!("BKTR encryption offset/size invalid");
    }
    let relocation_offset = reloc_offset as u64;
    let relocation_size = reloc_size as u64;
    let encryption_offset = enc_offset as u64;
    let encryption_size = enc_size as u64;
    let relocation_end = relocation_offset
        .checked_add(relocation_size)
        .context("BKTR relocation tree end overflow")?;
    let encryption_end = encryption_offset
        .checked_add(encryption_size)
        .context("BKTR encryption tree end overflow")?;
    if relocation_end > encryption_offset || encryption_end > section_size {
        bail!("BKTR metadata tables overlap or exceed NCA section");
    }
    Ok(BktrPatchTableRanges {
        relocation_offset,
        relocation_size,
        encryption_offset,
        encryption_size,
    })
}

/// Authenticate the newer BKTR patch lookup tables through their AES-CTR
/// decrypted SHA256 metadata trailer and a complete 3-layer IVFC tree.
/// Missing metadata is supported for legacy BKTR; unrecognized metadata,
/// hash, compression and sparse variants fail closed. Metadata-hashed BKTR
/// may legitimately contain a separate compressed RomFS BucketTree index
/// (FS 0x178..0x1a0); that index does not replace or weaken the lookup-tree
/// IVFC chain checked below.
pub fn verify_patch_metadata_integrity<R: Read + Seek>(
    reader: &mut R,
    nca_base: u64,
    nca_size: u64,
    section_offset: u64,
    section_size: u64,
    fs: &[u8],
    key: &[u8; 16],
) -> Result<bool> {
    verify_patch_metadata_integrity_inner(
        reader,
        nca_base,
        nca_size,
        section_offset,
        section_size,
        fs,
        Some(key),
    )
}

fn verify_patch_metadata_integrity_inner<R: Read + Seek>(
    reader: &mut R,
    nca_base: u64,
    nca_size: u64,
    section_offset: u64,
    section_size: u64,
    fs: &[u8],
    key: Option<&[u8; 16]>,
) -> Result<bool> {
    ensure!(fs.len() == 0x200, "BKTR metadata FS header truncated");
    ensure!(
        fs[0x148..0x178].iter().all(|&b| b == 0) && fs[0x1d0..0x200].iter().all(|&b| b == 0),
        "BKTR sparse or unrecognized storage extension is unsupported"
    );
    let trailer = &fs[0x1a0..0x1d0];
    if fs[5] == 0 && trailer.iter().all(|&byte| byte == 0) {
        return Ok(false);
    }
    let compressed = &fs[0x178..0x1a0];
    let has_compression = compressed.iter().any(|&byte| byte != 0);
    // The 0x18-byte BucketTree entries pack [virtual, physical, type+size].
    // The metadata descriptor is authenticated as part of the NCA FS header;
    // its full index is validated separately against the reconstructed
    // virtual RomFS geometry by CompressedBktrReader.
    let compression_supported = !has_compression
        || (LittleEndian::read_u64(&fs[0x178..0x180]) > 0
            && (0x8000..=32 * 1024 * 1024).contains(&LittleEndian::read_u64(&fs[0x180..0x188]))
            && &fs[0x188..0x18c] == b"BKTR"
            && LittleEndian::read_u32(&fs[0x18c..0x190]) == 1
            && (1..=1_000_000).contains(&LittleEndian::read_u32(&fs[0x190..0x194]))
            && fs[0x194..0x1a0].iter().all(|&byte| byte == 0)
            && {
                let count = LittleEndian::read_u32(&fs[0x190..0x194]) as usize;
                let leaves = count.div_ceil((NODE_SIZE - 0x10) / 0x18);
                (1 + leaves).checked_mul(NODE_SIZE)
                    == usize::try_from(LittleEndian::read_u64(&fs[0x180..0x188])).ok()
            });
    ensure!(
        (fs[2], fs[3], fs[4], fs[5]) == (0, 3, 4, 1)
            && fs[0x148..0x178].iter().all(|&byte| byte == 0)
            && compression_supported
            && fs[0x1d0..0x200].iter().all(|&byte| byte == 0),
        "BKTR metadata hash type or other storage extension is unsupported"
    );
    let range = patch_table_ranges(fs, section_size)?;
    let relocation_end = range
        .relocation_offset
        .checked_add(range.relocation_size)
        .context("BKTR relocation tree end overflow")?;
    let crypto_end = range
        .encryption_offset
        .checked_add(range.encryption_size)
        .context("BKTR encryption tree end overflow")?;
    let info_offset = LittleEndian::read_u64(&trailer[..8]);
    let info_size = LittleEndian::read_u64(&trailer[8..16]);
    ensure!(
        relocation_end == range.encryption_offset
            && info_size == 0xe8
            && info_offset.is_multiple_of(16)
            && info_offset.checked_add(0x200) == Some(section_size)
            && section_offset
                .checked_add(section_size)
                .is_some_and(|end| end <= nca_size),
        "unsupported BKTR metadata hash trailer or physical table bounds"
    );
    let counter = normal_section_counter(fs);
    let mut read_decrypted = |relative: u64, target: &mut [u8]| -> Result<()> {
        let section_position = section_offset
            .checked_add(relative)
            .context("BKTR metadata section offset overflow")?;
        let absolute = nca_base
            .checked_add(section_position)
            .context("BKTR metadata source offset overflow")?;
        reader.seek(SeekFrom::Start(absolute))?;
        reader.read_exact(target)?;
        if let Some(key) = key {
            nca_ctr_xcrypt_range(target, key, &counter, section_position)?;
        }
        Ok(())
    };
    let mut metadata = [0u8; 0xe8];
    read_decrypted(info_offset, &mut metadata)?;
    crate::integrity::require_match(
        Sha256::digest(metadata)[..] == trailer[0x10..0x30],
        "BKTR metadata SHA256 differs from NCA FS header",
    )?;
    // The authenticated NcaMetaDataHashData prefixes an IVFC metadata
    // structure with its physical hash-layer offset.
    let layer_offset = LittleEndian::read_u64(&metadata[0..8]);
    ensure!(
        &metadata[8..12] == b"IVFC"
            && LittleEndian::read_u32(&metadata[0x14..0x18]) == 3
            && LittleEndian::read_u64(&metadata[0x18..0x20]) == 0
            && LittleEndian::read_u64(&metadata[0x20..0x28]) == NODE_SIZE as u64
            && LittleEndian::read_u32(&metadata[0x28..0x2c]) == 14
            && LittleEndian::read_u64(&metadata[0x30..0x38]) == NODE_SIZE as u64
            && LittleEndian::read_u32(&metadata[0x40..0x44]) == 14
            && layer_offset == crypto_end
            && layer_offset.checked_add(NODE_SIZE as u64) == Some(info_offset),
        "unsupported BKTR metadata IVFC layout"
    );
    let data_size = LittleEndian::read_u64(&metadata[0x38..0x40]);
    ensure!(
        data_size == crypto_end - range.relocation_offset
            && data_size > 0
            && data_size.is_multiple_of(NODE_SIZE as u64)
            && data_size.div_ceil(NODE_SIZE as u64) * 32 <= NODE_SIZE as u64,
        "BKTR metadata IVFC data range does not cover both lookup tables"
    );
    let mut hash_layer = [0u8; NODE_SIZE];
    read_decrypted(layer_offset, &mut hash_layer)?;
    crate::integrity::require_match(
        Sha256::digest(hash_layer)[..] == metadata[0xc8..0xe8],
        "BKTR metadata IVFC root hash mismatch",
    )?;
    let mut block = [0u8; NODE_SIZE];
    for index in 0..data_size / NODE_SIZE as u64 {
        read_decrypted(
            range.relocation_offset + index * NODE_SIZE as u64,
            &mut block,
        )?;
        let start = index as usize * 32;
        crate::integrity::require_match(
            Sha256::digest(block)[..] == hash_layer[start..start + 32],
            "BKTR metadata IVFC lookup-table block hash mismatch",
        )?;
    }
    Ok(true)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BktrRelocationEntry {
    /// Offset into the virtual IVFC filesystem section after applying the update.
    pub virtual_offset: u64,
    /// Offset into the original section (base) or update section (patch).
    pub source_offset: u64,
    pub from_patch: bool,
}

#[derive(Debug, Clone)]
pub struct BktrRelocationTable {
    pub virtual_size: u64,
    pub entries: Vec<BktrRelocationEntry>,
}

/// The independently qualified plain indirect layout has a single
/// relocation tree after the patch payload and no crypto table or other
/// extension. Only authenticated standard IVFC overlays use this path.
pub(crate) fn plain_indirect_extent(fs: &[u8], section_size: u64) -> Option<(u64, u64)> {
    if fs.len() != 0x200
        || fs[2..6] != [0, 3, 1, 0]
        || &fs[8..12] != b"IVFC"
        || fs[0x10..0x14] != 32u32.to_le_bytes()
        || fs[0xc8..0xe8].iter().all(|&b| b == 0)
        || fs[0x120..0x200].iter().any(|&b| b != 0)
        || &fs[0x110..0x114] != b"BKTR"
        || LittleEndian::read_u32(&fs[0x114..0x118]) != 1
        || fs[0x11c..0x120].iter().any(|&b| b != 0)
    {
        return None;
    }
    let offset = LittleEndian::read_u64(&fs[0x100..0x108]);
    let size = LittleEndian::read_u64(&fs[0x108..0x110]);
    let count = LittleEndian::read_u32(&fs[0x118..0x11c]) as usize;
    let buckets = count.div_ceil((NODE_SIZE - NODE_HEADER_SIZE) / RELOC_ENTRY_SIZE);
    if !(1..=1_000_000).contains(&count)
        || buckets > (NODE_SIZE - NODE_HEADER_SIZE) / 8
        || size != (1 + buckets) as u64 * NODE_SIZE as u64
        || offset == 0
        || !offset.is_multiple_of(0x200)
        || offset.checked_add(size) != Some(section_size)
    {
        return None;
    }
    Some((offset, size))
}

/// Type-6 qualification is limited to the authenticated unsalted IVFC
/// layout with explicit CTR-EX clear/encrypted span flags. The two lookup
/// tables retain the ordinary section CTR representation. Compression may
/// follow the authenticated overlay; its geometry is checked separately
/// against the complete virtual IVFC image. No sparse combination.
pub(crate) fn supports_skip_hash_indirect(fs: &[u8], section_size: u64) -> bool {
    fs.len() == 0x200
        && fs[2..6] == [0, 3, 6, 0]
        && &fs[8..12] == b"IVFC"
        && fs[0x10..0x14] == 32u32.to_le_bytes()
        && fs[0xc8..0xe8].iter().any(|&b| b != 0)
        && fs[0x148..0x178].iter().all(|&b| b == 0)
        && fs[0x1a0..0x200].iter().all(|&b| b == 0)
        && (fs[0x178..0x1a0].iter().all(|&b| b == 0)
            || (&fs[0x188..0x18c] == b"BKTR"
                && LittleEndian::read_u32(&fs[0x18c..0x190]) == 1
                && (1..=1_000_000).contains(&LittleEndian::read_u32(&fs[0x190..0x194]))
                && fs[0x194..0x1a0].iter().all(|&b| b == 0)))
        && &fs[0x110..0x114] == b"BKTR"
        && &fs[0x130..0x134] == b"BKTR"
        && LittleEndian::read_u32(&fs[0x114..0x118]) == 1
        && LittleEndian::read_u32(&fs[0x134..0x138]) == 1
        && fs[0x11c..0x120].iter().all(|&b| b == 0)
        && fs[0x13c..0x140].iter().all(|&b| b == 0)
        && patch_table_ranges(fs, section_size).is_ok()
}

pub(crate) fn collect_plain_indirect<R: Read + Seek>(
    reader: &mut R,
    nca_base: u64,
    nca_size: u64,
    section_offset: u64,
    section_size: u64,
    fs: &[u8],
) -> Result<(BktrRelocationTable, BktrSectionInfo)> {
    let (offset, size) =
        plain_indirect_extent(fs, section_size).context("Unsupported plain indirect geometry")?;
    ensure!(
        section_offset
            .checked_add(section_size)
            .is_some_and(|e| e <= nca_size),
        "Plain indirect section exceeds input"
    );
    let count = LittleEndian::read_u32(&fs[0x118..0x11c]) as usize;
    let buckets = count.div_ceil((NODE_SIZE - NODE_HEADER_SIZE) / RELOC_ENTRY_SIZE);
    let relative = section_offset
        .checked_add(offset)
        .context("Plain indirect offset overflow")?;
    let mut nodes = BucketNodes::new(reader, nca_base, relative, size, None)?;
    let relocation = parse_relocation_nodes(count, buckets, offset, |node| nodes.next(node))?;
    // A validated inert clear mapping cannot invoke AES. The relocation
    // reader can share its existing bounded virtual I/O path.
    let crypto = BktrSectionInfo {
        section_offset,
        section_size,
        bktr_offset: offset,
        secure_value: 0,
        entries: vec![AesCtrExEntry {
            offset: 0,
            encrypted: false,
            generation: 0,
        }],
    };
    Ok((relocation, crypto))
}

/// Bounded sequential reader shared by clear and encrypted BucketTree
/// metadata. Decryption uses the NCA-relative position, not the enclosing
/// container offset. A complete tree needs only a root and one leaf buffer.
struct BucketNodes<'a, R> {
    reader: &'a mut R,
    relative: u64,
    end: u64,
    cipher: Option<(&'a [u8; 16], [u8; 16])>,
}

impl<'a, R: Read + Seek> BucketNodes<'a, R> {
    fn new(
        reader: &'a mut R,
        nca_base: u64,
        relative: u64,
        bytes: u64,
        cipher: Option<(&'a [u8; 16], [u8; 16])>,
    ) -> Result<Self> {
        ensure!(
            bytes > 0 && bytes.is_multiple_of(NODE_SIZE as u64),
            "Invalid BKTR node extent"
        );
        let end = relative
            .checked_add(bytes)
            .context("BKTR node extent overflow")?;
        nca_base
            .checked_add(end)
            .context("BKTR source extent overflow")?;
        let absolute = nca_base
            .checked_add(relative)
            .context("BKTR source offset overflow")?;
        reader.seek(SeekFrom::Start(absolute))?;
        Ok(Self {
            reader,
            relative,
            end,
            cipher,
        })
    }

    fn next(&mut self, node: &mut [u8; NODE_SIZE]) -> Result<()> {
        let next = self
            .relative
            .checked_add(NODE_SIZE as u64)
            .context("BKTR node offset overflow")?;
        ensure!(next <= self.end, "BKTR node exceeds validated extent");
        self.reader.read_exact(node)?;
        if let Some((key, counter)) = self.cipher {
            nca_ctr_xcrypt_range(node, key, &counter, self.relative)?;
        }
        self.relative = next;
        Ok(())
    }
}

/// Decode the on-disk BKTR indirect (relocation) table. The table itself is
/// encrypted with the regular NCA AES-CTR counter, not the per-subsection
/// AES-CTR-EX counter used by the patched data region.
pub fn collect_relocations_from_reader<R: Read + Seek>(
    reader: &mut R,
    nca_base: u64,
    nca_size: u64,
    section_offset: u64,
    section_size: u64,
    fs_header: &[u8],
    section_key: &[u8; 16],
) -> Result<BktrRelocationTable> {
    collect_relocations_from_reader_inner(
        reader,
        nca_base,
        nca_size,
        section_offset,
        section_size,
        fs_header,
        Some(section_key),
    )
}

fn collect_relocations_from_reader_inner<R: Read + Seek>(
    reader: &mut R,
    nca_base: u64,
    nca_size: u64,
    section_offset: u64,
    section_size: u64,
    fs_header: &[u8],
    section_key: Option<&[u8; 16]>,
) -> Result<BktrRelocationTable> {
    if fs_header.len() < 0x200 {
        bail!("BKTR relocation FS header is truncated");
    }
    let section_end = section_offset
        .checked_add(section_size)
        .context("BKTR section size overflow")?;
    if section_end > nca_size {
        bail!("BKTR relocation section exceeds NCA");
    }
    let layout = patch_table_ranges(fs_header, section_size)?;
    let tree_offset = layout.relocation_offset;
    let tree_size = layout.relocation_size;
    let header = fs_header
        .get(PATCH_RELOC_HEADER..PATCH_RELOC_HEADER + 0x10)
        .context("BKTR relocation header absent")?;
    if &header[..4] != b"BKTR" {
        bail!("BKTR relocation magic mismatch");
    }
    let total_count = LittleEndian::read_i32(&header[8..12]);
    if !(1..=1_000_000).contains(&total_count) {
        bail!("BKTR relocation count invalid: {total_count}");
    }
    let total_count = total_count as usize;
    let per_node = (NODE_SIZE - NODE_HEADER_SIZE) / RELOC_ENTRY_SIZE;
    let bucket_count = total_count.div_ceil(per_node);
    // For huge tables (>two tree levels), fall back rather than relying on a
    // partial interpretation of the bucket-tree indexing geometry.
    if bucket_count > (NODE_SIZE - NODE_HEADER_SIZE) / 8 {
        bail!("BKTR relocation table requires unsupported multi-level index");
    }
    let node_bytes = NODE_SIZE;
    let leaf_bytes = bucket_count
        .checked_mul(NODE_SIZE)
        .context("BKTR relocation leaf length overflow")?;
    let full_size = node_bytes
        .checked_add(leaf_bytes)
        .context("BKTR relocation total length overflow")?;
    if full_size as u64 > tree_size || full_size > 64 * 1024 * 1024 {
        bail!("BKTR relocation table is truncated or too large");
    }

    let relative = section_offset
        .checked_add(tree_offset)
        .context("BKTR relocation physical offset overflow")?;
    let cipher = section_key.map(|key| (key, normal_section_counter(fs_header)));
    let mut nodes = BucketNodes::new(reader, nca_base, relative, full_size as u64, cipher)?;
    parse_relocation_nodes(total_count, bucket_count, tree_offset, |node| {
        nodes.next(node)
    })
}

fn parse_relocation_nodes(
    total_count: usize,
    bucket_count: usize,
    tree_offset: u64,
    mut read_node: impl FnMut(&mut [u8; NODE_SIZE]) -> Result<()>,
) -> Result<BktrRelocationTable> {
    let per_node = (NODE_SIZE - NODE_HEADER_SIZE) / RELOC_ENTRY_SIZE;
    ensure!(
        (1..=1_000_000).contains(&total_count)
            && bucket_count == total_count.div_ceil(per_node)
            && bucket_count <= (NODE_SIZE - NODE_HEADER_SIZE) / 8,
        "Invalid BKTR relocation geometry"
    );
    let mut root = [0u8; NODE_SIZE];
    read_node(&mut root)?;
    let actual_buckets = LittleEndian::read_u32(&root[4..8]) as usize;
    let virtual_size = LittleEndian::read_u64(&root[8..16]);
    if LittleEndian::read_u32(&root[0..4]) != 0
        || actual_buckets != bucket_count
        || virtual_size == 0
    {
        bail!(
            "BKTR relocation root invalid: buckets={actual_buckets}/{bucket_count}, virtual_size={virtual_size}"
        );
    }
    let mut entries = Vec::new();
    entries
        .try_reserve_exact(total_count)
        .context("BKTR relocation allocation failed")?;
    let mut leaf = [0u8; NODE_SIZE];
    let mut previous_end = 0u64;
    for bucket in 0..bucket_count {
        read_node(&mut leaf)?;
        let leaf_index = LittleEndian::read_i32(&leaf[0..4]);
        let count = LittleEndian::read_i32(&leaf[4..8]);
        let bucket_end = LittleEndian::read_i64(&leaf[8..16]);
        if leaf_index != bucket as i32
            || count <= 0
            || count as usize != (total_count - bucket * per_node).min(per_node)
            || bucket_end < 0
            || bucket_end as u64 <= previous_end
            || bucket_end as u64 > virtual_size
        {
            bail!("BKTR relocation leaf is invalid: bucket={bucket}");
        }
        for i in 0..count as usize {
            let at = NODE_HEADER_SIZE + i * RELOC_ENTRY_SIZE;
            let v = LittleEndian::read_i64(&leaf[at..at + 8]);
            let source = LittleEndian::read_i64(&leaf[at + 8..at + 16]);
            let source_index = LittleEndian::read_u32(&leaf[at + 16..at + 20]);
            if v < 0 || source < 0 || source_index > 1 {
                bail!("BKTR relocation entry invalid bucket={bucket} entry={i}");
            }
            if (i == 0 && v as u64 != previous_end) || v >= bucket_end {
                bail!("BKTR relocation entry outside leaf bounds: bucket={bucket} entry={i}");
            }
            entries.push(BktrRelocationEntry {
                virtual_offset: v as u64,
                source_offset: source as u64,
                from_patch: source_index == 1,
            });
        }
        previous_end = bucket_end as u64;
    }
    if previous_end != virtual_size
        || entries.len() != total_count
        || entries.first().map(|entry| entry.virtual_offset) != Some(0)
        || entries
            .last()
            .is_none_or(|entry| entry.virtual_offset >= virtual_size)
        || entries
            .windows(2)
            .any(|pair| pair[0].virtual_offset >= pair[1].virtual_offset)
    {
        bail!("BKTR relocation entries are missing or out of order");
    }
    if tree_offset == 0 && entries.iter().any(|entry| entry.from_patch) {
        bail!("BKTR zero-offset relocation references absent patch data");
    }
    validate_declared_root_offsets(&root, bucket_count, |i| {
        entries[i * per_node].virtual_offset
    })?;
    Ok(BktrRelocationTable {
        virtual_size,
        entries,
    })
}

fn normal_section_counter(fs_header: &[u8]) -> [u8; 16] {
    let mut counter = [0u8; 16];
    for i in 0..8 {
        counter[i] = fs_header[FS_COUNTER_OFFSET + 7 - i];
    }
    counter
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AesCtrExEntry {
    pub offset: u64,
    pub encrypted: bool,
    pub generation: u32,
}

#[derive(Debug, Clone)]
pub struct BktrSectionInfo {
    pub section_offset: u64,
    pub section_size: u64,
    pub bktr_offset: u64,
    pub secure_value: u32,
    pub entries: Vec<AesCtrExEntry>,
}

pub fn collect_from_reader<R: Read + Seek>(
    reader: &mut R,
    nca_base: u64,
    nca_size: u64,
    section_offset: u64,
    section_size: u64,
    fs_header: &[u8],
    section_key: &[u8; 16],
) -> Result<BktrSectionInfo> {
    collect_from_reader_inner(
        reader,
        nca_base,
        nca_size,
        section_offset,
        section_size,
        fs_header,
        Some(section_key),
    )
}

fn collect_from_reader_inner<R: Read + Seek>(
    reader: &mut R,
    nca_base: u64,
    nca_size: u64,
    section_offset: u64,
    section_size: u64,
    fs_header: &[u8],
    section_key: Option<&[u8; 16]>,
) -> Result<BktrSectionInfo> {
    if fs_header.len() < 0x200 {
        bail!("BKTR FS header가 0x200보다 짧습니다");
    }

    let layout = patch_table_ranges(fs_header, section_size)?;
    let bktr_offset = layout.relocation_offset;
    let enc_tree_offset = layout.encryption_offset;
    let enc_tree_size = layout.encryption_size;

    // The authenticated metadata-hash variant with no physical patch data
    // genuinely has no encryption index to read. Authenticate its complete
    // lookup tree first, then provide the caller with an inert marker: it
    // will never decrypt a patch span because all relocations must be base.
    if enc_tree_size == 0 {
        ensure!(
            bktr_offset == 0
                && fs_header[5] == 1
                && verify_patch_metadata_integrity_inner(
                    reader,
                    nca_base,
                    nca_size,
                    section_offset,
                    section_size,
                    fs_header,
                    section_key
                )?,
            "empty physical patch lacks authenticated metadata lookup"
        );
        return Ok(BktrSectionInfo {
            section_offset,
            section_size,
            bktr_offset: 0,
            secure_value: LittleEndian::read_u32(
                &fs_header[FS_COUNTER_OFFSET + 4..FS_COUNTER_OFFSET + 8],
            ),
            entries: vec![AesCtrExEntry {
                offset: 0,
                encrypted: false,
                generation: 0,
            }],
        });
    }

    let enc_header = fs_header
        .get(PATCH_ENC_HEADER..PATCH_ENC_HEADER + 0x10)
        .context("BKTR encryption tree header 누락")?;
    let signature = LittleEndian::read_u32(&enc_header[0..4]);
    if signature != u32::from_le_bytes(*b"BKTR") {
        bail!("BKTR signature 불일치: {signature:#010x}");
    }
    let entry_count = LittleEndian::read_i32(&enc_header[8..12]);
    if entry_count <= 0 || entry_count > 1_000_000 {
        bail!("BKTR entry count 범위 오류: {entry_count}");
    }
    let entry_count = entry_count as usize;
    let node_storage_size = query_node_storage_size(entry_count)?;
    let entry_storage_size = query_entry_storage_size(entry_count)?;
    let expected_size = node_storage_size
        .checked_add(entry_storage_size)
        .context("BKTR storage size 오버플로")?;
    if usize::try_from(enc_tree_size)
        .ok()
        .is_none_or(|n| n < expected_size)
    {
        bail!(
            "BKTR encryption tree가 너무 짧습니다: {:#x} < {expected_size:#x}",
            enc_tree_size
        );
    }

    let section_end = section_offset
        .checked_add(section_size)
        .context("BKTR section 범위 오버플로")?;
    if section_end > nca_size {
        bail!("BKTR section이 NCA 범위를 벗어납니다");
    }

    // Read the root and leaves sequentially without an entire encrypted
    // entry-storage allocation. Preserve the rootless legacy representation.
    ensure!(
        node_storage_size == NODE_SIZE,
        "BKTR crypto multi-level root unsupported"
    );
    let root_abs = section_offset
        .checked_add(enc_tree_offset)
        .context("BKTR root offset overflow")?;
    let cipher = section_key.map(|key| (key, normal_section_counter(fs_header)));
    let mut nodes = BucketNodes::new(reader, nca_base, root_abs, expected_size as u64, cipher)?;
    let mut root = [0u8; NODE_SIZE];
    nodes.next(&mut root)?;

    // BucketTree stores its entries in physical, ascending order. Sorting
    // untrusted records can hide swapped or damaged encryption leaves and
    // select the wrong CTR-EX generation for a patched physical span.
    // The complete CTR-EX data storage can include the indirect table.
    // Its upper bound is then aes_ctr_ex_offset, not indirect_offset
    // (Atmosphere-libs CreateAesCtrExStorage, and real legacy samples).
    // Retain the historically verified payload-only tree representation.
    let declared_root = root.iter().any(|&b| b != 0);
    let crypto_end = if declared_root {
        let end = LittleEndian::read_u64(&root[8..16]);
        ensure!(
            end == bktr_offset || end == enc_tree_offset,
            "BKTR crypto root end {end} does not match payload {bktr_offset} or encrypted data {enc_tree_offset}"
        );
        end
    } else {
        bktr_offset
    };
    let mut entries = parse_entry_nodes(entry_count, crypto_end, |node| nodes.next(node))?;
    ensure!(
        entries.first().map(|entry| entry.offset) == Some(0),
        "BKTR first entry is not zero"
    );
    ensure!(
        entries
            .windows(2)
            .all(|pair| pair[0].offset < pair[1].offset),
        "BKTR crypto entries are not increasing"
    );
    if declared_root {
        let sets = entry_set_count(entry_count)?;
        ensure!(
            LittleEndian::read_u32(&root[0..4]) == 0
                && LittleEndian::read_u32(&root[4..8]) as usize == sets,
            "BKTR crypto root does not match physical leaf range"
        );
        validate_declared_root_offsets(&root, sets, |i| {
            entries[i * entry_count_per_node()].offset
        })?;
    }
    if crypto_end > bktr_offset {
        // The separate indirect-table reader uses normal CTR. Verify
        // that every CTR-EX mapping spanning that metadata is exactly
        // equivalent before discarding the non-payload suffix.
        let generation =
            LittleEndian::read_u32(&fs_header[FS_COUNTER_OFFSET..FS_COUNTER_OFFSET + 4]);
        for (i, e) in entries.iter().enumerate() {
            let end = entries.get(i + 1).map_or(crypto_end, |next| next.offset);
            if e.offset < crypto_end && end > bktr_offset {
                ensure!(
                    e.encrypted && e.generation == generation,
                    "BKTR indirect metadata crypto differs from normal CTR"
                );
            }
        }
        entries.retain(|e| e.offset < bktr_offset || (bktr_offset == 0 && e.offset == 0));
    }
    if bktr_offset == 0 {
        ensure!(
            entries.len() == 1 && entries[0].offset == 0,
            "BKTR empty physical patch requires one zero-offset crypto entry"
        );
    } else {
        ensure!(
            entries.iter().all(|entry| entry.offset < bktr_offset),
            "BKTR entry outside payload"
        );
    }

    let secure_value =
        LittleEndian::read_u32(&fs_header[FS_COUNTER_OFFSET + 4..FS_COUNTER_OFFSET + 8]);
    Ok(BktrSectionInfo {
        section_offset,
        section_size,
        bktr_offset,
        secure_value,
        entries,
    })
}

/// Plaintext NCA exported by LibHac retains its CTR-EX descriptor and
/// both lookup tables, but its physical data and metadata are already
/// clear. Reuse the complete table validators, then use an inert crypto map.
pub(crate) fn collect_clear_ctr_ex<R: Read + Seek>(
    reader: &mut R,
    nca_size: u64,
    section_offset: u64,
    section_size: u64,
    fs: &[u8],
) -> Result<(BktrRelocationTable, BktrSectionInfo)> {
    ensure!(
        fs.len() == 0x200
            && fs[2..4] == [0, 3]
            && (fs[4] == 4 || supports_skip_hash_indirect(fs, section_size))
            && fs[0xc8..0xe8].iter().any(|&b| b != 0),
        "Clear CTR-EX requires authenticated RomFS"
    );
    verify_patch_metadata_integrity_inner(
        reader,
        0,
        nca_size,
        section_offset,
        section_size,
        fs,
        None,
    )?;
    let relocation = collect_relocations_from_reader_inner(
        reader,
        0,
        nca_size,
        section_offset,
        section_size,
        fs,
        None,
    )?;
    let mut crypto =
        collect_from_reader_inner(reader, 0, nca_size, section_offset, section_size, fs, None)?;
    crypto.entries = vec![AesCtrExEntry {
        offset: 0,
        encrypted: false,
        generation: 0,
    }];
    Ok((relocation, crypto))
}

pub fn aes_ctr_ex_counter(secure_value: u32, generation: u32) -> [u8; 16] {
    let mut counter = [0u8; 16];
    counter[..4].copy_from_slice(&secure_value.to_be_bytes());
    counter[4..8].copy_from_slice(&generation.to_be_bytes());
    counter
}

/// Older leaf-only fixtures omit the root offset list. If a list is
/// present, it must agree with the already validated first entry per leaf.
pub(crate) fn validate_declared_root_offsets(
    root: &[u8],
    buckets: usize,
    first_offset: impl Fn(usize) -> u64,
) -> Result<()> {
    let len = buckets
        .checked_mul(8)
        .and_then(|n| n.checked_add(NODE_HEADER_SIZE))
        .context("BucketTree root length overflow")?;
    let list = root
        .get(NODE_HEADER_SIZE..len)
        .context("BucketTree root offsets truncated")?;
    if list.iter().any(|&b| b != 0) {
        for (i, chunk) in list.as_chunks::<8>().0.iter().enumerate() {
            ensure!(
                LittleEndian::read_u64(chunk) == first_offset(i),
                "BucketTree root/leaf offset mismatch at {i}"
            );
        }
    }
    Ok(())
}

fn parse_entry_nodes(
    total_entry_count: usize,
    physical_end: u64,
    mut read_node: impl FnMut(&mut [u8; NODE_SIZE]) -> Result<()>,
) -> Result<Vec<AesCtrExEntry>> {
    ensure!(
        (1..=1_000_000).contains(&total_entry_count),
        "Invalid BKTR crypto count"
    );
    let set_count = entry_set_count(total_entry_count)?;
    let max_per_node = entry_count_per_node();
    let mut entries = Vec::new();
    entries
        .try_reserve_exact(total_entry_count)
        .context("BKTR crypto allocation failed")?;
    // A legacy tree omits ALL leaf ends. A declared tree supplies every
    // positive end; mixed representations fail just as in the full scan.
    let mut declared = false;
    let mut previous_end = 0u64;
    let mut node = [0u8; NODE_SIZE];
    for set_index in 0..set_count {
        read_node(&mut node)?;
        let header = &node[..NODE_HEADER_SIZE];
        let node_index = LittleEndian::read_i32(&header[0..4]);
        let node_count = LittleEndian::read_i32(&header[4..8]);
        if node_index != set_index as i32 {
            bail!("BKTR entry set index 불일치: {node_index} != {set_index}");
        }
        if node_count <= 0
            || node_count as usize
                != (total_entry_count - set_index * max_per_node).min(max_per_node)
        {
            bail!("BKTR entry set count 범위 오류: {node_count}");
        }
        let leaf_end = LittleEndian::read_u64(&header[8..16]);
        if set_index == 0 {
            declared = leaf_end != 0;
        }
        ensure!(
            declared == (leaf_end != 0),
            "Mixed BKTR crypto leaf boundaries"
        );
        if declared {
            ensure!(
                leaf_end > previous_end && leaf_end <= physical_end,
                "BKTR crypto leaf end {leaf_end} exceeds physical bounds {physical_end}"
            );
        }
        for local_index in 0..node_count as usize {
            let offset = NODE_HEADER_SIZE + local_index * ENTRY_SIZE;
            let raw = &node[offset..offset + ENTRY_SIZE];
            let virtual_offset = LittleEndian::read_i64(&raw[0..8]);
            if virtual_offset < 0 {
                bail!("BKTR entry offset이 음수입니다");
            }
            if declared {
                ensure!(
                    (virtual_offset as u64) < leaf_end
                        && (local_index != 0 || virtual_offset as u64 == previous_end),
                    "BKTR crypto leaf boundary is discontinuous"
                );
            }
            let encrypted = match raw[8] {
                0 => true,
                1 => false,
                other => bail!("BKTR encryption value가 올바르지 않습니다: {other}"),
            };
            let generation = LittleEndian::read_i32(&raw[12..16]) as u32;
            entries.push(AesCtrExEntry {
                offset: virtual_offset as u64,
                encrypted,
                generation,
            });
        }
        previous_end = leaf_end;
    }
    ensure!(
        !declared || previous_end == physical_end,
        "BKTR crypto leaves do not cover the physical patch"
    );
    if entries.len() != total_entry_count {
        bail!(
            "BKTR entry count 불일치: {} != {total_entry_count}",
            entries.len()
        );
    }
    Ok(entries)
}

fn query_node_storage_size(entry_count: usize) -> Result<usize> {
    if entry_count == 0 {
        return Ok(0);
    }
    let offsets_per_node = (NODE_SIZE - NODE_HEADER_SIZE) / 8;
    let sets = entry_set_count(entry_count)?;
    let l2 = if sets <= offsets_per_node {
        0
    } else {
        let node_l2_count = sets.div_ceil(offsets_per_node);
        (sets - (offsets_per_node - (node_l2_count - 1))).div_ceil(offsets_per_node)
    };
    (1usize + l2)
        .checked_mul(NODE_SIZE)
        .context("BKTR node storage size 오버플로")
}

fn query_entry_storage_size(entry_count: usize) -> Result<usize> {
    entry_set_count(entry_count)?
        .checked_mul(NODE_SIZE)
        .context("BKTR entry storage size 오버플로")
}

fn entry_set_count(entry_count: usize) -> Result<usize> {
    let per_node = entry_count_per_node();
    if per_node == 0 {
        bail!("BKTR node geometry 오류");
    }
    Ok(entry_count.div_ceil(per_node))
}

fn entry_count_per_node() -> usize {
    (NODE_SIZE - NODE_HEADER_SIZE) / ENTRY_SIZE
}

fn read_i64(data: &[u8], offset: usize, label: &str) -> Result<i64> {
    let raw = data
        .get(offset..offset + 8)
        .with_context(|| format!("BKTR {label} 필드 누락"))?;
    Ok(LittleEndian::read_i64(raw))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree_header(reloc: i64, reloc_size: i64, encryption: i64, enc_size: i64) -> Vec<u8> {
        let mut fs = vec![0u8; 0x200];
        for (at, value) in [
            (PATCH_RELOC_OFFSET, reloc),
            (PATCH_RELOC_SIZE, reloc_size),
            (PATCH_ENC_OFFSET, encryption),
            (PATCH_ENC_SIZE, enc_size),
        ] {
            fs[at..at + 8].copy_from_slice(&value.to_le_bytes());
        }
        fs
    }

    #[test]
    fn stage11043_streamed_bktr_tables_match_independent_ctr_reference() -> Result<()> {
        // Packed multi-leaf fixtures and encrypted SHA-256 references were
        // generated independently with Python struct and PyCryptodome.
        // All keys and bytes here are synthetic; no helper is needed.
        use std::io::Cursor;
        struct BoundedReader<'a> {
            inner: Cursor<&'a [u8]>,
            bytes: usize,
            max_request: usize,
        }
        impl Read for BoundedReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.max_request = self.max_request.max(buf.len());
                assert!(buf.len() <= NODE_SIZE);
                // Deliberately return short reads inside every node.
                let take = buf.len().min(333);
                let n = self.inner.read(&mut buf[..take])?;
                self.bytes += n;
                Ok(n)
            }
        }
        impl Seek for BoundedReader<'_> {
            fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
                self.inner.seek(pos)
            }
        }
        let count = 2480usize;
        let rel_per = (NODE_SIZE - NODE_HEADER_SIZE) / RELOC_ENTRY_SIZE;
        let enc_per = entry_count_per_node();
        let rel_leaves = count.div_ceil(rel_per);
        let enc_leaves = count.div_ceil(enc_per);
        let nca_base = 0x600u64;
        let section_offset = 0x2000u64;
        let rel_at = 0x10000u64;
        let rel_size = (rel_leaves + 1) * NODE_SIZE;
        let enc_at = rel_at + rel_size as u64 + 0x200;
        let enc_size = (enc_leaves + 1) * NODE_SIZE;
        let section_size = enc_at + enc_size as u64;
        let nca_size = section_offset + section_size;
        let virtual_size = count as u64 * 16;
        let mut fs = tree_header(
            rel_at as i64,
            rel_size as i64,
            enc_at as i64,
            enc_size as i64,
        );
        for at in [PATCH_RELOC_HEADER, PATCH_ENC_HEADER] {
            fs[at..at + 4].copy_from_slice(b"BKTR");
            fs[at + 4..at + 8].copy_from_slice(&1u32.to_le_bytes());
            fs[at + 8..at + 12].copy_from_slice(&(count as u32).to_le_bytes());
        }
        fs[FS_COUNTER_OFFSET..FS_COUNTER_OFFSET + 8]
            .copy_from_slice(&[0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11]);
        let key = std::array::from_fn(|i| i as u8);
        let put32 =
            |b: &mut [u8], at: usize, n: u32| b[at..at + 4].copy_from_slice(&n.to_le_bytes());
        let put64 =
            |b: &mut [u8], at: usize, n: u64| b[at..at + 8].copy_from_slice(&n.to_le_bytes());
        let make_tree = |reloc: bool| {
            let (per, leaves, stride, limit) = if reloc {
                (rel_per, rel_leaves, RELOC_ENTRY_SIZE, virtual_size)
            } else {
                (enc_per, enc_leaves, ENTRY_SIZE, rel_at)
            };
            let mut t = vec![0; (leaves + 1) * NODE_SIZE];
            put32(&mut t, 4, leaves as u32);
            put64(&mut t, 8, limit);
            for i in 0..leaves {
                let first = i * per;
                let n = (count - first).min(per);
                let at = (i + 1) * NODE_SIZE;
                put64(&mut t, 16 + i * 8, first as u64 * 16);
                put32(&mut t, at, i as u32);
                put32(&mut t, at + 4, n as u32);
                put64(
                    &mut t,
                    at + 8,
                    if i + 1 == leaves {
                        limit
                    } else {
                        (first + n) as u64 * 16
                    },
                );
                for j in 0..n {
                    let k = first + j;
                    let p = at + NODE_HEADER_SIZE + j * stride;
                    put64(&mut t, p, k as u64 * 16);
                    if reloc {
                        put64(&mut t, p + 8, (k / 2) as u64 * 32);
                        put32(&mut t, p + 16, (k % 2) as u32);
                    } else {
                        t[p + 8] = (k % 2) as u8;
                        put32(&mut t, p + 12, ((k * 7 + 3) % 65536) as u32);
                    }
                }
            }
            t
        };
        let rel = make_tree(true);
        let enc = make_tree(false);
        let build = |rel: &[u8], enc: &[u8]| -> Result<Vec<u8>> {
            let mut data = vec![0xa5; (nca_base + nca_size + 128) as usize];
            for (at, t) in [(rel_at, rel), (enc_at, enc)] {
                let base = (nca_base + section_offset + at) as usize;
                data[base..base + t.len()].copy_from_slice(t);
                nca_ctr_xcrypt_range(
                    &mut data[base..base + t.len()],
                    &key,
                    &normal_section_counter(&fs),
                    section_offset + at,
                )?;
            }
            Ok(data)
        };
        let data = build(&rel, &enc)?;
        let a = (nca_base + section_offset + rel_at) as usize;
        let b = (nca_base + section_offset + enc_at) as usize;
        assert_eq!(
            hex::encode(Sha256::digest(&data[a..a + rel_size])),
            "137c7dff09bb537fdf38a853d367260ae8c9c81fc2ebfb93114b93b2eb8ff3a6"
        );
        assert_eq!(
            hex::encode(Sha256::digest(&data[b..b + enc_size])),
            "b49b26eba752bebdd51f7a00e183e011ffc4a7826d69ec7987f934dcc547b3da"
        );
        let mut r = BoundedReader {
            inner: Cursor::new(data.as_slice()),
            bytes: 0,
            max_request: 0,
        };
        let relocation = collect_relocations_from_reader(
            &mut r,
            nca_base,
            nca_size,
            section_offset,
            section_size,
            &fs,
            &key,
        )?;
        assert_eq!(r.bytes, rel_size);
        assert_eq!(r.inner.position(), (a + rel_size) as u64);
        assert_eq!(relocation.virtual_size, virtual_size);
        assert_eq!(relocation.entries.len(), count);
        let crypto = collect_from_reader(
            &mut r,
            nca_base,
            nca_size,
            section_offset,
            section_size,
            &fs,
            &key,
        )?;
        assert_eq!(r.bytes, rel_size + enc_size);
        assert_eq!(r.max_request, NODE_SIZE);
        assert_eq!(r.inner.position(), (b + enc_size) as u64);
        assert_eq!(crypto.entries.len(), count);
        for i in 0..count {
            assert_eq!(
                relocation.entries[i],
                BktrRelocationEntry {
                    virtual_offset: i as u64 * 16,
                    source_offset: (i / 2) as u64 * 32,
                    from_patch: i % 2 == 1
                }
            );
            assert_eq!(
                crypto.entries[i],
                AesCtrExEntry {
                    offset: i as u64 * 16,
                    encrypted: i % 2 == 0,
                    generation: ((i * 7 + 3) % 65536) as u32
                }
            );
        }
        let parse_crypto = |tree: &[u8]| -> Result<BktrSectionInfo> {
            let data = build(&rel, tree)?;
            collect_from_reader(
                &mut Cursor::new(data),
                nca_base,
                nca_size,
                section_offset,
                section_size,
                &fs,
                &key,
            )
        };
        // Both all-zero legacy leaf ends and declared ends work, but a
        // mixture must fail regardless of which leaf first declares one.
        let mut legacy = enc.clone();
        legacy[..NODE_SIZE].fill(0);
        for i in 0..enc_leaves {
            put64(&mut legacy, (i + 1) * NODE_SIZE + 8, 0);
        }
        assert_eq!(parse_crypto(&legacy)?.entries, crypto.entries);
        for at in [NODE_SIZE + 8, 2 * NODE_SIZE + 8] {
            let mut damaged = enc.clone();
            put64(&mut damaged, at, 0);
            assert!(parse_crypto(&damaged).is_err());
        }
        let mut bad = enc.clone();
        bad[24] ^= 1;
        assert!(parse_crypto(&bad).is_err());
        let mut bad = rel.clone();
        bad[24] ^= 1;
        let malformed = build(&bad, &enc)?;
        assert!(
            collect_relocations_from_reader(
                &mut Cursor::new(malformed),
                nca_base,
                nca_size,
                section_offset,
                section_size,
                &fs,
                &key
            )
            .is_err()
        );
        assert!(
            collect_from_reader(
                &mut Cursor::new(&data[..b + enc_size - 1]),
                nca_base,
                nca_size,
                section_offset,
                section_size,
                &fs,
                &key
            )
            .is_err()
        );
        assert!(
            collect_relocations_from_reader(
                &mut Cursor::new(&data[..a + rel_size - 1]),
                nca_base,
                nca_size,
                section_offset,
                section_size,
                &fs,
                &key
            )
            .is_err()
        );
        assert!(
            collect_from_reader(
                &mut Cursor::new(&data),
                u64::MAX - 1,
                nca_size,
                section_offset,
                section_size,
                &fs,
                &key
            )
            .is_err()
        );
        // The shared plain-indirect reader uses the same streamed geometry.
        let mut plain = fs.clone();
        plain[2..6].copy_from_slice(&[0, 3, 1, 0]);
        plain[8..12].copy_from_slice(b"IVFC");
        plain[0x10..0x14].copy_from_slice(&32u32.to_le_bytes());
        plain[0xc8..0xe8].fill(1);
        plain[0x120..].fill(0);
        let plain_size = rel_at + rel_size as u64;
        let mut clear = vec![0u8; a + rel_size];
        clear[a..].copy_from_slice(&rel);
        let (plain_map, inert) = collect_plain_indirect(
            &mut Cursor::new(clear),
            nca_base,
            section_offset + plain_size,
            section_offset,
            plain_size,
            &plain,
        )?;
        assert_eq!(plain_map.entries, relocation.entries);
        assert_eq!(plain_map.virtual_size, virtual_size);
        assert!(!inert.entries[0].encrypted);
        println!(
            "STAGE11043_BKTR_REFERENCE reloc_records={count} crypto_records={count} raw_tree_bytes={} max_read_request={} exact=true",
            rel_size + enc_size,
            r.max_request
        );
        Ok(())
    }

    #[test]
    fn stage11044_bktr_million_record_nodes_keep_bounded_scratch() -> Result<()> {
        let count = 1_000_000usize;
        let virtual_size = count as u64 * 16;
        let per = (NODE_SIZE - NODE_HEADER_SIZE) / RELOC_ENTRY_SIZE;
        let leaves = count.div_ceil(per);
        let put32 =
            |b: &mut [u8], at: usize, n: u32| b[at..at + 4].copy_from_slice(&n.to_le_bytes());
        let put64 =
            |b: &mut [u8], at: usize, n: u64| b[at..at + 8].copy_from_slice(&n.to_le_bytes());
        let mut reads = 0;
        let table = parse_relocation_nodes(count, leaves, virtual_size, |node| {
            node.fill(0);
            if reads == 0 {
                put32(node, 4, leaves as u32);
                put64(node, 8, virtual_size);
                for i in 0..leaves {
                    put64(node, 16 + i * 8, i as u64 * per as u64 * 16);
                }
            } else {
                let i = reads - 1;
                let first = i * per;
                let n = (count - first).min(per);
                put32(node, 0, i as u32);
                put32(node, 4, n as u32);
                put64(node, 8, (first + n) as u64 * 16);
                for j in 0..n {
                    let at = NODE_HEADER_SIZE + j * RELOC_ENTRY_SIZE;
                    let offset = (first + j) as u64 * 16;
                    put64(node, at, offset);
                    put64(node, at + 8, offset);
                }
            }
            reads += 1;
            Ok(())
        })?;
        assert_eq!(reads, leaves + 1);
        assert_eq!(table.entries.len(), count);
        assert_eq!(table.entries[count - 1].virtual_offset, virtual_size - 16);
        drop(table);
        let per = entry_count_per_node();
        let sets = count.div_ceil(per);
        let mut reads = 0;
        let entries = parse_entry_nodes(count, virtual_size, |node| {
            node.fill(0);
            let first = reads * per;
            let n = (count - first).min(per);
            put32(node, 0, reads as u32);
            put32(node, 4, n as u32);
            put64(node, 8, (first + n) as u64 * 16);
            for j in 0..n {
                let at = NODE_HEADER_SIZE + j * ENTRY_SIZE;
                put64(node, at, (first + j) as u64 * 16);
                put32(node, at + 12, 7);
            }
            reads += 1;
            Ok(())
        })?;
        assert_eq!(reads, sets);
        assert_eq!(entries.len(), count);
        assert_eq!(entries[count - 1].offset, virtual_size - 16);
        assert!(entries.iter().all(|e| e.encrypted && e.generation == 7));
        println!(
            "STAGE11044_BKTR_NODES records_per_table={count} old_relocation_bytes={} old_crypto_bytes={} node_scratch_bytes={} exact=true",
            (leaves + 1) * NODE_SIZE,
            (sets + 1) * NODE_SIZE,
            2 * NODE_SIZE
        );
        Ok(())
    }

    #[test]
    fn bktr_metadata_ranges_reject_overlap_and_section_overflow() -> Result<()> {
        let valid = tree_header(0x8000, 0x8000, 0x10000, 0x8000);
        let layout = patch_table_ranges(&valid, 0x18000)?;
        assert_eq!(layout.relocation_offset, 0x8000);
        assert_eq!(layout.encryption_offset, 0x10000);
        // A legitimate gap between the indexes must be allowed.
        let gap = tree_header(0x8000, 0x8000, 0x11000, 0x8000);
        assert!(patch_table_ranges(&gap, 0x19000).is_ok());
        let overlap = tree_header(0x8000, 0x8000, 0xf000, 0x8000);
        assert!(patch_table_ranges(&overlap, 0x18000).is_err());
        let truncated = tree_header(0x8000, 0x8000, 0x10000, 0x8000);
        assert!(patch_table_ranges(&truncated, 0x17000).is_err());
        let negative = tree_header(-1, 0x8000, 0x10000, 0x8000);
        assert!(patch_table_ranges(&negative, 0x18000).is_err());
        let zero = tree_header(0, 0x8000, 0x8000, 0x8000);
        assert_eq!(patch_table_ranges(&zero, 0x10000)?.relocation_offset, 0);
        let zero_with_gap = tree_header(0, 0x8000, 0x9000, 0x8000);
        assert!(patch_table_ranges(&zero_with_gap, 0x11000).is_err());
        let zero_with_data = tree_header(0, 0x8000, 0x8000, 0x8000);
        assert!(patch_table_ranges(&zero_with_data, 0x12000).is_err());
        let zero_with_small_tree = tree_header(0, 0x4000, 0x4000, 0x8000);
        assert!(patch_table_ranges(&zero_with_small_tree, 0xc000).is_err());
        let mut zero_hashed = tree_header(0, 0x8000, 0x8000, 0);
        zero_hashed[5] = 1;
        zero_hashed[0x1a0..0x1a8].copy_from_slice(&0xc000u64.to_le_bytes());
        zero_hashed[0x1a8..0x1b0].copy_from_slice(&0xe8u64.to_le_bytes());
        let layout = patch_table_ranges(&zero_hashed, 0xc200)?;
        assert_eq!(layout.relocation_size, 0x8000);
        assert_eq!(layout.encryption_size, 0);
        let mut modified = zero_hashed.clone();
        modified[0x128..0x130].copy_from_slice(&0x8000i64.to_le_bytes());
        assert!(patch_table_ranges(&modified, 0xc200).is_err());
        modified = zero_hashed.clone();
        modified[5] = 0;
        assert!(patch_table_ranges(&modified, 0xc200).is_err());
        modified = zero_hashed;
        modified[0x1a0..0x1a8].copy_from_slice(&0xb000u64.to_le_bytes());
        assert!(patch_table_ranges(&modified, 0xc200).is_err());
        let huge = tree_header(i64::MAX, i64::MAX, i64::MAX, 0x8000);
        assert!(patch_table_ranges(&huge, u64::MAX).is_err());
        Ok(())
    }

    #[test]
    fn zero_offset_base_only_patch_decodes_and_rejects_patch_references() -> Result<()> {
        use std::io::Cursor;
        let mut fs = tree_header(0, 0x8000, 0x8000, 0x8000);
        fs[PATCH_RELOC_HEADER..PATCH_RELOC_HEADER + 4].copy_from_slice(b"BKTR");
        fs[PATCH_RELOC_HEADER + 8..PATCH_RELOC_HEADER + 12].copy_from_slice(&1i32.to_le_bytes());
        fs[PATCH_ENC_HEADER..PATCH_ENC_HEADER + 4].copy_from_slice(b"BKTR");
        fs[PATCH_ENC_HEADER + 8..PATCH_ENC_HEADER + 12].copy_from_slice(&1i32.to_le_bytes());
        let mut plain = vec![0u8; 0x10000];
        plain[4..8].copy_from_slice(&1u32.to_le_bytes());
        plain[8..16].copy_from_slice(&0x2000u64.to_le_bytes());
        plain[0x4004..0x4008].copy_from_slice(&1i32.to_le_bytes());
        plain[0x4008..0x4010].copy_from_slice(&0x2000u64.to_le_bytes());
        plain[0xc004..0xc008].copy_from_slice(&1i32.to_le_bytes());
        plain[0xc008..0xc010].copy_from_slice(&0u64.to_le_bytes());
        plain[0xc01c..0xc020].copy_from_slice(&7u32.to_le_bytes());
        let key = [0x46u8; 16];
        let mut encrypted = plain.clone();
        nca_ctr_xcrypt_range(&mut encrypted, &key, &[0u8; 16], 0)?;
        let mut reader = Cursor::new(encrypted);
        let reloc =
            collect_relocations_from_reader(&mut reader, 0, 0x10000, 0, 0x10000, &fs, &key)?;
        assert_eq!(reloc.virtual_size, 0x2000);
        assert_eq!(reloc.entries.len(), 1);
        assert!(!reloc.entries[0].from_patch);
        let crypto = collect_from_reader(&mut reader, 0, 0x10000, 0, 0x10000, &fs, &key)?;
        assert_eq!(crypto.bktr_offset, 0);
        assert_eq!(crypto.entries.len(), 1);
        assert_eq!(crypto.entries[0].offset, 0);
        let mut wrong = plain;
        wrong[0x4020..0x4024].copy_from_slice(&1u32.to_le_bytes());
        nca_ctr_xcrypt_range(&mut wrong, &key, &[0u8; 16], 0)?;
        let mut malicious = Cursor::new(wrong);
        assert!(
            collect_relocations_from_reader(&mut malicious, 0, 0x10000, 0, 0x10000, &fs, &key)
                .is_err(),
            "empty patch must never read data from an absent patch source"
        );
        Ok(())
    }

    #[test]
    fn bucket_tree_sizes_and_counter() -> Result<()> {
        assert_eq!(query_node_storage_size(1)?, 0x4000);
        assert_eq!(query_entry_storage_size(1)?, 0x4000);
        assert_eq!(
            query_entry_storage_size(entry_count_per_node() + 1)?,
            0x8000
        );
        let ctr = aes_ctr_ex_counter(0x11223344, 0xaabbccdd);
        assert_eq!(&ctr[..8], &[0x11, 0x22, 0x33, 0x44, 0xaa, 0xbb, 0xcc, 0xdd]);
        Ok(())
    }

    #[test]
    fn stage360_crypto_index_may_cover_normal_ctr_indirect_metadata() -> Result<()> {
        use std::io::Cursor;
        let mut fs = tree_header(0x4000, 0x8000, 0xc000, 0x8000);
        fs[PATCH_ENC_HEADER..PATCH_ENC_HEADER + 4].copy_from_slice(b"BKTR");
        fs[PATCH_ENC_HEADER + 4..PATCH_ENC_HEADER + 8].copy_from_slice(&1u32.to_le_bytes());
        fs[PATCH_ENC_HEADER + 8..PATCH_ENC_HEADER + 12].copy_from_slice(&2u32.to_le_bytes());
        fs[FS_COUNTER_OFFSET..FS_COUNTER_OFFSET + 4].copy_from_slice(&9u32.to_le_bytes());
        let mut clear = vec![0u8; 0x14000];
        let root = 0xc000;
        let leaf = 0x10000;
        clear[root + 4..root + 8].copy_from_slice(&1u32.to_le_bytes());
        clear[root + 8..root + 16].copy_from_slice(&0xc000u64.to_le_bytes());
        clear[leaf + 4..leaf + 8].copy_from_slice(&2u32.to_le_bytes());
        clear[leaf + 8..leaf + 16].copy_from_slice(&0xc000u64.to_le_bytes());
        clear[leaf + 0x1c..leaf + 0x20].copy_from_slice(&7u32.to_le_bytes());
        clear[leaf + 0x20..leaf + 0x28].copy_from_slice(&0x4000u64.to_le_bytes());
        clear[leaf + 0x2c..leaf + 0x30].copy_from_slice(&9u32.to_le_bytes());
        let key = [0x5a; 16];
        let parse = |mut data: Vec<u8>| {
            nca_ctr_xcrypt_range(
                &mut data[root..],
                &key,
                &normal_section_counter(&fs),
                root as u64,
            )?;
            collect_from_reader(&mut Cursor::new(data), 0, 0x14000, 0, 0x14000, &fs, &key)
        };
        let parsed = parse(clear.clone())?;
        assert_eq!(parsed.bktr_offset, 0x4000);
        assert_eq!(parsed.entries.len(), 1);
        assert_eq!(parsed.entries[0].generation, 7);
        let mut wrong_generation = clear.clone();
        wrong_generation[leaf + 0x2c..leaf + 0x30].copy_from_slice(&8u32.to_le_bytes());
        assert!(parse(wrong_generation).is_err());
        let mut clear_metadata = clear.clone();
        clear_metadata[leaf + 0x28] = 1;
        assert!(parse(clear_metadata).is_err());
        let mut bad_end = clear;
        bad_end[root + 8..root + 16].copy_from_slice(&0xd000u64.to_le_bytes());
        bad_end[leaf + 8..leaf + 16].copy_from_slice(&0xd000u64.to_le_bytes());
        assert!(parse(bad_end).is_err());
        Ok(())
    }

    #[test]
    fn stage23_multiple_crypto_leaves_reject_swapped_generation_records() -> Result<()> {
        use std::io::Cursor;
        let per = entry_count_per_node();
        let count = per + 1;
        let size = 0x18000u64;
        let mut fs = tree_header(0x4000, 0x8000, 0xc000, 0xc000);
        fs[PATCH_ENC_HEADER..PATCH_ENC_HEADER + 4].copy_from_slice(b"BKTR");
        fs[PATCH_ENC_HEADER + 8..PATCH_ENC_HEADER + 12]
            .copy_from_slice(&(count as i32).to_le_bytes());
        let mut clear = vec![0u8; size as usize];
        for i in 0..count {
            let leaf = i / per;
            let local = i % per;
            let start = 0x10000 + leaf * NODE_SIZE;
            clear[start..start + 4].copy_from_slice(&(leaf as i32).to_le_bytes());
            clear[start + 4..start + 8]
                .copy_from_slice(&((if leaf == 0 { per } else { 1 }) as i32).to_le_bytes());
            let at = start + NODE_HEADER_SIZE + local * ENTRY_SIZE;
            clear[at..at + 8].copy_from_slice(&((i * ENTRY_SIZE) as u64).to_le_bytes());
            clear[at + 8] = 0;
            clear[at + 12..at + 16].copy_from_slice(&(i as u32).to_le_bytes());
        }
        let key = [0x46u8; 16];
        let mut encrypted = clear.clone();
        nca_ctr_xcrypt_range(&mut encrypted[0xc000..], &key, &[0u8; 16], 0xc000)?;
        let mut source = Cursor::new(encrypted);
        let parsed = collect_from_reader(&mut source, 0, size, 0, size, &fs, &key)?;
        assert_eq!(parsed.entries.len(), count);
        assert_eq!(parsed.entries[per].offset, (per * ENTRY_SIZE) as u64);
        let mut extra = clear.clone();
        extra[0x14004..0x14008].copy_from_slice(&2i32.to_le_bytes());
        nca_ctr_xcrypt_range(&mut extra[0xc000..], &key, &[0u8; 16], 0xc000)?;
        assert!(collect_from_reader(&mut Cursor::new(extra), 0, size, 0, size, &fs, &key).is_err());
        let mut damaged = clear;
        let first = 0x10000 + NODE_HEADER_SIZE;
        let second = first + ENTRY_SIZE;
        let a = damaged[first..first + ENTRY_SIZE].to_vec();
        let b = damaged[second..second + ENTRY_SIZE].to_vec();
        damaged[first..first + ENTRY_SIZE].copy_from_slice(&b);
        damaged[second..second + ENTRY_SIZE].copy_from_slice(&a);
        nca_ctr_xcrypt_range(&mut damaged[0xc000..], &key, &[0u8; 16], 0xc000)?;
        let mut source = Cursor::new(damaged);
        assert!(
            collect_from_reader(&mut source, 0, size, 0, size, &fs, &key).is_err(),
            "swapped CTR-EX generation records must not be sorted into validity"
        );
        Ok(())
    }

    #[test]
    fn stage23_multiple_relocation_leaves_reject_cross_leaf_overlap() -> Result<()> {
        use std::io::Cursor;
        let per = (NODE_SIZE - NODE_HEADER_SIZE) / RELOC_ENTRY_SIZE;
        let count = per + 1;
        let size = 0x18000u64;
        let mut fs = tree_header(0x4000, 0xc000, 0x10000, 0x8000);
        fs[PATCH_RELOC_HEADER..PATCH_RELOC_HEADER + 4].copy_from_slice(b"BKTR");
        fs[PATCH_RELOC_HEADER + 8..PATCH_RELOC_HEADER + 12]
            .copy_from_slice(&(count as i32).to_le_bytes());
        let virtual_size = (count as u64) * 0x10;
        let mut clear = vec![0u8; size as usize];
        clear[0x4004..0x4008].copy_from_slice(&2u32.to_le_bytes());
        clear[0x4008..0x4010].copy_from_slice(&virtual_size.to_le_bytes());
        for i in 0..count {
            let leaf = i / per;
            let local = i % per;
            let start = 0x8000 + leaf * NODE_SIZE;
            clear[start..start + 4].copy_from_slice(&(leaf as i32).to_le_bytes());
            clear[start + 4..start + 8]
                .copy_from_slice(&((if leaf == 0 { per } else { 1 }) as i32).to_le_bytes());
            let leaf_end = (if leaf == 0 { per } else { count } as u64) * 0x10;
            clear[start + 8..start + 16].copy_from_slice(&leaf_end.to_le_bytes());
            let at = start + NODE_HEADER_SIZE + local * RELOC_ENTRY_SIZE;
            clear[at..at + 8].copy_from_slice(&((i as u64) * 0x10).to_le_bytes());
            clear[at + 8..at + 16].copy_from_slice(&((i as u64) * 0x10).to_le_bytes());
        }
        let key = [0x49u8; 16];
        let mut encrypted = clear.clone();
        nca_ctr_xcrypt_range(&mut encrypted[0x4000..0x10000], &key, &[0u8; 16], 0x4000)?;
        let mut source = Cursor::new(encrypted);
        let parsed = collect_relocations_from_reader(&mut source, 0, size, 0, size, &fs, &key)?;
        assert_eq!(parsed.entries.len(), count);
        assert_eq!(parsed.virtual_size, virtual_size);
        assert_eq!(parsed.entries[per].virtual_offset, (per as u64) * 0x10);
        for (at, end) in [
            (0x8008, (per as u64) * 0x10 + 1),
            (0xc008, virtual_size - 1),
        ] {
            let mut invalid = clear.clone();
            invalid[at..at + 8].copy_from_slice(&end.to_le_bytes());
            nca_ctr_xcrypt_range(&mut invalid[0x4000..0x10000], &key, &[0u8; 16], 0x4000)?;
            assert!(
                collect_relocations_from_reader(
                    &mut Cursor::new(invalid),
                    0,
                    size,
                    0,
                    size,
                    &fs,
                    &key
                )
                .is_err()
            );
        }
        let mut damaged = clear;
        let next_leaf = 0xc000 + NODE_HEADER_SIZE;
        damaged[next_leaf..next_leaf + 8].copy_from_slice(&0u64.to_le_bytes());
        nca_ctr_xcrypt_range(&mut damaged[0x4000..0x10000], &key, &[0u8; 16], 0x4000)?;
        let mut source = Cursor::new(damaged);
        assert!(
            collect_relocations_from_reader(&mut source, 0, size, 0, size, &fs, &key).is_err(),
            "overlapping physical relocation leaves must fail closed"
        );
        Ok(())
    }
}

#[cfg(test)]
#[test]
fn stage274_declared_root_offsets_match_leaf_starts() -> Result<()> {
    let mut root = [0u8; 0x4000];
    validate_declared_root_offsets(&root, 2, |i| i as u64 * 4096)?;
    root[24..32].copy_from_slice(&4096u64.to_le_bytes());
    validate_declared_root_offsets(&root, 2, |i| i as u64 * 4096)?;
    root[24] ^= 1;
    assert!(validate_declared_root_offsets(&root, 2, |i| i as u64 * 4096).is_err());
    assert!(validate_declared_root_offsets(&root[..23], 2, |_| 0).is_err());
    Ok(())
}
