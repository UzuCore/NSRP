use anyhow::{Context, Result, bail, ensure};
use byteorder::{LittleEndian, ReadBytesExt, WriteBytesExt};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    fs::{self, File},
    io::{self, BufReader, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hfs0Entry {
    pub name: String,
    pub offset: u64,
    pub size: u64,
    pub hash_target_size: u32,
    pub hash: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct Hfs0Index {
    pub base: u64,
    pub data_start: u64,
    pub entries: Vec<Hfs0Entry>,
}

impl Hfs0Index {
    pub fn parse_at<R: Read + Seek>(reader: &mut R, base: u64, file_size: u64) -> Result<Self> {
        Self::parse_bounded(reader, base, file_size, false, true)
    }

    /// A nested HFS0 may read only its parent's declared extent, not the
    /// remainder of the enclosing card. Empty system partitions are valid.
    pub fn parse_partition_at<R: Read + Seek>(
        reader: &mut R,
        base: u64,
        length: u64,
        file_size: u64,
    ) -> Result<Self> {
        let end = base
            .checked_add(length)
            .context("HFS0 partition extent overflow")?;
        ensure!(
            end <= file_size,
            "HFS0 partition exceeds the containing file"
        );
        Self::parse_bounded(reader, base, end, true, false)
    }

    /// Raw partitions are distinct from malformed HFS0 partitions.
    pub fn read_partition_index<R: Read + Seek>(
        reader: &mut R,
        base: u64,
        length: u64,
        file_size: u64,
    ) -> Result<Option<Self>> {
        ensure!(
            base.checked_add(length).is_some_and(|end| end <= file_size),
            "HFS0 partition outside file"
        );
        if length < 4 {
            return Ok(None);
        }
        reader.seek(SeekFrom::Start(base))?;
        let mut magic = [0u8; 4];
        reader.read_exact(&mut magic)?;
        if &magic != b"HFS0" {
            return Ok(None);
        }
        Ok(Some(Self::parse_partition_at(
            reader, base, length, file_size,
        )?))
    }

    fn parse_bounded<R: Read + Seek>(
        reader: &mut R,
        base: u64,
        file_size: u64,
        allow_empty: bool,
        allow_trimmed_root_padding: bool,
    ) -> Result<Self> {
        ensure!(
            base.checked_add(16).is_some_and(|end| end <= file_size),
            "HFS0 header outside its bounded region"
        );
        reader.seek(SeekFrom::Start(base))?;
        let mut header = [0u8; 16];
        reader.read_exact(&mut header)?;
        if &header[..4] != b"HFS0" {
            bail!("HFS0 magic 불일치");
        }
        let count = u32::from_le_bytes(header[4..8].try_into()?);
        let string_size = u32::from_le_bytes(header[8..12].try_into()?);
        if (!allow_empty && count == 0) || count > 16_384 || string_size > 64 * 1024 * 1024 {
            bail!("비정상 HFS0 헤더");
        }
        let header_size = 16u64 + u64::from(count) * 64 + u64::from(string_size);
        ensure!(
            base.checked_add(header_size)
                .is_some_and(|end| end <= file_size),
            "HFS0 index outside its bounded region"
        );
        let mut raw = crate::memory_budget::try_zeroed::<u8>(count as usize * 64)?;
        reader.read_exact(&mut raw)?;
        let mut strings = crate::memory_budget::try_zeroed::<u8>(string_size as usize)?;
        reader.read_exact(&mut strings)?;
        let data_start = reader.stream_position()?;
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(count as usize)
            .context("HFS0 entry allocation failed")?;
        let mut seen = HashSet::new();
        for i in 0..count as usize {
            let p = &raw[i * 64..(i + 1) * 64];
            let mut c = io::Cursor::new(p);
            let offset = c.read_u64::<LittleEndian>()?;
            let mut size = c.read_u64::<LittleEndian>()?;
            let string_offset = c.read_u32::<LittleEndian>()? as usize;
            let hash_target_size = c.read_u32::<LittleEndian>()?;
            // HFS0 reserves bytes 0x18..0x1f in each entry. The digest is
            // stored at 0x20..0x3f (not immediately after the size field).
            // Do not read the reserved bytes as part of the SHA-256.
            let _reserved = c.read_u64::<LittleEndian>()?;
            let mut hash = [0u8; 32];
            c.read_exact(&mut hash)?;
            let name = crate::formats::name::parse_container_filename(&strings, string_offset)
                .context("HFS0 파일명 오류")?
                .to_owned();
            if !seen.insert(crate::formats::name::filename_collision_key(name.as_ref())) {
                bail!("중복 HFS0 파일명: {name}");
            }
            let abs_start = data_start
                .checked_add(offset)
                .context("HFS0 오프셋 오버플로")?;
            let abs_end = abs_start.checked_add(size).context("HFS0 크기 오버플로")?;
            if abs_end > file_size {
                let overrun = abs_end - file_size;
                let trimmed_padding = allow_trimmed_root_padding
                    && matches!(
                        name.to_ascii_lowercase().as_str(),
                        "secure" | "normal" | "update" | "logo"
                    )
                    && overrun <= 0x200
                    && abs_start < file_size;
                if trimmed_padding {
                    size -= overrun;
                } else {
                    bail!("HFS0 엔트리 범위 초과: {name}");
                }
            }
            entries.push(Hfs0Entry {
                name,
                offset,
                size,
                hash_target_size,
                hash,
            });
        }
        let mut extents = entries
            .iter()
            .filter(|entry| entry.size != 0)
            .map(|entry| (entry.offset, entry.offset + entry.size))
            .collect::<Vec<_>>();
        extents.sort_unstable();
        ensure!(
            extents.windows(2).all(|pair| pair[0].1 <= pair[1].0),
            "Overlapping HFS0 payload entries"
        );
        Ok(Self {
            base,
            data_start,
            entries,
        })
    }

    pub fn entry(&self, name: &str) -> Option<&Hfs0Entry> {
        self.entries
            .iter()
            .find(|e| e.name.eq_ignore_ascii_case(name))
    }
}

pub fn find_xci_root(path: &Path) -> Result<Hfs0Index> {
    Ok(find_xci_root_with_header_base(path)?.0)
}

pub fn find_xci_root_with_header_base(path: &Path) -> Result<(Hfs0Index, Option<u64>)> {
    let mut file = BufReader::new(File::open(path)?);
    let size = file.get_ref().metadata()?.len();
    find_xci_root_from(&mut file, size, &AtomicBool::new(false))
}

/// Discover the root through the same handle used for payload validation.
pub(crate) fn find_xci_root_from<R: Read + Seek>(
    file: &mut R,
    size: u64,
    cancel: &AtomicBool,
) -> Result<(Hfs0Index, Option<u64>)> {
    let mut candidates: Vec<(u64, Option<u64>)> = Vec::new();
    for base in [0u64, 0x1000, 0x200] {
        ensure!(!cancel.load(Ordering::Relaxed), "HFS0 discovery cancelled");
        if base + 0x160 > size {
            continue;
        }
        file.seek(SeekFrom::Start(base + 0x100))?;
        let mut magic = [0u8; 4];
        file.read_exact(&mut magic)?;
        if &magic != b"HEAD" {
            continue;
        }
        file.seek(SeekFrom::Start(base + 0x130))?;
        let addr = file.read_u64::<LittleEndian>()?;
        for candidate in [addr, addr.saturating_mul(0x200)] {
            if candidate > 0
                && candidate < size
                && !candidates.iter().any(|(off, _)| *off == candidate)
            {
                candidates.push((candidate, Some(base)));
            }
        }
    }
    candidates.extend(
        [
            0x200u64, 0x400, 0x1000, 0x2000, 0x4000, 0x8000, 0xf000, 0x10000, 0x20000,
        ]
        .into_iter()
        .map(|off| (off, None)),
    );
    for (off, header_base) in candidates {
        ensure!(!cancel.load(Ordering::Relaxed), "HFS0 discovery cancelled");
        if off.checked_add(16).is_none_or(|end| end > size) {
            continue;
        }
        if let Ok(index) = Hfs0Index::parse_at(file, off, size) {
            ensure!(
                header_base.is_none_or(|base| base + 0x160 <= index.base),
                "XCI root overlaps its mutable header fields"
            );
            return Ok((index, header_base));
        }
    }
    // Last-resort 0x200-aligned scan through the conventional header area.
    for off in (0x200u64..size.min(0x20000)).step_by(0x200) {
        ensure!(!cancel.load(Ordering::Relaxed), "HFS0 discovery cancelled");
        if let Ok(index) = Hfs0Index::parse_at(file, off, size) {
            return Ok((index, None));
        }
    }
    bail!("XCI 루트 HFS0를 찾지 못했습니다")
}

pub fn collect_leaf_entries(
    path: &Path,
    skip_system_partitions: bool,
) -> Result<Vec<(String, u64, u64)>> {
    let mut file = BufReader::new(File::open(path)?);
    let size = file.get_ref().metadata()?.len();
    let (root, _) = find_xci_root_from(&mut file, size, &AtomicBool::new(false))?;
    collect_leaf_entries_from(
        &mut file,
        size,
        &root,
        skip_system_partitions,
        &AtomicBool::new(false),
    )
}

/// Content names always denote leaves, even if their bytes start with HFS0.
pub(crate) fn is_content_leaf(name: &str) -> bool {
    [".nca", ".ncz", ".tik", ".cert"]
        .iter()
        .any(|suffix| crate::formats::name::ends_with_ascii_case(name, suffix))
}

/// Shared traversal budget: count all visited entries, not only returned
/// leaves. Otherwise a wide tree of opaque members could exhaust memory
/// before the recursive writer's later preflight gets a chance to reject it.
#[derive(Default)]
pub(crate) struct TraversalBudget {
    visited: HashSet<u64>,
    entries: usize,
    name_bytes: usize,
}
impl TraversalBudget {
    pub(crate) fn enter(&mut self, index: &Hfs0Index, depth: usize) -> Result<()> {
        ensure!(
            depth <= 8 && self.visited.len() < 16_384 && self.visited.insert(index.base),
            "HFS0 nested partition traversal limit or duplicate extent"
        );
        self.entries = self
            .entries
            .checked_add(index.entries.len())
            .context("HFS0 member count overflow")?;
        ensure!(self.entries <= 200_000, "HFS0 member count limit exceeded");
        for entry in &index.entries {
            self.name_bytes = self
                .name_bytes
                .checked_add(entry.name.len())
                .context("HFS0 name budget overflow")?;
        }
        ensure!(
            self.name_bytes <= 64 * 1024 * 1024,
            "HFS0 traversal name budget exceeded"
        );
        Ok(())
    }
}

/// Read a partition only if the declared member name is not a content leaf.
pub(crate) fn read_child_partition<R: Read + Seek>(
    reader: &mut R,
    index: &Hfs0Index,
    entry: &Hfs0Entry,
    file_size: u64,
) -> Result<Option<Hfs0Index>> {
    if is_content_leaf(&entry.name) {
        return Ok(None);
    }
    let abs = index
        .data_start
        .checked_add(entry.offset)
        .context("HFS0 child offset overflow")?;
    Hfs0Index::read_partition_index(reader, abs, entry.size, file_size)
}

/// Walk the same already-validated root and source handle used by a restore.
pub(crate) fn collect_leaf_entries_from<R: Read + Seek>(
    reader: &mut R,
    size: u64,
    root: &Hfs0Index,
    skip_system_partitions: bool,
    cancel: &AtomicBool,
) -> Result<Vec<(String, u64, u64)>> {
    let mut out = Vec::new();
    let mut budget = TraversalBudget::default();
    #[allow(clippy::too_many_arguments)]
    fn walk<R: Read + Seek>(
        reader: &mut R,
        file_size: u64,
        index: &Hfs0Index,
        depth: usize,
        skip_system: bool,
        budget: &mut TraversalBudget,
        out: &mut Vec<(String, u64, u64)>,
        cancel: &AtomicBool,
    ) -> Result<()> {
        ensure!(!cancel.load(Ordering::Relaxed), "HFS0 traversal cancelled");
        budget.enter(index, depth)?;
        for entry in &index.entries {
            ensure!(!cancel.load(Ordering::Relaxed), "HFS0 traversal cancelled");
            let abs = index
                .data_start
                .checked_add(entry.offset)
                .context("HFS0 leaf offset overflow")?;
            if skip_system
                && ["update", "logo", "normal"]
                    .iter()
                    .any(|name| entry.name.eq_ignore_ascii_case(name))
            {
                continue;
            }
            if is_content_leaf(&entry.name) {
                out.try_reserve(1).context("HFS0 leaf allocation failed")?;
                out.push((entry.name.clone(), abs, entry.size));
            } else if let Some(sub) = read_child_partition(reader, index, entry, file_size)? {
                walk(
                    reader,
                    file_size,
                    &sub,
                    depth + 1,
                    skip_system,
                    budget,
                    out,
                    cancel,
                )?;
            }
        }
        Ok(())
    }
    walk(
        reader,
        size,
        root,
        0,
        skip_system_partitions,
        &mut budget,
        &mut out,
        cancel,
    )?;
    ensure!(!cancel.load(Ordering::Relaxed), "HFS0 traversal cancelled");
    Ok(out)
}

pub fn build_from_paths(entries: &[(String, PathBuf)], out_path: &Path, align: u64) -> Result<()> {
    build_from_paths_layout(entries, out_path, align, align)
}

/// Rebuild an HFS0 hierarchy in a single seekable output without staging each
/// transformed NCA/NCZ or sub-partition. Offsets, payload lengths and SHA-256
/// hashes of the first 0x200 bytes are backfilled after each entry completes.
/// Callers own the output transaction and must discard it on failure.
pub fn build_to_stream<W, F>(
    names: &[String],
    out: &mut W,
    header_align: u64,
    data_align: u64,
    cancel: &AtomicBool,
    write_entry: F,
) -> Result<u64>
where
    W: Read + Write + Seek,
    F: FnMut(usize, &mut W) -> Result<()>,
{
    build_to_stream_inner(
        names,
        out,
        header_align,
        data_align,
        false,
        cancel,
        write_entry,
    )
}

/// Exact output length for a known-size HFS0 stream, using the writer's
/// header/data alignment rules. No output file or payload buffer is created.
pub(crate) fn planned_stream_length(
    names: &[String],
    sizes: &[u64],
    header_align: u64,
    data_align: u64,
) -> Result<u64> {
    ensure!(
        !names.is_empty() && names.len() <= 16_384 && names.len() == sizes.len(),
        "Invalid HFS0 length plan"
    );
    let align = |n: u64, a: u64| -> Result<u64> {
        let a = a.max(1);
        n.checked_add(a - 1)
            .map(|v| (v / a) * a)
            .context("HFS0 alignment overflow")
    };
    let mut strings = 0u64;
    let mut seen = HashSet::new();
    let mut data = 0u64;
    for (name, size) in names.iter().zip(sizes) {
        validate_name(name)?;
        ensure!(
            seen.insert(crate::formats::name::filename_collision_key(name.as_ref())),
            "Duplicate HFS0 name"
        );
        strings = strings
            .checked_add(name.len() as u64 + 1)
            .context("HFS0 strings overflow")?;
        ensure!(strings <= 64 * 1024 * 1024, "HFS0 string table too large");
        data = align(data, data_align)?
            .checked_add(*size)
            .context("HFS0 data overflow")?;
    }
    let raw = 16 + names.len() as u64 * 64 + strings;
    let header = align(raw, header_align)?;
    ensure!(
        header - raw <= 16 * 1024 * 1024,
        "HFS0 header padding too large"
    );
    header.checked_add(data).context("HFS0 total size overflow")
}

/// hacbuild XCI entries hash a whole 0x200-byte sector, including alignment
/// zeros for short files. This is distinct from generic HFS0/NCZ output.
pub(crate) fn build_xci_to_stream<W, F>(
    names: &[String],
    out: &mut W,
    cancel: &AtomicBool,
    write_entry: F,
) -> Result<u64>
where
    W: Read + Write + Seek,
    F: FnMut(usize, &mut W) -> Result<()>,
{
    build_to_stream_inner(names, out, 0x200, 0x200, true, cancel, write_entry)
}

fn build_to_stream_inner<W, F>(
    names: &[String],
    out: &mut W,
    header_align: u64,
    data_align: u64,
    sector_hash: bool,
    cancel: &AtomicBool,
    mut write_entry: F,
) -> Result<u64>
where
    W: Read + Write + Seek,
    F: FnMut(usize, &mut W) -> Result<()>,
{
    if names.is_empty() || names.len() > 16_384 {
        bail!("HFS0 파일 개수가 비정상입니다");
    }
    let header_align = header_align.max(1);
    let data_align = data_align.max(1);
    let mut strings = Vec::new();
    let mut string_offsets = Vec::with_capacity(names.len());
    let mut seen = HashSet::new();
    for name in names {
        validate_name(name)?;
        if !seen.insert(crate::formats::name::filename_collision_key(name.as_ref())) {
            bail!("중복 HFS0 파일명: {name}");
        }
        string_offsets.push(u32::try_from(strings.len()).context("HFS0 문자열 테이블 초과")?);
        strings.extend_from_slice(name.as_bytes());
        strings.push(0);
        if strings.len() > 64 * 1024 * 1024 {
            bail!("HFS0 문자열 테이블이 너무 큽니다");
        }
    }
    let raw_header = 16u64
        .checked_add((names.len() as u64) * 64)
        .and_then(|v| v.checked_add(strings.len() as u64))
        .context("HFS0 헤더 크기 오버플로")?;
    let header_size = raw_header
        .checked_add(header_align - 1)
        .map(|v| (v / header_align) * header_align)
        .context("HFS0 헤더 정렬 오버플로")?;
    let padding = usize::try_from(header_size - raw_header)?;
    if padding > 16 * 1024 * 1024 {
        bail!("HFS0 헤더 정렬이 비정상적으로 큽니다");
    }
    strings.resize(strings.len() + padding, 0);

    let header_begin = out.stream_position()?;
    out.write_all(b"HFS0")?;
    out.write_u32::<LittleEndian>(names.len() as u32)?;
    out.write_u32::<LittleEndian>(
        u32::try_from(strings.len()).context("HFS0 문자열 테이블 초과")?,
    )?;
    out.write_u32::<LittleEndian>(0)?;
    out.write_all(&vec![0u8; names.len() * 64])?;
    out.write_all(&strings)?;
    let data_begin = out.stream_position()?;
    let mut written_data = 0u64;
    let mut lengths = Vec::with_capacity(names.len());
    let mut offsets = Vec::with_capacity(names.len());
    let mut hashes = Vec::with_capacity(names.len());
    let mut hash_lengths = Vec::with_capacity(names.len());
    let zero_pad = [0u8; 4096];
    for index in 0..names.len() {
        if cancel.load(Ordering::Relaxed) {
            bail!("작업이 중단되었습니다");
        }
        let aligned = written_data
            .checked_add(data_align - 1)
            .map(|v| (v / data_align) * data_align)
            .context("HFS0 데이터 정렬 오버플로")?;
        let mut pad = aligned - written_data;
        while pad > 0 {
            let take = pad.min(zero_pad.len() as u64) as usize;
            out.write_all(&zero_pad[..take])?;
            pad -= take as u64;
        }
        let start = out.stream_position()?;
        if start
            != data_begin
                .checked_add(aligned)
                .context("HFS0 오프셋 오버플로")?
        {
            bail!("HFS0 출력 위치가 예상과 다릅니다");
        }
        write_entry(index, out)?;
        let end = out.stream_position()?;
        let size = end.checked_sub(start).context("HFS0 기록 위치 역행")?;
        let read_size = size.min(0x200) as usize;
        let hash_size = if sector_hash && size != 0 {
            0x200
        } else {
            read_size
        };
        let mut head = [0u8; 0x200];
        out.seek(SeekFrom::Start(start))?;
        out.read_exact(&mut head[..read_size])?;
        hashes.push(Sha256::digest(&head[..hash_size]));
        out.seek(SeekFrom::Start(end))?;
        offsets.push(aligned);
        lengths.push(size);
        hash_lengths.push(hash_size as u32);
        written_data = aligned
            .checked_add(size)
            .context("HFS0 데이터 크기 오버플로")?;
    }
    if cancel.load(Ordering::Relaxed) {
        bail!("작업이 중단되었습니다");
    }
    let end = out.stream_position()?;
    out.seek(SeekFrom::Start(header_begin + 16))?;
    for index in 0..names.len() {
        out.write_u64::<LittleEndian>(offsets[index])?;
        out.write_u64::<LittleEndian>(lengths[index])?;
        out.write_u32::<LittleEndian>(string_offsets[index])?;
        out.write_u32::<LittleEndian>(hash_lengths[index])?;
        out.write_u64::<LittleEndian>(0)?;
        out.write_all(&hashes[index])?;
    }
    out.seek(SeekFrom::Start(end))?;
    Ok(end - header_begin)
}

pub fn build_from_paths_layout(
    entries: &[(String, PathBuf)],
    out_path: &Path,
    header_align: u64,
    data_align: u64,
) -> Result<()> {
    ensure!(
        !entries.is_empty() && entries.len() <= 16_384,
        "Invalid HFS0 entry count"
    );
    let header_align = header_align.max(1);
    let data_align = data_align.max(1);
    let align = |n: u64, a: u64| -> Result<u64> {
        n.checked_add(a - 1)
            .map(|v| (v / a) * a)
            .context("HFS0 alignment overflow")
    };
    let mut names = Vec::with_capacity(entries.len());
    let mut sizes = Vec::with_capacity(entries.len());
    let mut seen = HashSet::new();
    let mut raw_header = 16 + entries.len() as u64 * 64;
    let mut data_size = 0u64;
    for (name, path) in entries {
        validate_name(name)?;
        ensure!(
            seen.insert(crate::formats::name::filename_collision_key(name.as_ref())),
            "Duplicate HFS0 name: {name}"
        );
        ensure!(
            !crate::atomic_file::same_file(path, out_path)?,
            "HFS0 output aliases input"
        );
        let meta = fs::metadata(path)?;
        ensure!(meta.is_file(), "HFS0 input is not a regular file");
        names.push(name.clone());
        sizes.push(meta.len());
        raw_header = raw_header
            .checked_add(name.len() as u64 + 1)
            .context("HFS0 header overflow")?;
        data_size = align(data_size, data_align)?
            .checked_add(meta.len())
            .context("HFS0 size overflow")?;
    }
    let header = align(raw_header, header_align)?;
    ensure!(
        header - raw_header <= 16 * 1024 * 1024,
        "HFS0 header padding too large"
    );
    ensure!(
        header - 16 - entries.len() as u64 * 64 <= 64 * 1024 * 1024,
        "HFS0 string table too large"
    );
    let planned = header
        .checked_add(data_size)
        .context("HFS0 output size overflow")?;
    let parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    crate::disk_space::ensure_disk_space(parent, planned)?;
    let mut stage = tempfile::Builder::new()
        .prefix("nsrp_hfs0_")
        .tempfile_in(parent)?;
    let cancel = AtomicBool::new(false);
    let mut buffer = vec![0u8; 1024 * 1024];
    let actual = build_to_stream(
        &names,
        stage.as_file_mut(),
        header_align,
        data_align,
        &cancel,
        |i, out| {
            let mut input = File::open(&entries[i].1)?;
            ensure!(
                input.metadata()?.len() == sizes[i],
                "HFS0 input size changed before copy"
            );
            let mut left = sizes[i];
            while left != 0 {
                let amount = left.min(buffer.len() as u64) as usize;
                input.read_exact(&mut buffer[..amount])?;
                out.write_all(&buffer[..amount])?;
                left -= amount as u64;
            }
            ensure!(
                input.metadata()?.len() == sizes[i],
                "HFS0 input size changed during copy"
            );
            Ok(())
        },
    )?;
    ensure!(
        actual == planned && stage.as_file().metadata()?.len() == planned,
        "HFS0 staged length mismatch"
    );
    let index = Hfs0Index::parse_at(stage.as_file_mut(), 0, actual)?;
    ensure!(
        index.entries.len() == entries.len()
            && index
                .entries
                .iter()
                .zip(names.iter().zip(&sizes))
                .all(|(e, (name, size))| &e.name == name && e.size == *size),
        "HFS0 staged index mismatch"
    );
    stage.as_file().sync_all()?;
    stage
        .persist(out_path)
        .map_err(|err| err.error)
        .context("HFS0 atomic publication failed")?;
    Ok(())
}

fn validate_name(name: &str) -> Result<()> {
    super::name::validate_container_filename(name)
}

#[cfg(test)]
mod streaming_tests {
    use super::*;
    use std::fs::OpenOptions;

    #[test]
    fn stage10003_root_discovery_rejects_header_overlap_and_cancel() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let raw = dir.path().join("raw");
        fs::write(&raw, b"content")?;
        let root = dir.path().join("root.hfs0");
        build_from_paths_layout(&[("raw.nca".into(), raw)], &root, 0x200, 1)?;
        let mut bytes = vec![0; 0x150];
        bytes[0x100..0x104].copy_from_slice(b"HEAD");
        bytes[0x130..0x138].copy_from_slice(&0x150u64.to_le_bytes());
        bytes.extend_from_slice(&fs::read(root)?);
        let length = bytes.len() as u64;
        let cancel = AtomicBool::new(false);
        assert!(find_xci_root_from(&mut io::Cursor::new(&bytes), length, &cancel).is_err());
        cancel.store(true, Ordering::Relaxed);
        assert!(find_xci_root_from(&mut io::Cursor::new(&bytes), length, &cancel).is_err());
        Ok(())
    }

    #[test]
    fn stage10004_traversal_budget_counts_opaque_entries_and_names() -> Result<()> {
        let entry = Hfs0Entry {
            name: "opaque".into(),
            offset: 0,
            size: 0,
            hash_target_size: 0,
            hash: [0; 32],
        };
        let root = Hfs0Index {
            base: 0,
            data_start: 16,
            entries: vec![entry],
        };
        let mut budget = TraversalBudget {
            entries: 200_000,
            ..Default::default()
        };
        assert!(budget.enter(&root, 0).is_err());
        let mut budget = TraversalBudget {
            name_bytes: 64 * 1024 * 1024 - 5,
            ..Default::default()
        };
        assert!(budget.enter(&root, 0).is_err());
        let mut budget = TraversalBudget::default();
        budget.enter(&root, 0)?;
        assert!(budget.enter(&root, 1).is_err());
        assert!(TraversalBudget::default().enter(&root, 9).is_err());
        Ok(())
    }

    #[test]
    fn stage124_nested_partition_cannot_read_sibling_payload() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let data = dir.path().join("data.bin");
        fs::write(&data, [0x77u8; 512])?;
        let sub = dir.path().join("sub.hfs0");
        build_from_paths(&[("data.nca".into(), data.clone())], &sub, 0x200)?;
        let card = dir.path().join("card.xci");
        let mut f = readwrite(&card)?;
        f.write_all(&[0u8; 0x200])?;
        build_to_stream(
            &["secure".into(), "normal".into()],
            &mut f,
            0x200,
            0x200,
            &AtomicBool::new(false),
            |index, out| {
                if index == 0 {
                    out.write_all(&fs::read(&sub)?[..0x200])?;
                } else {
                    out.write_all(&[0x99; 512])?;
                }
                Ok(())
            },
        )?;
        drop(f);
        assert!(collect_leaf_entries(&card, false).is_err());
        let root = find_xci_root(&card)?;
        let mut reader = File::open(&card)?;
        let secure = root.entry("secure").context("secure missing")?;
        let at = root.data_start + secure.offset;
        assert!(
            Hfs0Index::parse_partition_at(&mut reader, at, secure.size, fs::metadata(&card)?.len())
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn stage125_header_bounds_overlap_and_empty_partition_are_checked() -> Result<()> {
        let mut empty = vec![0u8; 512];
        empty[..4].copy_from_slice(b"HFS0");
        empty[8..12].copy_from_slice(&496u32.to_le_bytes());
        assert!(
            Hfs0Index::parse_partition_at(&mut io::Cursor::new(&empty), 0, 512, 512)?
                .entries
                .is_empty()
        );
        assert!(Hfs0Index::parse_partition_at(&mut io::Cursor::new(&empty), 0, 16, 512).is_err());
        let root = tempfile::tempdir()?;
        let a = root.path().join("a.bin");
        let b = root.path().join("b.bin");
        fs::write(&a, [1u8; 32])?;
        fs::write(&b, [2u8; 32])?;
        let package = root.path().join("index.bin");
        build_from_paths(&[("a.nca".into(), a), ("b.nca".into(), b)], &package, 1)?;
        let mut data = fs::read(package)?;
        data[80..88].copy_from_slice(&16u64.to_le_bytes());
        let length = data.len() as u64;
        assert!(
            Hfs0Index::parse_at(&mut io::Cursor::new(data), 0, length)
                .unwrap_err()
                .to_string()
                .contains("Overlapping HFS0")
        );
        Ok(())
    }

    /// The external Stage57 QA fixture is a *real* NTFS sparse file,
    /// logically 36 GiB but physically <1 MiB. The test reads bounded
    /// regions only and never rewrites the fixture or scans all 36 GiB.
    #[cfg(windows)]
    #[test]
    #[ignore = "requires explicitly created Stage57 NTFS sparse file in isolated QA root"]
    fn stage57_real_sparse_36gib_xci_seek_and_bounds() -> Result<()> {
        use std::os::windows::fs::MetadataExt;

        let path = PathBuf::from(
            std::env::var_os("NSRP_STAGE57_SPARSE_XCI")
                .context("missing NSRP_STAGE57_SPARSE_XCI QA fixture path")?,
        );
        ensure!(
            path.to_string_lossy()
                .starts_with(r"D:\NSW.dev\NSRP_STAGE57_SAFETY_20261122\qa\sparse_36gib\"),
            "refusing non-QA sparse input path"
        );
        let meta = fs::symlink_metadata(&path)?;
        ensure!(
            meta.is_file() && !meta.file_type().is_symlink(),
            "not a regular QA file"
        );
        ensure!(
            meta.file_attributes() & 0x200 != 0,
            "expected NTFS sparse-file flag"
        );
        ensure!(meta.len() == (36u64 << 30), "wrong logical QA file length");
        let index = find_xci_root(&path)?;
        assert_eq!(index.base, 512);
        assert_eq!(index.data_start, 600);
        let entry = index
            .entry("big.nca")
            .context("missing sparse HFS0 entry")?;
        assert_eq!(entry.offset, 34u64 << 30);
        assert_eq!(entry.size, 1u64 << 20);
        let absolute = index.data_start + entry.offset;
        assert!(absolute > (u32::MAX as u64));
        let files = collect_leaf_entries(&path, false)?;
        assert_eq!(files, vec![("big.nca".to_string(), absolute, 1u64 << 20)]);

        let mut src = File::open(&path)?;
        src.seek(SeekFrom::Start(absolute))?;
        let mut marker = [0u8; 15];
        src.read_exact(&mut marker)?;
        assert_eq!(&marker, b"STAGE57_SPARSE!");
        src.seek(SeekFrom::Start(absolute + (1 << 20) - 4))?;
        let mut tail = [0u8; 4];
        src.read_exact(&mut tail)?;
        assert_eq!(&tail, b"TAIL");

        // Fail closed at an artificial logical EOF, with no mutation.
        assert!(
            Hfs0Index::parse_at(&mut src, 512, absolute + (1 << 20) - 1).is_err(),
            "out-of-bounds sparse HFS0 payload must not be accepted"
        );
        Ok(())
    }

    #[test]
    fn stage55_virtual_36gib_hfs0_offsets_are_64bit_and_checked() -> Result<()> {
        // A small header with a virtual 36 GiB logical file size. No
        // multi-gigabyte file is created, mapped, read, or allocated.
        let huge_offset = 34u64 << 30;
        let payload_len = 24u64 << 20;
        let logical_len = 36u64 << 30;
        let mut header = Vec::with_capacity(16 + 64 + 10);
        header.extend_from_slice(b"HFS0");
        header.extend_from_slice(&1u32.to_le_bytes());
        header.extend_from_slice(&10u32.to_le_bytes());
        header.extend_from_slice(&0u32.to_le_bytes());
        let mut entry = [0u8; 64];
        entry[..8].copy_from_slice(&huge_offset.to_le_bytes());
        entry[8..16].copy_from_slice(&payload_len.to_le_bytes());
        header.extend_from_slice(&entry);
        header.extend_from_slice(b"large.nca\0");
        let data_start = header.len() as u64;

        let parsed = Hfs0Index::parse_at(&mut io::Cursor::new(&header), 0, logical_len)?;
        assert_eq!(parsed.data_start, data_start);
        assert_eq!(parsed.entries[0].name, "large.nca");
        assert_eq!(parsed.entries[0].offset, huge_offset);
        assert_eq!(parsed.entries[0].size, payload_len);

        let truncated = data_start + huge_offset + payload_len - 1;
        assert!(
            Hfs0Index::parse_at(&mut io::Cursor::new(&header), 0, truncated).is_err(),
            "A virtual large-file entry beyond EOF must fail closed"
        );

        // The parser must reject u64 wraparound even when a malicious
        // caller advertises the maximum possible file length.
        header[16..24].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(
            Hfs0Index::parse_at(&mut io::Cursor::new(&header), 0, u64::MAX).is_err(),
            "A virtual large-file offset overflow must fail closed"
        );
        Ok(())
    }

    fn readwrite(path: &Path) -> Result<File> {
        Ok(OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path)?)
    }

    #[test]
    fn stage208_file_builder_preserves_input_and_existing_output_on_rejection() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let input = temp.path().join("input.bin");
        let output = temp.path().join("output.hfs0");
        fs::write(&input, b"synthetic source")?;
        fs::write(&output, b"previous complete output")?;
        for entries in [
            vec![
                ("same.nca".to_owned(), input.clone()),
                ("SAME.NCA".to_owned(), input.clone()),
            ],
            vec![("bad/entry.nca".to_owned(), input.clone())],
            vec![("absent.nca".to_owned(), temp.path().join("absent.bin"))],
        ] {
            assert!(build_from_paths_layout(&entries, &output, 0x200, 1).is_err());
            assert_eq!(fs::read(&output)?, b"previous complete output");
            assert_eq!(fs::read(&input)?, b"synthetic source");
        }
        let entries = vec![("input.bin".to_owned(), input.clone())];
        assert!(build_from_paths_layout(&entries, &input, 0x200, 1).is_err());
        let alias = temp.path().join("alias.bin");
        fs::hard_link(&input, &alias)?;
        #[cfg(any(windows, unix))]
        assert!(build_from_paths_layout(&entries, &alias, 0x200, 1).is_err());
        assert_eq!(fs::read(&input)?, b"synthetic source");
        assert_eq!(fs::read(&alias)?, b"synthetic source");
        assert_eq!(fs::read(&output)?, b"previous complete output");
        assert_eq!(fs::read_dir(temp.path())?.count(), 3);
        Ok(())
    }

    #[test]
    fn stage210_hfs0_writer_matches_independent_reference() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let alpha = (0..=255u8).chain(0..=255u8).chain([1]).collect::<Vec<_>>();
        let fixtures = [
            ("alpha.bin", alpha),
            ("beta.txt", b"independent container fixture\n".to_vec()),
            ("empty.dat", Vec::new()),
        ];
        let mut entries = Vec::new();
        for (name, data) in &fixtures {
            let path = temp.path().join(name);
            fs::write(&path, data)?;
            entries.push((name.to_string(), path));
        }
        let output = temp.path().join("fixture.hfs0");
        build_from_paths_layout(&entries, &output, 0x200, 0x200)?;
        let bytes = fs::read(&output)?;
        assert_eq!(
            hex::encode(Sha256::digest(&bytes)),
            "4788bc7c730f7190c1fe4f6c1cd4efe00b329436e7c52326bf3ff8bdf92094d8"
        );
        let index = Hfs0Index::parse_at(&mut io::Cursor::new(&bytes), 0, bytes.len() as u64)?;
        for (entry, (name, data)) in index.entries.iter().zip(&fixtures) {
            assert_eq!(&entry.name, name);
            let start = (index.data_start + entry.offset) as usize;
            assert_eq!(&bytes[start..start + entry.size as usize], data);
            assert_eq!(
                entry.hash,
                <[u8; 32]>::from(Sha256::digest(&data[..data.len().min(512)]))
            );
        }
        Ok(())
    }

    #[test]
    fn streamed_hfs0_matches_previous_staged_builder() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let a = temp.path().join("a.bin");
        let b = temp.path().join("b.bin");
        fs::write(
            &a,
            (0..1234u32).map(|i| (i % 251) as u8).collect::<Vec<_>>(),
        )?;
        fs::write(&b, vec![0x5au8; 37])?;
        let names = vec!["some_game.nca".to_string(), "control.tik".to_string()];
        let paths = vec![(names[0].clone(), a.clone()), (names[1].clone(), b.clone())];
        let staged = temp.path().join("staged.hfs0");
        let streamed = temp.path().join("streamed.hfs0");
        build_from_paths_layout(&paths, &staged, 0x200, 1)?;
        let mut output = readwrite(&streamed)?;
        build_to_stream(
            &names,
            &mut output,
            0x200,
            1,
            &AtomicBool::new(false),
            |i, dst| {
                let mut src = File::open(&paths[i].1)?;
                io::copy(&mut src, dst)?;
                Ok(())
            },
        )?;
        drop(output);
        assert_eq!(fs::read(&staged)?, fs::read(&streamed)?);
        Ok(())
    }

    #[test]
    fn nested_hfs0_stream_is_byte_identical_to_two_stage_build() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let payload = temp.path().join("content.nca");
        fs::write(&payload, vec![0x42u8; 8193])?;
        let partition = temp.path().join("old_partition.hfs0");
        build_from_paths_layout(
            &[("content.nca".into(), payload.clone())],
            &partition,
            0x200,
            1,
        )?;
        let root = temp.path().join("old_root.hfs0");
        build_from_paths_layout(&[("secure".into(), partition)], &root, 0x200, 1)?;
        let nested = temp.path().join("nested.hfs0");
        let mut output = readwrite(&nested)?;
        let cancel = AtomicBool::new(false);
        build_to_stream(
            &["secure".into()],
            &mut output,
            0x200,
            1,
            &cancel,
            |_, out| {
                build_to_stream(&["content.nca".into()], out, 0x200, 1, &cancel, |_, sub| {
                    io::copy(&mut File::open(&payload)?, sub)?;
                    Ok(())
                })?;
                Ok(())
            },
        )?;
        drop(output);
        assert_eq!(fs::read(&root)?, fs::read(&nested)?);
        Ok(())
    }

    #[test]
    fn streamed_hfs0_cancellation_rejects_payload_without_finishing_index() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let mut output = readwrite(&temp.path().join("cancelled.hfs0"))?;
        let cancel = AtomicBool::new(false);
        let result = build_to_stream(
            &["first.nca".into(), "second.nca".into()],
            &mut output,
            0x200,
            1,
            &cancel,
            |index, out| {
                out.write_all(b"first entry")?;
                if index == 0 {
                    cancel.store(true, Ordering::Relaxed);
                }
                Ok(())
            },
        );
        assert!(result.is_err());
        assert!(cancel.load(Ordering::Relaxed));
        Ok(())
    }

    #[test]
    fn stage4331_hfs0_length_plan_matches_stream_writer_and_large_extents() -> Result<()> {
        let names = vec!["first.nca".into(), "second.nca".into(), "third.nca".into()];
        let sizes = [1u64, 513, 19];
        for ha in [1, 0x200, 4096] {
            for da in [1, 0x200, 4096] {
                let want = planned_stream_length(&names, &sizes, ha, da)?;
                let mut output = std::io::Cursor::new(Vec::new());
                let got = build_to_stream(
                    &names,
                    &mut output,
                    ha,
                    da,
                    &AtomicBool::new(false),
                    |i, out| {
                        out.write_all(&vec![i as u8 + 1; sizes[i] as usize])?;
                        Ok(())
                    },
                )?;
                assert_eq!(got, want);
                assert_eq!(output.get_ref().len() as u64, want);
            }
        }
        assert_eq!(
            planned_stream_length(&names, &[1, 4u64 << 30, 7], 512, 512)?,
            512 + 512 + (4u64 << 30) + 7
        );
        assert!(planned_stream_length(&names, &[u64::MAX, 1, 1], 512, 512).is_err());
        assert!(planned_stream_length(&names, &[1], 512, 1).is_err());
        Ok(())
    }

    #[test]
    #[ignore = "sparse 4 GiB+ output test on a filesystem supporting large files"]
    fn streamed_hfs0_handles_sparse_file_larger_than_four_gib() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("large_sparse.hfs0");
        let mut output = readwrite(&path)?;
        let file_size = (4u64 << 30) + 97;
        build_to_stream(
            &["large.nca".into()],
            &mut output,
            0x200,
            1,
            &AtomicBool::new(false),
            |_, out| {
                let start = out.stream_position()?;
                out.write_all(&[0x41; 0x200])?;
                out.seek(SeekFrom::Start(start + file_size - 1))?;
                out.write_all(&[0x5a])?;
                Ok(())
            },
        )?;
        assert_eq!(output.metadata()?.len(), 0x200 + file_size);
        let len = output.metadata()?.len();
        let index = Hfs0Index::parse_at(&mut output, 0, len)?;
        assert_eq!(index.entries[0].size, file_size);
        Ok(())
    }
}
