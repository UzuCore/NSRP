use crate::{
    atomic_file::{SourceStamp, check_stable_input, open_stable_input},
    cancel_io::{CancelIo, check as check_cancel},
    disk_space::ensure_disk_space,
};
use anyhow::{Context, Result, bail, ensure};
use byteorder::{LittleEndian, ReadBytesExt};
use std::{
    collections::{HashMap, HashSet},
    fs::{self, File},
    io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

const MAX_FILES: u32 = 16_384;
const MAX_STRING_TABLE: u32 = 64 * 1024 * 1024;

/// A transformed NCA is stored in a temporary file, while an unchanged
/// container entry can be read directly from its original package. Avoid
/// writing unchanged entries to temporary files only to read them again.
#[derive(Debug, Clone)]
pub enum Pfs0Source {
    File(PathBuf),
    Region {
        container: PathBuf,
        offset: u64,
        size: u64,
    },
}

impl Pfs0Source {
    fn path(&self) -> &Path {
        match self {
            Self::File(path) => path,
            Self::Region { container, .. } => container,
        }
    }

    fn size_from_source(&self, len: u64) -> Result<u64> {
        match self {
            Self::File(_) => Ok(len),
            Self::Region { offset, size, .. } => {
                let end = offset
                    .checked_add(*size)
                    .context("PFS0 input range overflow")?;
                ensure!(end <= len, "PFS0 input range exceeds source length");
                Ok(*size)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pfs0Entry {
    pub name: String,
    pub offset: u64,
    pub size: u64,
}

#[derive(Debug, Clone)]
pub struct Pfs0Index {
    pub data_start: u64,
    pub entries: Vec<Pfs0Entry>,
}

impl Pfs0Index {
    pub fn parse(path: &Path) -> Result<Self> {
        let mut file = BufReader::new(File::open(path)?);
        let file_size = file.get_ref().metadata()?.len();
        Self::parse_reader(&mut file, 0, file_size)
    }

    pub fn parse_reader<R: Read + Seek>(
        reader: &mut R,
        base: u64,
        container_size: u64,
    ) -> Result<Self> {
        Self::parse_reader_inner(reader, base, container_size, false)
    }

    /// Only a hash-verified NCA PartitionFS may contain an empty index.
    /// Keep the ordinary package parser's nonempty requirement unchanged.
    pub(crate) fn parse_verified_partition<R: Read + Seek>(
        reader: &mut R,
        base: u64,
        container_size: u64,
    ) -> Result<Self> {
        Self::parse_reader_inner(reader, base, container_size, true)
    }

    fn parse_reader_inner<R: Read + Seek>(
        reader: &mut R,
        base: u64,
        container_size: u64,
        verified_partition: bool,
    ) -> Result<Self> {
        let limit = base
            .checked_add(container_size)
            .context("PFS0 size overflow")?;
        if container_size < 16 {
            bail!("PFS0 header exceeds its bounded region");
        }
        reader.seek(SeekFrom::Start(base))?;
        let mut header = [0u8; 16];
        reader.read_exact(&mut header)?;
        if &header[..4] != b"PFS0" {
            bail!("PFS0 magic 불일치");
        }
        let count = u32::from_le_bytes(header[4..8].try_into()?);
        let string_size = u32::from_le_bytes(header[8..12].try_into()?);
        let reserved = u32::from_le_bytes(header[12..16].try_into()?);
        if verified_partition
            && count == 0
            && string_size == 0
            && reserved == 0
            && container_size == 16
        {
            return Ok(Self {
                data_start: limit,
                entries: Vec::new(),
            });
        }
        if count == 0 || count > MAX_FILES {
            bail!("비정상 PFS0 파일 수: {count}");
        }
        if string_size > MAX_STRING_TABLE {
            bail!("PFS0 문자열 테이블이 너무 큽니다");
        }

        let table_size = 16u64 + u64::from(count) * 24 + u64::from(string_size);
        if table_size > container_size {
            bail!("PFS0 index exceeds its bounded region");
        }

        let mut raw = crate::memory_budget::try_zeroed::<u8>(count as usize * 24)?;
        reader.read_exact(&mut raw)?;
        let mut strings = crate::memory_budget::try_zeroed::<u8>(string_size as usize)?;
        reader.read_exact(&mut strings)?;
        let data_start = reader.stream_position()?;
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(count as usize)
            .context("PFS0 entry allocation failed")?;
        let mut seen = HashSet::new();
        seen.try_reserve(count as usize)
            .context("PFS0 name index allocation failed")?;
        for i in 0..count as usize {
            let p = &raw[i * 24..(i + 1) * 24];
            let mut c = io::Cursor::new(p);
            let offset = c.read_u64::<LittleEndian>()?;
            let size = c.read_u64::<LittleEndian>()?;
            let string_offset = c.read_u32::<LittleEndian>()? as usize;
            let _reserved = c.read_u32::<LittleEndian>()?;
            let name = crate::formats::name::parse_container_filename(&strings, string_offset)
                .context("PFS0 파일명 오류")?
                .to_owned();
            let folded = crate::formats::name::filename_collision_key(name.as_ref());
            if !seen.insert(folded) {
                bail!("중복 PFS0 파일명: {name}");
            }
            let abs_end = data_start
                .checked_add(offset)
                .and_then(|v| v.checked_add(size))
                .context("PFS0 엔트리 크기 오버플로")?;
            if abs_end > limit {
                bail!("PFS0 엔트리가 컨테이너 범위를 벗어납니다: {name}");
            }
            entries.push(Pfs0Entry { name, offset, size });
        }
        // A malformed table can reference the same payload repeatedly.
        // PFS0 entries describe disjoint file extents; zero-length entries
        // can share a boundary but must not expand nonempty data aliases.
        let mut extents: Vec<(u64, u64)> = entries
            .iter()
            .filter(|e| e.size != 0)
            .map(|e| (e.offset, e.offset + e.size))
            .collect();
        extents.sort_unstable();
        ensure!(
            extents.windows(2).all(|w| w[0].1 <= w[1].0),
            "Overlapping PFS0 payload entries"
        );
        Ok(Self {
            data_start,
            entries,
        })
    }

    pub fn entry(&self, name: &str) -> Option<&Pfs0Entry> {
        self.entries
            .iter()
            .find(|e| e.name.eq_ignore_ascii_case(name))
    }

    pub fn read_entry(&self, container: &Path, entry: &Pfs0Entry) -> Result<Vec<u8>> {
        // Also support inspecting a flushed staging file whose writer
        // remains open. Transactional callers hold open_stable_input
        // themselves; this convenience reader checks its source stamp.
        let file = File::open(container)?;
        let stamp = SourceStamp::capture(&file)?;
        let mut reader = BufReader::new(file);
        let offset = self
            .data_start
            .checked_add(entry.offset)
            .context("PFS0 read offset overflow")?;
        ensure!(
            offset
                .checked_add(entry.size)
                .is_some_and(|end| end <= stamp.length),
            "PFS0 read extent exceeds source"
        );
        let size = usize::try_from(entry.size).context("PFS0 entry exceeds addressable memory")?;
        let mut data = crate::memory_budget::try_zeroed::<u8>(size)?;
        reader.seek(SeekFrom::Start(offset))?;
        reader.read_exact(&mut data)?;
        check_stable_input(container, reader.get_ref(), &stamp)?;
        Ok(data)
    }

    pub fn extract_all(&self, container: &Path, out_dir: &Path) -> Result<Vec<PathBuf>> {
        fs::create_dir_all(out_dir)?;
        let mut source = BufReader::new(File::open(container)?);
        let mut output = Vec::with_capacity(self.entries.len());
        for entry in &self.entries {
            let dst = out_dir.join(&entry.name);
            source.seek(SeekFrom::Start(self.data_start + entry.offset))?;
            let mut out = BufWriter::new(File::create(&dst)?);
            copy_n(&mut source, &mut out, entry.size)?;
            out.flush()?;
            output.push(dst);
        }
        Ok(output)
    }
}

pub fn build_from_dir(dir: &Path, out_path: &Path) -> Result<()> {
    let mut paths: Vec<(String, PathBuf)> = fs::read_dir(dir)?
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().map(|t| t.is_file()).unwrap_or(false))
        .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
        .collect();
    paths.sort_by(|a, b| a.0.cmp(&b.0));
    build_from_paths(&paths, out_path)
}

pub fn build_from_paths(entries: &[(String, PathBuf)], out_path: &Path) -> Result<()> {
    let sources = entries
        .iter()
        .map(|(name, path)| (name.clone(), Pfs0Source::File(path.clone())))
        .collect::<Vec<_>>();
    build_from_sources(&sources, out_path, &AtomicBool::new(false))
}

/// Stream transformed entries directly into a PFS0 package. This avoids
/// writing compressed NCZ files to disk merely to copy them into the package.
/// The entry table is backfilled when the final entry sizes are known.
pub fn build_from_streams<F>(
    names: &[String],
    out_path: &Path,
    cancel: &AtomicBool,
    write_entry: F,
) -> Result<()>
where
    F: FnMut(usize, &mut BufWriter<File>) -> Result<()>,
{
    build_from_streams_inner(names, None, 0, out_path, cancel, write_entry)
}

/// Unknown-size transforms can still prove a minimum payload (raw
/// members and mandatory format overhead). Reject impossible requests
/// before invoking a costly encoder, without estimating its ratio.
pub(crate) fn build_from_minimum_streams<F>(
    names: &[String],
    minimum_payload: u64,
    out_path: &Path,
    cancel: &AtomicBool,
    write_entry: F,
) -> Result<()>
where
    F: FnMut(usize, &mut BufWriter<File>) -> Result<()>,
{
    build_from_streams_inner(names, None, minimum_payload, out_path, cancel, write_entry)
}

/// Known-size stream assembly checks the complete output reservation before
/// writing and rejects a callback that emits a different length.
pub(crate) fn build_from_sized_streams<F>(
    names: &[String],
    expected_sizes: &[u64],
    out_path: &Path,
    cancel: &AtomicBool,
    write_entry: F,
) -> Result<()>
where
    F: FnMut(usize, &mut BufWriter<File>) -> Result<()>,
{
    ensure!(
        names.len() == expected_sizes.len(),
        "PFS0 entry length plan mismatch"
    );
    build_from_streams_inner(
        names,
        Some(expected_sizes),
        0,
        out_path,
        cancel,
        write_entry,
    )
}

fn build_from_streams_inner<F>(
    names: &[String],
    expected_sizes: Option<&[u64]>,
    minimum_payload: u64,
    out_path: &Path,
    cancel: &AtomicBool,
    mut write_entry: F,
) -> Result<()>
where
    F: FnMut(usize, &mut BufWriter<File>) -> Result<()>,
{
    ensure!(!cancel.load(Ordering::Relaxed), "작업이 중단되었습니다");
    if names.is_empty() || names.len() > MAX_FILES as usize {
        bail!("PFS0 빌드 대상 파일 수가 유효하지 않습니다");
    }
    let mut strings = Vec::new();
    let mut string_offsets = Vec::with_capacity(names.len());
    let mut seen = HashSet::new();
    for name in names {
        ensure!(!cancel.load(Ordering::Relaxed), "작업이 중단되었습니다");
        validate_name(name)?;
        if !seen.insert(crate::formats::name::filename_collision_key(name.as_ref())) {
            bail!("중복 PFS0 파일명: {name}");
        }
        let next_size = strings
            .len()
            .checked_add(name.len())
            .and_then(|len| len.checked_add(1))
            .context("PFS0 string table overflow")?;
        ensure!(
            next_size <= MAX_STRING_TABLE as usize - 32,
            "PFS0 string table exceeds its format limit"
        );
        string_offsets.push(u32::try_from(strings.len()).context("PFS0 문자열 테이블 크기 초과")?);
        strings.extend_from_slice(name.as_bytes());
        strings.push(0);
        if strings.len() > MAX_STRING_TABLE as usize {
            bail!("PFS0 문자열 테이블이 너무 큽니다");
        }
    }
    let header_size = 16usize + names.len() * 24 + strings.len();
    let aligned_header = (header_size + 1 + 0x1f) & !0x1f;
    strings.resize(strings.len() + aligned_header - header_size, 0);

    let parent = out_path.parent().context("PFS0 출력 디렉터리가 없습니다")?;
    fs::create_dir_all(parent)?;
    let minimum_total = if let Some(sizes) = expected_sizes {
        sizes
            .iter()
            .try_fold(aligned_header as u64, |sum, n| sum.checked_add(*n))
    } else {
        (aligned_header as u64).checked_add(minimum_payload)
    }
    .context("PFS0 planned output length overflow")?;
    ensure_disk_space(parent, minimum_total)?;

    // An output name may be submitted twice. Never share a deterministic
    // .partial pathname between concurrent writes and never remove a
    // previously completed output before the new file has been validated.
    let staged = tempfile::Builder::new()
        .prefix("nsrp_pfs0_")
        .suffix(".partial")
        .tempfile_in(parent)?;
    let result = (|| -> Result<()> {
        let mut out = BufWriter::with_capacity(4 * 1024 * 1024, staged.reopen()?);
        write_pfs0_prefix(&mut out, &string_offsets, &strings, None, cancel)?;

        let mut lengths = Vec::with_capacity(names.len());
        let mut total_data = 0u64;
        for index in 0..names.len() {
            if cancel.load(Ordering::Relaxed) {
                bail!("작업이 중단되었습니다");
            }
            let before = out.stream_position()?;
            write_entry(index, &mut out)?;
            let after = out.stream_position()?;
            let len = after
                .checked_sub(before)
                .context("PFS0 출력 위치가 역행했습니다")?;
            if let Some(sizes) = expected_sizes {
                ensure!(
                    len == sizes[index],
                    "PFS0 stream size differs from plan: {}",
                    names[index]
                );
            }
            total_data = total_data
                .checked_add(len)
                .context("PFS0 데이터 크기 오버플로")?;
            lengths.push(len);
        }
        if cancel.load(Ordering::Relaxed) {
            bail!("작업이 중단되었습니다");
        }
        let end = out.stream_position()?;
        ensure!(
            end >= minimum_total,
            "PFS0 stream emitted less than its minimum plan"
        );
        let mut header = CancelIo::new(&mut out, cancel);
        header.seek(SeekFrom::Start(16))?;
        write_pfs0_records(&mut header, &string_offsets, Some(&lengths), cancel)?;
        header.flush()?;
        drop(out);
        let actual = staged.as_file().metadata()?.len();
        if actual != end || actual != aligned_header as u64 + total_data {
            bail!("PFS0 패키지 길이 검증 실패");
        }
        Ok(())
    })();
    result?;
    staged.as_file().sync_all()?;
    ensure!(!cancel.load(Ordering::Relaxed), "작업이 중단되었습니다");
    // NamedTempFile::persist atomically replaces the destination on the
    // same volume. Failure drops the private temp but keeps the old file.
    staged
        .persist(out_path)
        .map_err(|e| e.error)
        .with_context(|| format!("PFS0 결과 원자적 반영 실패: {}", out_path.display()))?;
    Ok(())
}

/// Mixed direct-region and generated-file PFS0 assembly. All source ranges
/// are checked before creating the destination, and cancellation works during
/// the potentially multi-gigabyte final copy.
pub fn build_from_sources(
    entries: &[(String, Pfs0Source)],
    out_path: &Path,
    cancel: &AtomicBool,
) -> Result<()> {
    ensure!(!cancel.load(Ordering::Relaxed), "작업이 중단되었습니다");
    if entries.is_empty() {
        bail!("PFS0 빌드 대상이 비어 있습니다");
    }
    if entries.len() > MAX_FILES as usize {
        bail!("PFS0 파일 수가 한도를 넘습니다");
    }
    let mut string_offsets = Vec::with_capacity(entries.len());
    let mut strings = Vec::new();
    let mut sizes = Vec::with_capacity(entries.len());
    let mut seen = HashSet::new();
    // Capture one identity per distinct source. Repeated regions reuse
    // the same preflight stamp instead of querying metadata for every NCA.
    // Do not keep thousands of source handles open.
    let mut stamps = HashMap::<&Path, SourceStamp>::new();
    for (name, source) in entries {
        ensure!(!cancel.load(Ordering::Relaxed), "작업이 중단되었습니다");
        validate_name(name)?;
        if !seen.insert(crate::formats::name::filename_collision_key(name.as_ref())) {
            bail!("중복 PFS0 파일명: {name}");
        }
        let next_size = strings
            .len()
            .checked_add(name.len())
            .and_then(|len| len.checked_add(1))
            .context("PFS0 string table overflow")?;
        ensure!(
            next_size <= MAX_STRING_TABLE as usize - 32,
            "PFS0 string table exceeds its format limit"
        );
        string_offsets.push(u32::try_from(strings.len())?);
        strings.extend_from_slice(name.as_bytes());
        strings.push(0);
        let source_path = source.path();
        let stamp = match stamps.entry(source_path) {
            std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::hash_map::Entry::Vacant(entry) => {
                ensure!(
                    !crate::atomic_file::same_file(source_path, out_path)?,
                    "PFS0 output aliases input"
                );
                let file = open_stable_input(source_path)?;
                entry.insert(SourceStamp::capture(&file)?)
            }
        };
        sizes.push(source.size_from_source(stamp.length)?);
    }
    let full_header = 16usize + entries.len() * 24 + strings.len();
    let aligned_header = (full_header + 1 + 0x1f) & !0x1f;
    strings.resize(strings.len() + (aligned_header - full_header), 0);
    let output_data_bytes = sizes
        .iter()
        .try_fold(0u64, |total, bytes| total.checked_add(*bytes))
        .context("PFS0 전체 출력 크기 오버플로")?;
    let expected_bytes = (aligned_header as u64)
        .checked_add(output_data_bytes)
        .context("PFS0 헤더 및 데이터 크기 오버플로")?;

    let parent = out_path.parent().context("PFS0 출력 디렉터리가 없습니다")?;
    fs::create_dir_all(parent)?;
    ensure!(!cancel.load(Ordering::Relaxed), "작업이 중단되었습니다");
    // The old output remains allocated until the new PFS0 is complete.
    // Do not begin a multi-gigabyte staging copy when there is no room for
    // the *whole* replacement and filesystem headroom on this volume.
    ensure_disk_space(parent, expected_bytes)?;
    let staged = tempfile::Builder::new()
        .prefix("nsrp_pfs0_")
        .suffix(".partial")
        .tempfile_in(parent)?;
    let result = (|| -> Result<()> {
        let mut out = BufWriter::with_capacity(4 * 1024 * 1024, staged.reopen()?);
        write_pfs0_prefix(&mut out, &string_offsets, &strings, Some(&sizes), cancel)?;
        let largest = sizes.iter().copied().max().unwrap_or(0);
        let mut buf =
            crate::memory_budget::try_zeroed::<u8>(largest.clamp(1, 2 * 1024 * 1024) as usize)?;
        let mut current_source: Option<(&Path, File, u64)> = None;
        for ((_, source), &size) in entries.iter().zip(&sizes) {
            ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
            let path = source.path();
            let offset = match source {
                Pfs0Source::File(_) => 0,
                Pfs0Source::Region { offset, .. } => *offset,
            };
            if current_source
                .as_ref()
                .is_none_or(|(old, _, _)| *old != path)
            {
                if let Some((old, file, _)) = current_source.take() {
                    check_stable_input(old, &file, &stamps[old])?;
                }
                let file = open_stable_input(path)?;
                ensure!(
                    SourceStamp::capture(&file)? == stamps[path],
                    "PFS0 input changed before copy"
                );
                current_source = Some((path, file, 0));
            }
            let (_, file, position) = current_source.as_mut().context("PFS0 source unavailable")?;
            if *position != offset {
                file.seek(SeekFrom::Start(offset))?;
            }
            copy_bounded(file, &mut out, size, &mut buf, cancel)?;
            *position = offset
                .checked_add(size)
                .context("PFS0 source position overflow")?;
        }
        if let Some((path, file, _)) = current_source.take() {
            check_stable_input(path, &file, &stamps[path])?;
        }
        // All sources, including those whose handles have already been
        // released, must still match the exact original preflight stamps.
        for (path, stamp) in &stamps {
            ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
            let file = open_stable_input(path)?;
            ensure!(
                SourceStamp::capture(&file)? == *stamp,
                "PFS0 input changed during assembly"
            );
        }
        CancelIo::new(&mut out, cancel).flush()?;
        drop(out);
        let actual = staged.as_file().metadata()?.len();
        if actual != expected_bytes {
            bail!("PFS0 결과 크기 검증 실패: {actual} != {expected_bytes}");
        }
        Ok(())
    })();
    result?;
    staged.as_file().sync_all()?;
    ensure!(!cancel.load(Ordering::Relaxed), "작업이 중단되었습니다");
    staged
        .persist(out_path)
        .map_err(|e| e.error)
        .with_context(|| format!("PFS0 결과 원자적 반영 실패: {}", out_path.display()))?;
    Ok(())
}

/// Emit identical PFS0 bytes for both builders with bounded header scratch.
/// Unknown-size stream builders initially write zero records, then backpatch.
fn write_pfs0_records<W: Write>(
    output: &mut W,
    offsets: &[u32],
    sizes: Option<&[u64]>,
    cancel: &AtomicBool,
) -> Result<()> {
    if let Some(sizes) = sizes {
        ensure!(sizes.len() == offsets.len(), "PFS0 record count mismatch");
    }
    let mut out = CancelIo::new(output, cancel);
    let mut records = [0u8; 24 * 256];
    let mut relative = 0u64;
    for (batch_index, chunk) in offsets.chunks(256).enumerate() {
        check_cancel(cancel)?;
        if let Some(sizes) = sizes {
            for (i, (offset, record)) in chunk
                .iter()
                .zip(records.as_chunks_mut::<24>().0)
                .enumerate()
            {
                let size = sizes[batch_index * 256 + i];
                record[..8].copy_from_slice(&relative.to_le_bytes());
                record[8..16].copy_from_slice(&size.to_le_bytes());
                record[16..20].copy_from_slice(&offset.to_le_bytes());
                relative = relative
                    .checked_add(size)
                    .context("PFS0 payload extent overflow")?;
            }
        }
        out.write_all(&records[..chunk.len() * 24])?;
    }
    Ok(())
}

fn write_pfs0_prefix<W: Write>(
    output: &mut W,
    offsets: &[u32],
    strings: &[u8],
    sizes: Option<&[u64]>,
    cancel: &AtomicBool,
) -> Result<()> {
    let mut out = CancelIo::new(output, cancel);
    let mut header = [0u8; 16];
    header[..4].copy_from_slice(b"PFS0");
    header[4..8].copy_from_slice(&u32::try_from(offsets.len())?.to_le_bytes());
    header[8..12].copy_from_slice(&u32::try_from(strings.len())?.to_le_bytes());
    out.write_all(&header)?;
    write_pfs0_records(&mut out, offsets, sizes, cancel)?;
    for chunk in strings.chunks(64 * 1024) {
        out.write_all(chunk)?;
    }
    Ok(())
}

fn validate_name(name: &str) -> Result<()> {
    super::name::validate_container_filename(name)
}

fn copy_bounded<R: Read, W: Write>(
    source: &mut R,
    output: &mut W,
    mut remaining: u64,
    scratch: &mut [u8],
    cancel: &AtomicBool,
) -> Result<()> {
    ensure!(!scratch.is_empty(), "Empty PFS0 copy buffer");
    let mut source = CancelIo::new(source, cancel);
    let mut output = CancelIo::new(output, cancel);
    while remaining > 0 {
        if cancel.load(Ordering::Relaxed) {
            bail!("작업이 중단되었습니다");
        }
        let take = remaining.min(scratch.len() as u64) as usize;
        source.read_exact(&mut scratch[..take])?;
        ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
        output.write_all(&scratch[..take])?;
        remaining -= take as u64;
    }
    ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
    Ok(())
}

pub fn copy_n<R: Read, W: Write>(src: &mut R, dst: &mut W, mut remaining: u64) -> Result<()> {
    let mut buf =
        crate::memory_budget::try_zeroed::<u8>(remaining.clamp(1, 4 * 1024 * 1024) as usize)?;
    while remaining > 0 {
        let take = usize::try_from(remaining.min(buf.len() as u64)).unwrap();
        let n = src.read(&mut buf[..take])?;
        if n == 0 {
            bail!("컨테이너 입력이 예상보다 일찍 끝났습니다");
        }
        dst.write_all(&buf[..n])?;
        remaining -= n as u64;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use byteorder::WriteBytesExt;

    #[test]
    fn stage11008_batched_pfs0_header_matches_reference_and_cancels() -> Result<()> {
        let offsets: Vec<u32> = (0..513).map(|i| i * 19).collect();
        let sizes: Vec<u64> = (0..513).map(|i| 1 + i * 1023).collect();
        let strings = vec![0x61; 2 * 64 * 1024 + 31];
        let cancel = AtomicBool::new(false);
        for known in [false, true] {
            let mut reference = Vec::new();
            reference.extend_from_slice(b"PFS0");
            reference.write_u32::<LittleEndian>(offsets.len() as u32)?;
            reference.write_u32::<LittleEndian>(strings.len() as u32)?;
            reference.write_u32::<LittleEndian>(0)?;
            let mut offset = 0u64;
            for (&name, &size) in offsets.iter().zip(&sizes) {
                reference.write_u64::<LittleEndian>(if known { offset } else { 0 })?;
                reference.write_u64::<LittleEndian>(if known { size } else { 0 })?;
                reference.write_u32::<LittleEndian>(if known { name } else { 0 })?;
                reference.write_u32::<LittleEndian>(0)?;
                offset += size;
            }
            reference.extend_from_slice(&strings);
            let mut out = Vec::new();
            write_pfs0_prefix(
                &mut out,
                &offsets,
                &strings,
                known.then_some(sizes.as_slice()),
                &cancel,
            )?;
            assert_eq!(out, reference);
        }
        struct Stop<'a> {
            calls: usize,
            stop: usize,
            cancel: &'a AtomicBool,
            interrupted: bool,
        }
        impl Write for Stop<'_> {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.calls += 1;
                if self.calls == self.stop {
                    self.cancel.store(true, Ordering::Relaxed);
                    return if self.interrupted {
                        Err(io::ErrorKind::Interrupted.into())
                    } else {
                        Ok(1)
                    };
                }
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        for stop in [1, 2, 5, 7] {
            for interrupted in [false, true] {
                cancel.store(false, Ordering::Relaxed);
                let mut out = Stop {
                    calls: 0,
                    stop,
                    cancel: &cancel,
                    interrupted,
                };
                assert!(
                    write_pfs0_prefix(&mut out, &offsets, &strings, Some(&sizes), &cancel).is_err()
                );
                assert_eq!(out.calls, stop);
            }
        }
        Ok(())
    }

    #[test]
    fn stage5030_unknown_stream_minimum_rejects_before_encoding_and_preserves_old_output()
    -> Result<()> {
        let dir = tempfile::tempdir()?;
        let dest = dir.path().join("existing.nsz");
        fs::write(&dest, b"previous")?;
        let names = vec!["program.ncz".to_owned()];
        let cancel = AtomicBool::new(false);
        let mut calls = 0;
        assert!(
            build_from_minimum_streams(&names, u64::MAX, &dest, &cancel, |_, _| {
                calls += 1;
                Ok(())
            })
            .is_err()
        );
        assert_eq!(calls, 0);
        assert_eq!(fs::read(&dest)?, b"previous");
        assert!(
            build_from_minimum_streams(&names, 1024, &dest, &cancel, |_, out| {
                out.write_all(b"too short")?;
                Ok(())
            })
            .is_err()
        );
        assert_eq!(fs::read(&dest)?, b"previous");
        assert_eq!(fs::read_dir(dir.path())?.count(), 1);
        build_from_minimum_streams(&names, 4, &dest, &cancel, |_, out| {
            out.write_all(b"exact")?;
            Ok(())
        })?;
        assert_eq!(Pfs0Index::parse(&dest)?.entries[0].size, 5);
        Ok(())
    }

    #[test]
    fn stage304_sized_stream_rejects_wrong_size_and_preserves_old_output() -> Result<()> {
        let root = tempfile::tempdir()?;
        let dest = root.path().join("existing.nsp");
        fs::write(&dest, b"previous")?;
        let names = vec!["file.bin".to_owned()];
        let cancel = AtomicBool::new(false);
        assert!(
            build_from_sized_streams(&names, &[4], &dest, &cancel, |_, out| {
                out.write_all(b"abc")?;
                Ok(())
            })
            .is_err()
        );
        assert_eq!(fs::read(&dest)?, b"previous");
        assert!(
            build_from_sized_streams(&names, &[u64::MAX], &dest, &cancel, |_, _| panic!(
                "size preflight must reject"
            ))
            .is_err()
        );
        assert_eq!(fs::read(&dest)?, b"previous");
        assert_eq!(fs::read_dir(root.path())?.count(), 1);
        Ok(())
    }

    #[test]
    fn bounded_copy_cancellation_after_two_megabytes_is_observed() -> Result<()> {
        struct CancelAfterFirstChunk<'a> {
            cancel: &'a AtomicBool,
            bytes: usize,
        }
        impl Write for CancelAfterFirstChunk<'_> {
            fn write(&mut self, block: &[u8]) -> io::Result<usize> {
                self.bytes += block.len();
                if self.bytes >= 2 * 1024 * 1024 {
                    self.cancel.store(true, Ordering::Relaxed);
                }
                Ok(block.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let cancel = AtomicBool::new(false);
        let mut source = io::Cursor::new(vec![0x73u8; 8 * 1024 * 1024]);
        let mut output = CancelAfterFirstChunk {
            cancel: &cancel,
            bytes: 0,
        };
        let mut scratch = vec![0u8; 2 * 1024 * 1024];
        let result = copy_bounded(
            &mut source,
            &mut output,
            8 * 1024 * 1024,
            &mut scratch,
            &cancel,
        );
        assert!(result.is_err(), "cancellation during copy was ignored");
        assert_eq!(output.bytes, 2 * 1024 * 1024);
        assert_eq!(source.position(), 2 * 1024 * 1024);
        Ok(())
    }

    #[test]
    fn stage7200_repeated_contiguous_and_reverse_regions_preserve_order() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("source.bin");
        let data: Vec<u8> = (0..131_072).map(|i| (i % 251) as u8).collect();
        fs::write(&path, &data)?;
        let region = |offset, size| Pfs0Source::Region {
            container: path.clone(),
            offset,
            size,
        };
        let members = [
            ("a".to_owned(), region(0, 17)),
            ("b".to_owned(), region(17, 71)),
            ("empty".to_owned(), region(88, 0)),
            ("c".to_owned(), region(88, 65_536)),
            ("d".to_owned(), region(11, 3)),
            ("entire".to_owned(), Pfs0Source::File(path.clone())),
        ];
        let cancel = AtomicBool::new(false);
        let output = dir.path().join("result.nsp");
        build_from_sources(&members, &output, &cancel)?;
        let index = Pfs0Index::parse(&output)?;
        let expected = [
            &data[..17],
            &data[17..88],
            &data[88..88],
            &data[88..65624],
            &data[11..14],
            &data[..],
        ];
        for ((entry, (name, _)), bytes) in index.entries.iter().zip(members.iter()).zip(expected) {
            assert_eq!(&entry.name, name);
            assert_eq!(index.read_entry(&output, entry)?, bytes);
        }
        let previous = fs::read(&output)?;
        assert!(
            build_from_sources(&[("bad".into(), region(u64::MAX, 1))], &output, &cancel).is_err()
        );
        assert_eq!(fs::read(&output)?, previous);
        assert_eq!(fs::read(&path)?, data);
        Ok(())
    }

    #[test]
    fn stage10502_entry_read_rejects_invalid_extent_before_allocation() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("source.bin");
        fs::write(&file, b"0123456789")?;
        let writer = fs::OpenOptions::new().write(true).open(&file)?;
        let index = Pfs0Index {
            data_start: 4,
            entries: Vec::new(),
        };
        let entry = |offset, size| Pfs0Entry {
            name: "data".into(),
            offset,
            size,
        };
        assert_eq!(index.read_entry(&file, &entry(2, 4))?, b"6789");
        assert_eq!(index.read_entry(&file, &entry(6, 0))?, b"");
        for invalid in [
            entry(u64::MAX, 1),
            entry(0, u64::MAX),
            entry(7, 0),
            entry(5, 2),
        ] {
            assert!(index.read_entry(&file, &invalid).is_err());
        }
        drop(writer);
        assert_eq!(fs::read(file)?, b"0123456789");
        Ok(())
    }

    #[test]
    fn stage7201_copy_rejects_cancel_after_read_and_empty_scratch() -> Result<()> {
        struct CancelReader<'a> {
            data: io::Cursor<Vec<u8>>,
            cancel: &'a AtomicBool,
        }
        impl Read for CancelReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let n = self.data.read(buf)?;
                if n != 0 {
                    self.cancel.store(true, Ordering::Relaxed);
                }
                Ok(n)
            }
        }
        let cancel = AtomicBool::new(false);
        let mut reader = CancelReader {
            data: io::Cursor::new(vec![7; 32]),
            cancel: &cancel,
        };
        let mut output = b"previous".to_vec();
        assert!(copy_bounded(&mut reader, &mut output, 32, &mut [], &cancel).is_err());
        assert!(copy_bounded(&mut reader, &mut output, 32, &mut [0; 32], &cancel).is_err());
        assert_eq!(output, b"previous");
        assert!(copy_bounded(&mut reader, &mut output, 0, &mut [0; 1], &cancel).is_err());
        Ok(())
    }

    #[test]
    fn streamed_entries_match_file_packaging_byte_for_byte() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let paths = [
            ("first.nca".to_string(), dir.path().join("first.bin")),
            ("second.tik".to_string(), dir.path().join("second.bin")),
        ];
        fs::write(&paths[0].1, vec![0x61u8; 4 * 1024 * 1024 + 37])?;
        fs::write(&paths[1].1, b"abcdefg")?;
        let staged = dir.path().join("staged.nsp");
        let streamed = dir.path().join("streamed.nsp");
        build_from_paths(&paths, &staged)?;
        let names = paths
            .iter()
            .map(|(name, _)| name.clone())
            .collect::<Vec<_>>();
        build_from_streams(&names, &streamed, &AtomicBool::new(false), |i, out| {
            let mut file = File::open(&paths[i].1)?;
            io::copy(&mut file, out)?;
            Ok(())
        })?;
        assert_eq!(fs::read(staged)?, fs::read(streamed)?);
        Ok(())
    }

    #[test]
    fn streamed_failure_cleans_partial_without_replacing_existing_output() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let dest = dir.path().join("existing.nsz");
        fs::write(&dest, b"previous valid package")?;
        let names = vec!["entry.ncz".to_string()];
        let err = build_from_streams(&names, &dest, &AtomicBool::new(false), |_, out| {
            out.write_all(b"half written")?;
            bail!("simulated encoder failure");
        });
        assert!(err.is_err());
        assert_eq!(fs::read(&dest)?, b"previous valid package");
        assert!(!dest.with_extension("nsz.partial").exists());
        let canceled = AtomicBool::new(true);
        assert!(build_from_streams(&names, &dest, &canceled, |_, _| Ok(())).is_err());
        assert_eq!(fs::read(dest)?, b"previous valid package");
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn disk_full_error_in_middle_of_output_preserves_completed_destination() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let dest = dir.path().join("existing_output.nsz");
        let original = b"fully completed previous game package".to_vec();
        fs::write(&dest, &original)?;
        let observed_flushed_partial = AtomicBool::new(false);
        let failed = build_from_streams(
            &["program.ncz".to_owned()],
            &dest,
            &AtomicBool::new(false),
            |_, out| {
                out.write_all(&vec![0x5a; 8 * 1024 * 1024])?;
                out.flush()?;
                ensure!(
                    out.get_ref().metadata()?.len() >= 8 * 1024 * 1024,
                    "a real temporary file must contain more than 1 MiB before failure"
                );
                observed_flushed_partial.store(true, Ordering::Relaxed);
                // Controlled I/O error emulates ERROR_DISK_FULL without
                // exhausting the user's actual system volume.
                Err(io::Error::from_raw_os_error(112).into())
            },
        );
        assert!(observed_flushed_partial.load(Ordering::Relaxed));
        assert!(failed.is_err(), "injected storage-full failure was ignored");
        assert_eq!(fs::read(&dest)?, original);
        assert!(
            fs::read_dir(dir.path())?
                .filter_map(Result::ok)
                .all(|file| !file.file_name().to_string_lossy().ends_with(".partial"))
        );
        Ok(())
    }

    #[test]
    fn cancellation_after_writing_payload_keeps_previous_complete_file() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let dest = dir.path().join("existing_output.nsp");
        let original = b"old finished archive".to_vec();
        fs::write(&dest, &original)?;
        let cancel = AtomicBool::new(false);
        let failed = build_from_streams(&["program.nca".to_owned()], &dest, &cancel, |_, out| {
            out.write_all(&vec![0x11; 1024 * 1024])?;
            cancel.store(true, Ordering::Relaxed);
            Ok(())
        });
        assert!(failed.is_err(), "late cancellation was ignored");
        assert_eq!(fs::read(&dest)?, original);
        assert!(
            fs::read_dir(dir.path())?
                .filter_map(Result::ok)
                .all(|file| !file.file_name().to_string_lossy().ends_with(".partial"))
        );
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn locked_source_in_direct_region_package_preserves_previous_output() -> Result<()> {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = tempfile::tempdir()?;
        let source = dir.path().join("locked_source.nca");
        let dest = dir.path().join("old_valid_result.nsp");
        fs::write(&source, vec![0x37; 5 * 1024 * 1024])?;
        fs::write(&dest, b"completed PFS0 that must be retained")?;
        let hold = fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&source)?;
        let failed = build_from_sources(
            &[("program.nca".to_owned(), Pfs0Source::File(source.clone()))],
            &dest,
            &AtomicBool::new(false),
        );
        assert!(failed.is_err(), "locked source was unexpectedly readable");
        drop(hold);
        assert_eq!(fs::read(&dest)?, b"completed PFS0 that must be retained");
        assert!(
            fs::read_dir(dir.path())?
                .filter_map(Result::ok)
                .all(|file| !file.file_name().to_string_lossy().ends_with(".partial"))
        );
        Ok(())
    }

    #[test]
    fn stage114_overlapping_pfs0_extents_are_rejected() -> Result<()> {
        let root = tempfile::tempdir()?;
        let a = root.path().join("a.bin");
        let b = root.path().join("b.bin");
        fs::write(&a, [1u8; 32])?;
        fs::write(&b, [2u8; 32])?;
        let package = root.path().join("valid.nsp");
        build_from_paths(&[("a.bin".into(), a), ("b.bin".into(), b)], &package)?;
        let mut bytes = fs::read(&package)?;
        bytes[40..48].copy_from_slice(&16u64.to_le_bytes());
        let len = bytes.len() as u64;
        let err = Pfs0Index::parse_reader(&mut std::io::Cursor::new(bytes), 0, len).unwrap_err();
        assert!(err.to_string().contains("Overlapping PFS0"));
        Ok(())
    }

    #[test]
    #[ignore = "synthetic 128 MiB disk I/O benchmark"]
    fn stage210_pfs0_writer_matches_independent_reference_and_rejects_aliases() -> Result<()> {
        use sha2::{Digest, Sha256};
        let temp = tempfile::tempdir()?;
        let alpha = (0..=255u8).chain(0..=255u8).chain([1]).collect::<Vec<_>>();
        let files = [
            ("alpha.bin", alpha),
            ("beta.txt", b"independent container fixture\n".to_vec()),
            ("empty.dat", Vec::new()),
        ];
        let mut entries = Vec::new();
        for (name, bytes) in &files {
            let path = temp.path().join(name);
            fs::write(&path, bytes)?;
            entries.push((name.to_string(), path));
        }
        let package = temp.path().join("fixture.pfs0");
        build_from_paths(&entries, &package)?;
        let raw = fs::read(&package)?;
        assert_eq!(
            hex::encode(Sha256::digest(&raw)),
            "2cf989d6996af96428197c540f866b0c56d0a0ac1d18adea7cd517ddce9850f6"
        );
        let index = Pfs0Index::parse(&package)?;
        for (name, bytes) in &files {
            let entry = index.entry(name).context("missing fixture entry")?;
            assert_eq!(&index.read_entry(&package, entry)?, bytes);
        }
        assert!(build_from_paths(&entries, &entries[0].1).is_err());
        let region = Pfs0Source::Region {
            container: package.clone(),
            offset: index.data_start,
            size: files[0].1.len() as u64,
        };
        assert!(
            build_from_sources(
                &[("alpha.bin".into(), region)],
                &package,
                &AtomicBool::new(false)
            )
            .is_err()
        );
        assert_eq!(fs::read(&package)?, raw);
        assert_eq!(fs::read(&entries[0].1)?, files[0].1);
        Ok(())
    }

    #[test]
    fn stage110_direct_package_copy_avoids_full_intermediate_write() -> Result<()> {
        use sha2::{Digest, Sha256};
        use std::time::Instant;
        let root = tempfile::tempdir()?;
        let source = root.path().join("source.bin");
        let mut file = File::create(&source)?;
        let chunk = vec![0x5au8; 1024 * 1024];
        for _ in 0..128 {
            file.write_all(&chunk)?;
        }
        file.sync_all()?;
        drop(file);
        let size = fs::metadata(&source)?.len();
        let cancel = AtomicBool::new(false);
        let direct = root.path().join("direct.nsp");
        let staged = root.path().join("staged.nsp");
        let interim = root.path().join("interim.bin");
        let t = Instant::now();
        fs::copy(&source, &interim)?;
        build_from_paths(&[("unchanged.nca".into(), interim)], &staged)?;
        let staged_ms = t.elapsed().as_millis();
        let t = Instant::now();
        build_from_sources(
            &[(
                "unchanged.nca".into(),
                Pfs0Source::Region {
                    container: source,
                    offset: 0,
                    size,
                },
            )],
            &direct,
            &cancel,
        )?;
        let direct_ms = t.elapsed().as_millis();
        let digest = |path: &Path| -> Result<[u8; 32]> {
            let mut reader = File::open(path)?;
            let mut hash = Sha256::new();
            let mut buf = vec![0; 1024 * 1024];
            loop {
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hash.update(&buf[..n]);
            }
            Ok(hash.finalize().into())
        };
        assert_eq!(digest(&direct)?, digest(&staged)?);
        println!(
            "STAGE110_PFS0_COPY_COMPARE payload_bytes={size} staged_ms={staged_ms} direct_ms={direct_ms} avoided_temp_bytes={size}"
        );
        Ok(())
    }

    #[test]
    fn direct_regions_match_staged_package_byte_for_byte() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let paths = [
            ("가.nca".into(), tmp.path().join("a.nca")),
            ("b.tik".into(), tmp.path().join("b.tik")),
        ];
        fs::write(&paths[0].1, vec![7u8; 4 * 1024 * 1024 + 37])?;
        fs::write(&paths[1].1, b"small ticket")?;
        let original = tmp.path().join("input.nsp");
        build_from_paths(&paths, &original)?;
        let index = Pfs0Index::parse(&original)?;
        let regions = index
            .entries
            .iter()
            .map(|entry| {
                (
                    entry.name.clone(),
                    Pfs0Source::Region {
                        container: original.clone(),
                        offset: index.data_start + entry.offset,
                        size: entry.size,
                    },
                )
            })
            .collect::<Vec<_>>();
        let direct = tmp.path().join("direct.nsp");
        build_from_sources(&regions, &direct, &AtomicBool::new(false))?;
        assert_eq!(fs::read(&original)?, fs::read(&direct)?);
        let mixed = tmp.path().join("mixed.nsp");
        let mixed_sources = vec![
            regions[0].clone(),
            (
                index.entries[1].name.clone(),
                Pfs0Source::File(paths[1].1.clone()),
            ),
        ];
        build_from_sources(&mixed_sources, &mixed, &AtomicBool::new(false))?;
        assert_eq!(fs::read(&original)?, fs::read(&mixed)?);
        Ok(())
    }

    #[test]
    fn invalid_region_and_cancel_leave_no_output() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let src = tmp.path().join("source.nca");
        fs::write(&src, vec![0x55u8; 4 * 1024 * 1024])?;
        let invalid = tmp.path().join("invalid.nsp");
        let range = vec![(
            "invalid.nca".to_owned(),
            Pfs0Source::Region {
                container: src.clone(),
                offset: 4 * 1024 * 1024 - 1,
                size: 2,
            },
        )];
        assert!(build_from_sources(&range, &invalid, &AtomicBool::new(false)).is_err());
        assert!(!invalid.exists());
        let canceled = tmp.path().join("cancel.nsp");
        assert!(
            build_from_sources(
                &[("cancel.nca".to_owned(), Pfs0Source::File(src))],
                &canceled,
                &AtomicBool::new(true)
            )
            .is_err()
        );
        assert!(!canceled.exists());
        assert!(!canceled.with_extension("nsp.partial").exists());
        Ok(())
    }

    #[test]
    fn completed_output_is_replaced_only_by_valid_complete_pfs0() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let dest = dir.path().join("existing.nsp");
        let input = dir.path().join("source.bin");
        fs::write(&dest, b"original completed output")?;
        fs::write(&input, b"replacement payload")?;
        let names = vec!["first.nca".to_owned()];
        build_from_streams(&names, &dest, &AtomicBool::new(false), |_, writer| {
            writer.write_all(b"replacement payload")?;
            Ok(())
        })?;
        let first = Pfs0Index::parse(&dest)?;
        assert_eq!(
            first.read_entry(&dest, first.entry("first.nca").unwrap())?,
            b"replacement payload"
        );
        let sources = vec![("second.nca".to_owned(), Pfs0Source::File(input))];
        build_from_sources(&sources, &dest, &AtomicBool::new(false))?;
        let second = Pfs0Index::parse(&dest)?;
        assert_eq!(
            second.read_entry(&dest, second.entry("second.nca").unwrap())?,
            b"replacement payload"
        );
        assert!(
            fs::read_dir(dir.path())?
                .filter_map(Result::ok)
                .all(|f| !f.file_name().to_string_lossy().ends_with(".partial"))
        );
        Ok(())
    }

    #[test]
    fn same_destination_concurrent_streams_never_share_a_partial_file() -> Result<()> {
        use std::sync::{Arc, Barrier};
        let dir = tempfile::tempdir()?;
        let dest = dir.path().join("simultaneous.nsp");
        fs::write(&dest, b"preexisting complete output")?;
        let start = Arc::new(Barrier::new(3));
        let handles = (0..2)
            .map(|i| {
                let start = Arc::clone(&start);
                let dest = dest.clone();
                std::thread::spawn(move || {
                    let entry = format!("writer_{i}.nca");
                    start.wait();
                    build_from_streams(&[entry], &dest, &AtomicBool::new(false), |_, out| {
                        out.write_all(&vec![i as u8 + 1; 1024 * 1024])?;
                        Ok(())
                    })
                })
            })
            .collect::<Vec<_>>();
        start.wait();
        let outcomes = handles
            .into_iter()
            .map(|thread| thread.join().expect("worker panicked"))
            .collect::<Vec<_>>();
        assert!(
            outcomes.iter().any(Result::is_ok),
            "at least one isolated writer should publish"
        );
        let index = Pfs0Index::parse(&dest)?;
        assert_eq!(index.entries.len(), 1);
        assert!(matches!(
            index.entries[0].name.as_str(),
            "writer_0.nca" | "writer_1.nca"
        ));
        assert_eq!(index.entries[0].size, 1024 * 1024);
        assert!(
            fs::read_dir(dir.path())?
                .filter_map(Result::ok)
                .all(|file| !file.file_name().to_string_lossy().ends_with(".partial"))
        );
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn blocked_atomic_replace_preserves_previous_file_and_cleans_temp() -> Result<()> {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = tempfile::tempdir()?;
        let dest = dir.path().join("locked.nsz");
        fs::write(&dest, b"completed bytes must survive")?;
        // No sharing, including delete; Windows must deny atomic rename.
        let hold = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&dest)?;
        let failed = build_from_streams(
            &["entry.nca".to_owned()],
            &dest,
            &AtomicBool::new(false),
            |_, writer| {
                writer.write_all(b"a complete replacement that must not publish")?;
                Ok(())
            },
        );
        assert!(failed.is_err(), "locked old output unexpectedly replaced");
        drop(hold);
        assert_eq!(fs::read(&dest)?, b"completed bytes must survive");
        assert!(
            fs::read_dir(dir.path())?
                .filter_map(Result::ok)
                .all(|file| !file.file_name().to_string_lossy().ends_with(".partial"))
        );
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "requires NTFS sparse-file support in a disposable QA directory"]
    fn stage89_sparse_36gib_pfs0_4_8_16gib_offsets() -> Result<()> {
        use std::os::windows::fs::MetadataExt;
        let owner = tempfile::tempdir()?;
        let path = owner.path().join("sparse.nsp");
        File::create(&path)?;
        let status = std::process::Command::new("fsutil.exe")
            .arg("sparse")
            .arg("setflag")
            .arg(&path)
            .status()?;
        ensure!(
            status.success() && fs::metadata(&path)?.file_attributes() & 0x200 != 0,
            "Sparse flag unavailable; refusing large file allocation"
        );
        let offsets = [4u64 << 30, 8u64 << 30, 16u64 << 30, 34u64 << 30];
        let mut header = b"PFS0".to_vec();
        header.write_u32::<LittleEndian>(4)?;
        let names = b"a.nca\0b.nca\0c.nca\0d.nca\0";
        header.write_u32::<LittleEndian>(names.len() as u32)?;
        header.write_u32::<LittleEndian>(0)?;
        for (i, offset) in offsets.into_iter().enumerate() {
            header.write_u64::<LittleEndian>(offset)?;
            header.write_u64::<LittleEndian>(16)?;
            header.write_u32::<LittleEndian>((i * 6) as u32)?;
            header.write_u32::<LittleEndian>(0)?;
        }
        header.extend_from_slice(names);
        let mut file = fs::OpenOptions::new().write(true).read(true).open(&path)?;
        file.set_len(36u64 << 30)?;
        file.write_all(&header)?;
        for (i, offset) in offsets.into_iter().enumerate() {
            file.seek(SeekFrom::Start(header.len() as u64 + offset))?;
            file.write_all(&[i as u8 + 1; 16])?;
        }
        file.sync_all()?;
        let index = Pfs0Index::parse(&path)?;
        for (i, entry) in index.entries.iter().enumerate() {
            assert_eq!(entry.offset, offsets[i]);
            assert_eq!(index.read_entry(&path, entry)?, vec![i as u8 + 1; 16]);
        }
        assert!(
            Pfs0Index::parse_reader(&mut file, 0, header.len() as u64 + offsets[3] + 15).is_err()
        );
        println!("STAGE89_SPARSE_REAL_36GIB_OFFSET_PASS");
        Ok(())
    }

    #[test]
    fn stage87_pfs0_rejects_oversized_index_before_allocating_or_reading_it() -> Result<()> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"PFS0");
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&MAX_STRING_TABLE.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        let mut reader = std::io::Cursor::new(bytes);
        let error = Pfs0Index::parse_reader(&mut reader, 0, 16).unwrap_err();
        assert!(error.to_string().contains("bounded region"));
        assert_eq!(reader.position(), 16);
        assert!(Pfs0Index::parse_reader(&mut reader, u64::MAX - 1, 16).is_err());
        Ok(())
    }

    #[test]
    fn pfs0_roundtrip() -> Result<()> {
        let temp = tempfile::tempdir()?;
        fs::write(temp.path().join("a.nca"), b"abc")?;
        fs::write(temp.path().join("b.cnmt.nca"), vec![7u8; 10_003])?;
        let out = temp.path().join("sample.nsp");
        build_from_dir(temp.path(), &out)?;
        let idx = Pfs0Index::parse(&out)?;
        assert_eq!(idx.entries.len(), 2);
        assert_eq!(idx.read_entry(&out, idx.entry("a.nca").unwrap())?, b"abc");
        Ok(())
    }
}
