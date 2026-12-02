use crate::formats::{hfs0, pfs0::Pfs0Index};
use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::HashSet,
    fs,
    io::{BufReader, BufWriter, Read, Seek, Write},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerEntry {
    pub name: String,
    pub offset: u64,
    pub size: u64,
}

pub fn list_entries(path: &Path, skip_system_partitions: bool) -> Result<Vec<ContainerEntry>> {
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "nsp" | "nsz" => {
            let index = Pfs0Index::parse(path)?;
            Ok(index
                .entries
                .into_iter()
                .map(|e| ContainerEntry {
                    name: e.name,
                    offset: index.data_start + e.offset,
                    size: e.size,
                })
                .collect())
        }
        "xci" | "xcz" => Ok(hfs0::collect_leaf_entries(path, skip_system_partitions)?
            .into_iter()
            .map(|(name, offset, size)| ContainerEntry { name, offset, size })
            .collect()),
        _ => bail!("지원하지 않는 컨테이너 형식: {}", path.display()),
    }
}

/// 일반 XCI/XCZ에서는 system/update/normal 파티션을 건너뛰되, 구형 병합 도구가
/// 게임 CNMT 자체를 해당 파티션에 넣어 둔 컨테이너는 전체 파티션으로 한 번 재시도한다.
/// 반환 bool은 legacy partition fallback 사용 여부다.
pub fn list_entries_with_metadata_fallback(path: &Path) -> Result<(Vec<ContainerEntry>, bool)> {
    let entries = list_entries(path, true)?;
    let ext = path
        .extension()
        .and_then(|value| value.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if !matches!(ext.as_str(), "xci" | "xcz")
        || entries
            .iter()
            .any(|entry| crate::ops::cnmt::is_cnmt_container_entry(&entry.name))
    {
        return Ok((entries, false));
    }

    let all_entries = list_entries(path, false)?;
    if all_entries
        .iter()
        .any(|entry| crate::ops::cnmt::is_cnmt_container_entry(&entry.name))
    {
        return Ok((all_entries, true));
    }
    Ok((entries, false))
}

/// Check every requested extent and destination before extraction writes
/// anything. Multiple source records must not alias the same Windows name.
pub(crate) fn validate_extraction_plan(
    container: &Path,
    entries: &[ContainerEntry],
    out_dir: &Path,
    cancel: &AtomicBool,
) -> Result<u64> {
    ensure!(!cancel.load(Ordering::Relaxed), "Extraction cancelled");
    let source_size = fs::metadata(container)?.len();
    let mut names = HashSet::with_capacity(entries.len());
    let mut total = 0u64;
    for entry in entries {
        ensure!(!cancel.load(Ordering::Relaxed), "Extraction cancelled");
        crate::formats::name::validate_container_filename(&entry.name)?;
        ensure!(
            names.insert(crate::formats::name::filename_collision_key(&entry.name)),
            "Duplicate extraction destination: {}",
            entry.name
        );
        check_extent(entry, source_size)?;
        check_extraction_destination(container, &out_dir.join(&entry.name))?;
        total = total
            .checked_add(entry.size)
            .context("Extraction total size overflow")?;
    }
    Ok(total)
}

pub(crate) fn check_extraction_destination(container: &Path, target: &Path) -> Result<()> {
    ensure!(
        !crate::atomic_file::same_file(container, target)?,
        "Extraction output aliases input container"
    );
    match fs::symlink_metadata(target) {
        Ok(meta) => {
            ensure!(
                meta.is_file() && !meta.file_type().is_symlink(),
                "Extraction destination is not a regular file"
            );
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                ensure!(
                    meta.file_attributes() & 0x400 == 0,
                    "Extraction destination is a reparse point"
                );
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("Cannot inspect extraction destination"),
    }
    Ok(())
}

fn check_extent(entry: &ContainerEntry, source_size: u64) -> Result<()> {
    ensure!(
        entry
            .offset
            .checked_add(entry.size)
            .is_some_and(|end| end <= source_size),
        "Container entry exceeds input bounds: {}",
        entry.name
    );
    Ok(())
}

/// Publish a complete individual file on the destination volume. A short
/// read, failed write or cancellation cannot truncate a prior result.
pub(crate) fn copy_region_atomic<R: Read + Seek>(
    source: &mut R,
    offset: u64,
    size: u64,
    destination: &Path,
    scratch: &mut [u8],
    cancel: &AtomicBool,
) -> Result<()> {
    copy_region_atomic_checked(source, offset, size, destination, scratch, cancel, |_| {
        Ok(())
    })
}

/// Check the actual source handle and destination immediately before
/// publication, after the staged copy has been flushed and synced.
pub(crate) fn copy_region_atomic_checked<R: Read + Seek>(
    source: &mut R,
    offset: u64,
    size: u64,
    destination: &Path,
    scratch: &mut [u8],
    cancel: &AtomicBool,
    before_publish: impl FnOnce(&R) -> Result<()>,
) -> Result<()> {
    copy_region_atomic_verified(
        source,
        offset,
        size,
        destination,
        scratch,
        None,
        None,
        cancel,
        &mut |_, _| {},
        before_publish,
    )
    .map(|_| ())
}

/// Fused raw copy and known CNMT verification. Raw and compressed extraction
/// both use a private destination stage; unknown auxiliary entries use the
/// same bounded copy without a digest. Avoid a second large writer buffer.
#[allow(clippy::too_many_arguments)]
pub(crate) fn copy_region_atomic_verified<R: Read + Seek>(
    source: &mut R,
    offset: u64,
    size: u64,
    destination: &Path,
    scratch: &mut [u8],
    expected: Option<&crate::ops::ncz_integrity::ExpectedNca>,
    keys: Option<&crate::keys::KeySet>,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(u64, u64),
    before_publish: impl FnOnce(&R) -> Result<()>,
) -> Result<Option<crate::ops::ncz_integrity::NczVerification>> {
    ensure!(!cancel.load(Ordering::Relaxed), "Extraction cancelled");
    ensure!(!scratch.is_empty(), "Extraction buffer is empty");
    offset
        .checked_add(size)
        .context("Extraction extent overflow")?;
    let parent = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    crate::disk_space::ensure_disk_space(parent, size)?;
    let mut stage = tempfile::Builder::new()
        .prefix("nsrp_extract_entry_")
        .tempfile_in(parent)?;
    let verified = {
        let mut out = BufWriter::with_capacity(0, stage.as_file_mut());
        let verified = crate::ops::ncz_integrity::copy_raw_member_verified_with_progress(
            source, offset, size, &mut out, expected, keys, scratch, cancel, progress,
        )?;
        out.flush()?;
        verified
    };
    ensure!(
        stage.as_file().metadata()?.len() == size,
        "Extracted file length mismatch"
    );
    stage.as_file().sync_all()?;
    before_publish(source)?;
    ensure!(!cancel.load(Ordering::Relaxed), "Extraction cancelled");
    stage
        .persist(destination)
        .map_err(|err| err.error)
        .context("Extraction atomic publication failed")?;
    Ok(verified)
}

pub fn extract_entry(
    container: &Path,
    entry: &ContainerEntry,
    out_path: &Path,
    cancel: &AtomicBool,
) -> Result<()> {
    ensure!(!cancel.load(Ordering::Relaxed), "Extraction cancelled");
    use crate::atomic_file::{SourceStamp, check_stable_input, open_stable_input};
    let file = open_stable_input(container)?;
    let stamp = SourceStamp::capture(&file)?;
    check_extraction_destination(container, out_path)?;
    check_extent(entry, stamp.length)?;
    let mut source = BufReader::with_capacity(2 * 1024 * 1024, file);
    let mut scratch = vec![0u8; 2 * 1024 * 1024];
    copy_region_atomic_checked(
        &mut source,
        entry.offset,
        entry.size,
        out_path,
        &mut scratch,
        cancel,
        |reader| {
            check_stable_input(container, reader.get_ref(), &stamp)?;
            check_extraction_destination(container, out_path)
        },
    )
}

pub fn extract_entries(
    container: &Path,
    entries: &[ContainerEntry],
    out_dir: &Path,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(f32),
) -> Result<()> {
    use crate::atomic_file::{SourceStamp, check_stable_input, open_stable_input};
    let file = open_stable_input(container)?;
    let stamp = SourceStamp::capture(&file)?;
    let total = validate_extraction_plan(container, entries, out_dir, cancel)?.max(1);
    check_stable_input(container, &file, &stamp)?;
    fs::create_dir_all(out_dir)?;
    let mut done = 0u64;
    // Keep a stable package handle across every staged extraction.
    let mut source = BufReader::with_capacity(2 * 1024 * 1024, file);
    let mut scratch = vec![0u8; 2 * 1024 * 1024];
    for entry in entries {
        let target = out_dir.join(&entry.name);
        copy_region_atomic_checked(
            &mut source,
            entry.offset,
            entry.size,
            &target,
            &mut scratch,
            cancel,
            |reader| {
                check_stable_input(container, reader.get_ref(), &stamp)?;
                check_extraction_destination(container, &target)
            },
        )?;
        done += entry.size;
        progress(done as f32 / total as f32);
    }
    check_stable_input(container, source.get_ref(), &stamp)?;
    ensure!(!cancel.load(Ordering::Relaxed), "Extraction cancelled");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::formats::pfs0::build_from_paths;

    #[test]
    fn stage227_extract_preflight_rejects_aliases_duplicates_and_late_bad_extent() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let src = temp.path().join("fixture.nsp");
        fs::write(&src, b"0123456789")?;
        let dest = temp.path().join("output");
        fs::create_dir_all(&dest)?;
        let first = dest.join("a.bin");
        fs::write(&first, b"previous")?;
        let make = |name: &str, offset, size| ContainerEntry {
            name: name.to_owned(),
            offset,
            size,
        };
        for bad in [
            make("A.BIN", 2, 2),
            make("bad.bin", 9, 2),
            make("../outside", 0, 1),
            make("NUL .bin", 0, 1),
            make("overflow.bin", u64::MAX, 2),
        ] {
            let entries = [make("a.bin", 0, 4), bad];
            assert!(
                extract_entries(&src, &entries, &dest, &AtomicBool::new(false), &mut |_| {})
                    .is_err()
            );
            assert_eq!(fs::read(&first)?, b"previous");
            assert_eq!(fs::read_dir(&dest)?.count(), 1);
        }
        let alias = dest.join("alias.bin");
        fs::hard_link(&src, &alias)?;
        assert!(
            extract_entries(
                &src,
                &[make("alias.bin", 0, 4)],
                &dest,
                &AtomicBool::new(false),
                &mut |_| {}
            )
            .is_err()
        );
        assert!(
            extract_entry(
                &src,
                &make("direct.bin", 0, 4),
                &src,
                &AtomicBool::new(false)
            )
            .is_err()
        );
        assert_eq!(fs::read(src)?, b"0123456789");
        assert_eq!(fs::read(alias)?, b"0123456789");
        Ok(())
    }

    #[test]
    fn stage8751_verified_raw_extraction_rejects_corruption_and_cancel() -> Result<()> {
        use crate::ops::ncz_integrity::{ExpectedNca, NczVerification};
        use sha2::{Digest, Sha256};
        let dir = tempfile::tempdir()?;
        let output = dir.path().join("raw.nca");
        fs::write(&output, b"previous")?;
        let bytes = [0x61; 8192];
        let record = ExpectedNca {
            hash: Sha256::digest(bytes).into(),
            size: bytes.len() as u64,
            title_id: None,
        };
        let mut wrong = record.clone();
        wrong.hash[0] ^= 1;
        let cancel = AtomicBool::new(false);
        let mut source = std::io::Cursor::new(bytes);
        let result = copy_region_atomic_verified(
            &mut source,
            0,
            bytes.len() as u64,
            &output,
            &mut [0; 1024],
            Some(&wrong),
            None,
            &cancel,
            &mut |_, _| {},
            |_| Ok(()),
        )
        .unwrap_err();
        assert!(crate::integrity::is_mismatch(&result));
        assert_eq!(fs::read(&output)?, b"previous");
        let result = copy_region_atomic_verified(
            &mut source,
            0,
            bytes.len() as u64,
            &output,
            &mut [0; 1024],
            Some(&record),
            None,
            &cancel,
            &mut |_, _| cancel.store(true, Ordering::Relaxed),
            |_| Ok(()),
        );
        assert!(result.is_err());
        assert_eq!(fs::read(&output)?, b"previous");
        cancel.store(false, Ordering::Relaxed);
        assert_eq!(
            copy_region_atomic_verified(
                &mut source,
                0,
                bytes.len() as u64,
                &output,
                &mut [0; 1024],
                Some(&record),
                None,
                &cancel,
                &mut |_, _| {},
                |_| Ok(()),
            )?,
            Some(NczVerification::Exact)
        );
        assert_eq!(fs::read(&output)?, bytes);
        assert_eq!(fs::read_dir(dir.path())?.count(), 1);
        Ok(())
    }

    #[test]
    fn stage8551_publication_check_preserves_existing_output() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let target = dir.path().join("out.bin");
        fs::write(&target, b"previous")?;
        let mut source = std::io::Cursor::new(b"replacement");
        let cancel = AtomicBool::new(false);
        let result =
            copy_region_atomic_checked(&mut source, 0, 11, &target, &mut [0; 4], &cancel, |_| {
                anyhow::bail!("injected source identity change")
            });
        assert!(result.is_err());
        assert_eq!(fs::read(&target)?, b"previous");
        assert_eq!(fs::read_dir(dir.path())?.count(), 1);
        Ok(())
    }

    #[test]
    fn stage8552_unicode_collision_is_rejected_before_any_extraction() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let source = dir.path().join("source.nsp");
        let output = dir.path().join("output");
        fs::write(&source, b"abcdef")?;
        let entries = [
            ContainerEntry {
                name: "\u{391}\u{3a3}-.bin".into(),
                offset: 0,
                size: 3,
            },
            ContainerEntry {
                name: "\u{391}\u{3c2}-.bin".into(),
                offset: 3,
                size: 3,
            },
        ];
        assert!(
            extract_entries(
                &source,
                &entries,
                &output,
                &AtomicBool::new(false),
                &mut |_| {}
            )
            .is_err()
        );
        assert!(!output.exists());
        assert_eq!(fs::read(&source)?, b"abcdef");
        Ok(())
    }

    #[test]
    fn stage228_atomic_region_copy_preserves_previous_file_on_io_and_cancel() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dest = temp.path().join("output.bin");
        fs::write(&dest, b"previous complete output")?;
        let mut scratch = [0u8; 4];
        let mut source = std::io::Cursor::new(b"short");
        assert!(
            copy_region_atomic(
                &mut source,
                0,
                9,
                &dest,
                &mut scratch,
                &AtomicBool::new(false)
            )
            .is_err()
        );
        assert_eq!(fs::read(&dest)?, b"previous complete output");
        assert!(
            copy_region_atomic(
                &mut source,
                0,
                0,
                &dest,
                &mut scratch,
                &AtomicBool::new(true)
            )
            .is_err()
        );
        assert_eq!(fs::read(&dest)?, b"previous complete output");
        assert_eq!(fs::read_dir(temp.path())?.count(), 1);
        copy_region_atomic(
            &mut source,
            1,
            3,
            &dest,
            &mut scratch,
            &AtomicBool::new(false),
        )?;
        assert_eq!(fs::read(&dest)?, b"hor");
        Ok(())
    }

    #[test]
    fn batched_extraction_matches_package_and_handles_cancellation() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let first = tmp.path().join("a.nca");
        let second = tmp.path().join("b.tik");
        let large = (0..(4 * 1024 * 1024 + 17))
            .map(|i| (i % 251) as u8)
            .collect::<Vec<_>>();
        std::fs::write(&first, &large)?;
        std::fs::write(&second, b"ticket")?;
        let container = tmp.path().join("game.nsp");
        build_from_paths(
            &[("a.nca".into(), first), ("b.tik".into(), second)],
            &container,
        )?;
        let entries = list_entries(&container, false)?;
        let mut progress = Vec::new();
        let output = tmp.path().join("output");
        extract_entries(
            &container,
            &entries,
            &output,
            &AtomicBool::new(false),
            &mut |value| progress.push(value),
        )?;
        assert_eq!(std::fs::read(output.join("a.nca"))?, large);
        assert_eq!(std::fs::read(output.join("b.tik"))?, b"ticket");
        assert_eq!(progress.len(), 2);
        assert!((progress[1] - 1.0).abs() < f32::EPSILON);
        let aborted = tmp.path().join("aborted");
        assert!(
            extract_entries(
                &container,
                &entries,
                &aborted,
                &AtomicBool::new(true),
                &mut |_| {}
            )
            .is_err()
        );
        assert!(!aborted.join("a.nca").exists());
        Ok(())
    }
}
