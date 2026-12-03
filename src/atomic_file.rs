//! Same-volume atomic publication for configuration, key databases and
//! already-built packages. No caller removes a completed destination first.

use crate::disk_space::ensure_disk_space;
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{Read, Write},
    path::Path,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::SystemTime,
};

static USER_FILE_WRITE_LOCK: Mutex<()> = Mutex::new(());

/// Serialize in-process settings reads/validation with the atomic writer.
/// Windows can deny a replace while another thread is opening its target.
pub(crate) fn with_user_file_lock<T>(operation: impl FnOnce() -> T) -> T {
    let _guard = USER_FILE_WRITE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    operation()
}

fn output_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

/// Write a complete new text/database/configuration file before replacing
/// the old one. Independent temporary names also make concurrent saves safe.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    write_atomic_checked(path, bytes, || Ok(()))
}

/// Validate the current destination while holding the same lock as publish.
/// Never call another user-file lock or writer inside `validate`.
pub(crate) fn write_atomic_checked(
    path: &Path,
    bytes: &[u8],
    validate: impl FnOnce() -> Result<()>,
) -> Result<()> {
    with_user_file_lock(|| {
        validate()?;
        write_atomic_unlocked(path, bytes)
    })
}

fn write_atomic_unlocked(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = output_parent(path);
    fs::create_dir_all(parent)?;
    let mut stage = tempfile::Builder::new()
        .prefix("nsrp_atomic_config_")
        .tempfile_in(parent)?;
    stage.write_all(bytes)?;
    stage.as_file_mut().sync_all()?;
    stage
        .persist(path)
        .map_err(|err| err.error)
        .with_context(|| format!("원자적 파일 저장 실패: {}", path.display()))?;
    Ok(())
}

/// Reject an output that would replace an original input, including aliases.
/// Call before staging: lower-level writers only know their temporary source.
/// Existing paths must be readable so failed identity checks are not treated
/// as proof of distinct files. This does not lock the destination; recheck it
/// before publication after callbacks or other lengthy preparation.
pub fn ensure_distinct_output<'a>(
    inputs: impl IntoIterator<Item = &'a Path>,
    destination: &Path,
) -> Result<()> {
    // Capture the destination identity once, not once per batch input.
    let destination_file = open_optional_destination(destination)?;
    let destination_identity = destination_file.as_ref().map(file_identity).transpose()?;
    for input in inputs {
        let source = File::open(input).context("Cannot inspect input identity")?;
        ensure!(
            input != destination
                && match destination_identity {
                    Some(identity) =>
                        !identities_match(input, destination, file_identity(&source)?, identity)?,
                    None => true,
                },
            "Output would overwrite an input file: {}",
            destination.display()
        );
    }
    Ok(())
}

fn open_optional_destination(path: &Path) -> Result<Option<File>> {
    match File::open(path) {
        Ok(file) => Ok(Some(file)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).context("Cannot inspect output identity"),
    }
}

pub(crate) fn same_file(source: &Path, destination: &Path) -> Result<bool> {
    if source == destination {
        return Ok(true);
    }
    let src = File::open(source).context("Cannot inspect input identity")?;
    let Some(dst) = open_optional_destination(destination)? else {
        return Ok(false);
    };
    identities_match(
        source,
        destination,
        file_identity(&src)?,
        file_identity(&dst)?,
    )
}

fn identities_match(
    source: &Path,
    destination: &Path,
    left: (u64, u64),
    right: (u64, u64),
) -> Result<bool> {
    #[cfg(any(windows, unix))]
    {
        let _ = (source, destination);
        Ok(left == right)
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (left, right);
        Ok(fs::canonicalize(source)? == fs::canonicalize(destination)?)
    }
}

fn file_identity(file: &File) -> Result<(u64, u64)> {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows::Win32::{
            Foundation::HANDLE,
            Storage::FileSystem::{BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle},
        };
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        unsafe {
            GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info)?;
        }
        Ok((
            u64::from(info.dwVolumeSerialNumber),
            (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
        ))
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = file.metadata()?;
        Ok((meta.dev(), meta.ino()))
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = file;
        Ok((0, 0))
    }
}

/// Bind a parsed mapping to the actual source handles, not just lengths.
/// Modification time detects normal in-place edits; file IDs detect
/// same-sized path replacement. This is not a cryptographic snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SourceStamp {
    pub(crate) length: u64,
    modified: SystemTime,
    identity: (u64, u64),
}

impl SourceStamp {
    pub(crate) fn capture(file: &File) -> Result<Self> {
        let meta = file.metadata()?;
        Ok(Self {
            length: meta.len(),
            modified: meta.modified()?,
            identity: file_identity(file)?,
        })
    }
}

/// Hold a read-only handle while a split reads metadata and copies regions.
/// Windows denies concurrent writes/deletes; the portable identity/mtime
/// check also catches normal path replacement. Not a cryptographic snapshot.
pub(crate) fn open_stable_input(path: &Path) -> Result<File> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.share_mode(1); // FILE_SHARE_READ only
    }
    let file = opts
        .open(path)
        .context("Cannot acquire stable read-only source")?;
    ensure!(file.metadata()?.is_file(), "Source is not a regular file");
    Ok(file)
}

pub(crate) fn check_stable_input(path: &Path, file: &File, stamp: &SourceStamp) -> Result<()> {
    ensure!(
        SourceStamp::capture(file)? == *stamp,
        "Source changed during operation"
    );
    ensure!(
        SourceStamp::capture(&File::open(path)?)? == *stamp,
        "Source path changed during operation"
    );
    Ok(())
}

/// Stream exactly the declared source extent and compute a digest without
/// reading unbounded trailing bytes. Extra data, short reads, or cancellation
/// cannot yield a valid result. A shared scratch buffer keeps the fallback
/// copy/readback memory independent of archive size.
fn copy_exact_digest<R: Read, W: Write>(
    input: &mut R,
    output: &mut W,
    length: u64,
    buf: &mut [u8],
    cancel: &AtomicBool,
) -> Result<[u8; 32]> {
    ensure!(!buf.is_empty(), "Empty publication buffer");
    let mut input = crate::cancel_io::CancelIo::new(input, cancel);
    let mut output = crate::cancel_io::CancelIo::new(output, cancel);
    let mut remaining = length;
    let mut digest = Sha256::new();
    while remaining != 0 {
        ensure!(!cancel.load(Ordering::Relaxed), "Publication cancelled");
        let n = remaining.min(buf.len() as u64) as usize;
        input
            .read_exact(&mut buf[..n])
            .context("Generated source shortened while copying")?;
        ensure!(!cancel.load(Ordering::Relaxed), "Publication cancelled");
        output.write_all(&buf[..n])?;
        digest.update(&buf[..n]);
        remaining -= n as u64;
    }
    ensure!(!cancel.load(Ordering::Relaxed), "Publication cancelled");
    ensure!(
        input.read(&mut buf[..1])? == 0,
        "Generated source grew while copying"
    );
    ensure!(!cancel.load(Ordering::Relaxed), "Publication cancelled");
    output.flush()?;
    ensure!(!cancel.load(Ordering::Relaxed), "Publication cancelled");
    Ok(digest.finalize().into())
}

/// Known denied or locked destinations cannot be repaired by copying a
/// multi-GiB source beside them and attempting the same rename again.
fn definitive_rename_failure(error: &std::io::Error) -> bool {
    if error.kind() == std::io::ErrorKind::PermissionDenied {
        return true;
    }
    #[cfg(windows)]
    if matches!(error.raw_os_error(), Some(32 | 33)) {
        return true;
    }
    false
}

/// Move a generated file into place. First try a same-volume rename; on
/// cross-volume/other retryable failure, copy into a *private sibling*,
/// checksum the complete copy and atomically persist it. Never truncate a
/// previous result, including after cancellation or storage exhaustion.
pub(crate) fn publish_generated_file(
    source: &Path,
    destination: &Path,
    cancel: &AtomicBool,
) -> Result<()> {
    ensure!(!cancel.load(Ordering::Relaxed), "작업이 중단되었습니다");
    ensure!(
        source.is_file(),
        "발행할 원본 파일이 없습니다: {}",
        source.display()
    );
    ensure!(
        !same_file(source, destination)?,
        "출력 파일이 입력 파일과 동일한 실제 파일입니다: {}",
        source.display()
    );
    let parent = output_parent(destination);
    fs::create_dir_all(parent)?;
    ensure!(!cancel.load(Ordering::Relaxed), "Publication cancelled");
    match fs::rename(source, destination) {
        Ok(()) => return Ok(()),
        Err(error) if definitive_rename_failure(&error) => {
            return Err(error).context("Generated output rename refused");
        }
        Err(_) => {}
    }

    // Hold the generated source read-only through staging and verification.
    // On Windows this denies concurrent writes/deletion. On other systems
    // recheck the identity/mtime before publishing. One scratch buffer serves
    // both copy and readback; do not allocate redundant reader/writer buffers.
    let mut input = open_stable_input(source)?;
    let stamp = SourceStamp::capture(&input)?;
    let expected_len = stamp.length;
    ensure_disk_space(parent, expected_len)?;
    let mut stage = tempfile::Builder::new()
        .prefix("nsrp_atomic_publish_")
        .tempfile_in(parent)?;
    let mut buf = crate::memory_budget::try_zeroed::<u8>(
        (2 * 1024 * 1024u64).min(expected_len.max(1)) as usize,
    )?;
    let expected_hash = copy_exact_digest(
        &mut input,
        stage.as_file_mut(),
        expected_len,
        &mut buf,
        cancel,
    )?;
    stage.as_file_mut().sync_all()?;
    ensure!(
        stage.as_file().metadata()?.len() == expected_len,
        "Staged output size mismatch"
    );
    let mut check_file = stage.reopen()?;
    let actual_hash = copy_exact_digest(
        &mut check_file,
        &mut std::io::sink(),
        expected_len,
        &mut buf,
        cancel,
    )?;
    drop(check_file);
    ensure!(
        actual_hash == expected_hash,
        "Output copy SHA-256 verification failed"
    );
    check_stable_input(source, &input, &stamp)?;
    ensure!(!cancel.load(Ordering::Relaxed), "Publication cancelled");
    stage
        .persist(destination)
        .map_err(|err| err.error)
        .with_context(|| format!("출력 파일 확정 실패: {}", destination.display()))?;
    // The source is a private generated path, not the user's input.
    // Close the read lock before deletion; if a replacement is detectable,
    // leave it intact rather than deleting a different file.
    drop(input);
    let observed = File::open(source)?;
    ensure!(
        SourceStamp::capture(&observed)? == stamp,
        "Generated source changed; preserving source"
    );
    drop(observed);
    fs::remove_file(source)
        .with_context(|| format!("임시 원본 정리 실패: {}", source.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stage11002_batch_identity_rejects_alias_and_missing_input() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let first = dir.path().join("first.nsp");
        let second = dir.path().join("second.nsp");
        let alias = dir.path().join("alias.nsp");
        let missing = dir.path().join("missing.nsp");
        fs::write(&first, b"first")?;
        fs::write(&second, b"second")?;
        fs::hard_link(&second, &alias)?;
        assert!(same_file(&second, &alias)?);
        assert!(!same_file(&first, &alias)?);
        assert!(!same_file(&first, &missing)?);
        assert!(same_file(&missing, &first).is_err());
        assert!(ensure_distinct_output([first.as_path(), second.as_path()], &alias).is_err());
        ensure_distinct_output([first.as_path(), second.as_path()], &missing)?;
        assert!(ensure_distinct_output([missing.as_path()], &first).is_err());
        assert_eq!(fs::read(&first)?, b"first");
        assert_eq!(fs::read(&second)?, b"second");
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn stage11002_locked_identity_is_not_proof_of_distinct_files() -> Result<()> {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = tempfile::tempdir()?;
        let source = dir.path().join("source.nsp");
        let destination = dir.path().join("destination.nsp");
        fs::write(&source, b"source")?;
        fs::write(&destination, b"destination")?;
        let locked = fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&destination)?;
        assert!(same_file(&source, &destination).is_err());
        assert!(ensure_distinct_output([source.as_path()], &destination).is_err());
        drop(locked);
        let locked = fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&source)?;
        assert!(same_file(&source, &destination).is_err());
        drop(locked);
        assert_eq!(fs::read(&source)?, b"source");
        assert_eq!(fs::read(&destination)?, b"destination");
        Ok(())
    }

    #[test]
    fn stage3520_bounded_digest_copy_handles_short_extra_and_cancelled_inputs() -> Result<()> {
        use std::io::Cursor;
        let data = (0..524_391).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        let mut scratch = [0u8; 4093];
        let mut output = Vec::new();
        let cancel = AtomicBool::new(false);
        let digest = copy_exact_digest(
            &mut Cursor::new(&data),
            &mut output,
            data.len() as u64,
            &mut scratch,
            &cancel,
        )?;
        assert_eq!(output, data);
        assert_eq!(digest, <[u8; 32]>::from(Sha256::digest(&data)));
        for len in [0, 1, data.len() as u64 - 1, data.len() as u64 + 1] {
            let mut dst = Vec::new();
            assert!(
                copy_exact_digest(
                    &mut Cursor::new(&data),
                    &mut dst,
                    len,
                    &mut scratch,
                    &cancel
                )
                .is_err()
            );
            assert!(dst.len() as u64 <= len);
        }
        cancel.store(true, Ordering::Relaxed);
        let mut dst = Vec::new();
        assert!(
            copy_exact_digest(
                &mut Cursor::new(&data),
                &mut dst,
                data.len() as u64,
                &mut scratch,
                &cancel
            )
            .is_err()
        );
        assert!(dst.is_empty());
        Ok(())
    }

    #[test]
    fn stage5330_publication_io_cancellation_and_write_failure() -> Result<()> {
        use std::io::{self, Cursor};
        struct ReadCancel<'a> {
            cancel: &'a AtomicBool,
        }
        impl Read for ReadCancel<'_> {
            fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
                out.fill(9);
                self.cancel.store(true, Ordering::Relaxed);
                Ok(out.len())
            }
        }
        struct FlushCancel<'a> {
            cancel: &'a AtomicBool,
            bytes: Vec<u8>,
        }
        impl Write for FlushCancel<'_> {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.bytes.extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                self.cancel.store(true, Ordering::Relaxed);
                Ok(())
            }
        }
        struct FailWrite(usize);
        impl Write for FailWrite {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                if self.0 == 0 {
                    return Err(io::Error::other("injected storage write failure"));
                }
                let n = bytes.len().min(self.0);
                self.0 -= n;
                Ok(n)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let cancel = AtomicBool::new(false);
        let mut scratch = [0u8; 128];
        let mut output = Vec::new();
        assert!(
            copy_exact_digest(
                &mut ReadCancel { cancel: &cancel },
                &mut output,
                128,
                &mut scratch,
                &cancel
            )
            .is_err()
        );
        assert!(output.is_empty());
        cancel.store(false, Ordering::Relaxed);
        let mut out = FlushCancel {
            cancel: &cancel,
            bytes: Vec::new(),
        };
        let payload = vec![9; 1000];
        assert!(
            copy_exact_digest(
                &mut Cursor::new(&payload),
                &mut out,
                1000,
                &mut scratch,
                &cancel
            )
            .is_err()
        );
        assert_eq!(out.bytes, payload);
        cancel.store(false, Ordering::Relaxed);
        let mut fail = FailWrite(100);
        assert!(
            copy_exact_digest(
                &mut Cursor::new(&payload),
                &mut fail,
                1000,
                &mut scratch,
                &cancel
            )
            .is_err()
        );
        assert_eq!(fail.0, 0);
        Ok(())
    }

    #[test]
    fn stage5180_definitive_rename_failures_skip_unpublishable_copy() {
        use std::io::{Error, ErrorKind};
        assert!(definitive_rename_failure(&Error::from(
            ErrorKind::PermissionDenied
        )));
        assert!(!definitive_rename_failure(&Error::from(
            ErrorKind::CrossesDevices
        )));
        assert!(!definitive_rename_failure(&Error::from(
            ErrorKind::Unsupported
        )));
        #[cfg(windows)]
        {
            assert!(definitive_rename_failure(&Error::from_raw_os_error(32)));
            assert!(definitive_rename_failure(&Error::from_raw_os_error(33)));
            assert!(!definitive_rename_failure(&Error::from_raw_os_error(17)));
        }
    }

    #[cfg(windows)]
    #[test]
    fn stage3521_locked_destination_preserves_source_and_does_not_leak_staging() -> Result<()> {
        use std::os::windows::fs::OpenOptionsExt;
        let root = tempfile::tempdir()?;
        let source = root.path().join("candidate.bin");
        let old = root.path().join("completed.bin");
        fs::write(&source, vec![0x25; 32769])?;
        fs::write(&old, b"previous complete file")?;
        let lock = fs::OpenOptions::new().read(true).share_mode(0).open(&old)?;
        assert!(publish_generated_file(&source, &old, &AtomicBool::new(false)).is_err());
        drop(lock);
        assert_eq!(fs::read(&source)?, vec![0x25; 32769]);
        assert_eq!(fs::read(&old)?, b"previous complete file");
        assert_eq!(fs::read_dir(root.path())?.count(), 2);
        Ok(())
    }

    #[test]
    fn stage73_atomic_config_saves_never_leave_half_written_json() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dest = temp.path().join("config.json");
        write_atomic(&dest, br#"{"before":"complete"}"#)?;
        for i in 0..30 {
            write_atomic(&dest, format!("{{\"iteration\":{i}}}").as_bytes())?;
            let value: serde_json::Value = serde_json::from_slice(&fs::read(&dest)?)?;
            assert_eq!(value["iteration"], i);
        }
        Ok(())
    }

    #[test]
    fn stage73_cancel_and_hardlink_alias_cannot_destroy_old_package() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let src = temp.path().join("new.nsp");
        let dst = temp.path().join("existing.nsp");
        fs::write(&src, b"new payload")?;
        fs::write(&dst, b"previous verified package")?;
        assert!(publish_generated_file(&src, &dst, &AtomicBool::new(true)).is_err());
        assert_eq!(fs::read(&dst)?, b"previous verified package");
        assert_eq!(fs::read(&src)?, b"new payload");

        let alias = temp.path().join("same-hardlink.nsp");
        fs::hard_link(&src, &alias)?;
        assert!(publish_generated_file(&src, &alias, &AtomicBool::new(false)).is_err());
        assert_eq!(fs::read(&src)?, b"new payload");
        assert_eq!(fs::read(&alias)?, b"new payload");
        Ok(())
    }

    #[test]
    fn stage73_failed_persist_does_not_delete_destination_directory() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let folder = temp.path().join("settings.json");
        fs::create_dir_all(&folder)?;
        let sentinel = folder.join("keep.txt");
        fs::write(&sentinel, b"never truncate")?;
        assert!(write_atomic(&folder, b"new file").is_err());
        assert_eq!(fs::read(&sentinel)?, b"never truncate");
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "Requires a fresh explicit destination root on a different Windows volume"]
    fn stage73_cross_volume_publish_replaces_only_after_sha_verified_copy() -> Result<()> {
        let dest_root = std::path::PathBuf::from(
            std::env::var_os("NSRP_STAGE73_PUBLISH_OUTPUT")
                .context("Missing cross-volume QA destination")?,
        );
        ensure!(
            !dest_root.exists(),
            "Existing destination is never a disposable QA root"
        );
        let source_root = tempfile::tempdir()?;
        fs::create_dir_all(&dest_root)?;
        let source = source_root.path().join("generated.nsp");
        let destination = dest_root.join("generated.nsp");
        let payload = vec![0x6Au8; 4 * 1024 * 1024 + 113];
        fs::write(&source, &payload)?;
        fs::write(&destination, b"old verified package")?;
        publish_generated_file(&source, &destination, &AtomicBool::new(false))?;
        assert!(!source.exists());
        assert_eq!(fs::read(&destination)?, payload);
        assert_eq!(
            fs::read_dir(&dest_root)?.count(),
            1,
            "A successful cross-volume commit left orphan partial files"
        );
        println!("STAGE73_CROSS_VOLUME_SHA_VERIFIED_PUBLISH_PASS");
        Ok(())
    }
}
