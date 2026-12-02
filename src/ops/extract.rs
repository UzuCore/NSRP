use crate::{
    atomic_file::write_atomic,
    formats::ncz_stream::restore_prepared_ncz_region,
    keys::{KeySet, parse_key_file, sanitize_title_keys_file},
    ops::{
        cnmt::{
            CnmtContent, CnmtInfo, ContentMetaType, discover_game_metadata, extract_and_parse_cnmts,
        },
        container::{
            ContainerEntry, check_extraction_destination, copy_region_atomic,
            copy_region_atomic_verified, list_entries, validate_extraction_plan,
        },
        native_fs,
        ncz_integrity::{
            ExpectedNca, NczVerification, expected_ncas, materialize_entry_verified,
            prepare_verified_ncz_region, verify_decoded_ncz,
        },
    },
};
use anyhow::{Context, Result, bail, ensure};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

#[derive(Debug, Clone)]
pub struct ExtractOptions {
    pub selected_names: Vec<String>,
    pub unpack_nca: bool,
}

/// Resolve unambiguous Application/Patch Program pairs by content ID and
/// IdOffset, never the order of rows. Reject incomplete/duplicate tables.
fn program_offsets(info: &CnmtInfo) -> Option<BTreeMap<u8, &CnmtContent>> {
    let mut offsets = BTreeMap::new();
    let mut ids = std::collections::HashSet::new();
    for content in info.contents.iter().filter(|c| c.content_type == 1) {
        let row = crate::ops::title_support::find_cnmt_content_row(&info.raw, &content.nca_id)?;
        if info.raw.get(row + 0x36) != Some(&1) || !ids.insert(content.nca_id.to_ascii_lowercase())
        {
            return None;
        }
        let offset = *info.raw.get(row + 0x37)?;
        if offsets.insert(offset, content).is_some() {
            return None;
        }
    }
    Some(offsets)
}

/// The update extended header must identify the exact Application title.
fn paired_program<'a>(
    cnmts: &'a [CnmtInfo],
    output_name: &str,
) -> Option<(&'a CnmtContent, &'a CnmtContent)> {
    let lower = output_name.to_ascii_lowercase();
    let patch_id = lower.strip_suffix(".nca")?;
    let mut updates = cnmts.iter().filter(|m| {
        m.meta_type == ContentMetaType::Update
            && m.contents
                .iter()
                .any(|c| c.content_type == 1 && c.nca_id.eq_ignore_ascii_case(patch_id))
    });
    let update = updates.next()?;
    if updates.next().is_some() || update.raw.len() < 0x30 {
        return None;
    }
    let programs = program_offsets(update)?;
    let (&offset, &patch) = programs
        .iter()
        .find(|(_, c)| c.nca_id.eq_ignore_ascii_case(patch_id))?;
    let ext = u16::from_le_bytes(update.raw[0x0e..0x10].try_into().ok()?);
    if ext < 0x10 {
        return None;
    }
    let application_id = u64::from_le_bytes(update.raw[0x20..0x28].try_into().ok()?);
    if application_id.checked_add(0x800)? != u64::from_str_radix(&update.title_id, 16).ok()? {
        return None;
    }
    let mut bases = cnmts.iter().filter(|m| {
        m.meta_type == ContentMetaType::Base
            && u64::from_str_radix(&m.title_id, 16).ok() == Some(application_id)
    });
    let base = bases.next()?;
    if bases.next().is_some() {
        return None;
    }
    let originals = program_offsets(base)?;
    let &original = originals.get(&offset)?;
    if original.nca_id.eq_ignore_ascii_case(&patch.nca_id) {
        return None;
    }
    Some((original, patch))
}

/// A resolved pair is not eligible for a compatibility retry until both
/// inputs are verified. I/O and decoder failures are not necessarily hash
/// mismatches, so retain their original error and a separate typed reason.
#[derive(Debug)]
struct UnverifiedProgramPair;
impl std::fmt::Display for UnverifiedProgramPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Selected Program pair could not be verified; compatibility retry refused")
    }
}
impl std::error::Error for UnverifiedProgramPair {}

fn pair_retry_blocked(error: &anyhow::Error) -> bool {
    crate::integrity::is_mismatch(error) || error.downcast_ref::<UnverifiedProgramPair>().is_some()
}

fn verify_program_record(
    path: &Path,
    record: &ExpectedNca,
    keys: &KeySet,
    cancel: &AtomicBool,
) -> Result<()> {
    let mut file = crate::atomic_file::open_stable_input(path)?;
    let stamp = crate::atomic_file::SourceStamp::capture(&file)?;
    crate::integrity::require_match(
        stamp.length == record.size && record.hash != [0; 32],
        "Program length or digest differs from CNMT",
    )?;
    let fused = record.title_id.is_some()
        && keys.prod_key("header_key").is_some()
        && crate::formats::nca::fuse_candidate_hashes(record.size);
    crate::integrity::require_match(
        program_record_hash_matches(&mut file, record, keys, cancel, fused)?,
        "Paired Program NCA digest differs from CNMT",
    )?;
    crate::atomic_file::check_stable_input(path, &file, &stamp)
}

/// Recheck the published Program file against CNMT before pairing. The
/// exact and historical header states may consume one immutable body scan;
/// no prior verification token, timestamp or header-only match is trusted.
fn program_record_hash_matches<R: Read + Seek>(
    file: &mut R,
    record: &ExpectedNca,
    keys: &KeySet,
    cancel: &AtomicBool,
    fused: bool,
) -> Result<bool> {
    use crate::formats::nca::{legacy_hash_headers_with_original, match_hash_headers};
    ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
    if fused
        && let Some(title) = record.title_id.as_deref()
        && let Ok(Some((original, mut headers))) =
            legacy_hash_headers_with_original(file, 0, record.size, title, keys)
        && !headers.is_empty()
    {
        headers.insert(0, original);
        let cap = if record.size >= 64 * 1024 * 1024
            && crate::memory_budget::available_memory_bytes() >= 128 * 1024 * 1024
        {
            4 * 1024 * 1024
        } else {
            1024 * 1024
        };
        let mut scratch =
            crate::memory_budget::try_zeroed::<u8>(record.size.clamp(1, cap) as usize)?;
        return Ok(match_hash_headers(
            file,
            0,
            record.size,
            &headers,
            &record.hash,
            cancel,
            &mut scratch,
        )?
        .is_some());
    }
    file.seek(SeekFrom::Start(0))?;
    let mut hash = Sha256::new();
    let mut buf =
        crate::memory_budget::try_zeroed::<u8>(record.size.clamp(1, 1024 * 1024) as usize)?;
    let mut left = record.size;
    while left > 0 {
        ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
        let n = left.min(buf.len() as u64) as usize;
        file.read_exact(&mut buf[..n])?;
        ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
        hash.update(&buf[..n]);
        left -= n as u64;
    }
    let exact = hash.finalize().as_slice() == record.hash;
    let historical = !exact
        && record.title_id.as_deref().is_some_and(|title| {
            crate::formats::nca::validate_legacy_ticketless_nca_reader_for_hash(
                file,
                0,
                record.size,
                title,
                &record.hash,
                keys,
                cancel,
            )
            .unwrap_or(false)
        });
    ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
    Ok(exact || historical)
}

/// Stage the unselected base privately. Publish only the fully verified
/// overlay, not the base archive, in the generic extraction destination.
#[allow(clippy::too_many_arguments)]
fn unpack_paired_program(
    patch_path: &Path,
    output_name: &str,
    package: &Path,
    entries: &[ContainerEntry],
    cnmts: &[CnmtInfo],
    scratch: &Path,
    output: &Path,
    keys: &KeySet,
    cancel: &AtomicBool,
) -> Result<Option<(native_fs::NativeFsStats, String)>> {
    let Some((base, patch)) = paired_program(cnmts, output_name) else {
        return Ok(None);
    };
    let expected = expected_ncas(cnmts).context(UnverifiedProgramPair)?;
    let base_name = format!("{}.nca", base.nca_id);
    let base_ncz = format!("{}.ncz", base.nca_id);
    let mut matches = entries.iter().filter(|e| {
        e.name.eq_ignore_ascii_case(&base_name) || e.name.eq_ignore_ascii_case(&base_ncz)
    });
    let Some(base_entry) = matches.next() else {
        return Ok(None);
    };
    if matches.next().is_some() {
        return Ok(None);
    }
    let base_record = expected
        .get(&base_name.to_ascii_lowercase())
        .context(UnverifiedProgramPair)?;
    let patch_record = expected
        .get(&format!("{}.nca", patch.nca_id.to_ascii_lowercase()))
        .context(UnverifiedProgramPair)?;
    verify_program_record(patch_path, patch_record, keys, cancel).context(UnverifiedProgramPair)?;
    let guard = crate::atomic_file::open_stable_input(package).context(UnverifiedProgramPair)?;
    let stamp = crate::atomic_file::SourceStamp::capture(&guard).context(UnverifiedProgramPair)?;
    let work = tempfile::Builder::new()
        .prefix("nsrp_program_pair_")
        .tempdir_in(scratch)
        .context(UnverifiedProgramPair)?;
    let base_path = work.path().join("base.nca");
    crate::disk_space::ensure_disk_space(work.path(), base_record.size)
        .context(UnverifiedProgramPair)?;
    let decoded = materialize_entry_verified(
        package,
        base_entry,
        &base_path,
        Some(base_record),
        Some(keys),
        cancel,
    )
    .context(UnverifiedProgramPair)?;
    if decoded.is_none() {
        verify_program_record(&base_path, base_record, keys, cancel)
            .context(UnverifiedProgramPair)?;
    }
    let stats =
        native_fs::unpack_patched_nca_generic(patch_path, &base_path, output, keys, cancel)?;
    crate::atomic_file::check_stable_input(package, &guard, &stamp)
        .context(UnverifiedProgramPair)?;
    Ok(Some((stats, base_entry.name.clone())))
}

#[cfg(test)]
#[test]
fn stage5880_program_record_fused_hash_preserves_exact_and_historical_checks() -> Result<()> {
    use crate::formats::nca::NCA_XTS_HEADER_SIZE;
    use std::io::Cursor;
    let title = "01006d901dbc6800";
    let mut keys = KeySet {
        prod: Default::default(),
        title: Default::default(),
    };
    keys.prod.insert("header_key".into(), (0..32u8).collect());
    let key = keys.prod_key("header_key").unwrap();
    let mut header = vec![0u8; NCA_XTS_HEADER_SIZE];
    header[0x200..0x204].copy_from_slice(b"NCA3");
    header[0x206] = 1;
    header[0x300..0x340].fill(0x44);
    let mut retail = header.clone();
    retail[0x230..0x238].copy_from_slice(&hex::decode(title)?);
    retail[0x23f] = 1;
    retail[0x300..0x340].fill(0);
    crate::crypto::nca_xts_transform(&mut retail, key, true)?;
    crate::crypto::nca_xts_transform(&mut header, key, true)?;
    let body: Vec<u8> = (0..(8 * 1024 * 1024 + 13))
        .map(|i| (i % 251) as u8)
        .collect();
    let digest = |h: &[u8]| -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(h);
        hash.update(&body);
        hash.finalize().into()
    };
    let historical = digest(&retail);
    let exact = digest(&header);
    header.extend_from_slice(&body);
    let cancel = AtomicBool::new(false);
    let mut record = ExpectedNca {
        hash: exact,
        size: header.len() as u64,
        title_id: Some(title.into()),
    };
    for fused in [false, true] {
        for hash in [exact, historical] {
            record.hash = hash;
            assert!(program_record_hash_matches(
                &mut Cursor::new(&header),
                &record,
                &keys,
                &cancel,
                fused
            )?);
        }
        record.hash = [0x7f; 32];
        assert!(!program_record_hash_matches(
            &mut Cursor::new(&header),
            &record,
            &keys,
            &cancel,
            fused
        )?);
        record.hash = historical;
        let mut corrupted = header.clone();
        *corrupted.last_mut().unwrap() ^= 1;
        assert!(!program_record_hash_matches(
            &mut Cursor::new(corrupted),
            &record,
            &keys,
            &cancel,
            fused
        )?);
        assert!(
            program_record_hash_matches(
                &mut Cursor::new(&header[..header.len() - 1]),
                &record,
                &keys,
                &cancel,
                fused
            )
            .is_err()
        );
        cancel.store(true, Ordering::Relaxed);
        assert!(
            program_record_hash_matches(&mut Cursor::new(&header), &record, &keys, &cancel, fused)
                .is_err()
        );
        cancel.store(false, Ordering::Relaxed);
    }
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("program.nca");
    fs::write(&path, &header)?;
    record.hash = historical;
    verify_program_record(&path, &record, &keys, &cancel)?;
    record.size -= 1;
    assert!(verify_program_record(&path, &record, &keys, &cancel).is_err());
    record.size += 1;
    record.hash = [0; 32];
    assert!(verify_program_record(&path, &record, &keys, &cancel).is_err());
    assert_eq!(fs::read(&path)?, header);
    Ok(())
}

#[cfg(test)]
#[test]
fn stage484_program_pair_rejects_ambiguous_metadata() -> Result<()> {
    use crate::ops::cnmt::parse_cnmt;
    let app = 0x0100000000020000u64;
    let make = |kind: u8, id: u64, content: u8, offset: u8| -> Result<CnmtInfo> {
        let ext = if kind == 0x80 { 16usize } else { 24 };
        let start = 0x20 + ext;
        let mut raw = vec![0u8; start + 0x38 + 32];
        raw[..8].copy_from_slice(&id.to_le_bytes());
        raw[0x0c] = kind;
        raw[0x0e..0x10].copy_from_slice(&(ext as u16).to_le_bytes());
        raw[0x10..0x12].copy_from_slice(&1u16.to_le_bytes());
        raw[0x20..0x28].copy_from_slice(&app.to_le_bytes());
        raw[start..start + 0x30].fill(content);
        raw[start + 0x30] = 16;
        raw[start + 0x36] = 1;
        raw[start + 0x37] = offset;
        parse_cnmt(&raw, "fixture.cnmt.nca")
    };
    let base = make(0x80, app, 0x11, 0)?;
    let patch = make(0x81, app + 0x800, 0x22, 0)?;
    let name = format!("{}.nca", patch.contents[0].nca_id);
    let valid = [base.clone(), patch.clone()];
    let pair = paired_program(&valid, &name).context("Valid Program pair not selected")?;
    assert_eq!(pair.0.nca_id, base.contents[0].nca_id);
    assert!(paired_program(&[base.clone(), base.clone(), patch.clone()], &name).is_none());
    assert!(paired_program(&[base.clone(), patch.clone(), patch.clone()], &name).is_none());
    assert!(paired_program(&[base.clone(), make(0x81, app + 0x800, 0x22, 1)?], &name).is_none());
    assert!(paired_program(&[base.clone(), make(0x81, app + 0x1800, 0x22, 0)?], &name).is_none());
    let mut multiple = patch.clone();
    multiple.contents.push(base.contents[0].clone());
    assert!(paired_program(&[base, multiple], &name).is_none());
    Ok(())
}

#[cfg(test)]
fn stage530_test_program_meta(
    kind: u8,
    app: u64,
    rows: &[([u8; 32], u64, u8)],
) -> Result<CnmtInfo> {
    let ext = if kind == 0x80 { 16usize } else { 24 };
    let start = 0x20 + ext;
    let mut raw = vec![0u8; start + rows.len() * 0x38 + 32];
    let id = if kind == 0x80 { app } else { app + 0x800 };
    raw[..8].copy_from_slice(&id.to_le_bytes());
    raw[0x0c] = kind;
    raw[0x0e..0x10].copy_from_slice(&(ext as u16).to_le_bytes());
    raw[0x10..0x12].copy_from_slice(&(rows.len() as u16).to_le_bytes());
    raw[0x20..0x28].copy_from_slice(&app.to_le_bytes());
    for (i, (hash, size, offset)) in rows.iter().enumerate() {
        let at = start + i * 0x38;
        raw[at..at + 32].copy_from_slice(hash);
        raw[at + 32..at + 48].copy_from_slice(&hash[..16]);
        raw[at + 48..at + 54].copy_from_slice(&size.to_le_bytes()[..6]);
        raw[at + 54] = 1;
        raw[at + 55] = *offset;
    }
    crate::ops::cnmt::parse_cnmt(&raw, "synthetic.cnmt.nca")
}

#[test]
fn stage507_multiple_programs_match_exact_id_offset() -> Result<()> {
    let app = 0x0100000000020000;
    let b = stage530_test_program_meta(0x80, app, &[([0x11; 32], 16, 0), ([0x22; 32], 16, 3)])?;
    let u = stage530_test_program_meta(0x81, app, &[([0x33; 32], 16, 3), ([0x44; 32], 16, 0)])?;
    let infos = [b.clone(), u.clone()];
    for (p, expected) in [(0, 0x22), (1, 0x11)] {
        let name = format!("{}.nca", u.contents[p].nca_id);
        let (base, patch) =
            paired_program(&infos, &name).context("Missing exact multi-Program pair")?;
        assert_eq!(base.hash, [expected; 32]);
        assert_eq!(patch.hash, u.contents[p].hash);
    }
    let duplicate =
        stage530_test_program_meta(0x80, app, &[([0x11; 32], 16, 3), ([0x22; 32], 16, 3)])?;
    assert!(
        paired_program(
            &[duplicate, u.clone()],
            &format!("{}.nca", u.contents[0].nca_id)
        )
        .is_none()
    );
    let duplicate_id =
        stage530_test_program_meta(0x81, app, &[([0x33; 32], 16, 3), ([0x33; 32], 16, 0)])?;
    assert!(paired_program(&[b, duplicate_id], &format!("{}.nca", u.contents[0].nca_id)).is_none());
    Ok(())
}

#[test]
fn stage503_unverified_compressed_base_never_enters_compatibility_retry() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let f = crate::ops::cnmt::compressed_tests::fixture(temp.path(), false)?;
    let base_hash: [u8; 32] = Sha256::digest(&f.nca).into();
    let patch = temp.path().join("patch.nca");
    fs::write(&patch, b"verified synthetic patch bytes")?;
    let patch_hash: [u8; 32] = Sha256::digest(fs::read(&patch)?).into();
    let app = 0x0100000000020000;
    let infos = [
        stage530_test_program_meta(0x80, app, &[(base_hash, f.nca.len() as u64, 0)])?,
        stage530_test_program_meta(0x81, app, &[(patch_hash, fs::metadata(&patch)?.len(), 0)])?,
    ];
    let name = format!("{}.nca", hex::encode(&patch_hash[..16]));
    let base_name = format!("{}.ncz", hex::encode(&base_hash[..16]));
    let entry = crate::ops::container::list_entries(&f.nsz, true)?
        .into_iter()
        .find(|e| e.name.ends_with(".ncz"))
        .context("Missing fixture NCZ")?;
    let mut malformed = entry.clone();
    malformed.name = base_name.clone();
    malformed.size = 8;
    let mut wrong_size = entry.clone();
    wrong_size.name = base_name;
    let scratch = temp.path().join("scratch");
    fs::create_dir(&scratch)?;
    let out = temp.path().join("output");
    let cancel = AtomicBool::new(false);
    let error = unpack_paired_program(
        &patch,
        &name,
        &f.nsz,
        &[malformed],
        &infos,
        &scratch,
        &out,
        &f.keys,
        &cancel,
    )
    .unwrap_err();
    assert!(pair_retry_blocked(&error));
    let wrong = [
        stage530_test_program_meta(0x80, app, &[(base_hash, f.nca.len() as u64 + 1, 0)])?,
        infos[1].clone(),
    ];
    let error = unpack_paired_program(
        &patch,
        &name,
        &f.nsz,
        &[wrong_size],
        &wrong,
        &scratch,
        &out,
        &f.keys,
        &cancel,
    )
    .unwrap_err();
    assert!(pair_retry_blocked(&error));
    assert!(!out.exists());
    assert_eq!(fs::read_dir(scratch)?.count(), 0);
    assert_eq!(fs::read(patch)?, b"verified synthetic patch bytes");
    assert!(!pair_retry_blocked(&anyhow::anyhow!(
        "unsupported filesystem"
    )));
    Ok(())
}

impl Default for ExtractOptions {
    fn default() -> Self {
        Self {
            selected_names: Vec::new(),
            unpack_nca: true,
        }
    }
}

/// 분해 탭에 표시할 엔트리 목록을 Python판의 정규화 결과와 동일하게 만든다.
/// XCI/XCZ는 secure 계열만 노출하고, 압축 NCA(.ncz)는 사용자가 실제로 받게 될
/// .nca 이름으로 표시한다. `list_entries`가 반환하는 offset은 항상 절대 오프셋이다.
pub fn list_display_entries(
    input: &Path,
    workspace: &Path,
    hactool: &Path,
    prod_keys: &Path,
) -> Result<Vec<ContainerEntry>> {
    fs::create_dir_all(workspace)?;
    let ext = input
        .extension()
        .and_then(|value| value.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let skip_system_partitions = matches!(ext.as_str(), "xci" | "xcz");
    let temp = tempfile::Builder::new()
        .prefix("nsrp_extract_list_")
        .tempdir_in(workspace)?;
    let entries = match discover_game_metadata(
        input,
        temp.path(),
        hactool,
        prod_keys,
        &AtomicBool::new(false),
    ) {
        Ok((entries, _, _)) => entries,
        Err(_) => list_entries(input, skip_system_partitions)?,
    };
    Ok(entries
        .into_iter()
        .map(|mut entry| {
            if entry.name.to_ascii_lowercase().ends_with(".ncz") {
                entry.name = replace_extension(&entry.name, "nca");
            }
            entry
        })
        .collect())
}

pub fn extract(
    input: &Path,
    output_dir: &Path,
    workspace: &Path,
    hactool: &Path,
    prod_keys: &Path,
    options: &ExtractOptions,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(f32),
    log: &mut dyn FnMut(String),
) -> Result<Vec<PathBuf>> {
    if cancel.load(Ordering::Relaxed) {
        bail!("Extraction cancelled");
    }
    // Hold a stable source across metadata discovery and all native extraction.
    let source_guard = crate::atomic_file::open_stable_input(input)?;
    let source_stamp = crate::atomic_file::SourceStamp::capture(&source_guard)?;
    fs::create_dir_all(workspace)?;
    let ext = input
        .extension()
        .and_then(|value| value.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let skip_system_partitions = matches!(ext.as_str(), "xci" | "xcz");
    let metadata_temp = tempfile::Builder::new()
        .prefix("nsrp_extract_metadata_")
        .tempdir_in(workspace)?;
    let (entries, discovered_cnmts) =
        match discover_game_metadata(input, metadata_temp.path(), hactool, prod_keys, cancel) {
            Ok((entries, cnmts, legacy_partition_fallback)) => {
                if legacy_partition_fallback {
                    log(
                        "구형 XCI 파티션 배치 감지: Update/DLC 콘텐츠를 분해 대상에 포함합니다"
                            .to_owned(),
                    );
                }
                (entries, Some(cnmts))
            }
            Err(err) => {
                log(format!(
                    "메타데이터 호환 탐색 경고: {err:#} — 기존 컨테이너 목록으로 분해를 계속합니다"
                ));
                (list_entries(input, skip_system_partitions)?, None)
            }
        };
    let selected: Vec<&ContainerEntry> = if options.selected_names.is_empty() {
        entries.iter().collect()
    } else {
        entries
            .iter()
            .filter(|e| {
                let display_name = if e.name.to_ascii_lowercase().ends_with(".ncz") {
                    replace_extension(&e.name, "nca")
                } else {
                    e.name.clone()
                };
                options
                    .selected_names
                    .iter()
                    .any(|n| n.eq_ignore_ascii_case(&display_name))
            })
            .collect()
    };
    if selected.is_empty() {
        bail!("추출 대상 파일이 없습니다");
    }
    let output_plan = selected
        .iter()
        .map(|entry| ContainerEntry {
            name: if entry.name.to_ascii_lowercase().ends_with(".ncz") {
                replace_extension(&entry.name, "nca")
            } else {
                entry.name.clone()
            },
            offset: entry.offset,
            size: entry.size,
        })
        .collect::<Vec<_>>();
    let total = validate_extraction_plan(input, &output_plan, output_dir, cancel)?.max(1);
    crate::atomic_file::check_stable_input(input, &source_guard, &source_stamp)?;
    if options.unpack_nca {
        let title_keys = prod_keys
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("title.keys");
        match merge_ticket_title_keys(input, &entries, &title_keys, cancel) {
            Ok(count) if count > 0 => log(format!("키 데이터베이스 갱신: {count}개 추가")),
            Ok(_) => {}
            Err(err) => log(format!("키 데이터베이스 갱신 경고: {err:#}")),
        }
    }
    fs::create_dir_all(output_dir)?;

    let has_selected_ncz = selected
        .iter()
        .any(|entry| entry.name.to_ascii_lowercase().ends_with(".ncz"));
    let mut legacy_repair = discovered_cnmts
        .as_deref()
        .map(expected_ncas)
        .transpose()?
        .unwrap_or_default();
    let repair_keys = if has_selected_ncz {
        let cnmt_temp = tempfile::Builder::new()
            .prefix("nsrp_extract_cnmt_")
            .tempdir_in(workspace)?;
        if discovered_cnmts.is_none()
            && let Ok(cnmts) = extract_and_parse_cnmts(
                input,
                &entries,
                cnmt_temp.path(),
                hactool,
                prod_keys,
                cancel,
            )
        {
            legacy_repair = expected_ncas(&cnmts)?;
        }
        // An extracted NCA must remain usable without relying on title keys
        // found only in this PC's local database. As in split, only a ticket
        // included in the input package can authorize changing its header
        // into a Rights ID managed one.
        let mut package_keys = KeySet::load(prod_keys, None)?;
        let mut ticket_reader = BufReader::new(File::open(input)?);
        for entry in entries.iter().filter(|entry| {
            entry.name.to_ascii_lowercase().ends_with(".tik") && entry.size <= 1024 * 1024
        }) {
            if cancel.load(Ordering::Relaxed) {
                bail!("작업이 중단되었습니다");
            }
            ticket_reader.seek(SeekFrom::Start(entry.offset))?;
            let mut ticket = vec![0u8; entry.size as usize];
            ticket_reader.read_exact(&mut ticket)?;
            package_keys.add_ticket_data(&entry.name, &ticket);
        }
        Some(package_keys)
    } else if !legacy_repair.is_empty() {
        // Raw selections also have known independent digests. Keys are
        // optional for exact matching and historical header comparison.
        KeySet::load(prod_keys, None).ok()
    } else {
        None
    };

    // Load keys from their configured paths, without Public or .switch copies.
    let native_keys = if options.unpack_nca {
        KeySet::load_with_local_title_keys(prod_keys).ok()
    } else {
        None
    };
    let mut done = 0u64;
    let mut outputs = Vec::new();
    let mut input_file = BufReader::with_capacity(2 * 1024 * 1024, source_guard);
    let mut scratch = vec![0u8; 2 * 1024 * 1024];

    for entry in &selected {
        if cancel.load(Ordering::Relaxed) {
            bail!("작업이 중단되었습니다");
        }
        let lower = entry.name.to_ascii_lowercase();
        let output_name = if lower.ends_with(".ncz") {
            replace_extension(&entry.name, "nca")
        } else {
            entry.name.clone()
        };
        let output_path = output_dir.join(&output_name);
        let record = legacy_repair.get(&output_name.to_ascii_lowercase());
        let weight = if options.unpack_nca && output_name.to_ascii_lowercase().ends_with(".nca") {
            0.75
        } else {
            1.0
        };
        let base = done;
        let mut member_progress = |cur: u64, inner_total: u64| {
            let fraction = if inner_total == 0 {
                1.0
            } else {
                (cur as f64 / inner_total as f64).clamp(0.0, 1.0)
            };
            progress(
                (((base as f64 + entry.size as f64 * fraction * weight) / total as f64) * 0.99)
                    as f32,
            );
        };
        if lower.ends_with(".ncz") {
            // A corrupted/truncated NCZ must never leave a partially
            // reconstructed NCA at the user-visible destination. Keep the
            // streamed output in the same-volume temporary file and publish
            // it only after the decoder and the buffered writer succeed.
            let prepared = prepare_verified_ncz_region(
                &mut input_file,
                entry.offset,
                entry.size,
                record,
                cancel,
            )?;
            let decoded_size = prepared.size();
            crate::disk_space::ensure_disk_space(output_dir, decoded_size)?;
            let mut staged = tempfile::Builder::new()
                .prefix("nsrp_ncz_extract_")
                .tempfile_in(output_dir)?;
            let capacity = if prepared.prefer_direct_materialization() {
                0
            } else {
                decoded_size.clamp(1, 2 * 1024 * 1024) as usize
            };
            let decoded = {
                let mut out = BufWriter::with_capacity(capacity, staged.as_file_mut());
                let decoded = restore_prepared_ncz_region(
                    &mut input_file,
                    prepared,
                    &mut out,
                    cancel,
                    &mut member_progress,
                )?;
                out.flush()?;
                decoded
            };
            ensure!(
                decoded == decoded_size && staged.as_file().metadata()?.len() == decoded_size,
                "Extracted NCZ length differs from preflight"
            );
            if let Some(record) = record {
                let result = verify_decoded_ncz(
                    &mut input_file,
                    entry.offset,
                    entry.size,
                    staged.as_file_mut(),
                    0,
                    decoded,
                    record,
                    repair_keys.as_ref(),
                    cancel,
                )?;
                if result != NczVerification::Exact {
                    log(format!(
                        "Verified historical NCZ: {output_name} ({result:?})"
                    ));
                }
                if !options.unpack_nca
                    && let (Some(title_id), Some(keys)) =
                        (record.title_id.as_deref(), repair_keys.as_ref())
                    && !keys.title.is_empty()
                    && crate::formats::nca::restore_legacy_rights_header_region_cancelable(
                        staged.path(),
                        0,
                        decoded,
                        title_id,
                        &record.hash,
                        keys,
                        cancel,
                    )?
                {
                    log(format!(
                        "Verified historical NCZ header restored: {output_name}"
                    ));
                }
            }
            staged.as_file().sync_all()?;
            crate::atomic_file::check_stable_input(input, input_file.get_ref(), &source_stamp)?;
            check_extraction_destination(input, &output_path)?;
            ensure!(!cancel.load(Ordering::Relaxed), "Extraction cancelled");
            staged.persist(&output_path)?;
        } else {
            let result = copy_region_atomic_verified(
                &mut input_file,
                entry.offset,
                entry.size,
                &output_path,
                &mut scratch,
                record,
                repair_keys.as_ref(),
                cancel,
                &mut member_progress,
                |reader| {
                    crate::atomic_file::check_stable_input(input, reader.get_ref(), &source_stamp)?;
                    check_extraction_destination(input, &output_path)
                },
            )?;
            if let Some(result) = result
                && result != NczVerification::Exact
            {
                log(format!(
                    "Verified historical raw NCA: {output_name} ({result:?})"
                ));
            }
        }
        log(format!("추출: {output_name}"));
        outputs.push(output_path.clone());

        if options.unpack_nca && output_name.to_ascii_lowercase().ends_with(".nca") {
            let unpack_temp = tempfile::Builder::new()
                .prefix("nsrp_native_nca_")
                .tempdir_in(workspace)?;
            let unpack_dir = unpack_temp.path().join("unpacked");
            fs::create_dir_all(&unpack_dir)?;
            let mut manual_base = None;
            let mut program_base = None;
            let mut integrity_error = None;
            let mut native_error = None;
            let native_result = native_keys.as_ref().and_then(|keys| {
                match native_fs::unpack_nca(&output_path, &unpack_dir, keys, cancel) {
                    Ok(stats) if stats.total() > 0 && unpack_has_output(&unpack_dir) => Some(stats),
                    Err(error) if crate::integrity::is_mismatch(&error) => {
                        integrity_error = Some(error);
                        None
                    }
                    result => {
                        native_error = Some(match result {
                            Err(error) => error,
                            Ok(_) => {
                                anyhow::anyhow!("Native extraction produced no complete filesystem")
                            }
                        });
                        // An incomplete native attempt must never mingle
                        // with another native strategy.
                        let _ = fs::remove_dir_all(&unpack_dir);
                        fs::create_dir_all(&unpack_dir).ok()?;
                        if let Some(cnmts) = discovered_cnmts.as_deref() {
                            match unpack_paired_program(
                                &output_path,
                                &output_name,
                                input,
                                &entries,
                                cnmts,
                                unpack_temp.path(),
                                &unpack_dir,
                                keys,
                                cancel,
                            ) {
                                Ok(Some((stats, matched))) => {
                                    program_base = Some(matched);
                                    return Some(stats);
                                }
                                Err(error) if pair_retry_blocked(&error) => {
                                    integrity_error = Some(error);
                                    return None;
                                }
                                Err(error) => {
                                    log(format!(
                                        "Native Program pair extraction not available: {error:#}"
                                    ));
                                    let _ = fs::remove_dir_all(&unpack_dir);
                                    fs::create_dir_all(&unpack_dir).ok()?;
                                }
                                Ok(None) => {}
                            }
                        }
                        match native_fs::unpack_patched_manual_from_package(
                            &output_path,
                            input,
                            &entries,
                            unpack_temp.path(),
                            &unpack_dir,
                            keys,
                            cancel,
                        ) {
                            Ok((stats, matched_base)) => {
                                manual_base = Some(matched_base);
                                Some(stats)
                            }
                            Err(error) if crate::integrity::is_mismatch(&error) => {
                                integrity_error = Some(error);
                                None
                            }
                            Err(_) => None,
                        }
                    }
                }
            });
            if let Some(stats) = native_result
                && stats.total() > 0
                && unpack_has_output(&unpack_dir)
            {
                crate::atomic_file::check_stable_input(input, input_file.get_ref(), &source_stamp)?;
                check_extraction_destination(input, &output_path)?;
                publish_unpacked_tree(&unpack_dir, &output_path, cancel)?;
                outputs.pop();
                outputs.push(output_path.clone());
                if let Some(base) = program_base {
                    log(format!(
                        "Native paired Program BKTR extraction complete: {output_name} (base {base}, RomFS {}, ExeFS {})",
                        stats.romfs_files, stats.pfs0_files
                    ));
                } else if let Some(base) = manual_base {
                    log(format!(
                        "BKTR 매뉴얼 네이티브 추출 완료: {output_name} (검증된 원본 {base}, RomFS {}개)",
                        stats.romfs_files,
                    ));
                } else {
                    log(format!(
                        "NCA 네이티브 내부 추출 완료: {output_name} (RomFS {}개 / PartitionFS {}개)",
                        stats.romfs_files, stats.pfs0_files
                    ));
                }
                done += entry.size;
                progress((done as f64 / total as f64 * 0.99) as f32);
                continue;
            }
            // Native-only: retain the verified raw NCA if its filesystem
            // cannot be completely extracted. No second process or
            // unauthenticated partial output is permitted.
            ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
            let _ = fs::remove_dir_all(&unpack_dir);
            let detail = if let Some(error) = integrity_error {
                format!("Native input verification failed; compatibility retry refused: {error:#}")
            } else if let Some(error) = native_error {
                format!("Native NCA extraction failed: {error:#}")
            } else {
                "Native NCA extraction failed; required keys or supported layout unavailable"
                    .to_owned()
            };
            if lower.ends_with(".ncz")
                && let (Some(record), Some(keys)) = (
                    legacy_repair.get(&output_name.to_ascii_lowercase()),
                    repair_keys.as_ref(),
                )
                && let Some(title_id) = record.title_id.as_deref()
                && !keys.title.is_empty()
                && crate::formats::nca::restore_legacy_rights_header_region_cancelable(
                    &output_path,
                    0,
                    fs::metadata(&output_path)?.len(),
                    title_id,
                    &record.hash,
                    keys,
                    cancel,
                )?
            {
                log(format!("레거시 NCZ rights 헤더 복원: {output_name}"));
            }
            log(format!(
                "NCA 내부 추출 경고: {output_name} — {}",
                detail.lines().next().unwrap_or("분해 결과 없음")
            ));
        }
        done += entry.size;
        progress((done as f64 / total as f64 * 0.99) as f32);
    }
    crate::atomic_file::check_stable_input(input, input_file.get_ref(), &source_stamp)?;
    ensure!(!cancel.load(Ordering::Relaxed), "Extraction cancelled");
    progress(1.0);
    ensure!(!cancel.load(Ordering::Relaxed), "Extraction cancelled");
    Ok(outputs)
}

fn unpack_has_output(unpack_dir: &Path) -> bool {
    [
        "romfs",
        "exefs",
        "section0",
        "section1",
        "section2",
        "section3",
        "romfs-section0",
        "romfs-section1",
        "romfs-section2",
        "romfs-section3",
    ]
    .iter()
    .map(|name| unpack_dir.join(name))
    .any(|path| {
        path.is_dir()
            && walkdir::WalkDir::new(path)
                .follow_links(false)
                .into_iter()
                .filter_map(Result::ok)
                .any(|entry| entry.file_type().is_file())
    })
}

fn merge_ticket_title_keys(
    input: &Path,
    entries: &[ContainerEntry],
    title_keys_path: &Path,
    cancel: &AtomicBool,
) -> Result<usize> {
    let _ = sanitize_title_keys_file(title_keys_path)?;
    let mut keys = if title_keys_path.is_file() {
        parse_key_file(title_keys_path, true).with_context(|| {
            format!(
                "기존 title.keys를 해석하지 못해 자동 병합을 중단합니다: {}",
                title_keys_path.display()
            )
        })?
    } else {
        std::collections::HashMap::new()
    };
    let mut reader = BufReader::with_capacity(1024 * 1024, File::open(input)?);
    let mut added = 0usize;
    for entry in entries.iter().filter(|entry| {
        entry.name.to_ascii_lowercase().ends_with(".tik") && entry.size <= 1024 * 1024
    }) {
        if cancel.load(Ordering::Relaxed) {
            bail!("작업이 중단되었습니다");
        }
        let rights_id = entry
            .name
            .rsplit_once('.')
            .map(|(stem, _)| stem)
            .unwrap_or(&entry.name);
        if rights_id.len() != 32 || !rights_id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            continue;
        }
        if entry.size < 0x190 {
            continue;
        }
        reader.seek(SeekFrom::Start(entry.offset + 0x180))?;
        let mut title_key = [0u8; 16];
        reader.read_exact(&mut title_key)?;
        if title_key.iter().all(|&byte| byte == 0) {
            continue;
        }
        let id = rights_id.to_ascii_uppercase();
        if let std::collections::hash_map::Entry::Vacant(slot) = keys.entry(id) {
            slot.insert(title_key.to_vec());
            added += 1;
        }
    }
    if added == 0 {
        return Ok(0);
    }
    if let Some(parent) = title_keys_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let sorted = keys.into_iter().collect::<BTreeMap<_, _>>();
    let mut text = String::new();
    for (rights_id, key) in sorted {
        if rights_id.len() == 32 && key.len() == 16 {
            text.push_str(&format!("{rights_id} = {}\n", hex::encode_upper(key)));
        }
    }
    write_atomic(title_keys_path, text.as_bytes())
        .with_context(|| format!("title.keys 저장 실패: {}", title_keys_path.display()))?;
    Ok(added)
}

#[cfg(test)]
fn copy_region<R: Read + Seek>(
    reader: &mut R,
    offset: u64,
    size: u64,
    output: &Path,
    cancel: &AtomicBool,
) -> Result<()> {
    let mut scratch = vec![0u8; 2 * 1024 * 1024];
    copy_region_atomic(reader, offset, size, output, &mut scratch, cancel)
}

/// Convert the complete raw extraction into a directory without deleting
/// that raw file before the replacement tree is ready on the same volume.
fn publish_unpacked_tree(src: &Path, dst: &Path, cancel: &AtomicBool) -> Result<()> {
    publish_unpacked_tree_with(src, dst, cancel, |tree, target| fs::rename(tree, target))
}

fn publish_unpacked_tree_with<F>(
    src: &Path,
    dst: &Path,
    cancel: &AtomicBool,
    publish: F,
) -> Result<()>
where
    F: FnOnce(&Path, &Path) -> std::io::Result<()>,
{
    ensure!(!cancel.load(Ordering::Relaxed), "Extraction cancelled");
    let parent = dst.parent().context("Unpacked output parent missing")?;
    let old_meta = fs::symlink_metadata(dst)?;
    ensure!(
        old_meta.is_file() && !old_meta.file_type().is_symlink(),
        "Raw extraction output is not a regular file"
    );

    let mut entries = Vec::new();
    let mut files = 0usize;
    let mut total = 0u64;
    for entry in walkdir::WalkDir::new(src).follow_links(false) {
        ensure!(!cancel.load(Ordering::Relaxed), "Extraction cancelled");
        let entry = entry?;
        let meta = fs::symlink_metadata(entry.path())?;
        ensure!(
            !meta.file_type().is_symlink() && (meta.is_file() || meta.is_dir()),
            "Unsupported unpacked tree entry"
        );
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            ensure!(
                meta.file_attributes() & 0x400 == 0,
                "Unpacked tree contains a reparse point"
            );
        }
        let relative = entry.path().strip_prefix(src)?.to_path_buf();
        if relative.as_os_str().is_empty() {
            ensure!(meta.is_dir(), "Unpacked tree root is not a directory");
            continue;
        }
        let name = entry
            .file_name()
            .to_str()
            .context("Unpacked name is not UTF-8")?;
        crate::formats::name::validate_container_filename(name)?;
        if meta.is_file() {
            files += 1;
            total = total
                .checked_add(meta.len())
                .context("Unpacked tree size overflow")?;
        }
        ensure!(
            entries.len() < 200_000,
            "Unpacked tree entry limit exceeded"
        );
        entries.push((relative, meta.is_dir(), meta.len()));
    }
    ensure!(files > 0, "Unpacked tree has no regular files");

    let stage = tempfile::Builder::new()
        .prefix("nsrp_unpack_publish_")
        .tempdir_in(parent)?;
    let tree = stage.path().join("tree");
    // The usual same-volume path is one rename, not a second full copy.
    if fs::rename(src, &tree).is_err() {
        crate::disk_space::ensure_disk_space(parent, total)?;
        fs::create_dir(&tree)?;
        let mut scratch = vec![0u8; 2 * 1024 * 1024];
        for (relative, directory, size) in &entries {
            ensure!(!cancel.load(Ordering::Relaxed), "Extraction cancelled");
            let target = tree.join(relative);
            if *directory {
                fs::create_dir(&target)?;
            } else {
                let mut input = File::open(src.join(relative))?;
                ensure!(
                    input.metadata()?.len() == *size,
                    "Unpacked source changed before copy"
                );
                copy_region_atomic(&mut input, 0, *size, &target, &mut scratch, cancel)?;
                ensure!(
                    input.metadata()?.len() == *size,
                    "Unpacked source changed during copy"
                );
            }
        }
    }
    ensure!(!cancel.load(Ordering::Relaxed), "Extraction cancelled");
    let backup = stage.path().join("previous.nca");
    fs::rename(dst, &backup).context("Cannot preserve raw extraction before publication")?;
    if let Err(error) = publish(&tree, dst) {
        // Never discard the only preserved raw file even if another writer
        // has occupied the destination and prevents rollback.
        if !dst.exists() && fs::rename(&backup, dst).is_ok() {
            return Err(error).context("Unpacked tree publication failed; raw extraction restored");
        }
        let kept = stage.keep();
        bail!(
            "Unpacked tree publication failed: {error}; raw extraction preserved at {}",
            kept.join("previous.nca").display()
        );
    }
    Ok(())
}

fn stem(name: &str) -> &str {
    name.rsplit_once('.').map(|p| p.0).unwrap_or(name)
}
fn replace_extension(name: &str, ext: &str) -> String {
    format!("{}.{}", stem(name), ext)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::formats::pfs0::build_from_paths;

    #[test]
    fn stage8752_mixed_member_extraction_progress_never_regresses() -> Result<()> {
        use crate::formats::ncz::{ENC_NONE, NCZ_HEADER_SIZE, NczSection, build_streaming};
        let temp = tempfile::tempdir()?;
        let raw = vec![0x42; NCZ_HEADER_SIZE + 64 * 1024];
        let raw_path = temp.path().join("raw.bin");
        fs::write(&raw_path, &raw)?;
        let ncz = temp.path().join("data.ncz");
        fs::write(
            &ncz,
            build_streaming(
                &raw[..NCZ_HEADER_SIZE],
                &raw[NCZ_HEADER_SIZE..],
                &[NczSection {
                    offset: NCZ_HEADER_SIZE as u64,
                    size: (raw.len() - NCZ_HEADER_SIZE) as u64,
                    crypto_type: ENC_NONE,
                    crypto_key: [0; 16],
                    crypto_counter: [0; 16],
                }],
                3,
            )?,
        )?;
        let package = temp.path().join("source.nsz");
        build_from_paths(
            &[
                ("first.bin".into(), raw_path),
                ("second.ncz".into(), ncz.clone()),
                ("third.ncz".into(), ncz),
            ],
            &package,
        )?;
        let prod = temp.path().join("prod.keys");
        fs::write(
            &prod,
            b"# synthetic test; no production keys
",
        )?;
        let output = temp.path().join("out");
        let cancel = AtomicBool::new(false);
        let mut reports = Vec::new();
        let outputs = extract(
            &package,
            &output,
            &temp.path().join("work"),
            &temp.path().join("missing-helper"),
            &prod,
            &ExtractOptions {
                selected_names: Vec::new(),
                unpack_nca: false,
            },
            &cancel,
            &mut |p| reports.push(p),
            &mut |_| {},
        )?;
        assert_eq!(outputs.len(), 3);
        assert_eq!(fs::read(output.join("first.bin"))?, raw);
        assert_eq!(fs::read(output.join("second.nca"))?, raw);
        assert_eq!(fs::read(output.join("third.nca"))?, raw);
        assert!(reports.len() >= 4);
        assert!(
            reports
                .iter()
                .all(|p| p.is_finite() && (0.0..=1.0).contains(p))
        );
        assert!(
            reports.windows(2).all(|p| p[0] <= p[1]),
            "Progress regressed: {reports:?}"
        );
        assert_eq!(reports.last(), Some(&1.0));
        Ok(())
    }

    #[test]
    fn stage4234_indexed_native_outputs_are_recognized() -> Result<()> {
        let temp = tempfile::tempdir()?;
        for name in [
            "section1",
            "section2",
            "section3",
            "romfs-section0",
            "romfs-section1",
            "romfs-section2",
            "romfs-section3",
        ] {
            let dir = temp.path().join(name);
            fs::create_dir(&dir)?;
            assert!(!unpack_has_output(temp.path()));
            fs::write(dir.join("file"), b"verified")?;
            assert!(unpack_has_output(temp.path()));
            fs::remove_dir_all(dir)?;
        }
        fs::create_dir(temp.path().join("unknown"))?;
        fs::write(temp.path().join("unknown/file"), b"unrecognized")?;
        assert!(!unpack_has_output(temp.path()));
        Ok(())
    }

    #[test]
    fn stage229_unpacked_tree_preserves_raw_output_on_publication_failure() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let raw = temp.path().join("fixture.nca");
        let unpack = temp.path().join("unpacked");
        fs::write(&raw, b"complete raw extraction")?;
        fs::create_dir_all(unpack.join("romfs/nested"))?;
        assert!(!unpack_has_output(&unpack));
        fs::write(unpack.join("romfs/nested/hello.txt"), b"hello")?;
        assert!(unpack_has_output(&unpack));
        let cancel = AtomicBool::new(false);
        let err = publish_unpacked_tree_with(&unpack, &raw, &cancel, |_, _| {
            Err(std::io::Error::other("injected publish failure"))
        });
        assert!(err.is_err());
        assert_eq!(fs::read(&raw)?, b"complete raw extraction");
        assert_eq!(fs::read_dir(temp.path())?.count(), 1);
        fs::create_dir_all(unpack.join("exefs"))?;
        fs::write(unpack.join("exefs/main"), b"synthetic")?;
        publish_unpacked_tree(&unpack, &raw, &cancel)?;
        assert_eq!(fs::read(raw.join("exefs/main"))?, b"synthetic");
        assert!(!unpack.exists());
        assert_eq!(fs::read_dir(temp.path())?.count(), 1);
        Ok(())
    }

    #[test]
    fn stage229_unpacked_tree_retains_backup_if_rollback_is_blocked() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let raw = temp.path().join("fixture.nca");
        let unpack = temp.path().join("unpacked");
        fs::write(&raw, b"original")?;
        fs::create_dir_all(unpack.join("romfs"))?;
        fs::write(unpack.join("romfs/file"), b"complete tree")?;
        assert!(
            publish_unpacked_tree_with(&unpack, &raw, &AtomicBool::new(false), |_, target| {
                fs::write(target, b"other writer")?;
                Err(std::io::Error::other("injected collision"))
            })
            .is_err()
        );
        assert_eq!(fs::read(&raw)?, b"other writer");
        let recovery = fs::read_dir(temp.path())?
            .filter_map(|entry| entry.ok())
            .find(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with("nsrp_unpack_publish_")
            })
            .context("Missing retained rollback directory")?;
        assert_eq!(fs::read(recovery.path().join("previous.nca"))?, b"original");
        assert_eq!(
            fs::read(recovery.path().join("tree/romfs/file"))?,
            b"complete tree"
        );
        Ok(())
    }

    #[test]
    #[ignore = "independent compact synthetic sparse NCA"]
    fn stage428_general_extract_compact_sparse_without_helper() -> Result<()> {
        let root = std::env::current_dir()?.join("_qa/stage426_compact_sparse");
        let temp = tempfile::tempdir()?;
        let prod = temp.path().join("prod.keys");
        fs::copy(root.join("synthetic.keys"), &prod)?;
        let helper = temp.path().join("hactoolnet.exe");
        fs::write(&helper, b"not executable; native must succeed")?;
        let source = root.join("compact.nca");
        let package = temp.path().join("fixture.nsp");
        crate::formats::pfs0::build_from_paths(&[("fixture.nca".into(), source)], &package)?;
        let out = temp.path().join("output");
        let result = extract(
            &package,
            &out,
            &temp.path().join("work"),
            &helper,
            &prod,
            &ExtractOptions::default(),
            &AtomicBool::new(false),
            &mut |_| {},
            &mut |_| {},
        )?;
        assert!(!result.is_empty());
        let expected = fs::read(root.join("libhac/a.txt"))?;
        let mut matches = 0;
        for file in walkdir::WalkDir::new(&out).follow_links(false) {
            let file = file?;
            if file.file_type().is_file() && file.file_name() == "a.txt" {
                assert_eq!(fs::read(file.path())?, expected);
                matches += 1;
            }
        }
        assert_eq!(matches, 1);
        assert_eq!(fs::read(&helper)?, b"not executable; native must succeed");
        println!("STAGE428_GENERAL_EXTRACT compact_sparse=true helper_required=false");
        Ok(())
    }

    #[test]
    #[ignore = "independent Stage334 synthetic plain metadata fixture"]
    fn stage398_general_extract_keeps_raw_after_integrity_failure() -> Result<()> {
        let reference = std::env::current_dir()?.join("_qa/stage334_metadata_edit_reference");
        let root = tempfile::tempdir()?;
        let prod = root.path().join("prod.keys");
        fs::copy(reference.join("synthetic.keys"), &prod)?;
        let mut bytes = fs::read(reference.join("plain_clear_header.nca"))?;
        bytes[0x408] ^= 1;
        let source = root.path().join("bad.nca");
        fs::write(&source, &bytes)?;
        let package = root.path().join("synthetic.nsp");
        crate::formats::pfs0::build_from_paths(&[("bad.nca".into(), source.clone())], &package)?;
        let tool = root.path().join("hactoolnet.exe");
        fs::write(&tool, b"not an executable")?;
        let out = root.path().join("output");
        let mut logs = Vec::new();
        extract(
            &package,
            &out,
            &root.path().join("work"),
            &tool,
            &prod,
            &ExtractOptions::default(),
            &AtomicBool::new(false),
            &mut |_| {},
            &mut |line| logs.push(line),
        )?;
        assert_eq!(fs::read(out.join("bad.nca"))?, bytes);
        assert!(
            logs.iter()
                .any(|l| l.contains("compatibility retry refused"))
        );
        assert_eq!(fs::read(&source)?, bytes);
        assert_eq!(fs::read(&tool)?, b"not an executable");
        println!("STAGE398_EXTRACT_GUARD raw_preserved=true fallback_refused=true");
        Ok(())
    }

    #[test]
    fn stage73_truncated_extract_preserves_completed_destination() -> Result<()> {
        let root = tempfile::tempdir()?;
        let dest = root.path().join("existing.nca");
        fs::write(&dest, b"verified old complete NCA")?;
        let mut source = std::io::Cursor::new(b"short".to_vec());
        assert!(copy_region(&mut source, 0, 500, &dest, &AtomicBool::new(false),).is_err());
        assert_eq!(fs::read(&dest)?, b"verified old complete NCA");
        Ok(())
    }

    #[test]
    #[ignore = "Requires local authorized NSZ fixture and empty QA extraction directory"]
    fn stage71_real_ticketless_ncz_extract_keeps_bootable_header() -> Result<()> {
        use anyhow::{Context, ensure};
        let input = PathBuf::from(
            std::env::var_os("NSRP_CONVERT_QA_INPUT").context("Missing NSZ QA fixture")?,
        );
        let output = PathBuf::from(
            std::env::var_os("NSRP_EXTRACT_QA_OUTPUT").context("Missing QA extraction folder")?,
        );
        let resources = PathBuf::from(
            std::env::var_os("NSRP_MERGE_QA_RESOURCES").context("Missing resources")?,
        );
        let prod_keys =
            PathBuf::from(std::env::var_os("NSRP_MERGE_QA_KEYS").context("Missing keys")?);
        ensure!(
            !output.exists(),
            "Never overwrite an existing QA extraction"
        );
        let tmp = tempfile::tempdir()?;
        let cancel = AtomicBool::new(false);
        let (entries, cnmts, _) = discover_game_metadata(
            &input,
            tmp.path(),
            &resources.join("bin/hactool.exe"),
            &prod_keys,
            &cancel,
        )?;
        let base = cnmts
            .iter()
            .find(|info| info.meta_type == crate::ops::cnmt::ContentMetaType::Base)
            .context("Missing base title")?;
        let program = base
            .contents
            .iter()
            .max_by_key(|entry| entry.size)
            .context("Missing base content")?;
        let name = format!("{}.nca", program.nca_id);
        let entry = crate::ops::cnmt::resolve_content_entry(&entries, &name)
            .context("Missing compressed program")?;
        ensure!(entry.name.to_ascii_lowercase().ends_with(".ncz"));
        let mut source = File::open(&input)?;
        source.seek(SeekFrom::Start(entry.offset))?;
        let mut source_head = vec![0u8; crate::formats::nca::NCA_XTS_HEADER_SIZE];
        source.read_exact(&mut source_head)?;
        let outputs = extract(
            &input,
            &output,
            tmp.path(),
            &resources.join("bin/hactool.exe"),
            &prod_keys,
            &ExtractOptions {
                selected_names: vec![name],
                unpack_nca: false,
            },
            &cancel,
            &mut |_| {},
            &mut |message| println!("{message}"),
        )?;
        ensure!(outputs.len() == 1, "Unexpected extracted file count");
        let mut result_head = vec![0u8; crate::formats::nca::NCA_XTS_HEADER_SIZE];
        File::open(&outputs[0])?.read_exact(&mut result_head)?;
        ensure!(
            source_head == result_head,
            "Ticketless NCZ extraction must preserve its decryptable NCA header"
        );
        println!(
            "STAGE71_EXTRACT_PASS bytes={} header_unchanged=true output={}",
            fs::metadata(&outputs[0])?.len(),
            outputs[0].display()
        );
        Ok(())
    }

    #[test]
    fn display_entries_use_absolute_offsets_and_normalized_nca_names() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let payload = temp.path().join("payload.bin");
        fs::write(&payload, b"compressed-placeholder")?;
        let package = temp.path().join("sample.nsz");
        build_from_paths(&[("0123456789abcdef.ncz".to_owned(), payload)], &package)?;

        let entries = list_display_entries(
            &package,
            temp.path(),
            &temp.path().join("hactool.exe"),
            &temp.path().join("prod.keys"),
        )?;
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "0123456789abcdef.nca");
        let index = crate::formats::pfs0::Pfs0Index::parse(&package)?;
        assert_eq!(
            entries[0].offset,
            index.data_start + index.entries[0].offset
        );
        Ok(())
    }

    #[test]
    fn tickets_are_merged_into_title_keys_for_internal_extract() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let rights_id = "01001234567890000000000000000001";
        let ticket = temp.path().join("ticket.bin");
        let mut ticket_data = vec![0u8; 0x200];
        ticket_data[0x180..0x190].copy_from_slice(&[0x5A; 16]);
        fs::write(&ticket, ticket_data)?;
        let package = temp.path().join("sample.nsp");
        build_from_paths(&[(format!("{rights_id}.tik"), ticket)], &package)?;
        let entries = list_entries(&package, false)?;
        let title_keys = temp.path().join("title.keys");
        let cancel = AtomicBool::new(false);
        assert_eq!(
            merge_ticket_title_keys(&package, &entries, &title_keys, &cancel)?,
            1
        );
        let text = fs::read_to_string(&title_keys)?;
        assert!(text.contains(rights_id));
        assert!(text.contains("5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A"));
        assert_eq!(
            merge_ticket_title_keys(&package, &entries, &title_keys, &cancel)?,
            0
        );
        Ok(())
    }
}
