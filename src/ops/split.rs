use crate::{
    atomic_file::{SourceStamp, check_stable_input, open_stable_input},
    formats::pfs0::{Pfs0Index, build_from_sized_streams},
    keys::KeySet,
    ops::{
        cnmt::{
            CnmtContent, ContentMetaType, discover_game_metadata_for_split,
            get_title_from_control_nca, may_omit_absent_delta, select_latest_by_title,
        },
        container::ContainerEntry,
        ncz_integrity::{
            ExpectedNca, copy_raw_member_verified, expected_ncas, materialize_entry_verified,
        },
    },
};
use anyhow::{Context, Result, bail, ensure};
use std::{
    fs::{self, File},
    io::{BufReader, Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

pub fn split_package(
    input: &Path,
    output_dir: &Path,
    hactool: &Path,
    prod_keys: &Path,
    use_game_title: bool,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(f32),
    log: &mut dyn FnMut(String),
) -> Result<Vec<PathBuf>> {
    ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
    let mut source = BufReader::with_capacity(2 * 1024 * 1024, open_stable_input(input)?);
    let stamp = SourceStamp::capture(source.get_ref())?;
    fs::create_dir_all(output_dir)?;
    let original_stem = input
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("Split");
    let temp = crate::workspace::temp_workspace("nsrp_split_")?;
    let (entries, discovered_cnmts, legacy_partition_fallback) = discover_game_metadata_for_split(
        input,
        &temp.path().join("metadata"),
        hactool,
        prod_keys,
        cancel,
        log,
    )?;
    check_stable_input(input, source.get_ref(), &stamp)?;
    if legacy_partition_fallback {
        log("구형 XCI 파티션 배치 감지: 전체 파티션에서 게임 메타데이터를 재탐색합니다".to_owned());
    }
    // A split NSP must be usable on its own. Never reconstruct a retail
    // Rights ID merely to match a CNMT hash when the original package has no
    // matching ticket: the resulting NSP would require an unavailable
    // external title key (Eden loader error 0007-0012).
    let repair_keys = KeySet::load(prod_keys, None)?;
    let expected = expected_ncas(&discovered_cnmts)?;
    let ticketless = !entries
        .iter()
        .any(|entry| crate::formats::name::ends_with_ascii_case(&entry.name, ".tik"));
    let mut cnmts = select_latest_by_title(&discovered_cnmts);
    cnmts.sort_by_key(|c| (meta_order(c.meta_type), c.title_id.clone()));
    if cnmts.is_empty() {
        bail!("분할 가능한 CNMT가 없습니다");
    }
    // Never delete an earlier split directory before parsing the new input.
    // Build the entire result in a private, same-volume folder and publish it
    // only after every NSP passes its PFS0 validation. An existing folder may
    // contain user-modified files, so repeat splits use [Split 2], [Split 3]...
    // instead of destructively replacing [Split].
    let staged_output = tempfile::Builder::new()
        .prefix("nsrp_split_publish_")
        .tempdir_in(output_dir)?;
    progress(0.15);

    let default_name = input
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("Split");
    let mut display_name = sanitize_filename(default_name);
    if use_game_title
        && let Some(base) = cnmts
            .iter()
            .filter(|c| c.meta_type == ContentMetaType::Base)
            .max_by_key(|c| c.version)
        && let Some(control_name) = base.control_nca_name()
        && let Some(entry) = resolve_unique_entry(&entries, &control_name)?
    {
        let control_path = temp.path().join("control.nca");
        materialize_entry_verified(
            input,
            entry,
            &control_path,
            expected.get(&control_name.to_ascii_lowercase()),
            Some(&repair_keys),
            cancel,
        )?;
        if let Ok(Some(title)) = get_title_from_control_nca(
            &control_path,
            hactool,
            prod_keys,
            &temp.path().join("title"),
            cancel,
        ) {
            let clean = sanitize_filename(&title);
            if !clean.is_empty() {
                display_name = clean;
            }
        }
    }
    progress(0.25);

    let mut output_names = Vec::new();
    let mut scratch = vec![0; 2 * 1024 * 1024];
    let mut direct_bytes = 0u64;
    let mut verified_raw_count = 0usize;
    let mut unverified_content_count = 0usize;
    for (game_index, info) in cnmts.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            bail!("작업이 중단되었습니다");
        }
        check_stable_input(input, source.get_ref(), &stamp)?;
        // Release each package's NCZ scratch immediately after building its
        // output; raw members never occupy a separate temporary file.
        let stage = tempfile::Builder::new()
            .prefix("nsrp_split_content_")
            .tempdir_in(temp.path())?;
        let mut members = Vec::<SplitMember<'_>>::new();
        let mut package_keys = repair_keys.clone();
        let tid_prefix = info.title_id[..16.min(info.title_id.len())].to_ascii_lowercase();
        let extras = entries
            .iter()
            .filter(|e| {
                let n = e.name.to_ascii_lowercase();
                (n.ends_with(".tik") || n.ends_with(".cert")) && n.starts_with(&tid_prefix)
            })
            .collect::<Vec<_>>();
        for entry in &extras {
            if entry.name.to_ascii_lowercase().ends_with(".tik") && entry.size <= 1024 * 1024 {
                check_member_extent(entry, source.get_ref().metadata()?.len())?;
                source.seek(SeekFrom::Start(entry.offset))?;
                let mut ticket = vec![0; entry.size as usize];
                source.read_exact(&mut ticket)?;
                package_keys.add_ticket_data(&entry.name, &ticket);
            }
        }

        let meta_entry = resolve_unique_entry(&entries, &info.cnmt_nca_name)?
            .with_context(|| format!("Missing CNMT NCA: {}", info.cnmt_nca_name))?;
        let meta_record = expected.get(&info.cnmt_nca_name.to_ascii_lowercase());
        members.push(plan_split_member(
            input,
            meta_entry,
            &info.cnmt_nca_name,
            stage.path().join("meta.nca"),
            meta_record,
            &repair_keys,
            cancel,
        )?);

        let mut preserved_ticketless_ncz = 0usize;
        for (content_index, content) in info.contents.iter().enumerate() {
            ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
            let wanted = format!("{}.nca", content.nca_id);
            let Some(entry) = resolve_split_content(&entries, content, info.meta_type, ticketless)?
            else {
                log(format!(
                    "Split: absent optional CNMT delta fragment {wanted} (type 6); original CNMT preserved"
                ));
                continue;
            };
            let record = expected.get(&wanted.to_ascii_lowercase());
            if record.is_none() {
                unverified_content_count += 1;
            }
            let member = plan_split_member(
                input,
                entry,
                &wanted,
                stage.path().join(format!("content_{content_index}.nca")),
                record,
                &repair_keys,
                cancel,
            )?;
            ensure!(
                content.size == 0 || member.size == content.size,
                "Split content size mismatch: {wanted}"
            );
            if let SplitSource::Staged(path) = &member.source {
                if package_keys.title.is_empty() {
                    preserved_ticketless_ncz += 1;
                } else if crate::formats::nca::restore_legacy_rights_header_region_cancelable(
                    path,
                    0,
                    member.size,
                    &info.title_id,
                    &content.hash,
                    &package_keys,
                    cancel,
                )? {
                    log(format!(
                        "Historical NCZ header restored using package ticket: {wanted}"
                    ));
                }
            }
            members.push(member);
        }
        if preserved_ticketless_ncz > 0 {
            log(format!(
                "Preserving {preserved_ticketless_ncz} NCZ headers without package tickets: {}",
                info.title_id
            ));
        }
        for entry in extras {
            members.push(SplitMember {
                name: entry.name.clone(),
                size: entry.size,
                source: SplitSource::Raw(entry),
                expected: None,
            });
        }

        let output_name = format!(
            "{} [{}][v{}][{}].nsp",
            display_name,
            info.title_id,
            info.version,
            info.meta_type.label()
        );
        let output = staged_output.path().join(&output_name);
        let names = members
            .iter()
            .map(|member| member.name.clone())
            .collect::<Vec<_>>();
        let sizes = members.iter().map(|member| member.size).collect::<Vec<_>>();
        let source_len = source.get_ref().metadata()?.len();
        for member in &members {
            if let SplitSource::Raw(entry) = member.source {
                check_member_extent(entry, source_len)?;
            }
        }
        build_from_sized_streams(&names, &sizes, &output, cancel, |index, out| {
            let member = &members[index];
            match &member.source {
                SplitSource::Raw(entry) => {
                    let verification = copy_raw_member_verified(
                        &mut source,
                        entry.offset,
                        entry.size,
                        out,
                        member.expected,
                        Some(&repair_keys),
                        &mut scratch,
                        cancel,
                    )
                    .with_context(|| format!("Split verification: {}", member.name))?;
                    if verification.is_some() {
                        verified_raw_count += 1;
                    }
                    direct_bytes = direct_bytes
                        .checked_add(entry.size)
                        .context("Split direct byte count overflow")?;
                }
                SplitSource::Staged(path) => {
                    let mut reader = File::open(path)?;
                    ensure!(
                        reader.metadata()?.len() == member.size,
                        "Staged split member changed"
                    );
                    // Its full digest was already checked during NCZ
                    // materialization; do not reject preserved legacy headers.
                    copy_raw_member_verified(
                        &mut reader,
                        0,
                        member.size,
                        out,
                        None,
                        None,
                        &mut scratch,
                        cancel,
                    )?;
                }
            }
            Ok(())
        })?;
        check_stable_input(input, source.get_ref(), &stamp)?;
        let built = Pfs0Index::parse(&output)?;
        ensure!(
            built.entries.len() == members.len(),
            "Split entry count differs"
        );
        for member in &members {
            ensure!(
                built
                    .entry(&member.name)
                    .is_some_and(|e| e.size == member.size),
                "Split entry length differs: {}",
                member.name
            );
        }
        log(format!(
            "분할 완료: {} v{} {}",
            info.title_id,
            info.version,
            info.meta_type.label()
        ));
        output_names.push(output_name);
        progress(0.25 + 0.70 * (game_index + 1) as f32 / cnmts.len() as f32);
    }
    if cancel.load(Ordering::Relaxed) {
        bail!("작업이 중단되었습니다");
    }
    check_stable_input(input, source.get_ref(), &stamp)?;
    log(format!(
        "Split direct raw bytes={direct_bytes}; verified raw records={verified_raw_count}; content without expected digest={unverified_content_count}"
    ));
    ensure!(!cancel.load(Ordering::Relaxed), "operation cancelled");
    check_stable_input(input, source.get_ref(), &stamp)?;
    let target_output_dir = available_split_output_dir(output_dir, original_stem)?;
    fs::rename(staged_output.path(), &target_output_dir).with_context(|| {
        format!(
            "분할 결과 폴더를 안전하게 확정하지 못했습니다: {}",
            target_output_dir.display()
        )
    })?;
    let outputs = output_names
        .into_iter()
        .map(|name| target_output_dir.join(name))
        .collect();
    progress(1.0);
    Ok(outputs)
}

enum SplitSource<'a> {
    Raw(&'a ContainerEntry),
    Staged(PathBuf),
}

struct SplitMember<'a> {
    name: String,
    size: u64,
    source: SplitSource<'a>,
    expected: Option<&'a ExpectedNca>,
}

fn check_member_extent(entry: &ContainerEntry, len: u64) -> Result<()> {
    ensure!(
        entry
            .offset
            .checked_add(entry.size)
            .is_some_and(|end| end <= len),
        "Split source extent out of bounds: {}",
        entry.name
    );
    Ok(())
}

fn plan_split_member<'a>(
    input: &Path,
    entry: &'a ContainerEntry,
    name: &str,
    stage: PathBuf,
    expected: Option<&'a ExpectedNca>,
    keys: &KeySet,
    cancel: &AtomicBool,
) -> Result<SplitMember<'a>> {
    let (source, size) = if entry.name.to_ascii_lowercase().ends_with(".ncz") {
        materialize_entry_verified(input, entry, &stage, expected, Some(keys), cancel)?;
        let len = fs::metadata(&stage)?.len();
        (SplitSource::Staged(stage), len)
    } else {
        (SplitSource::Raw(entry), entry.size)
    };
    if let Some(record) = expected {
        ensure!(
            record.size == size,
            "Split planned content size mismatch: {name}"
        );
    }
    Ok(SplitMember {
        name: name.to_owned(),
        size,
        source,
        expected,
    })
}

fn available_split_output_dir(output_dir: &Path, original_stem: &str) -> Result<PathBuf> {
    let clean_stem = sanitize_filename(original_stem);
    let stem = if clean_stem.is_empty() {
        "Split"
    } else {
        clean_stem.as_str()
    };
    for index in 1..=9999 {
        let folder = if index == 1 {
            format!("{stem} [Split]")
        } else {
            format!("{stem} [Split {index}]")
        };
        let candidate = output_dir.join(folder);
        // symlink_metadata catches dangling links too. A prior user file or
        // directory at the desired name is never replaced.
        match fs::symlink_metadata(&candidate) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(candidate),
            Ok(_) => {}
            Err(err) => return Err(err.into()),
        }
    }
    bail!("분할 결과 폴더 이름을 더 이상 생성할 수 없습니다");
}

/// Do not choose an arbitrary physical record when both .nca and .ncz
/// or multiple partitions provide the same canonical name.
fn resolve_unique_entry<'a>(
    entries: &'a [ContainerEntry],
    wanted: &str,
) -> Result<Option<&'a ContainerEntry>> {
    let lower = wanted.to_ascii_lowercase();
    let stem = lower.strip_suffix(".nca").unwrap_or(&lower);
    let compressed = format!("{stem}.ncz");
    let mut matches = entries.iter().filter(|e| {
        e.name.eq_ignore_ascii_case(wanted) || e.name.eq_ignore_ascii_case(&compressed)
    });
    let first = matches.next();
    ensure!(
        matches.next().is_none(),
        "Ambiguous split content: {wanted}"
    );
    Ok(first)
}

/// A complete, ticketless update may omit incremental delta fragments.
/// Match the existing direct-conversion policy without accepting absent
/// required content, ambiguous members, or placeholder delta descriptors.
/// A present delta follows the same size and hash checks as other members.
fn resolve_split_content<'a>(
    entries: &'a [ContainerEntry],
    content: &CnmtContent,
    meta_type: ContentMetaType,
    ticketless: bool,
) -> Result<Option<&'a ContainerEntry>> {
    let wanted = format!("{}.nca", content.nca_id);
    let entry = resolve_unique_entry(entries, &wanted)?;
    if entry.is_none() {
        ensure!(
            may_omit_absent_delta(meta_type, ticketless, content),
            "Missing required content: {wanted} (CNMT type {})",
            content.content_type
        );
    }
    Ok(entry)
}

fn meta_order(value: ContentMetaType) -> u8 {
    match value {
        ContentMetaType::Base => 0,
        ContentMetaType::Update => 1,
        ContentMetaType::Dlc => 2,
        ContentMetaType::Other(_) => 3,
    }
}

pub fn sanitize_filename(value: &str) -> String {
    let filtered: String = value
        .chars()
        .filter_map(|c| {
            if matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') {
                None
            } else if matches!(c, '\n' | '\r') {
                Some(' ')
            } else if c.is_control() {
                None
            } else {
                Some(c)
            }
        })
        .collect();
    filtered.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod stage70_split_tests {
    use super::*;
    use crate::{formats::nca, ops::container};

    #[test]
    fn stage11050_ticketless_update_split_omits_only_absent_delta() -> Result<()> {
        let mut content = CnmtContent {
            hash: [0x39; 32],
            nca_id: "00112233445566778899aabbccddeeff".into(),
            size: 4096,
            content_type: 6,
        };
        assert!(resolve_split_content(&[], &content, ContentMetaType::Update, true)?.is_none());
        assert!(resolve_split_content(&[], &content, ContentMetaType::Update, false).is_err());
        for meta_type in [
            ContentMetaType::Base,
            ContentMetaType::Dlc,
            ContentMetaType::Other(0),
        ] {
            assert!(resolve_split_content(&[], &content, meta_type, true).is_err());
        }
        for kind in [0, 1, 2, 3, 4, 5, 7, 255] {
            content.content_type = kind;
            assert!(resolve_split_content(&[], &content, ContentMetaType::Update, true).is_err());
        }
        content.content_type = 6;
        content.hash = [0; 32];
        assert!(resolve_split_content(&[], &content, ContentMetaType::Update, true).is_err());
        content.hash = [0x39; 32];
        content.size = 0;
        assert!(resolve_split_content(&[], &content, ContentMetaType::Update, true).is_err());
        content.size = 4096;
        let present = ContainerEntry {
            name: format!("{}.ncz", content.nca_id),
            offset: 512,
            size: 2048,
        };
        assert_eq!(
            resolve_split_content(
                std::slice::from_ref(&present),
                &content,
                ContentMetaType::Update,
                true
            )?,
            Some(&present)
        );
        let raw = ContainerEntry {
            name: format!("{}.nca", content.nca_id),
            offset: 4096,
            size: 4096,
        };
        assert!(
            resolve_split_content(&[present, raw], &content, ContentMetaType::Update, true)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn stage303_raw_split_hash_and_source_lock_preserve_prior_outputs() -> Result<()> {
        let root = tempfile::tempdir()?;
        let f = crate::ops::cnmt::compressed_tests::fixture(root.path(), false)?;
        let prod = root.path().join("synthetic.keys");
        fs::write(
            &prod,
            f.keys
                .prod
                .iter()
                .map(|(name, bytes)| format!("{name} = {}", hex::encode(bytes)))
                .collect::<Vec<_>>()
                .join("\n"),
        )?;
        let out = root.path().join("out");
        let cancel = AtomicBool::new(false);
        let helper = root.path().join("missing/hactool.exe");
        let mut logs = Vec::new();
        let original = fs::read(&f.nsp)?;
        let paths = split_package(
            &f.nsp,
            &out,
            &helper,
            &prod,
            false,
            &cancel,
            &mut |_| {},
            &mut |line| logs.push(line),
        )?;
        assert_eq!(paths.len(), 1);
        let built = Pfs0Index::parse(&paths[0])?;
        assert_eq!(built.entries.len(), 4);
        for (name, path) in &f.content_paths {
            assert_eq!(
                built.read_entry(&paths[0], built.entry(name).unwrap())?,
                fs::read(path)?
            );
        }
        assert!(
            logs.iter()
                .any(|line| line.contains("verified raw records=3"))
        );
        let previous = fs::read(&paths[0])?;
        assert_eq!(fs::read(&f.nsp)?, original);

        // Same-size content corruption must be rejected even on the raw path.
        let member = Pfs0Index::parse(&f.nsp)?;
        let entry = member.entry(&f.content_paths[0].0).unwrap();
        let mut bad = original.clone();
        bad[(member.data_start + entry.offset + 17) as usize] ^= 1;
        fs::write(&f.nsp, &bad)?;
        assert!(
            split_package(
                &f.nsp,
                &out,
                &helper,
                &prod,
                false,
                &cancel,
                &mut |_| {},
                &mut |_| {}
            )
            .is_err()
        );
        assert_eq!(fs::read(&paths[0])?, previous);
        assert_eq!(fs::read_dir(&out)?.count(), 1);
        assert_eq!(fs::read(&f.nsp)?, bad);

        // Attempt ordinary same-size mutation during a progress callback.
        // Windows denies writes; on other targets the stamp check rejects
        // changed input. Only the synthetic fixture is touched.
        fs::write(&f.nsp, &original)?;
        let mut attempted = false;
        let mut mutation_succeeded = false;
        let result = split_package(
            &f.nsp,
            &out,
            &helper,
            &prod,
            false,
            &cancel,
            &mut |p| {
                if !attempted && (0.25..1.0).contains(&p) {
                    attempted = true;
                    mutation_succeeded = fs::write(&f.nsp, &bad).is_ok();
                }
            },
            &mut |_| {},
        );
        assert!(attempted);
        #[cfg(windows)]
        {
            assert!(!mutation_succeeded, "stable handle allowed write");
            assert!(result.is_ok());
            assert_eq!(fs::read(&f.nsp)?, original);
        }
        #[cfg(not(windows))]
        {
            if mutation_succeeded {
                assert!(result.is_err());
            }
        }
        assert_eq!(fs::read(&paths[0])?, previous);
        Ok(())
    }

    #[test]
    fn stage304_cancel_before_split_publication_keeps_previous_folder() -> Result<()> {
        let root = tempfile::tempdir()?;
        let f = crate::ops::cnmt::compressed_tests::fixture(root.path(), false)?;
        let prod = root.path().join("synthetic.keys");
        fs::write(
            &prod,
            f.keys
                .prod
                .iter()
                .map(|(name, bytes)| format!("{name} = {}", hex::encode(bytes)))
                .collect::<Vec<_>>()
                .join("\n"),
        )?;
        let out = root.path().join("out");
        let previous = out.join("plain [Split]");
        fs::create_dir_all(&previous)?;
        fs::write(previous.join("keep.txt"), b"unchanged")?;
        let original = fs::read(&f.nsp)?;
        let cancel = AtomicBool::new(false);
        let result = split_package(
            &f.nsp,
            &out,
            &root.path().join("missing.exe"),
            &prod,
            false,
            &cancel,
            &mut |progress| {
                if progress > 0.9 {
                    cancel.store(true, Ordering::Relaxed);
                }
            },
            &mut |_| {},
        );
        assert!(result.is_err());
        assert_eq!(fs::read(previous.join("keep.txt"))?, b"unchanged");
        assert_eq!(fs::read_dir(&out)?.count(), 1);
        assert_eq!(fs::read(&f.nsp)?, original);
        Ok(())
    }

    #[test]
    fn stage302_incomplete_primary_metadata_rejects_partial_xcz_split() -> Result<()> {
        let root = tempfile::tempdir()?;
        let f = crate::ops::cnmt::compressed_tests::fixture(root.path(), false)?;
        let prod = root.path().join("synthetic.keys");
        fs::write(
            &prod,
            f.keys
                .prod
                .iter()
                .map(|(name, bytes)| format!("{name} = {}", hex::encode(bytes)))
                .collect::<Vec<_>>()
                .join("\n"),
        )?;
        let broken = root.path().join("bad.cnmt.ncz");
        fs::write(&broken, b"malformed")?;
        let secure = root.path().join("secure.hfs0");
        let update = root.path().join("update.hfs0");
        let root_hfs = root.path().join("root.hfs0");
        let mut files = f.content_paths.clone();
        files.push(("bad.cnmt.ncz".into(), broken));
        crate::formats::hfs0::build_from_paths_layout(&files, &secure, 0x200, 1)?;
        crate::formats::hfs0::build_from_paths_layout(
            &[("base.cnmt.nca".into(), f.nca_path)],
            &update,
            0x200,
            1,
        )?;
        crate::formats::hfs0::build_from_paths_layout(
            &[("update".into(), update), ("secure".into(), secure)],
            &root_hfs,
            0x200,
            1,
        )?;
        let payload = fs::read(root_hfs)?;
        let mut image = vec![0u8; 0x200];
        image[0x100..0x104].copy_from_slice(b"HEAD");
        image[0x130..0x138].copy_from_slice(&0x200u64.to_le_bytes());
        image[0x138..0x140].copy_from_slice(&(payload.len() as u64).to_le_bytes());
        image.extend(payload);
        let input = root.path().join("broken.xcz");
        fs::write(&input, &image)?;
        let out = root.path().join("out");
        let result = split_package(
            &input,
            &out,
            &root.path().join("missing.exe"),
            &prod,
            false,
            &AtomicBool::new(false),
            &mut |_| {},
            &mut |_| {},
        );
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("primary metadata incomplete")
        );
        assert_eq!(fs::read_dir(out)?.count(), 0);
        assert_eq!(fs::read(input)?, image);
        Ok(())
    }

    #[test]
    #[ignore = "bounded synthetic split I/O benchmark"]
    fn stage305_direct_raw_split_avoids_intermediate_write() -> Result<()> {
        use crate::formats::pfs0::build_from_paths;
        use sha2::{Digest, Sha256};
        use std::time::Instant;
        let root = tempfile::tempdir()?;
        let bytes = vec![0x63; 32 * 1024 * 1024];
        let source = root.path().join("raw.nca");
        fs::write(&source, &bytes)?;
        let cancel = AtomicBool::new(false);
        let name = "data.nca".to_owned();
        let expected = ExpectedNca {
            hash: Sha256::digest(&bytes).into(),
            size: bytes.len() as u64,
            title_id: None,
        };
        let legacy_output = root.path().join("staged.nsp");
        let intermediate = root.path().join("intermediate.nca");
        let start = Instant::now();
        fs::copy(&source, &intermediate)?;
        build_from_paths(&[(name.clone(), intermediate.clone())], &legacy_output)?;
        let staged_ms = start.elapsed().as_millis();
        // Compare equivalent integrity work as well as the old unchecked
        // copy baseline. All three PFS0 outputs must be byte-identical.
        let staged_verified_output = root.path().join("staged_verified.nsp");
        let staged_verified_start = Instant::now();
        let staged_verified_source = root.path().join("staged_verified.nca");
        fs::copy(&source, &staged_verified_source)?;
        let mut staged_reader = File::open(&staged_verified_source)?;
        let mut staged_scratch = vec![0; 2 * 1024 * 1024];
        build_from_sized_streams(
            std::slice::from_ref(&name),
            &[bytes.len() as u64],
            &staged_verified_output,
            &cancel,
            |_, out| {
                assert!(
                    copy_raw_member_verified(
                        &mut staged_reader,
                        0,
                        bytes.len() as u64,
                        out,
                        Some(&expected),
                        None,
                        &mut staged_scratch,
                        &cancel
                    )?
                    .is_some()
                );
                Ok(())
            },
        )?;
        let staged_verified_ms = staged_verified_start.elapsed().as_millis();
        let direct_output = root.path().join("direct.nsp");
        let start = Instant::now();
        let mut reader = File::open(&source)?;
        let mut scratch = vec![0; 2 * 1024 * 1024];
        build_from_sized_streams(
            &[name],
            &[bytes.len() as u64],
            &direct_output,
            &cancel,
            |_, out| {
                assert!(
                    copy_raw_member_verified(
                        &mut reader,
                        0,
                        bytes.len() as u64,
                        out,
                        Some(&expected),
                        None,
                        &mut scratch,
                        &cancel
                    )?
                    .is_some()
                );
                Ok(())
            },
        )?;
        let direct_ms = start.elapsed().as_millis();
        assert_eq!(fs::read(&direct_output)?, fs::read(legacy_output)?);
        assert_eq!(fs::read(direct_output)?, fs::read(staged_verified_output)?);
        assert_eq!(fs::read(&source)?, bytes);
        println!(
            "STAGE305_SPLIT_BENCH raw_bytes={} staged_ms={staged_ms} staged_verified_ms={staged_verified_ms} direct_verified_ms={direct_ms} avoided_temp_bytes={}",
            bytes.len(),
            fs::metadata(intermediate)?.len()
        );
        Ok(())
    }

    #[test]
    fn stage283_split_resolves_compressed_metadata_and_rejects_ambiguity() -> Result<()> {
        let compressed = ContainerEntry {
            name: "Base.CNMT.NCZ".into(),
            offset: 16,
            size: 32,
        };
        assert_eq!(
            resolve_unique_entry(std::slice::from_ref(&compressed), "base.cnmt.nca")?,
            Some(&compressed)
        );
        let raw = ContainerEntry {
            name: "base.cnmt.nca".into(),
            offset: 48,
            size: 32,
        };
        assert!(resolve_unique_entry(&[compressed, raw], "base.cnmt.nca").is_err());
        Ok(())
    }

    #[test]
    fn stage285_split_compressed_cnmt_stream_and_block_roundtrip() -> Result<()> {
        let root = tempfile::tempdir()?;
        let cancel = AtomicBool::new(false);
        for block in [false, true] {
            let f = crate::ops::cnmt::compressed_tests::fixture(root.path(), block)?;
            let prod = f.nsz.parent().unwrap().join("synthetic.keys");
            // This fixture's keyset is generated from fixed dummy bytes.
            let prod_text = f
                .keys
                .prod
                .iter()
                .map(|(name, bytes)| format!("{name} = {}", hex::encode(bytes)))
                .collect::<Vec<_>>()
                .join("\n");
            fs::write(&prod, prod_text)?;
            for input in [&f.nsz, &f.xcz] {
                let original = fs::read(input)?;
                let out = tempfile::tempdir_in(root.path())?;
                let outputs = split_package(
                    input,
                    out.path(),
                    &root.path().join("missing/hactool.exe"),
                    &prod,
                    false,
                    &cancel,
                    &mut |_| {},
                    &mut |_| {},
                )?;
                assert_eq!(outputs.len(), 1);
                let idx = Pfs0Index::parse(&outputs[0])?;
                assert_eq!(idx.entries.len(), 4);
                let entry = idx
                    .entry(&f.meta_name)
                    .context("Reconstructed metadata missing")?;
                assert_eq!(idx.read_entry(&outputs[0], entry)?, f.nca);
                for (name, path) in &f.content_paths {
                    assert_eq!(
                        idx.read_entry(&outputs[0], idx.entry(name).context("content missing")?)?,
                        fs::read(path)?
                    );
                }
                assert_eq!(fs::read(input)?, original);
            }
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires independent Stage263 synthetic archives"]
    fn stage285_split_independent_ncz_and_rejected_output_matrix() -> Result<()> {
        let root = std::env::current_dir()?.join("_qa/stage263_ncz_packages");
        let prod = root.join("synthetic.keys");
        let missing = root.join("not-installed.exe");
        let correct = fs::read(
            root.parent()
                .unwrap()
                .join("stage254_ctr_reference/standard.nca"),
        )?;
        let manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(root.join("manifest.json"))?)?;
        let work = tempfile::tempdir()?;
        let cancel = AtomicBool::new(false);
        for row in manifest.as_array().context("manifest")? {
            let case = row["case"].as_str().context("case")?;
            let name = row["name"].as_str().context("name")?;
            let input = root.join(format!("{case}.nsz"));
            let original = fs::read(&input)?;
            let output = work.path().join(case);
            let prior = output.join(format!("{case} [Split]"));
            fs::create_dir_all(&prior)?;
            fs::write(prior.join("keep.txt"), b"previous output")?;
            let result = split_package(
                &input,
                &output,
                &missing,
                &prod,
                false,
                &cancel,
                &mut |_| {},
                &mut |_| {},
            );
            if matches!(case, "standard" | "legacy" | "combined") {
                let paths = result.with_context(|| format!("split {case}"))?;
                assert_eq!(paths.len(), 1);
                let index = Pfs0Index::parse(&paths[0])?;
                assert_eq!(
                    index.read_entry(&paths[0], index.entry(name).context("content missing")?)?,
                    correct
                );
            } else {
                assert!(result.is_err(), "Invalid {case} published");
                assert_eq!(fs::read_dir(&output)?.count(), 1);
            }
            assert_eq!(fs::read(prior.join("keep.txt"))?, b"previous output");
            assert_eq!(fs::read(input)?, original);
            println!("STAGE285_SPLIT {case} PASS");
        }
        Ok(())
    }

    #[test]
    fn stage73_invalid_split_input_never_deletes_existing_user_split_folder() -> Result<()> {
        let root = tempfile::tempdir()?;
        let input = root.path().join("unsafe.nsz");
        fs::write(&input, b"not a valid Switch container")?;
        let output_dir = root.path().join("output");
        let existing = output_dir.join("unsafe [Split]");
        fs::create_dir_all(&existing)?;
        let protected = existing.join("my-save-and-custom-name.txt");
        fs::write(&protected, b"must survive invalid file parse")?;

        assert!(
            split_package(
                &input,
                &output_dir,
                &root.path().join("unused-hactool"),
                &root.path().join("unused.keys"),
                false,
                &AtomicBool::new(false),
                &mut |_| {},
                &mut |_| {},
            )
            .is_err()
        );
        assert_eq!(
            fs::read(&protected)?,
            b"must survive invalid file parse",
            "A failing split must not erase a previous split or a user's files"
        );
        Ok(())
    }

    #[test]
    fn stage73_split_collision_keeps_every_existing_folder() -> Result<()> {
        let root = tempfile::tempdir()?;
        let first = root.path().join("Game [Split]");
        let second = root.path().join("Game [Split 2]");
        fs::create_dir_all(&first)?;
        fs::write(first.join("original-save.txt"), b"protected first")?;
        assert_eq!(available_split_output_dir(root.path(), "Game")?, second);
        fs::create_dir_all(&second)?;
        fs::write(second.join("note.txt"), b"protected second")?;
        assert_eq!(
            available_split_output_dir(root.path(), "Game")?,
            root.path().join("Game [Split 3]")
        );
        assert_eq!(
            fs::read(first.join("original-save.txt"))?,
            b"protected first"
        );
        assert_eq!(fs::read(second.join("note.txt"))?, b"protected second");
        Ok(())
    }

    #[test]
    #[ignore = "Requires locally authorized NSZ and a nonexistent private QA output root"]
    fn stage73_real_repeat_split_keeps_prior_output_and_generates_new_folder() -> Result<()> {
        let input = PathBuf::from(
            std::env::var_os("NSRP_SPLIT_QA_INPUT").context("Missing NSZ QA fixture")?,
        );
        let output_root = PathBuf::from(
            std::env::var_os("NSRP_SPLIT_QA_OUTPUT").context("Missing QA output root")?,
        );
        let hactool =
            PathBuf::from(std::env::var_os("NSRP_SPLIT_QA_HACTOOL").context("Missing hactool")?);
        let prod_keys =
            PathBuf::from(std::env::var_os("NSRP_SPLIT_QA_KEYS").context("Missing prod.keys")?);
        anyhow::ensure!(
            !output_root.exists(),
            "Only a fresh disposable QA folder may be used"
        );
        let source_len = fs::metadata(&input)?.len();
        let name = sanitize_filename(
            input
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("Split"),
        );
        let existing = output_root.join(format!("{name} [Split]"));
        fs::create_dir_all(&existing)?;
        let sentinel = existing.join("user_custom_note.txt");
        fs::write(&sentinel, b"keep existing data")?;
        let outputs = split_package(
            &input,
            &output_root,
            &hactool,
            &prod_keys,
            false,
            &AtomicBool::new(false),
            &mut |_| {},
            &mut |line| println!("{line}"),
        )?;
        anyhow::ensure!(outputs.len() == 4, "Expected Base+Update+2 DLC NSPs");
        for path in &outputs {
            anyhow::ensure!(
                path.parent() == Some(output_root.join(format!("{name} [Split 2]")).as_path()),
                "Expected safe alternative Split 2 path"
            );
            let index = Pfs0Index::parse(path)?;
            anyhow::ensure!(!index.entries.is_empty(), "Empty split package");
        }
        anyhow::ensure!(
            fs::read(&sentinel)? == b"keep existing data",
            "Existing user split directory was modified"
        );
        anyhow::ensure!(
            fs::metadata(&input)?.len() == source_len,
            "User source file length changed"
        );
        println!("STAGE73_REAL_SPLIT_REPEATED_WITHOUT_DELETION packages=4");
        Ok(())
    }

    // Run against a locally supplied, authorized fixture; neither game files
    // nor keys nor user-specific paths are committed to the repository.
    #[test]
    #[ignore = "Requires a local NSZ fixture and fresh QA output directory"]
    fn ticketless_nsz_split_retains_its_original_ncz_headers() -> Result<()> {
        let input = PathBuf::from(
            std::env::var_os("NSRP_SPLIT_QA_INPUT").context("NSRP_SPLIT_QA_INPUT unset")?,
        );
        let output_root = PathBuf::from(
            std::env::var_os("NSRP_SPLIT_QA_OUTPUT").context("NSRP_SPLIT_QA_OUTPUT unset")?,
        );
        let hactool = PathBuf::from(
            std::env::var_os("NSRP_SPLIT_QA_HACTOOL").context("NSRP_SPLIT_QA_HACTOOL unset")?,
        );
        let prod_keys = PathBuf::from(
            std::env::var_os("NSRP_SPLIT_QA_KEYS").context("NSRP_SPLIT_QA_KEYS unset")?,
        );
        let source_len = fs::metadata(&input)?.len();
        let source_stem = input
            .file_stem()
            .and_then(|stem| stem.to_str())
            .context("Input file stem is not UTF-8")?;
        let expected_dir = output_root.join(format!("{} [Split]", sanitize_filename(source_stem)));
        anyhow::ensure!(
            !expected_dir.exists(),
            "Refusing to overwrite an existing QA split output directory"
        );
        let outputs = split_package(
            &input,
            &output_root,
            &hactool,
            &prod_keys,
            false,
            &AtomicBool::new(false),
            &mut |_| {},
            &mut |message| println!("{message}"),
        )?;
        anyhow::ensure!(outputs.len() == 4, "Expected a 4-package test fixture");
        let source_entries = container::list_entries(&input, true)?;
        let header_keys = KeySet::load(&prod_keys, None)?;
        let mut compared = 0;
        for output in &outputs {
            let split_entries = container::list_entries(output, true)?;
            anyhow::ensure!(
                split_entries
                    .iter()
                    .all(|entry| !entry.name.ends_with(".tik")),
                "Ticketless input unexpectedly produced a ticket"
            );
            for entry in &split_entries {
                if !entry.name.ends_with(".nca") || entry.name.ends_with(".cnmt.nca") {
                    continue;
                }
                let compressed_name = format!("{}.ncz", entry.name.trim_end_matches(".nca"));
                let Some(source_entry) = source_entries
                    .iter()
                    .find(|source| source.name.eq_ignore_ascii_case(&compressed_name))
                else {
                    continue;
                };
                let mut source = File::open(&input)?;
                source.seek(SeekFrom::Start(source_entry.offset))?;
                let mut original_header = vec![0u8; nca::NCA_XTS_HEADER_SIZE];
                source.read_exact(&mut original_header)?;
                let mut rebuilt = File::open(output)?;
                rebuilt.seek(SeekFrom::Start(entry.offset))?;
                let mut rebuilt_header = vec![0u8; nca::NCA_XTS_HEADER_SIZE];
                rebuilt.read_exact(&mut rebuilt_header)?;
                anyhow::ensure!(
                    rebuilt_header == original_header,
                    "Split changed a ticketless NCA header: {}",
                    entry.name
                );
                let info = nca::decrypt_header(&rebuilt_header, &header_keys)?;
                anyhow::ensure!(
                    info.rights_id.iter().all(|byte| *byte == 0),
                    "Split introduced an unsupported Rights ID: {}",
                    entry.name
                );
                compared += 1;
            }
        }
        anyhow::ensure!(
            compared == 4,
            "Expected four NCZ-backed NCA comparisons, got {compared}"
        );
        anyhow::ensure!(
            fs::metadata(input)?.len() == source_len,
            "Original NSZ length changed"
        );
        println!("STAGE70_TICKETLESS_SPLIT_HEADERS_PRESERVED=4 PACKAGES=4");
        Ok(())
    }
}
